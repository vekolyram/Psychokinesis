// Structured statements own their children. Leaf expressions that are still
// machine-specific remain opaque atoms, with the original VA on every node.
sealed partial class StatementTree
{
    abstract record Stmt(ulong Pc);
    record If(ulong Site, Hir Condition, List<Stmt> Yes, List<Stmt> No) : Stmt(Site);
    record Loop(ulong Site, List<Stmt> Body) : Stmt(Site)
    {
        public Hir? Test;
        public string? Update,Range;
        public ulong Tail;
    }
    record Branch(ulong Site, Hir Test, string Yes, string No) : Stmt(Site);
    record Return(ulong Site, Hir? Result) : Stmt(Site);
    record Assign(ulong Site, Hir Target, Hir Value) : Stmt(Site);
    record Invoke(ulong Site, Hir Call) : Stmt(Site);
    record Jump(ulong Site, string Destination) : Stmt(Site);
    record Raw(ulong Site, string Text) : Stmt(Site);
    readonly List<Stmt> root = [];
    readonly Stack<List<Stmt>> parents = [];
    List<Stmt> Current => parents.TryPeek(out var p) ? p : root;
    public void Store(ulong pc, string dest, Hir value) => Current.Add(new Assign(pc, new Hir.Atom(dest), value));
    public void Call(ulong pc, Hir call) => Current.Add(new Invoke(pc, call));
    public void Split(ulong pc, string condition, string yes, string no) => Current.Add(new Branch(pc, new Hir.Atom(condition, 1), yes, no));
    public void BeginIf(ulong pc, string test)
    {
        var node = new If(pc, new Hir.Atom(test, 1), [], []);
        Current.Add(node);
        parents.Push(node.Yes);
    }
    public void Else()
    {
        parents.Pop();
        parents.Push(((If)Current[^1]).No);
    }
    public void End() => parents.Pop();
    public void BeginLoop(ulong pc)
    {
        var node = new Loop(pc, []);
        Current.Add(node);
        parents.Push(node.Body);
    }
    public void EndLoop(ulong pc, string test,string? update=null,string? range=null)
    {
        End();
        var node = (Loop)Current[^1];
        node.Test = new Hir.Atom(test, 1);
        node.Tail = pc;
        node.Update=update;node.Range=range;
    }
    public void Add(ulong pc, string text)
    {
        if (text == "return;") Current.Add(new Return(pc, null));
        else if (text.StartsWith("return ") && text.EndsWith(';')) Current.Add(new Return(pc, new Hir.Atom(text[7..^1])));
        else if (text.StartsWith("goto ") && text.EndsWith(';')) Current.Add(new Jump(pc, text[5..^1]));
        else if (text.EndsWith(';') && text.IndexOf(" = ", StringComparison.Ordinal) is int n && n > 0 && !text.StartsWith("asm("))
            Current.Add(new Assign(pc, new Hir.Atom(text[..n]), new Hir.Atom(text[(n + 3)..^1])));
        else if (text.EndsWith(");") && !text.StartsWith("asm(")) Current.Add(new Invoke(pc, new Hir.Atom(text[..^1])));
        else Current.Add(new Raw(pc, text));
    }
    public void Emit(Action<ulong, int, string> line,Readable? analysis)
    {
        if (parents.Count != 0) throw new InvalidOperationException("Unclosed HIR block");
        // Suppress frame scaffolding only when no expression still uses the machine SP.
        bool NeedsSp(List<Stmt> body) => body.Any(s => s switch
        {
            StaticInit init=>NeedsSp(init.Body),
            If b => b.Condition.Emit().Contains("rsp") || NeedsSp(b.Yes) || NeedsSp(b.No),
            Loop l => l.Test!.Emit().Contains("rsp") || NeedsSp(l.Body),
            Assign a when a.Target.Emit() == "auto rsp" => false,
            Assign a => a.Target.Emit().Contains("rsp") || a.Value.Emit().Contains("rsp"),
            Return r => r.Result?.Emit().Contains("rsp") == true,
            Invoke c => c.Call.Emit().Contains("rsp"),
            Branch b => b.Test.Emit().Contains("rsp"),
            Raw r => r.Text.Contains("rsp", StringComparison.OrdinalIgnoreCase),
            _ => false
        });
        if (!NeedsSp(root)) root.RemoveAll(s => s is Assign a && a.Target.Emit() == "auto rsp");
        // Fold a terminal SETcc into its bool return, after frame cleanup.
        void Simplify(List<Stmt> body)
        {
            for (int i = 0; i < body.Count; i++)
            {
                if (body[i] is If branch) { Simplify(branch.Yes); Simplify(branch.No); }
                if (body[i] is Loop loop) Simplify(loop.Body);
                if(i+1<body.Count && body[i] is Jump j && body[i+1] is Raw target && target.Text==j.Destination+":")
                {body.RemoveAt(i--);continue;}
                if(body[i] is If {Yes:[Assign move,Raw free],No:[]} guarded &&
                   move.Target.Emit()=="rcx" && guarded.Condition.Emit()==$"!({move.Value.Emit()} == 0)" &&
                   free.Text.StartsWith("release_storage(rcx); /* inferred:"))
                    body[i]=free with {Text=free.Text.Replace("release_storage(rcx)",$"release_if_nonnull({move.Value.Emit()})")};
                if(body[i] is If {Yes:[Raw cleanup],No:[]} guard &&
                   guard.Condition.Emit()=="!(rcx == 0)" &&
                   cleanup.Text.StartsWith("release_storage(rcx); /* inferred:"))
                    body[i]=cleanup with {Text=cleanup.Text.Replace("release_storage(rcx)","release_if_nonnull(rcx)")};

                if (i + 1 >= body.Count || body[i] is not Assign a || a.Target.Emit() != "al" ||
                   body[i + 1] is not Return r || r.Result?.Emit() != "al != 0") continue;
                var value = a.Value.Emit();
                if (!value.EndsWith(" ? 1 : 0")) continue;
                body[i] = new Return(r.Pc, new Hir.Atom(value[..^8], 1));
                body.RemoveAt(i + 1);
            }
        }
        Simplify(root);
        if(analysis?.Advanced==true)Recover(analysis);
        void Visit(List<Stmt> body, int depth)
        {
            foreach (var s in body)
            {
                var pc = s.Pc;
                switch (s)
                {
                    case StaticInit init:
                        line(pc,depth,$"static_once({init.Guard}) {{ /* inferred MSVC: sub_{init.Header:x}, sub_{init.Footer:x} */");
                        Visit(init.Body,depth+1);
                        line(pc,depth,"}");
                        break;
                    case Scope region:
                        line(pc,depth,"{ /* RAII: "+region.Name+" (inferred) */");
                        Visit(region.Body,depth+1);
                        line(region.End,depth,"} /* "+region.Cleanup+" */");
                        break;
                    case Branch branch: line(pc, depth, $"if ({branch.Test.Emit()}) {branch.Yes} else {branch.No}"); break;
                    case If b:
                        if(b.Condition is Hir.Select {Yes:Hir.Predicate {Op:"||"} alternatives} select)
                        {
                            line(pc,depth,$"if (({select.Test.Emit()})");
                            line(pc,depth+1,$"? ({alternatives.Left.Emit()} ||");
                            line(pc,depth+2,alternatives.Right.Emit()+")");
                            line(pc,depth+1,$": {select.No.Emit()}) {{");
                        }
                        else line(pc, depth, $"if ({b.Condition.Emit()}) {{");
                        Visit(b.Yes, depth + 1);
                        if (b.No.Count > 0) { line(pc, depth, "} else {"); Visit(b.No, depth + 1); }
                        line(pc, depth, "}");
                        break;
                    case Loop l:
                        line(pc, depth, l.Range!=null?$"for ({l.Range}) {{":l.Update==null?"do {":$"for (; {l.Test!.Emit()}; {l.Update}) {{");
                        Visit(l.Body, depth + 1);
                        line(l.Tail, depth, l.Update==null?$"}} while ({l.Test!.Emit()});":"}");
                        break;
                    case Return r: line(pc, depth, r.Result == null ? "return;" : "return " + r.Result.Emit() + ";"); break;
                    case Assign a: line(pc, depth, a.Target.Emit() + " = " + a.Value.Emit() + ";"); break;
                    case Invoke c: line(pc, depth, c.Call.Emit() + ";"); break;
                    case Jump j: line(pc, depth, "goto " + j.Destination + ";"); break;
                    case Raw x: line(pc, x.Text.EndsWith(':') ? 0 : depth, x.Text); break;
                }
            }
        }
        Visit(root, 1);
    }
}
