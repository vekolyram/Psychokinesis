// Structured statements own their children. Leaf expressions that are still
// machine-specific remain opaque atoms, with the original VA on every node.
sealed partial class StatementTree
{
    abstract record Stmt(ulong Pc);
    record If(ulong Site, Hir Condition, List<Stmt> Yes, List<Stmt> No, bool Inverted = false) : Stmt(Site);
    record Loop(ulong Site, List<Stmt> Body) : Stmt(Site)
    {
        public Hir? Test;
        public string? Update, Range;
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
    public void Split(ulong pc, Hir condition, string yes, string no) => Current.Add(new Branch(pc, condition, yes, no));
    public void BeginIf(ulong pc, Hir test, bool inverted = false)
    {
        var node = new If(pc, test, [], [], inverted);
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
    public void EndLoop(ulong pc, Hir test, string? update = null, string? range = null)
    {
        End();
        var node = (Loop)Current[^1];
        node.Test = test;
        node.Tail = pc;
        node.Update = update; node.Range = range;
    }
    record ExitLoop(ulong Site) : Stmt(Site);
    record Declaration(ulong Site, string Type, string Name, bool Inferred) : Stmt(Site);
    record Mark(ulong Site, string Name) : Stmt(Site);
    record Release(ulong Site, ulong Target, string Argument, bool Guarded) : Stmt(Site);
    record Native(ulong Site, string Display) : Stmt(Site);
    public void Add(ulong pc, string text) => Current.Add(new Raw(pc, text));
    public void Declare(ulong pc, string type, string name, bool inferred) => Current.Add(new Declaration(pc, type, name, inferred));
    public void Break(ulong pc) => Current.Add(new ExitLoop(pc));
    public void Label(ulong pc, string name) => Current.Add(new Mark(pc, name));
    public void Goto(ulong pc, string name) => Current.Add(new Jump(pc, name));
    public void Machine(Readable view, ulong pc, string display)
    {
        if (view.BooleanWrites.TryGetValue(pc, out var assignment))
            Store(pc, assignment.Symbol, new Hir.Boolean(assignment.Value));
        else if (view.Releases.TryGetValue(pc, out var target) && view.Discarded(pc) && view.Bindings.GetValueOrDefault(pc) is ["rcx", ..])
            Current.Add(new Release(pc, target, "rcx", false));
        else Current.Add(new Native(pc, display));
    }
    public void Emit(Action<ulong, int, string> line, Readable? analysis,bool structured=false)
    {
        if (parents.Count != 0) throw new InvalidOperationException("Unclosed HIR block");
        if (analysis?.FrameSetup is ulong frame && !analysis.RequiresStackPointer())
            root.RemoveAll(s => s is Native && s.Pc == frame);
        void Simplify(List<Stmt> body)
        {
            for (int i = 0; i < body.Count; i++)
            {
                if (body[i] is If branch) { Simplify(branch.Yes); Simplify(branch.No); }
                if (body[i] is Loop loop) Simplify(loop.Body);
                if (i + 1 < body.Count && body[i] is Jump jump && body[i + 1] is Mark mark && jump.Destination == mark.Name)
                { body.RemoveAt(i--); continue; }
                if (analysis == null || body[i] is not If { Inverted: true, No: [] } guard) continue;
                if (guard.Yes is [Release release] && analysis.IsZeroGuard(guard.Pc, B2R2.FrontEnd.Intel.Register.RCX))
                    body[i] = release with { Guarded = true };
                else if (guard.Yes is [Native copy, Release free] && analysis.MoveToReceiver(copy.Pc, guard.Pc) is { } src)
                    body[i] = free with { Guarded = true, Argument = src };
            }
        }
        Simplify(root);
        if (analysis?.Advanced == true) Recover(analysis);
        if(structured && analysis!=null)Structure(analysis);
        void Visit(List<Stmt> body, int depth)
        {
            foreach (var s in body)
            {
                var pc = s.Pc;
                switch (s)
                {
                    case StaticInit init:
                        line(pc, depth, $"static_once({init.Guard}) {{ /* inferred MSVC: sub_{init.Header:x}, sub_{init.Footer:x} */");
                        Visit(init.Body, depth + 1);
                        line(pc, depth, "}");
                        break;
                    case Scope region:
                        line(pc, depth, "{ /* RAII: " + region.Name + " (inferred) */");
                        Visit(region.Body, depth + 1);
                        line(region.End, depth, "} /* " + region.Cleanup + " */");
                        break;
                    case Guard g: line(pc,depth,$"if ({g.Test.Emit()}) {g.Action}");break;
                    case Branch branch: line(pc, depth, $"if ({branch.Test.Emit()}) {branch.Yes} else {branch.No}"); break;
                    case If b:
                        if (b.Condition is Hir.Select { Yes: Hir.Predicate { Op: HirOp.Either } alternatives } select)
                        {
                            line(pc, depth, $"if (({select.Test.Emit()})");
                            line(pc, depth + 1, $"? ({alternatives.Left.Emit()} ||");
                            line(pc, depth + 2, alternatives.Right.Emit() + ")");
                            line(pc, depth + 1, $": {select.No.Emit()}) {{");
                        }
                        else line(pc, depth, $"if ({b.Condition.Emit()}) {{");
                        Visit(b.Yes, depth + 1);
                        if (b.No.Count > 0) { line(pc, depth, "} else {"); Visit(b.No, depth + 1); }
                        line(pc, depth, "}");
                        break;
                    case Loop l:
                        line(pc, depth, l.Range != null ? $"for ({l.Range}) {{" : l.Update == null ? "do {" : $"for (; {l.Test!.Emit()}; {l.Update}) {{");
                        Visit(l.Body, depth + 1);
                        line(l.Tail, depth, l.Update == null ? $"}} while ({l.Test!.Emit()});" : "}");
                        break;
                    case Tail t: line(pc,depth,$"tailcall {t.Name}(...); /* {Wire.Hex(t.Target)} */");break;
                    case Return r: line(pc, depth, r.Result == null ? "return;" : "return " + r.Result.Emit() + ";"); break;
                    case Assign a: line(pc, depth, a.Target.Emit() + " = " + a.Value.Emit() + ";"); break;
                    case Invoke c: line(pc, depth, c.Call.Emit() + ";"); break;
                    case Jump j: line(pc, depth, "goto " + j.Destination + ";"); break;
                    case Raw x: line(pc, depth, x.Text); break;
                    case Native n: line(pc, depth, n.Display); break;
                    case ExitLoop: line(pc, depth, "break;"); break;
                    case Mark mark: line(pc, 0, mark.Name + ":"); break;
                    case Declaration d: line(pc, depth, d.Type + " " + d.Name + ";" + (d.Inferred ? " /* inferred */" : "")); break;
                    case Release r: line(pc, depth, $"{(r.Guarded ? "release_if_nonnull" : "release_storage")}({r.Argument}); /* inferred: sub_{r.Target:x} */"); break;
                }
            }
        }
        Visit(root, 1);
    }
}
