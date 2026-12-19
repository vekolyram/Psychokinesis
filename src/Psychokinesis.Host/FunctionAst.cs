using static Wire;
using Psychokinesis.Engine;

sealed partial class StatementTree
{
    record Guard(ulong Pc, Hir Test, string Action) : Stmt(Pc);
    public void VoidReturn(ulong pc) => Current.Add(new Return(pc, null));
    // Only absorb a single-entry fallthrough arm with no interior labels.
    void Structure(Readable view)
    {
        void Visit(List<Stmt> body)
        {
            body.RemoveAll(s => s is Native && view.Elided.Contains(s.Pc));
            foreach (var s in body) switch (s)
                {
                    case Loop l: Visit(l.Body); break;
                    case If b: Visit(b.Yes); Visit(b.No); break;
                    case Scope r: Visit(r.Body); break;
                    case StaticInit i: Visit(i.Body); break;
                }
            for (int i = body.Count - 2; i >= 0; i--)
            {
                if (body[i] is not Branch b || body[i + 1] is not Mark next) continue;
                string jump = $"goto {next.Name};";
                if (b.No != jump && b.Yes != jump) continue;
                var take = b.No == jump ? b.Test : new Hir.Not(b.Test);
                var other = b.No == jump ? b.Yes : b.No;
                body[i] = new Guard(b.Pc, take, other);
                if (!view.SingleEntry(next.Pc)) continue;
                body.RemoveAt(i + 1);
                int end = body.FindIndex(i + 1, x => x is Mark);
                if (end <= i + 1 || body[end] is not Mark join || other != $"goto {join.Name};") continue;
                var arm = body.GetRange(i + 1, end - i - 1);
                if (arm.Count > 24 || arm.Any(x => x is Declaration)) continue;
                body.RemoveRange(i + 1, arm.Count);
                body[i] = new If(b.Pc, b.No == jump ? new Hir.Not(b.Test) : b.Test, arm, []);
            }
        }
        Visit(root);
    }
    record Tail(ulong Pc, ulong Target, string Name) : Stmt(Pc);
    public void TailCall(ulong pc, ulong target, string name) => Current.Add(new Tail(pc, target, name));
    public void ReturnBuffer(ulong pc) => Current.Add(new Return(pc, new Hir.Atom("*resultBuffer")));
    static object Expr(Hir x)
    {
        object node = x switch
        {
            Hir.Integer n => new { value = n.Value.ToString() },
            Hir.Boolean b => new { b.Value },
            Hir.Atom a => new { a.Text },
            Hir.Compare c => new { op = c.Test.ToString(), c.Mask, left = Expr(c.Left), right = Expr(c.Right) },
            Hir.Binary b => new { op = b.Op.ToString(), left = Expr(b.Left), right = Expr(b.Right) },
            Hir.Predicate p => new { op = p.Op.ToString(), left = Expr(p.Left), right = Expr(p.Right) },
            Hir.Not n => new { input = Expr(n.Input) },
            Hir.Cast c => new { input = Expr(c.Input) },
            Hir.Load l => new { address = Expr(l.Base), l.Offset },
            Hir.Member m => new { receiver = Expr(m.Object), m.Field },
            Hir.Select s => new { test = Expr(s.Test), yes = Expr(s.Yes), no = Expr(s.No) },
            Hir.Call c => new { c.Name, args = c.Arguments.Select(Expr) },
            _ => throw new InvalidOperationException()
        };
        return new { kind = x.GetType().Name, x.Bits, node };
    }
    public object Export(ulong entry, Readable? view, Dictionary<ulong,Slice> expansions)
    {
        object Visit(Stmt s)
        {
            object data = s switch
            {
                If b => new { test = Expr(b.Condition), yes = b.Yes.Select(Visit), no = b.No.Select(Visit) },
                Loop l => new { test = l.Test == null ? null : Expr(l.Test), l.Update, l.Range, body = l.Body.Select(Visit), tail = Hex(l.Tail) },
                Guard g => new { test = Expr(g.Test), g.Action },
                Branch b => new { test = Expr(b.Test), b.Yes, b.No },
                Assign a => new { target = Expr(a.Target), value = Expr(a.Value) },
                Invoke i => new { call = Expr(i.Call) },
                Return r => new { result = r.Result == null ? null : Expr(r.Result) },
                Tail t => new { target = Hex(t.Target), t.Name },
                Jump j => new { j.Destination },
                Mark m => new { m.Name },
                Scope r => new { r.Name, r.Cleanup, end = Hex(r.End), body = r.Body.Select(Visit) },
                StaticInit i => new { i.Guard, header = Hex(i.Header), footer = Hex(i.Footer), body = i.Body.Select(Visit) },
                Release r => new { r.Argument, r.Guarded, target = Hex(r.Target) },
                Declaration d => new { d.Type, d.Name, d.Inferred },
                Native n when view != null => NativeNode(view.IR[n.Pc], n.Display),
                Native n => new { n.Display },
                Raw r => new { r.Text },
                ExitLoop => new { },
                _ => throw new InvalidOperationException()
            };
            if(s is Invoke && expansions.TryGetValue(s.Pc,out var frame))
                return new { kind="InlineFrame", site=Hex(s.Pc), data=new { binding=data, function=frame.Data.GetProperty("ast") } };
            return new { kind = s.GetType().Name, site = Hex(s.Pc), data };
        }
        return new { kind = "Function", entry = Hex(entry), signature = view?.Signature, body = root.Select(Visit) };
    }
    static object NativeNode(HirGraph.Node n, string display) => new
    {
        op = n.Instruction.Opcode.ToString(),
        display,
        n.Barrier,
        args = n.Instruction.Args.Select(x => new { kind = x.Tag.ToString(), x.Bits, reg = x.Register?.ToString(), index = x.Index?.ToString(), x.Scale, x.Displacement }),
        uses = n.Inputs.Select(x => x.Id),
        defs = n.Outputs.Select(x => x.Id)
    };
}

sealed partial class Readable
{
    public bool Balanced(ulong pc) => a.Stack!.Balanced.Contains(pc);
    // Substitute only read-only 64-bit copies of immutable pointer inputs.
    public int AliasCount;
    readonly HashSet<ulong> singles = [];
    public readonly HashSet<ulong> Elided = [];
    public bool SingleEntry(ulong pc) => singles.Contains(pc);
    public void PropagateInputs(ControlFlow.Graph graph)
    {
        if (graph.Exits.Count == 0)
            singles.UnionWith(graph.Blocks.SelectMany(b => b.Next).CountBy(x => x).Where(x => x.Value == 1 && x.Key != graph.Entry).Select(x => x.Key));
        var phi = a.Phis.ToDictionary(p => p.Id);
        Dictionary<string, string?> memo = [];
        string? Root(string id, int depth)
        {
            if (depth > 24) return null;
            if (memo.TryGetValue(id, out var known)) return known;
            memo[id] = null;
            if (args.TryGetValue(id, out var p) && (p.Pointer || p.Name == "self")) return memo[id] = p.Name;
            if (phi.TryGetValue(id, out var merge))
            {
                var arms = merge.Incoming.Values.Distinct().Select(x => Root(x, depth + 1)).Distinct().Take(2).ToArray();
                return memo[id] = arms.Length == 1 ? arms[0] : null;
            }
            if (!defs.TryGetValue(id, out var i) || a.Effects[i.Address].Opaque ||
               IR[i.Address].Instruction is not { Plain: true, Op: "MOV", Args: [{ Kind: "reg", Bits: 64 }, { Kind: "reg" } src] }) return null;
            return memo[id] = Root(Id(i.Address, src.Text), depth + 1);
        }
        foreach (var b in graph.Blocks)
            for (int j = 0; j < b.Body.Count; j++)
            {
                var i = b.Body[j]; var pc = i.Address; var effect = a.Effects[pc];
                if (effect.Opaque || i.IsReturn) continue;
                foreach (var r in effect.Reads)
                {
                    if (r is not ("RBX" or "RSI" or "RDI" or "RBP" or "R12" or "R13" or "R14" or "R15") || effect.Writes.Contains(r)) continue;
                    var id = Id(pc, r);
                    if (Root(id, 0) is not { } name) continue;
                    void Bind(ulong site)
                    {
                        if (!renames.TryGetValue(site, out var names)) renames[site] = names = [];
                        if (names.TryAdd(r.ToLowerInvariant(), name)) AliasCount++;
                    }
                    if (i.Native().Args.Any(x => x.Tag == OperandClass.Register && Reg(x.Text) == r && x.Bits != 64)) continue;
                    Bind(pc);
                    if (j + 2 == b.Body.Count && b.Body[^1].Conditional && i.Native().Op is "CMP" or "TEST") Bind(b.Body[^1].Address);
                }
            }

        if (graph.Exits.Count != 0) return;
        var incoming = a.Phis.SelectMany(p => p.Incoming.Values).ToHashSet();
        var consumers = a.Uses.SelectMany(x => x.Value.Select(id => (id, x.Key))).ToLookup(p => p.id, p => p.Key);
        foreach (var (id, producer) in defs)
        {
            var pc = producer.Address;
            if (incoming.Contains(id) || IR[pc].Instruction is not { Plain: true, Op: "MOV", Args: [{ Kind: "reg", Bits: 64 } dst, { Kind: "reg" }] } ||
               dst.Text is not ("rbx" or "rsi" or "rdi" or "rbp" or "r12" or "r13" or "r14" or "r15") ||
               Root(id, 0) is not { } input || !consumers.Contains(id)) continue;
            if (consumers[id].All(site => renames.GetValueOrDefault(site)?.GetValueOrDefault(dst.Text) == input &&
                IR[site].Instruction.Args.Any(x => x.Text == dst.Text || x.BaseReg == dst.Text))) Elided.Add(pc);
        }
    }
}
