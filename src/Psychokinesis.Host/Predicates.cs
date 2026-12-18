using static Wire;
using static Ssa;
using Psychokinesis.Engine;
sealed partial class Readable
{
    void PutExpr(ulong site, string lhs, Hir rhs)
    {
        lowered[site] = (lhs, rhs);
        Lines[site] = $"{lhs} = {rhs.Emit()};";
    }
    // Preserve evaluation order: compare at the original producer, not at
    // the join where one of the operands may have changed.
    Hir? Zero(Instruction i)
    {
        var v = i.Native();
        if (!v.Plain || v.Op is not ("CMP" or "TEST") || v.Args is not [{ Kind: "reg" } x, { Kind: "reg" or "imm" } y]) return null;
        Hir left = new Hir.Atom(x.Text, x.Bits), right = new Hir.Atom(Value(i.Address, y), x.Bits);
        if (v.Op == "TEST")
        {
            if (x.Text != y.Text) left = new Hir.Binary(left, HirOp.And, right, x.Bits);
            right = new Hir.Integer(0, x.Bits);
        }
        return new Hir.Predicate(left, HirOp.Eq, right);
    }
    bool OnlyZero(Instruction i) => a.Effects[i.Address].Writes.All(w => uses.GetValueOrDefault(Def(i.Address, w)) == (w == "ZF" ? 1 : 0));

    public bool UnusedResult(ulong pc)
    {
        var seen = new HashSet<string>();
        var todo = new Stack<string>();
        todo.Push(Def(pc, "RAX"));
        while (todo.TryPop(out var id))
        {
            if (!seen.Add(id)) continue;
            foreach (var p in a.Phis.Where(p => p.Name == "RAX" && p.Incoming.ContainsValue(id))) todo.Push(p.Id);
            foreach (var (site, inputs) in a.Uses)
            {
                if (!inputs.Contains(id)) continue;
                var i = image.Decode(site);
                if (i.IsCall && !i.Indirect || BooleanWrites.ContainsKey(site)) continue;
                if (i.IsReturn && (Signature?.Result == "void" || Signature?.Discarded == true)) continue;
                return false;
            }
        }
        return true;
    }

    void Flags(ControlFlow.Graph g)
    {
        var blocks = g.Blocks.ToDictionary(b => b.Start);
        foreach (var b in g.Blocks)
        {
            var ins = b.Body;
            for (int k = 1; k < ins.Count; k++)
            {
                var cm = ins[k];
                if (cm.Native() is not { Plain: true, Op: "CMOVZ" or "CMOVE" or "CMOVNZ" or "CMOVNE", Args: [{ Kind: "reg" } d, { Kind: "reg" } src] } cv ||
                    !defs.TryGetValue(Id(cm.Address, "ZF"), out var test) || !OnlyZero(test) || Zero(test) is not { } condition) continue;
                int j = ins.IndexOf(test);
                if (j < 0 || j >= k || k - j > 6 || ins.Skip(j + 1).Take(k - j - 1).Any(t => t.Native().Op is not ("MOV" or "LEA" or "NOP"))) continue;
                var pred = "zero_" + test.Address.ToString("x");
                Hir check = condition;
                if (k > j + 1)
                {
                    PutExpr(test.Address, "bool " + pred, condition);
                    check = new Hir.Atom(pred, 1);
                }
                else Lines[test.Address] = "";
                Hir yes = new Hir.Atom(Value(cm.Address, src), d.Bits), no = new Hir.Atom(d.Text, d.Bits);
                if (k > j + 1 && src.Text != d.Text && ins[k - 1].Native() is { Plain: true, Op: "LEA", Args: [var reg, { Indexed: false, BaseReg: "rax" or "rcx" or "rdx" } addr] } &&
                    reg.Text == d.Text && uses.GetValueOrDefault(Def(ins[k - 1].Address, Reg(d.Text))) == 1)
                {
                    no = new Hir.Binary(new Hir.Atom(addr.BaseReg), addr.Displacement < 0 ? HirOp.Sub : HirOp.Add, new Hir.Integer(Math.Abs(addr.Displacement),d.Bits), d.Bits);
                    Lines[ins[k - 1].Address] = "";
                }
                if (cv.Op is "CMOVNZ" or "CMOVNE") (yes, no) = (no, yes);
                PutExpr(cm.Address, d.Text, new Hir.Select(check, yes, no));
                Rewrites.Add(new { kind = "conditional move", site = Hex(cm.Address) });
            }
        }
        foreach (var phi in a.Phis.Where(x => x.Name == "ZF" && x.Incoming.Count >= 2 && uses.GetValueOrDefault(x.Id) == 1))
        {
            var join = blocks[phi.Block];
            if (join.Body is not [var set, var test, var branch] || set.Native() is not { Op: "SETZ" or "SETE", Args: [{ Text: "al" }] } ||
                Id(set.Address, "ZF") != phi.Id || test.Native() is not { Op: "TEST", Args: [{ Text: "al" }, { Text: "al" }] } ||
                branch.Native().Op is not ("JNE" or "JNZ") || !OnlyZero(test)) continue;
            var inputs = new Dictionary<ulong, Hir>();
            foreach (var (from, id) in phi.Incoming)
            {
                if (from == "entry" || !defs.TryGetValue(id, out var producer) || !OnlyZero(producer) ||
                    Zero(producer) is not { } pred || !blocks.TryGetValue(Address(from), out var predBlock) ||
                    predBlock.Next.Count != 1 || !predBlock.Body.Contains(producer) ||
                    predBlock.Body.SkipWhile(i => i != producer).Skip(1).Any(i => i.Native().Op != "JMP")) break;
                inputs[producer.Address] = pred;
            }
            if (inputs.Count != phi.Incoming.Count) continue;
            // Follow copies of the partial RAX definition through downstream
            // phis. Only a dead upper part or another lowered byte write is safe.
            HashSet<string> pending = [Def(set.Address, "RAX")];
            bool change;
            do
            {
                change = false;
                foreach (var p in a.Phis.Where(p => p.Name == "RAX"))
                    if (p.Incoming.Values.Any(pending.Contains)) change |= pending.Add(p.Id);
            } while (change);
            if (g.Blocks.SelectMany(x => x.Body).Any(i => i != test && pending.Contains(Id(i.Address, "rax")) &&
               !(i.IsCall && !i.Indirect) && !BooleanWrites.ContainsKey(i.Address))) continue;
            string name = "equal_" + phi.Block.ToString("x");
            boolLocals.Add(name);
            foreach (var (pc, pred) in inputs) PutExpr(pc, name, pred);
            Lines[set.Address] = "";
            FlagJoins[branch.Address]=name;
            Conditions[branch.Address] = new Hir.Atom(name,1);
            Rewrites.Add(new { kind = "ZF join", site = Hex(phi.Block), sources = inputs.Keys.Select(Hex) });
        }
        // General SETcc: for signed conditions all SF/OF/ZF inputs, and
        // for unsigned comparisons CF/ZF, must come from the same CMP per edge.
        var flagPhis = a.Phis.ToDictionary(p => p.Id);
        foreach (var join in g.Blocks)
        {
            var set = join.Body[0];
            if (Lines.ContainsKey(set.Address) || set.Native() is not { Plain: true, Args: [{ Kind: "reg", Bits: 8 } dst] } v ||
               !v.Op.StartsWith("SET")) continue;
            var flags = a.Effects[set.Address].Reads.Where(r => r is "ZF" or "SF" or "OF" or "CF").ToArray();
            var inputs = flags.Select(f => flagPhis.GetValueOrDefault(Id(set.Address, f))).ToArray();
            if (inputs.Length == 0 || inputs.Any(p => p == null || p.Block != join.Start || uses[p.Id] != 1)) continue;
            var tests = new Dictionary<ulong, Hir>();
            foreach (var from in inputs[0]!.Incoming.Keys)
            {
                var producers = inputs.Select(p => defs.GetValueOrDefault(p!.Incoming[from])).Distinct().ToArray();
                if (from == "entry" || producers is not [{ } cmp] || cmp.Native().Op is not ("CMP" or "TEST") ||
                   cmp.Native().Args.Any(arg => arg.Kind is not ("reg" or "imm")) ||
                   Decompiler.Compare(cmp.Native(), v.Opcode) is not {} predicate ||
                   a.Effects[cmp.Address].Writes.Any(w => uses.GetValueOrDefault(Def(cmp.Address, w)) != (flags.Contains(w) ? 1 : 0)) ||
                   !blocks.TryGetValue(Address(from), out var pred) || pred.Next.Count != 1 || !pred.Body.Contains(cmp) ||
                   pred.Body.SkipWhile(i => i != cmp).Skip(1).Any(i => i.Native().Op != "JMP")) break;
                tests[cmp.Address] = predicate;
            }
            if (tests.Count != inputs[0]!.Incoming.Count) continue;
            var name = "predicate_" + set.Address.ToString("x");
            boolLocals.Add(name);
            foreach (var (pc, pred) in tests) PutExpr(pc, name, pred);
            PutExpr(set.Address, dst.Text, new Hir.Cast(new Hir.Atom(name, 1), 8));
            Rewrites.Add(new { kind = "SETcc join", site = Hex(set.Address), flags });
        }
    }
}
