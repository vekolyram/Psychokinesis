using static Wire;
using static Ssa;
using Psychokinesis.Engine;

sealed partial class Readable
{
    // Re-materialize only pure expressions. Phi inputs must agree structurally.
    // Loads and call results remain in the block that performed them.
    void Expressions(ControlFlow.Graph graph)
    {
        var joins = a.Phis.ToDictionary(p => p.Id);
        var memo = new Dictionary<string, Hir?>();
        int budget = 1024;
        Hir? Build(string id, int depth = 0)
        {
            if (id == "" || depth > 10 || --budget < 0) return null;
            if (memo.TryGetValue(id, out var saved)) return saved;
            memo[id] = null;
            if (args.TryGetValue(id, out var arg)) return memo[id] = new Hir.Atom(arg.Name, arg.Pointer ? 64 : arg.Size * 8);
            if (joins.TryGetValue(id, out var p))
            {
                var candidates = p.Incoming.Values.Distinct().Take(9).ToArray();
                if (candidates.Length > 8) return null;
                var result = Build(candidates[0], depth + 1);
                return memo[id] = result != null && candidates.Skip(1).All(x => Build(x, depth + 1) == result) ? result : null;
            }
            if (!defs.TryGetValue(id, out var i) || a.Effects[i.Address].Opaque ||
               i.Native() is not { Plain: true, Args: [{ Kind: "reg", Bits: 32 or 64 } d, var src] } v ||
               id != Def(i.Address, Reg(d.Text)) || d.Text == "rsp") return null;
            Hir? Read(string r) => Build(Id(i.Address, r), depth + 1);
            Hir? rhs = src.Kind == "imm" ? new Hir.Atom(Value(i.Address, src), d.Bits) :
                src.Kind == "reg" && Read(src.Text) is { } r ? new Hir.Cast(r, d.Bits) : null;
            if (v.Op == "MOV") return memo[id] = rhs;
            if (v.Op == "XOR" && src.Text == d.Text) return memo[id] = new Hir.Atom("0", d.Bits);
            if (v.Op == "LEA" && !src.Indexed && src.BaseReg != "" && src.BaseReg != "rip" && Read(src.BaseReg) is { } addr)
                return memo[id] = new Hir.Binary(addr, "+", new Hir.Atom(src.Displacement.ToString()), d.Bits);
            string? op = v.Op switch { "ADD" => "+", "SUB" => "-", "AND" => "&", "OR" => "|", "XOR" => "^", _ => null };
            if (op == null || rhs == null || Read(d.Text) is not { } lhs || lhs.Cost + rhs.Cost > 12) return null;
            return memo[id] = new Hir.Binary(new Hir.Cast(lhs, d.Bits), op, rhs, d.Bits);
        }
        foreach (var b in graph.Blocks)
        {
            if (budget <= 0) break;
            if (b.Body.Count < 2 || !b.Body[^1].Conditional ||
               b.Body[^2].Native() is not { Plain: true, Op: "CMP", Args: [{ Kind: "reg", Bits: 32 or 64 } x, { Kind: "imm" } y] }) continue;
            var cmp = b.Body[^2].Address;
            var op = b.Body[^1].Native().Op switch { "JE" or "JZ" => "==", "JNE" or "JNZ" => "!=", _ => null };
            var id = Id(cmp, x.Text);
            if (op == null || Build(id) is not { } term || term.Cost > 12 || term.Emit().Length > 144 ||
               term is Hir.Atom || renames.ContainsKey(cmp)) continue;
            var test = new Hir.Predicate(new Hir.Cast(term, x.Bits), op, new Hir.Atom(Value(cmp, y), x.Bits));
            Conditions[b.Body[^1].Address] = test.Emit();
            if (Rewrites.Count < 24) Rewrites.Add(new { kind = "SSA expression", site = Hex(cmp), test.Cost, source = id });
        }
    }
}
