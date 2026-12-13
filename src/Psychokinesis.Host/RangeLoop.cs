using static Wire;
using static Ssa;
using Block = ControlFlow.Block;
using Psychokinesis.Engine;
sealed partial class Readable
{
    public string? Range(StatementTree tree, Block guard, Block header, Dictionary<ulong, Block> region, ControlFlow.Graph graph,
        string iv, string bound, long stride, ulong update, string cursor)
    {
        if (stride is not (1 or 16) || !cursor.StartsWith("cursor_")) return null;
        var setup = guard.Body.SkipLast(2).TakeLast(stride == 16 ? 4 : 3).ToArray();
        if (setup.Length != (stride == 16 ? 4 : 3) ||
            setup[0].Native() is not { Plain: true, Op: "MOV", Args: [{ Bits: 64 } begin, { Kind: "mem", Indexed: false } data] } || begin.Text != iv ||
            setup[1].Native() is not { Plain: true, Op: "MOVSXD", Args: [var last, { Kind: "mem", Bits: 32, Indexed: false } count] } || last.Text != bound ||
            setup[^1].Native() is not { Plain: true, Op: "ADD", Args: [var end, var start] } || end.Text != bound || start.Text != iv) return null;
        string source, element;
        if (stride == 16)
        {
            if (setup[2].Native() is not { Op: "SHL" or "SAL", Args: [var dst, { Kind: "imm", Displacement: 4 }] } || dst.Text != bound ||
                a.Stack!.At(setup[0].Address) is not { } slot || inferred.GetValueOrDefault(slot) != "TArray<FString>" ||
                !a.Stack.Offsets.TryGetValue(setup[1].Address, out var n) || n != a.Stack.Origins[slot] + 8) return null;
            source = slot; element = "FString";
        }
        else
        {
            if (data.BaseReg != "rip" || count.BaseReg != "rip" || Address(data.Text) + 8 != Address(count.Text)) return null;
            source = $"span_u8(u64[{data.Text}], u32[{count.Text}])"; element = "u8";
        }
        var loopId = Id(update, iv);
        var endId = Def(setup[^1].Address, Reg(bound));
        var tracked = new[] { loopId, endId, Def(update, Reg(iv)), Def(setup[0].Address, Reg(iv)) };
        var all = region.Values.SelectMany(b => b.Body).Select(i => i.Address).Concat(guard.Body.Select(i => i.Address)).ToHashSet();
        if (a.Uses.Any(x => !all.Contains(x.Key) && x.Value.Any(tracked.Contains)) ||
            a.Phis.Any(p => p.Id != loopId && p.Incoming.Values.Any(tracked.Contains))) return null;
        string item = "item_" + header.Start.ToString("x");
        var accesses = new Dictionary<ulong, (string Dest, Hir Value)>();
        foreach (var b in region.Values)
            foreach (var i in b.Body)
            {
                var pc = i.Address;
                if (pc == update || i == b.Body[^1] && i.Branch && !i.IsCall || i.Native().Op == "CMP" && b.Next.Contains(header.Start) && i == b.Body[^2]) continue;
                if (Id(pc, bound) == endId) return null;
                if (Id(pc, iv) != loopId) continue;
                if (i.Native() is not { Plain: true, Op: "MOV" or "MOVZX", Args: [{ Kind: "reg" } d, { Kind: "mem", Indexed: false } m] } || m.BaseReg != iv) return null;
                Hir? field = (stride, m.Displacement, m.Bits) switch
                {
                    (16, 8, 32) => new Hir.Member(new Hir.Atom(item), "Num", 32),
                    (16, 0, 64) => new Hir.Member(new Hir.Atom(item), "Data", 64),
                    (1, 0, 8) => new Hir.Atom(item, 8),
                    _ => null
                };
                if (field == null) return null;
                accesses[pc] = (d.Text, new Hir.Cast(field, d.Bits));
            }
        if (accesses.Count == 0 || !tree.TakeSetup(setup.Select(s => s.Address).ToArray(), cursor)) return null;
        foreach (var (pc, node) in accesses) { lowered[pc] = node; Lines[pc] = node.Dest + " = " + node.Value.Emit() + ";"; }
        return $"const {element}& {item} : {source}";
    }
}
sealed partial class StatementTree
{
    public bool TakeSetup(ulong[] sites, string cursor)
    {
        if (Current.Count < sites.Length || !Current.TakeLast(sites.Length).Select(s => s.Pc).SequenceEqual(sites)) return false;
        Current.RemoveRange(Current.Count - sites.Length, sites.Length);
        root.RemoveAll(s => s is Raw r && r.Text == "u64 " + cursor + ";");
        return true;
    }
}
