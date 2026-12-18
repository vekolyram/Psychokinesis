using Psychokinesis.Engine;
using static Wire;
using static Ssa;

// Phi arguments live on incoming edges. Track sparse live points rather than
// enclosing address ranges: mutually exclusive paths may reuse a variable.
sealed partial class Readable
{
    readonly List<(string Type,string Name)> registerLocals = [];
    readonly List<object> webs = [];
    readonly Dictionary<ulong, Dictionary<string, string>> renames = [];
    public string Rename(ulong pc, string text)
    {
        if (!renames.TryGetValue(pc, out var names)) return text;
        return System.Text.RegularExpressions.Regex.Replace(text, @"""[^""]*""|\b[a-z][a-z0-9]*\b",
            m => names.GetValueOrDefault(m.Value, m.Value));
    }
    readonly HashSet<ulong> cursorSites=[];
    public bool Induction(ulong header, ulong update, string reg, ulong initCompare) =>
        a.Phis.Any(p => p.Block == header && p.Name == Reg(reg) && p.Incoming.Count == 2 &&
            p.Incoming.ContainsValue(Def(update, p.Name)) && p.Incoming.ContainsValue(Id(initCompare, reg)) &&
            Id(update, reg) == p.Id);

    void LowerRegisters(ControlFlow.Graph graph)
    {
        if (!fullStatic || a.Phis.Length == 0) return;
        var code = graph.Blocks.SelectMany(b => b.Body).ToArray();
        var joins = a.Phis.Where(p => p.Name is "RAX" or "RBX" or "RCX" or "RDX" or "RSI" or "RDI" or "RBP" or
            "R8" or "R9" or "R10" or "R11" or "R12" or "R13" or "R14" or "R15").ToArray();
        var joinIds=joins.Select(p=>p.Id).ToHashSet();
        var ids = joins.SelectMany(p => p.Incoming.Values.Append(p.Id)).ToHashSet();
        var points = LivePoints.Compute(graph, a, joins, ids, token);
        var groups = ids.ToDictionary(x => x, x => new HashSet<string> { x });
        foreach (var p in joins)
            foreach (var v in p.Incoming.Values)
            {
                var group = groups[p.Id];
                if (group == groups[v]) continue;
                foreach (var id in groups[v]) { group.Add(id); groups[id] = group; }
            }
        foreach (var group in groups.Values.Distinct().Take(96))
        {
            var phi = joins.First(p => group.Contains(p.Id));
            var writes = group.Where(id => !joinIds.Contains(id)).ToArray();
            if (writes.Length == 0 || writes.Any(id => !defs.TryGetValue(id, out var d) || d.IsCall ||
                Lines.GetValueOrDefault(d.Address) == "" || d.Native() is not { Plain: true, Args: [{ Kind: "reg", Bits: 32 or 64 }, ..] })) continue;
            var dests = writes.Select(id => defs[id].Native().Args[0]).ToArray();
            string reg = dests[0].Text;
            if (Reg(reg) != phi.Name || dests.Any(d => d.Text != reg)) continue;
            HashSet<int> occupied = [];
            if (group.Any(id => points[id].Any(x => !occupied.Add(x)))) continue;
            var sites = new HashSet<ulong>();
            bool ok = true, step = false;
            foreach (var i in code)
            {
                ulong pc = i.Address;
                bool read = group.Contains(Id(pc, reg)), write = group.Contains(Def(pc, phi.Name));
                if (!read && !write) continue;
                var v = i.Native();
                if (i.IsCall)
                {
                    if (i.Indirect || !Abi.Contains(phi.Name) || i.Target == null || !Bindings.ContainsKey(pc)) { ok = false; break; }
                }
                else if (i.IsReturn || !v.Plain || a.Effects[pc].Opaque ||
                    v.Args.Any(x => x.Kind == "reg" && Reg(x.Text) == phi.Name && x.Text != reg) ||
                    !v.Args.Any(x => x.Text == reg || x.BaseReg == reg) ||
                    read && !write && a.Effects[pc].Writes.Contains(phi.Name) ||
                    write && !read && v.Op is not ("MOV" or "LEA" or "MOVZX" or "MOVSX" or "MOVSXD" or "XOR") ||
                    write && !read && v.Args.Skip(1).Any(x => x.BaseReg == reg || x.Text == reg && v.Op != "XOR")) { ok = false; break; }
                if (read && write && v.Op is "INC" or "DEC" or "ADD" or "SUB") step = true;
                sites.Add(pc);
                if (v.Op is "CMP" or "TEST")
                {
                    var b = graph.Blocks.First(b => b.Body.Contains(i));
                    if (b.Body[^1].Conditional && b.Body[^2] == i) sites.Add(b.Body[^1].Address);
                }
            }
            if (!ok || sites.Count == 0) continue;
            string name = (step ? "cursor_" : "value_" + reg + "_") + phi.Block.ToString("x");
            registerLocals.Add(($"u{dests[0].Bits}",name));
            webs.Add(new { name, definitions = writes.Length, livePoints = occupied.Count, phis = group.Count - writes.Length });
            foreach (var site in sites)
            {
                if(step)cursorSites.Add(site);
                if (!renames.TryGetValue(site, out var map)) renames[site] = map = [];
                map[reg] = name;
                if (dests[0].Bits == 32) map[phi.Name.ToLowerInvariant()] = name;
            }
        }
        // Rebuild a contiguous argument prefix when the join feeds a direct call.
        foreach (var c in code.Where(i => i.IsCall && i.Target.HasValue && renames.ContainsKey(i.Address)))
        {
            ulong pc = c.Address;
            if (!lowered.TryGetValue(pc, out var node) || node.Value is not Hir.Call call || c.Target is not ulong dest || !Anonymous(dest)) continue;
            var actual = Bindings[pc].ToList();
            while (actual.Count < Abi.Length && renames[pc].TryGetValue(Abi[actual.Count].ToLowerInvariant(), out var arg)) actual.Add(arg);
            if (actual.Count == Bindings[pc].Length) continue;
            Bindings[pc] = actual.ToArray();
            lowered[pc] = (node.Destination, new Hir.Call(call.Name, actual.Append("...").Select(x => (Hir)new Hir.Atom(x)).ToArray()));
        }
    }
}

static class LivePoints
{
    public static Dictionary<string, HashSet<int>> Compute(ControlFlow.Graph graph, Ssa.Analysis a, Ssa.Phi[] joins, HashSet<string> ids, CancellationToken token)
    {
        var byBlock = joins.ToLookup(p => p.Block);

        if (ids.Count == 0) return [];
        var liveIn = graph.Blocks.ToDictionary(b => b.Start, b => new HashSet<string>());
        var points = ids.ToDictionary(x => x, x => new HashSet<int>());
        int position = 0;
        void Mark(HashSet<string> live)
        {
            foreach (var id in live) points[id].Add(position);
            position++;
        }
        bool Scan(bool record)
        {
            bool changed = false;
            foreach (var b in graph.Blocks.AsEnumerable().Reverse())
            {
                token.ThrowIfCancellationRequested();
                HashSet<string> live = [];
                foreach (var next in b.Next)
                {
                    if (!liveIn.TryGetValue(next, out var input)) continue;
                    live.UnionWith(input);
                    foreach (var p in byBlock[next])
                        if (p.Incoming.TryGetValue(Hex(b.Start), out var value)) live.Add(value);
                }
                for (int k = b.Body.Count - 1; k >= 0; k--)
                {
                    ulong pc = b.Body[k].Address;
                    if (record) { foreach (var w in a.Effects[pc].Writes) if (points.TryGetValue(Def(pc, w), out var defined)) defined.Add(position); Mark(live); }
                    foreach (var w in a.Effects[pc].Writes) live.Remove(Def(pc, w));
                    foreach (var id in a.Uses[pc]) if (ids.Contains(id)) live.Add(id);
                }
                if (record) { foreach (var phi in byBlock[b.Start]) points[phi.Id].Add(position); Mark(live); }
                foreach (var p in byBlock[b.Start]) live.Remove(p.Id);
                int count = liveIn[b.Start].Count;
                liveIn[b.Start].UnionWith(live);
                changed |= count != liveIn[b.Start].Count;
            }
            return changed;
        }
        while (Scan(false)) { }
        Scan(true);
        return points;
    }
}
