using Psychokinesis.Engine;

// Normalize to entry RSP. Reject inconsistent joins, indexed stack access
// and overlapping widths. Calls and unknown stores define fresh slot versions.
sealed class StackMemory
{
    readonly Dictionary<ulong, string> sites = [];
    readonly Dictionary<string, int> widths = [];
    public string? At(ulong pc) => sites.GetValueOrDefault(pc);
    public IEnumerable<string> Declarations(Dictionary<ulong, string> lines)
    {
        foreach (var (name, width) in widths)
            if (sites.Any(s => s.Value == name && lines.GetValueOrDefault(s.Key) != ""))
                yield return $"u{width} {name};";
    }
    public object Report(Ssa.Analysis a, ILookup<ulong, ExecutionProfile.Step>? steps) => new
    {
        reads = sites.Where(x => a.Effects[x.Key].Reads.Contains(x.Value)).Take(16).Select(x => new
        {
            site = Wire.Hex(x.Key),
            slot = x.Value,
            version = a.Uses[x.Key][Array.IndexOf(a.Effects[x.Key].Reads, x.Value)],
            address = steps?[x.Key].Select(s => s.Load?.Address).Distinct().Take(2).ToArray() is [ulong addr] ? Wire.Hex(addr) : null
        }),
        slots = widths.Count,
        accesses = sites.Count,
        versions = a.Effects.Values.Sum(e => e.Writes.Count(widths.ContainsKey)),
        merges = a.Phis.Count(p => widths.ContainsKey(p.Name)),
        locals = widths.Take(32).ToDictionary()
    };
    public StackMemory(ControlFlow.Graph g, Dictionary<ulong, Ssa.Effect> effects)
    {
        if (g.Blocks.Count == 0) return;
        var blocks = g.Blocks.ToDictionary(b => b.Start);
        Dictionary<ulong, long> offsets = new() { [g.Entry] = 0 };
        var todo = new Queue<ulong>();
        todo.Enqueue(g.Entry);
        List<(ulong Pc, long Offset, int Bytes, string Op)> refs = [];
        while (todo.TryDequeue(out var start))
        {
            long sp = offsets[start];
            var b = blocks[start];
            foreach (var i in b.Body)
            {
                var v = i.Native();
                foreach (var m in v.Args.Where(x => x.BaseReg == "rsp"))
                {
                    if (m.Indexed || !v.Plain || m.Displacement is < -65536 or > 65536) return;
                    long off = sp + m.Displacement;
                    if (off is >= -65536 and <= 4096 && off != 0)
                        refs.Add((i.Address, off, v.Op == "LEA" ? 0 : m.Bits / 8, v.Op));
                }
                if (i.IsCall || i.IsReturn) continue;
                if (v.Op == "PUSH" && v.Width == 64) sp -= 8;
                else if (v.Op == "POP" && v.Width == 64 && v.Args[0].Text != "rsp") sp += 8;
                else if (v.Op is "SUB" or "ADD" && v.Args is [{ Text: "rsp" }, { Kind: "imm", Displacement: >= 0 and <= 65536 } n])
                    sp += v.Op == "ADD" ? n.Displacement : -n.Displacement;
                else if (effects[i.Address].Writes.Contains("RSP")) return;
            }
            foreach (var target in b.Next.Where(blocks.ContainsKey))
                if (offsets.TryAdd(target, sp)) todo.Enqueue(target);
                else if (offsets[target] != sp) return;
        }
        foreach (var group in refs.GroupBy(r => r.Offset).Take(48))
        {
            var sizes = group.Select(r => r.Bytes).Where(n => n != 0).Distinct().ToArray();
            if (sizes is not [1 or 2 or 4 or 8]) continue;
            int size = sizes[0];
            long off = group.Key;
            if (refs.Any(r => r.Offset != off && r.Offset < off + size && r.Offset + Math.Max(1, r.Bytes) > off)) continue;
            var name = off < 0 ? $"local_{-off:x}" : $"home_{off:x}";
            widths[name] = size * 8;
            foreach (var r in group) sites[r.Pc] = name;
        }
        if (widths.Count == 0) return;
        foreach (var i in g.Blocks.SelectMany(b => b.Body))
        {
            var e = effects[i.Address];
            var slot = At(i.Address);
            var v = i.Native();
            bool write = e.Writes.Contains("MEM");
            bool barrier = i.IsCall || e.Opaque || write && slot == null;
            bool read = slot != null && v.Op != "LEA" && (!write || v.Op != "MOV");
            effects[i.Address] = new(read ? [.. e.Reads, slot!] : e.Reads,
                barrier ? [.. e.Writes, .. widths.Keys] : write && slot != null ? [.. e.Writes, slot] : e.Writes, e.Opaque);
        }
    }
}
