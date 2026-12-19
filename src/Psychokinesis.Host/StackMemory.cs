using Psychokinesis.Engine;

// Normalize to entry RSP. Reject inconsistent joins, indexed stack access
// and overlapping widths. Calls and unknown stores define fresh slot versions.
sealed class StackMemory
{
    public readonly HashSet<ulong> Balanced=[];
    public readonly Dictionary<ulong,long> Offsets=[];
    public readonly Dictionary<string,long> Origins=[];
    readonly Dictionary<ulong, string> sites = [];
    readonly Dictionary<string, int> widths = [];
    readonly List<object> lifetimes = [];
    readonly HashSet<string> escapes = [];
    public string? At(ulong pc) => sites.GetValueOrDefault(pc);
    public IEnumerable<(string Type,string Name)> Declarations(Dictionary<ulong, string> lines)
    {
        foreach (var (name, width) in widths)
            if (sites.Any(s => s.Value == name && lines.GetValueOrDefault(s.Key) != "") || escapes.Contains(name))
                yield return (width==0?"opaque":$"u{width}",name);
    }
    public object Report(Ssa.Analysis a, ILookup<ulong, ExecutionProfile.Step>? steps) => new
    {
        lifetimes = lifetimes.Take(24),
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
    public StackMemory(Image image, ControlFlow.Graph g, Dictionary<ulong, Ssa.Effect> effects)
    {
        if (g.Blocks.Count == 0) return;
        var blocks = g.Blocks.ToDictionary(b => b.Start);
        Dictionary<ulong, long> offsets = new() { [g.Entry] = 0 };
        var todo = new Queue<ulong>();
        todo.Enqueue(g.Entry);
        List<(ulong Pc, long Offset, int Bytes, string Op)> refs = [];
        HashSet<ulong> balanced=[];
        while (todo.TryDequeue(out var start))
        {
            long sp = offsets[start];
            var b = blocks[start]; long? restored=null;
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
                if(v is { Plain:true,Op:"LEA",Args:[{Text:"r11"},{BaseReg:"rsp",Indexed:false} ea] }) restored=sp+ea.Displacement;
                else if(effects[i.Address].Writes.Contains("R11") || i.IsCall)restored=null;
                if (i.IsCall || i.IsReturn) continue;
                if(restored is long targetSp && v is {Plain:true,Op:"MOV",Args:[{Text:"rsp"},{Text:"r11"}]}) {sp=targetSp;continue;}
                if (v.Op == "PUSH" && v.Width == 64) sp -= 8;
                else if (v.Op == "POP" && v.Width == 64 && v.Args[0].Text != "rsp") sp += 8;
                else if (v.Op is "SUB" or "ADD" && v.Args is [{ Text: "rsp" }, { Kind: "imm", Displacement: >= 0 and <= 65536 } n])
                    sp += v.Op == "ADD" ? n.Displacement : -n.Displacement;
                else if (effects[i.Address].Writes.Contains("RSP")) return;
            }
            if(sp==0)balanced.Add(b.Body[^1].Address);
            foreach (var target in b.Next.Where(blocks.ContainsKey))
                if (offsets.TryAdd(target, sp)) todo.Enqueue(target);
                else if (offsets[target] != sp) return;
        }
        Balanced.UnionWith(balanced);
        foreach(var r in refs)Offsets[r.Pc]=r.Offset;
        foreach (var group in refs.GroupBy(r => r.Offset).Take(48))
        {
            var sizes = group.Select(r => r.Bytes).Where(n => n != 0).Distinct().ToArray();
            if (sizes.Length != 0 && sizes is not [1 or 2 or 4 or 8]) continue;
            int size = sizes.FirstOrDefault();
            long off = group.Key;
            if (refs.Any(r => r.Offset != off && r.Offset < off + size && r.Offset + Math.Max(1, r.Bytes) > off)) continue;
            var name = off < 0 ? $"local_{-off:x}" : $"home_{off:x}";
            if (size == 0 && group.Any(r => blocks.Values.SelectMany(b => b.Body).First(i => i.Address == r.Pc).Native().Args[0].Text is "rbp" or "rsp")) continue;
            if (size == 0) name = "temp_" + Math.Abs(off).ToString("x") + (off > 0 ? "_in" : "");
            if (group.Any(x => x.Op == "LEA")) escapes.Add(name);
            Origins[name]=off; widths[name] = size * 8;
            foreach (var r in group) sites[r.Pc] = name;
        }
        if (widths.Count == 0) return;
        var pure = new Dictionary<ulong, bool>();
        foreach (var i in g.Blocks.SelectMany(b => b.Body))
        {
            var e = effects[i.Address];
            var slot = At(i.Address);
            var v = i.Native();
            bool write = e.Writes.Contains("MEM");
            bool barrier = i.IsCall || e.Opaque || write && slot == null;
            if (i.IsCall && !e.Opaque && i.Target is ulong dest && pure.Count < 32)
            {
                if (!pure.TryGetValue(dest, out var ok))
                {
                    try { ok = Hir.Leaf(image, dest, "rcx") != null; }
                    catch (Exception ex) when (ex is VmStop or InvalidOperationException or OverflowException) { ok = false; }
                    pure.Add(dest, ok);
                }
                if (ok) barrier = false;
            }
            bool read = slot != null && v.Op != "LEA" && (!write || v.Op != "MOV");
            effects[i.Address] = new(read ? [.. e.Reads, slot!] : e.Reads,
                barrier ? [.. e.Writes, .. widths.Keys] : write && slot != null ? [.. e.Writes, slot] : e.Writes, e.Opaque);
        }
        // Liveness across CFG edges. Address-taken slots may escape through a
        // call, so retain storage to all reachable returns after the address use.
        foreach (var name in widths.Keys)
        {
            var live = new HashSet<ulong>();
            var untilReturn = new HashSet<ulong>();
            var direct = new List<ulong>();
            var first = new HashSet<ulong>();
            var kill = new HashSet<ulong>();
            foreach (var b in g.Blocks)
                foreach (var i in b.Body)
                {
                    if (At(i.Address) != name) continue;
                    direct.Add(i.Address);
                    if (i.Native().Op == "LEA") untilReturn.Add(b.Start);
                    if (!kill.Contains(b.Start) && (effects[i.Address].Reads.Contains(name) || i.Native().Op == "LEA")) first.Add(b.Start);
                    if (effects[i.Address].Writes.Contains(name)) kill.Add(b.Start);
                }
            bool changed;
            do
            {
                changed = false;
                foreach (var b in g.Blocks)
                {
                    if (untilReturn.Contains(b.Start)) foreach (var next in b.Next) changed |= untilReturn.Add(next);
                    if (first.Contains(b.Start) || (!kill.Contains(b.Start) && b.Next.Any(live.Contains))) changed |= live.Add(b.Start);
                }
            } while (changed);
            var ends = g.Blocks.Where(b => untilReturn.Contains(b.Start) && b.Body[^1].IsReturn).Select(b => Wire.Hex(b.Body[^1].Address));
            lifetimes.Add(new
            {
                name,
                firstAccess = Wire.Hex(direct[0]),
                lastAccess = Wire.Hex(direct[^1]),
                addressTaken = escapes.Contains(name),
                liveInBlocks = live.Count,
                conservativeEnds = ends.Take(4)
            });
        }
    }
}
