using Psychokinesis.Engine;
using static Wire;

sealed partial class Image
{
    internal record Fingerprint(string? Name, string Status, int[] Results, int Paths, Need[] Dependencies, object[] Initializers);
    readonly Dictionary<ulong, Fingerprint?> fingerprints = [];
    // Only execute small, closed leaf CFGs in a private LowUIR state.
    public Fingerprint? Probe(ulong target, CancellationToken ct)
    {
        if (fingerprints.TryGetValue(target, out var saved)) return saved;
        if (fingerprints.Count >= 256 || Find(target)?.Execute != true) return null;
        Fingerprint? Run()
        {
            var g = ControlFlow.Discover(this, new() { ["va"] = Hex(target), ["limit"] = 56 }, ct, ceiling: FunctionRange(target)?.End);
            if (g.Exits.Count != 0 || !g.Blocks.Any(b => b.Next.Any(n => n <= b.Start))) return null;
            var body = g.Blocks.SelectMany(b => b.Body).ToArray();
            if (body.Any(i => i.IsCall || i.Indirect && !i.IsReturn) || !body.Any(i => i.IsReturn)) return null;
            int words = body.Count(i => i.Native() is { Op: "MOVZX", Args: [_, { Kind: "mem", Bits: 16 }] });
            bool counted = words == 1 && body.Count(i => i.Native() is { Op: "XOR", Args: [_, { Kind: "mem", Bits: 32, Indexed: true }] }) >= 2;
            if (words < 2 && !counted) return null;
            const ulong left = 0x600000000000, right = left + 512;
            List<int> values = [];
            HashSet<string> paths = [];
            Dictionary<string, Need> readsByAddress = [];
            Fingerprint Result(string? name, string status)
            {
                var needs = readsByAddress.Values.Take(12).ToArray();
                var missing = needs.Where(n => n.Candidate).Select(n => Wire.Address(n.Address)).ToHashSet();
                var edges = Incoming(missing, false, 8, Deadline(new() { ["timeout_ms"] = 400 }), ct, out bool partial);
                return new(name, status, values.ToArray(), paths.Count, needs, edges.Select(e => (object)new { function = Hex(e.Owner), site = Hex(e.Site), address = Hex(e.Target), e.Kind, partial }).ToArray());
            }
            (string x, string y)[] probes = [("", ""), ("a", "A"), ("Ba", "bB"), ("xY", "xa"), ("Aa", "aA"), ("A", "ab"), ("abc", "a"), ("a1", "a2"), ("Z", "z"), ("a", "b")];
            foreach (var (x, y) in probes)
            {
                ct.ThrowIfCancellationRequested();
                State state = new() { Entry = target, Pc = target, Profile = new() };
                var vm = new Vm(this, state, () => state.Pages.Count);
                vm.Init(counted ? [(ulong)x.Length, left] : [left, right]);
                vm.Mem.Map(left, 1024);
                void Put(ulong addr, string value)
                {
                    foreach (char ch in value + "\0") { vm.Mem.Write(addr, Memory.Num(ch, 16, Origin.Input), Origin.Input); addr += 2; }
                }
                Put(left, x); Put(right, y);
                vm.Run(2500, 100, 0, null, ct);
                foreach (var need in ReadsBeforeWrite(state.Profile)) readsByAddress.TryAdd(need.Address, need);
                if (state.Stop != "Returned" || state.Truncated || state.Profile.Full ||
                   vm.Get("RAX", 64) is not { Concrete: true } result) return Result(null, state.Stop);
                var reads = state.Profile.Accesses;
                if (reads.Any(a => a.Write && a.Address - State.Stack >= 0x10000)) return Result(null, "external write");
                if (!counted && (!reads.Any(a => a.Address == left && a.Bits == 16) || !reads.Any(a => a.Address == right && a.Bits == 16))) return Result(null, "missing reads");
                if (readsByAddress.Values.Any(n => n.Candidate)) return Result(null, "possible initialization dependency");
                paths.Add(string.Join(",", state.Profile.Steps.Select(s => s.Site)));
                values.Add(unchecked((int)result.Value));
            }
            if (readsByAddress.Count != 0) return Result(null, "mutable image data");
            if (counted) return Result(null, "unclassified table transform");
            bool Match(StringComparison mode) => probes.Select(p => Math.Sign(string.Compare(p.x, p.y, mode))).SequenceEqual(values.Select(v => Math.Sign(v)));
            return Result(Match(StringComparison.OrdinalIgnoreCase) ? "compare_utf16_ascii_icase" : Match(StringComparison.Ordinal) ? "compare_utf16_ordinal" : null, "sampled");
        }
        Fingerprint? fp;
        try { fp = Run(); }
        catch (Exception e) when (e is VmStop or OverflowException or InvalidOperationException) { return null; }
        ct.ThrowIfCancellationRequested();
        if (fp?.Status != "Timeout") fingerprints[target] = fp;
        return fp;
    }
}

sealed partial class Readable
{
    readonly List<object> fingerprints = [];
    public readonly List<object> Rewrites = [];
    public bool Advanced { get; private set; }
    public void HighLevel(ControlFlow.Graph graph)
    {
        if (!fullStatic || modeled.Count != 0) return;
        Advanced = true;
        Flags(graph);
        Expressions(graph);
        foreach (var i in graph.Blocks.SelectMany(b => b.Body).Where(i => i.IsCall && i.Target.HasValue).Take(16))
        {
            ulong pc = i.Address, va = i.Target!.Value;
            if (!lowered.TryGetValue(pc, out var node) || node.Value is not Hir.Call call ||
                call.Arguments.Length < 3 || !Anonymous(va) ||
                image.Probe(va, token) is not { } fp) continue;
            fingerprints.Add(new { site = Hex(pc), target = Hex(va), fp.Name, fp.Status, fp.Results, fp.Paths, fp.Dependencies, fp.Initializers });
            if (fp.Name != null) CompareCalls.Add(pc);
            if (fp.Name != null) lowered[pc] = (node.Destination, call with { Name = fp.Name + " /* VM inferred: sub_" + va.ToString("x") + " */" });
        }
    }
}
