using System.Diagnostics;
using System.Text.Json.Nodes;
using static Wire;

sealed partial class Image
{
    record Link(ulong Owner, ulong Site, ulong Target, string Kind);
    // Stream section bytes once per BFS level. A disp32 match is never
    // sufficient: verify instruction boundaries against a reachable PE CFG.
    List<Link> Incoming(HashSet<ulong> targets, bool calls, int cap, long deadline, CancellationToken ct, out bool partial)
    {
        partial = false;
        List<Link> result = [];
        if (targets.Count == 0) return result;
        ulong min = targets.Min(), max = targets.Max();
        byte[] buffer = new byte[131072 + 16];
        var seen = new HashSet<ulong>();
        foreach (var section in Regions.Where(r => r.Execute))
            for (ulong pos = 0; pos < section.Stored; pos += 131072)
            {
                ct.ThrowIfCancellationRequested();
                if (Stopwatch.GetTimestamp() >= deadline) { partial = true; return result; }
                ulong va = Base + section.Start + pos;
                int n = Read(va, buffer.AsSpan(0, (int)Math.Min((ulong)buffer.Length, section.Stored - pos)), true);
                int end = Math.Min(n - (calls ? 4 : 3), 131072);
                for (int j = 0; j < end; j++)
                {
                    if (calls)
                    {
                        int delta = buffer.AsSpan(j, end - j).IndexOf((byte)0xe8);
                        if (delta < 0) break;
                        j += delta;
                    }
                    int d = j + (calls ? 1 : 0);
                    ulong target = unchecked(va + (uint)d + 4 + (ulong)BitConverter.ToInt32(buffer, d));
                    if (calls ? target < min || target > max || !targets.Contains(target) :
                        target > max || target + 4 < min || !(targets.Contains(target) || targets.Contains(target + 1) || targets.Contains(target + 2) || targets.Contains(target + 4))) continue;
                    if (Stopwatch.GetTimestamp() >= deadline) { partial = true; return result; }
                    if (FunctionRange(va + (uint)j) is not { } owner || !seen.Add(owner.Start)) continue;
                    if (seen.Count > 256) { partial = true; return result; }
                    try
                    {
                        var g = ControlFlow.Discover(this, new() { ["va"] = Hex(owner.Start), ["limit"] = 512, ["length"] = 65536, ["timeout_ms"] = 100 }, ct, ceiling: owner.End);
                        if (g.Exits.Count != 0) partial = true;
                        foreach (var i in g.Blocks.SelectMany(b => b.Body))
                        {
                            var v = i.Native();
                            if (calls && i.IsCall && i.Target is ulong to && targets.Contains(to))
                                result.Add(new(owner.Start, i.Address, to, "direct call"));
                            else if (!calls && v.Plain && v.Args.FirstOrDefault(x => i.Rip(x) != null) is { } m &&
                                i.Rip(m) is ulong addr && targets.Contains(addr))
                            {
                                bool write = v.Args[0] == m && i.Effects().Item2.Contains("MEM");
                                if (write || v.Op == "LEA") result.Add(new(owner.Start, i.Address, addr, write ? "store" : "address taken"));
                            }
                            if (result.Count >= cap) { partial = true; return result; }
                        }
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or VmStop or OverflowException) { partial = true; }
                }
            }
        return result;
    }
    static long Deadline(JsonObject p) => Stopwatch.GetTimestamp() + p.N("timeout_ms", 2500, 10000) * Stopwatch.Frequency / 1000;
    public object TraceUp(State? state, JsonObject p, CancellationToken ct)
    {
        int depth = p.N("depth", 4, 16), limit = p.N("limit", 32, 128);
        if (state != null)
        {
            var profile = state.Profile ?? throw new VmStop("Need observe:true");
            int at = p["va"] == null ? profile.Steps.Count : profile.Steps.FindLastIndex(s => s.Site == p.A("va"));
            if (at < 0) throw new VmStop("Site not observed");
            var frames = profile.Steps.Take(at).Select((s, k) => (s, k)).Where(x => x.s.Args != null && !x.s.Modeled && (x.s.End == null || x.s.End > at))
                .Reverse().Take(Math.Min(depth, limit)).Select(x => new { site = Hex(x.s.Site), callee = Hex(x.s.Next), name = LabelAt(x.s.Next), step = x.k });
            return new { mode = "observed", step = at, profile.Full, frames };
        }
        var target = p.A("va");
        HashSet<ulong> level = [target], visited = [target];
        var deadline = Deadline(p);
        List<object> rows = [];
        bool partial = false;
        for (int i = 1; i <= depth && level.Count > 0 && rows.Count < limit; i++)
        {
            var links = Incoming(level, true, limit - rows.Count, deadline, ct, out bool stopped);
            partial |= stopped;
            level = [];
            foreach (var edge in links)
            {
                rows.Add(new { depth = i, caller = Hex(edge.Owner), name = LabelAt(edge.Owner), site = Hex(edge.Site), callee = Hex(edge.Target) });
                if (visited.Add(edge.Owner)) level.Add(edge.Owner);
            }
        }
        return new { mode = "direct E8 calls in reachable runtime functions", partial, rows };
    }

    internal record Need(string Address, int Bits, string Site, string Evidence, bool Candidate);
    internal IEnumerable<Need> ReadsBeforeWrite(ExecutionProfile profile)
    {
        HashSet<ulong> written = [], seen = [];
        foreach (var access in profile.Accesses)
        {
            if (Find(access.Address)?.Write != true) continue;
            var bytes = Enumerable.Range(0, access.Bits / 8).Select(k => access.Address + (ulong)k);
            if (access.Write) { written.UnionWith(bytes); continue; }
            if (bytes.All(written.Contains) || !seen.Add(access.Address)) continue;
            var src = (Origin)access.Source;
            bool overlay = (src & (Origin.Patch | Origin.Input | Origin.Store)) != 0;
            string evidence = access.Value == null ? "unknown" : overlay ? "overlay" : src.HasFlag(Origin.ZeroFill) ? "zero-fill" : access.Value == 0 ? "file zero" : "file data";
            yield return new(Hex(access.Address), access.Bits, access.Step < profile.Steps.Count ? Hex(profile.Steps[access.Step].Site) : "pending", evidence,
                !overlay && access.Value is null or 0);
        }
    }
    public object Dependencies(State state, JsonObject p, CancellationToken ct)
    {
        var profile = state.Profile ?? throw new VmStop("Need observe:true");
        int cap = p.N("limit", 32, 128);
        var first = ReadsBeforeWrite(profile).Take(cap + 1).ToArray();
        var reads = first.Take(cap).ToArray();
        bool partial = profile.Full || first.Length > cap;
        List<Link> links = [];
        if (p.B("resolve"))
        {
            links = Incoming(reads.Where(x => x.Candidate).Select(x => Wire.Address(x.Address)).ToHashSet(), false, cap, Deadline(p), ct, out var stopped);
            partial |= stopped;
        }
        return new { partial, state.Stop, reads, candidates = links.Select(x => new { function = Hex(x.Owner), site = Hex(x.Site), address = Hex(x.Target), x.Kind }) };
    }
}
