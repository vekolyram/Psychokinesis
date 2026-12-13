using System.Text.Json.Nodes;
using static Wire;

// Exact addresses and widths, including nested calls. "All" means all
// supplied executions, never a proof for arbitrary inputs.
static class PathSummary
{
    public static State Merge(State[] paths)
    {
        if (paths.Length is < 1 or > 16 || paths.Any(s => s.Entry != paths[0].Entry ||
            s.Stop != "Returned" || s.Truncated || s.Depth != 0 || s.Events.Any(e => e.Kind == "skipped") ||
            s.Profile is not { Full: false, Inputs: not null } ||
            !s.Modules.SequenceEqual(paths[0].Modules) || !s.Bindings.OrderBy(x => x.Key).SequenceEqual(paths[0].Bindings.OrderBy(x => x.Key))))
            throw new VmStop("Need 1..16 returned observe frames with matching entry, modules and bindings, without assumptions or skips");
        return new State
        {
            Entry = paths[0].Entry,
            Stop = "Returned",
            Profile = new()
            {
                Steps = Combine(paths)
            }
        };
    }
    static List<ExecutionProfile.Step> Combine(State[] paths)
    {
        List<ExecutionProfile.Step> result = [];
        foreach (var s in paths)
        {
            int offset = result.Count;
            foreach (var step in s.Profile!.Steps) result.Add(step.End == null ? step : step with { End = step.End + offset });
        }
        return result;
    }
    static string? Show(ulong? v) => v.HasValue ? Hex(v.Value) : null;
    // [call + 1, return + 1) includes nested activations, excludes the CALL push.
    static IEnumerable<object> Calls(ExecutionProfile[] paths)
    {
        return paths.SelectMany((p, n) => p.Steps.Select((s, i) => (p, n, s, i)))
            .Where(x => x.s.End != null).GroupBy(x => x.s.Next).Take(16).Select(group =>
            {
                var samples = group.Take(64).ToArray();
                var effects = samples.SelectMany(x => x.p.Accesses.Where(m => m.Step > x.i && m.Step < x.s.End))
                    .Select(m => (m.Write, m.Address, m.Bits)).Distinct().ToArray();
                var results = samples.Select(x => x.s.Result).Distinct().Take(2).ToArray();
                return new
                {
                    entry = Hex(group.Key),
                    samples = samples.Length,
                    capped = group.Count() > 64,
                    paths = samples.Select(x => x.n).Distinct(),
                    returnValue = results.Length == 1 ? Show(results[0]) : null,
                    aliases = Enumerable.Range(0, 4).Where(k => samples.All(x => x.s.Result.HasValue && x.s.Result == x.s.Args![k])),
                    readLocations = effects.Count(x => !x.Write),
                    writeLocations = effects.Count(x => x.Write)
                };
            });
    }
    public static object Describe(State[] states, JsonObject p)
    {
        var paths = states.Select(s => s.Profile!).ToArray();
        var groups = paths.SelectMany((s, n) => s.Accesses.Select(a => (n, a)))
            .GroupBy(x => (x.a.Write, x.a.Address, x.a.Bits)).OrderByDescending(x => x.Key.Write).ThenBy(x => x.Key.Address).ToArray();
        var rows = groups.Select(g =>
        {
            var values = g.Select(x => x.a.Value).Distinct().Take(2).ToArray();
            var seen = g.Select(x => x.n).Distinct().ToArray();
            return new
            {
                kind = g.Key.Write ? "write" : "read",
                address = Hex(g.Key.Address),
                g.Key.Bits,
                paths = seen,
                allSamples = seen.Length == paths.Length,
                constant = values.Length == 1 ? Show(values[0]) : null,
                sites = g.Select(x => Hex(paths[x.n].Steps[x.a.Step].Site)).Distinct().Take(8)
            };
        });
        var branches = paths.SelectMany(s => s.Steps).Where(x => x.Next != State.Sentinel)
            .GroupBy(x => x.Site).Where(g => g.Select(x => x.Next).Distinct().Skip(1).Any()).ToArray();
        return new
        {
            entry = Hex(states[0].Entry),
            scope = "observed samples including callees and stack",
            callees = Calls(paths),
            distinctFlows = paths.Select(s => string.Join(',', s.Steps.Select(x => x.Site))).Distinct().Count(),
            reads = groups.Count(g => !g.Key.Write),
            writes = groups.Count(g => g.Key.Write),
            samples = paths.Select((s, n) => new
            {
                path = n,
                args = s.Inputs!.Take(4).Select(Hex),
                rax = states[n].Registers.GetValueOrDefault("RAX") is { Concrete: true } r ? Hex(r.Value) : null,
                steps = s.Steps.Count,
                modeled = s.Steps.Any(x => x.Modeled),
                outputs = s.Accesses.Where(x => x.Write && !(x.Address - State.Stack < 0x10000))
                    .Take(8).Select(x => new { address = Hex(x.Address), x.Bits, value = Show(x.Value) })
            }),
            divergentSites = branches.Length,
            edges = branches.Take(24).Select(g => new { site = Hex(g.Key), targets = g.Select(x => Hex(x.Next)).Distinct().Take(8) }),
            accesses = Page(rows, p.N("cursor", 0, int.MaxValue, 0), p.N("limit", 32, 128))
        };
    }
}
