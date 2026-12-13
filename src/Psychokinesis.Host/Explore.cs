using System.Diagnostics;
using System.Text.Json.Nodes;
using static Wire;

// Concrete, coverage-guided replay. No forced branches or mutation of the seed.
static class Explore
{
    public static object Run(Image image, State seed, JsonObject p, Func<int> pages, Func<State, string> retain, CancellationToken ct)
    {
        string[] abi = ["RCX", "RDX", "R8", "R9"];
        int arg = p.N("index", 0, 3, 0), limit = p.N("limit", 8, 16), steps = p.N("max_steps", 8000, 100000);
        if (seed.Steps != 0 || seed.Pc != seed.Entry || seed.Profile?.Inputs is not { } inputs || inputs.Length <= arg ||
            seed.InputTypes.GetValueOrDefault(abi[arg])?.EndsWith('*') == true || seed.Watches.Count != 0)
            throw new VmStop("Need fresh observe frame without watches and a supplied scalar register argument");
        var timer = Stopwatch.StartNew();
        int budget = p.N("timeout_ms", 3000, 15000);
        Queue<ulong> queue = new();
        HashSet<ulong> seen = [];
        void Offer(ulong n) { if (seen.Count < 256 && seen.Add(n)) queue.Enqueue(n); }
        Offer(inputs[arg]);
        var samples = new List<object>();
        var traces = new List<string>();
        var edges = new HashSet<(ulong, ulong)>();
        var outcomes = new HashSet<string>();
        while (samples.Count < limit && queue.Count > 0 && timer.ElapsedMilliseconds < budget)
        {
            ct.ThrowIfCancellationRequested();
            var x = queue.Dequeue();
            var s = seed.Fork();
            var profile = s.Profile!;
            profile.Inputs = [.. inputs];
            profile.Inputs[arg] = x;
            s.Registers[abi[arg]] = Memory.Num(x, 64, Origin.Input);
            new Vm(image, s, () => pages() + s.Pages.Count).Run(steps, Math.Max(1, budget - (int)timer.ElapsedMilliseconds), 0, null, ct);
            int novel = 0;
            foreach (var step in profile.Steps)
            {
                if (!edges.Add((step.Site, step.Next))) continue;
                novel++;
                if (step.Modeled) continue;
                var v = s.Owner(image, step.Site).Decode(step.Site, lift: false).Native();
                if (v.Op is "CMP" or "TEST" or "SUB" && v.Args is [{ Kind: "reg" } reg, { Kind: "imm" } imm] && reg.Bits is 8 or 16 or 32 or 64)
                {
                    ulong mask = Psychokinesis.Engine.Word.Mask(reg.Bits);
                    ulong n = (ulong)imm.Displacement;
                    Offer(n & mask); Offer((n - 1) & mask); Offer((n + 1) & mask);
                }
            }
            if (samples.Count == 0) { Offer(0); Offer(1); Offer(ulong.MaxValue); }
            string? trace = null;
            if (s.Stop == "Returned" && !s.Truncated && !profile.Full)
            {
                var signature = string.Join(',', profile.Steps.Select(t => t.Site)) + "|" + string.Join(',', profile.Accesses.Where(m => m.Write).Select(m => (m.Address, m.Value))) + "|" + s.Registers.GetValueOrDefault("RAX")?.Value;
                if (outcomes.Add(signature)) { trace = retain(s); traces.Add(trace); }
            }
            samples.Add(new { input = Hex(x), s.Stop, novel, trace });
        }
        return new { argument = abi[arg], samples, traces, remaining = queue.Count, elapsedMs = timer.Elapsed.TotalMilliseconds };
    }
}
