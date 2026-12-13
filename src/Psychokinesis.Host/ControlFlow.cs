using System.Diagnostics;
using System.Text.Json.Nodes;
using Psychokinesis.Engine;
using static Wire;

// Discover actual successors first. A back-edge may split an earlier block.
static class ControlFlow
{
    internal record Block(ulong Start, List<Instruction> Body, List<ulong> Next);
    internal record Graph(ulong Entry, ulong End, int Count, List<Block> Blocks, Dictionary<ulong, string> Exits)
    {
        public Dictionary<ulong,ulong> Choices { get; init; } = [];
        public object? Evidence { get; init; }
    }

    // Specialization is valid for the observed path only. Never cache it.
    internal static Graph Specialize(Graph g, State? state)
    {
        if (state == null) return g;
        if (state.Truncated || state.Depth != 0) throw new VmStop("Need a non-truncated trace without assumptions");
        var bySite = state.Events.Where(e => e.Kind == "branch" && e.Address != 0)
            .GroupBy(e => e.Va).ToDictionary(x => x.Key,x => x.ToArray());
        var blocks = g.Blocks.ToDictionary(b => b.Start);
        var seen = new HashSet<ulong>();
        var choices = new Dictionary<ulong,ulong>();
        var todo = new Queue<ulong>();
        todo.Enqueue(g.Entry);
        while (todo.TryDequeue(out var va))
        {
            if (!seen.Add(va) || !blocks.TryGetValue(va,out var b)) continue;
            var tail = b.Body[^1];
            if (b.Next.Count == 2 && tail.Conditional && bySite.TryGetValue(tail.Address,out var events) &&
                events.All(e=>e.Value?.Concrete == true && e.Address == events[0].Address) &&
                b.Next.Contains(events[0].Address) && b.Next[0]!=b.Next[1])
            {
                ulong chosen = events[0].Address;
                choices[tail.Address] = chosen;
                blocks[va] = b = b with { Next = [chosen] };
            }
            foreach (var next in b.Next) todo.Enqueue(next);
        }
        var kept = g.Blocks.Where(b=>seen.Contains(b.Start)).Select(b=>blocks[b.Start]).ToList();
        var exits = g.Exits.Where(e=>seen.Contains(e.Key) || kept.Any(b=>b.Body[^1].Address==e.Key)).ToDictionary();
        return new(g.Entry,g.End,kept.Sum(b=>b.Body.Count),kept,exits)
        {
            Choices = choices,
            Evidence = new { scope="observed path only", state.Stop, removedBlocks=g.Blocks.Count-kept.Count,
                modeled=state.Events.Any(e=>e.Call!=null), manuallyBound=state.Events.Any(e=>e.Call?.Provider=="binding"),
                skippedWrites=state.Events.Count(e=>e.Kind=="skipped"),
                sites=choices.Select(c=>new {va=Wire.Hex(c.Key), successor=Wire.Hex(c.Value)}) }
        };
    }

    internal static Graph Discover(Image image, JsonObject p, CancellationToken ct,
        Func<Instruction,int>? lineCost = null, ulong? ceiling = null, ExecutionProfile? profile = null)
    {
        ulong start = p.A("va", image.Entry), end = checked(start + (uint)p.N("length", 4096, 65536));
        end = Math.Min(end, ceiling ?? end);
        int limit = p.N("limit", 128, 512);
        long until = Stopwatch.GetTimestamp() + p.N("timeout_ms", 1000, 10000) * Stopwatch.Frequency / 1000;
        var work = new Queue<ulong>();
        var leaders = new HashSet<ulong>();
        var code = new SortedDictionary<ulong, Instruction>();
        var exits = new Dictionary<ulong, string>();
        var overlap = new HashSet<ulong>();
        int budget = 22500;
        void Queue(ulong target)
        {
            if (target < start || target >= end) exits[target] = "outside";
            else if (leaders.Add(target)) work.Enqueue(target);
        }
        var visited = profile?.Steps.ToLookup(s => s.Site);
        if (visited != null && !visited.Contains(start)) throw new VmStop("Entry not observed");
        var edges = new Dictionary<ulong, List<ulong>>();
        Queue(start);
        while (work.TryDequeue(out var pc))
        {
            while (!code.ContainsKey(pc))
            {
                ct.ThrowIfCancellationRequested();
                if (code.Count >= limit || budget < 256) { exits[pc] = "budget"; break; }
                if (Stopwatch.GetTimestamp() >= until) { exits[pc] = "timeout"; break; }
                if (overlap.Contains(pc)) { exits[pc] = "overlapping instruction"; break; }
                if (visited != null && !visited.Contains(pc)) { exits[pc] = "not observed"; break; }
                if (visited != null && visited[pc].Any(s => s.Modeled && s.Args == null)) { exits[pc] = "modeled return"; break; }
                Instruction ins;
                try { ins = image.Decode(pc, lift: lineCost != null); }
                catch (Exception e) when (e is VmStop or InvalidOperationException) { exits[pc] = e.Message; break; }
                ulong next = pc + ins.Length;
                if (next > end) { exits[pc] = "partial"; break; }
                if (Enumerable.Range(1, (int)ins.Length - 1).Any(i => code.ContainsKey(pc + (uint)i)))
                { exits[pc] = "overlapping instruction"; break; }
                int cost = lineCost?.Invoke(ins) ?? 0;
                if (cost > budget) { exits[pc] = "output"; break; }
                budget -= cost;
                code.Add(pc, ins);
                for (ulong i = pc + 1; i < next; i++) overlap.Add(i);
                if (ins.IsReturn) break;
                if (ins.Branch && !ins.IsCall)
                {
                    if (visited != null)
                    {
                        var targets = edges[pc] = visited[pc].Select(s => s.Next).Distinct().OrderByDescending(x => x == ins.Target).ToList();
                        foreach (var target in targets) Queue(target);
                        break;
                    }
                    if (ins.Target.HasValue) Queue(ins.Target.Value);
                    else exits[pc] = "unresolved transfer";
                    if (ins.Conditional) Queue(next);
                    break;
                }
                if (next == end) { exits[next] = "outside"; break; }
                pc = next;
            }
        }
        var blocks = new List<Block>();
        foreach (var head in leaders.Order())
        {
            if (!code.ContainsKey(head)) continue;
            ulong pc = head;
            List<Instruction> lines = [];
            List<ulong> successors = [];
            while (code.TryGetValue(pc, out var ins))
            {
                lines.Add(ins);
                pc += ins.Length;
                if (ins.IsReturn) break;
                if (ins.Branch && !ins.IsCall)
                {
                    if (edges.TryGetValue(ins.Address, out var observed)) { successors.AddRange(observed); break; }
                    if (ins.Target.HasValue) successors.Add(ins.Target.Value);
                    if (ins.Conditional) successors.Add(pc);
                    break;
                }
                if (leaders.Contains(pc) || !code.ContainsKey(pc)) { successors.Add(pc); break; }
            }
            blocks.Add(new(head, lines, successors));
        }
        return new(start, end, code.Count, blocks, exits) {
            Choices = edges.Where(x => x.Value.Count == 1 && code[x.Key].Conditional).ToDictionary(x => x.Key, x => x.Value[0]),
            Evidence = visited == null ? null : new { scope = "observed instructions only", commits = profile!.Steps.Count }
        };
    }

    public static Slice Recover(Image image, JsonObject p, Jmap? ue, CancellationToken ct)
    {
        object Line(Instruction i) => new
        {
            va = Hex(i.Address),
            text = i.Error == "" ? i.Pseudo() : "unsupported: " + i.Text,
            callCandidates = i.IsCall && i.Target.HasValue ? ue?.Names(i.Target.Value).Take(2) : null
        };
        var graph = Discover(image, p, ct, i => Element(Line(i)).GetRawText().Length + 2);
        return new("cfg", Element(new
        {
            entry = Hex(graph.Entry),
            instructions = graph.Count,
            blocks = graph.Blocks.Select(b => new
            {
                label = Hex(b.Start), lines = b.Body.Select(Line), successors = b.Next.Select(Hex)
            }),
            exits = graph.Exits.Select(x => new { va = Hex(x.Key), reason = x.Value })
        }));
    }
}
