using System.Diagnostics;
using System.Text.Json.Nodes;
using static Wire;

// Reverse index per requested interval. No decoded instructions retained by an index.
sealed class ReferenceIndex
{
    record struct Edge(ulong From, ulong? To, string Kind, string Text);
    sealed record Range(ulong End, int Processed, int Unresolved, string Stop, Edge[] Edges,
        Dictionary<ulong, Edge[]> Incoming, long Bytes);
    readonly Dictionary<(ulong, int), Range> ranges = [];
    readonly Queue<(ulong, int)> fifo = [];
    long bytes;
    public long Hits { get; private set; }
    public long Bytes => bytes;
    public void Trim(long limit)
    {
        while (bytes > limit && fifo.TryDequeue(out var key))
            if (ranges.Remove(key, out var range)) bytes -= range.Bytes;
    }
    static Range Build(Image image, ulong start, int length, int ms, CancellationToken ct)
    {
        long until = Stopwatch.GetTimestamp() + Stopwatch.Frequency * ms / 1000;
        ulong end = checked(start + (uint)length), pc = start;
        int processed = 0, unknown = 0;
        var stop = "RangeEnd";
        var edges = new List<Edge>();
        long weight = 256;
        while (pc < end)
        {
            ct.ThrowIfCancellationRequested();
            if (Stopwatch.GetTimestamp() >= until) { stop = "Timeout"; break; }
            Psychokinesis.Engine.Instruction ins;
            try { ins = image.Decode(pc, false); }
            catch (Exception ex) when (ex is VmStop or InvalidOperationException) { stop = ex.Message; break; }
            if (ins.Length > end - pc) { stop = "PartialInstruction"; break; }
            void Emit(string kind, ulong? target)
            {
                var text = ins.Text;
                weight += 256 + 2 * text.Length;
                edges.Add(new(pc, target, kind, text));
            }
            if (ins.Target is ulong dst) Emit(ins.IsCall ? "call" : "jump", dst);
            else if (ins.Indirect && !ins.IsReturn) { unknown++; Emit("indirect", null); }
            foreach (var va in ins.References) Emit("memory", va);
            processed++;
            pc += ins.Length;
        }
        var reverse = edges.Where(x => x.To != null).GroupBy(x => x.To!.Value).ToDictionary(g => g.Key, g => g.ToArray());
        return new(pc, processed, unknown, stop, edges.ToArray(), reverse, weight);
    }
    public Slice Query(Image image, JsonObject p, Jmap? ue, CancellationToken ct)
    {
        ulong va = p.A("va", image.Entry);
        int length = p.N("length", 4096, 65536);
        var key = (va, length);
        bool hit = ranges.TryGetValue(key, out var range);
        if (hit) Hits++;
        else
        {
            range = Build(image, va, length, p.N("timeout_ms", 1000, 10000), ct);
            if (range.Stop != "Timeout" && range.Bytes <= 8 << 20)
            {
                ranges.Add(key, range); fifo.Enqueue(key); bytes += range.Bytes; Trim(8 << 20);
            }
        }
        var r = range!;
        var matches = p["target"] != null ? r.Incoming.GetValueOrDefault(p.A("target"), []) : r.Edges;
        int offset = p.N("cursor", 0, int.MaxValue, 0);
        var page = Page(matches.GroupBy(x => x.From).Select(g => new
        {
            va = Hex(g.Key),
            instruction = g.First().Text,
            edges = g.Select(x => new
            {
                kind = x.Kind,
                to = x.To.HasValue ? Hex(x.To.Value) : null,
                names = x.To.HasValue ? ue?.Names(x.To.Value).Take(4) : null
            })
        }),
            offset, p.N("limit", 64, 512));
        var el = Element(page);
        return new("xref", Element(new
        {
            start = Hex(va),
            endExclusive = Hex(r.End),
            requestedEnd = Hex(checked(va + (uint)length)),
            processed = r.Processed,
            unresolved = r.Unresolved,
            stop = r.Stop,
            indexHit = hit,
            rows = el.GetProperty("items"),
            next = el.GetProperty("next")
        }));
    }
}
