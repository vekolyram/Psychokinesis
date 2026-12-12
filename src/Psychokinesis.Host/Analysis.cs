using System.Text.Json.Nodes;
using static Wire;
using Psychokinesis.Engine;

static class Analysis
{
    public static Slice Scan(Image image, JsonObject p, string kind, Jmap? ue, CancellationToken ct)
    {
        ulong start = p.A("va", image.Entry), pc = start;
        int bytes = p.N("length", 256, 65536);
        ulong end = checked(start + (uint)bytes);
        int count = p.N("limit", 64, 512), processed = 0, unresolved = 0, ir = 0;
        var rows = new List<System.Text.Json.JsonElement>();
        var stop = "RangeEnd";
        int budget = 27000;
        long until = System.Diagnostics.Stopwatch.GetTimestamp() +
            System.Diagnostics.Stopwatch.Frequency * p.N("timeout_ms", 1000, 10000) / 1000;
        while (pc < end)
        {
            ct.ThrowIfCancellationRequested();
            if (rows.Count >= count) { stop = "OutputLimit"; break; }
            if (System.Diagnostics.Stopwatch.GetTimestamp() >= until) { stop = "Timeout"; break; }
            Instruction ins;
            try { ins = image.Decode(pc); }
            catch (Exception e) when (e is VmStop or InvalidOperationException)
            { stop = e.Message; break; }
            if (ins.Length > end - pc) { stop = "PartialInstruction"; break; }
            string? pseudo = kind == "decompile" && ins.Error == "" ? ins.Pseudo() : null;
            var dest = ins.Target;
            var row = new
            {
                va = Hex(pc),
                length = ins.Length,
                assembly = ins.Text,
                pseudo,
                symbols = ue?.Names(pc).Take(4),
                callee = dest.HasValue ? ue?.Names(dest.Value).Take(4) : null,
                irFrom = ir,
                irEnd = ir + ins.Count,
                liftError = ins.Error == "" ? null : ins.Error,
                lowuir = p.B("ir") ? Enumerable.Range(0, ins.Count).Select(ins.Line) : null
            };

            {
                var el = Element(row);
                int cost = System.Text.Encoding.UTF8.GetByteCount(el.GetRawText()) + 1;
                if (cost > budget)
                {
                    if (rows.Count == 0) throw new VmStop("Instruction exceeds result budget. Disable ir.");
                    stop = "OutputLimit"; break;
                }
                budget -= cost;
                rows.Add(el);
            }
            if (ins.Indirect && !ins.IsReturn) unresolved++;
            processed++; ir += ins.Count;
            pc += ins.Length;
            if ((kind == "decompile" && !p.B("linear") || p.B("block")) && ins.Branch && !ins.IsCall)
            { stop = "BlockEnd"; break; }
        }
        return new(kind, Element(new
        {
            start = Hex(start),
            endExclusive = Hex(pc),
            requestedEnd = Hex(end),
            processed,
            unresolved,
            stop,
            rows
        }));
    }

    public static Slice Diff(State a, State b)
    {
        static IEnumerable<Trace> Events(State s) => s.Pending == null ? s.Events : s.Events.Append(s.Pending.Event);
        static object Side(State s) => new
        {
            stop = s.Stop,
            pc = Hex(s.Pc),
            truncated = s.Truncated,
            lastWrite = ShowEvent(Events(s).LastOrDefault(e => e.Kind == "write")),
            assumptions = s.Conditions.Take(8)
        };
        var x = Events(a).ToArray(); var y = Events(b).ToArray();
        int i = 0;
        while (i < x.Length && i < y.Length && x[i] == y[i]) i++;
        var first = x.ElementAtOrDefault(i); var second = y.ElementAtOrDefault(i);
        return new("diff", Element(new
        {
            commonEvents = i,
            firstA = ShowEvent(first),
            firstB = ShowEvent(second),
            a = Side(a),
            b = Side(b)
        }));
    }
}
