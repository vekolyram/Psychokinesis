using Psychokinesis.Engine;
using System.Text.Json.Nodes;
using static Wire;

// Project verified UE return transfers back onto the observed caller's storage.
// Facts are per rendering, never cached across frames.
sealed class ObjectFacts
{
    public readonly Dictionary<ulong, string> Addresses = [];
    public readonly Dictionary<ulong, string> Types = [];
    public ulong? CopySite;

    public string Resolve(ulong x, string fallback) => Addresses.GetValueOrDefault(x, fallback);
    public static ObjectFacts Infer(Image image, Jmap? ue, State? state, CancellationToken ct)
    {
        var o = new ObjectFacts();
        if (state?.Profile == null || ue?.FunctionAt(state.Entry) is not { Result: { } field } || ue.Container(field) == null) return o;
        var p = new JsonObject { ["va"] = Hex(state.Entry), ["limit"] = 256 };
        var root = ControlFlow.Discover(image, p, ct, ceiling: image.FunctionRange(state.Entry)?.End);
        var projection = PointerFlow.Project(image, ue, p, root, ct);
        if (projection?.Code == null || projection.Source == null) return o;
        var source = Address(projection.Source);
        var sites = projection.Roles.Where(x => x.Value.StartsWith("copy ")).Select(x => Address(x.Key)).ToArray();
        if (sites.Length != 1) return o;
        var copies = state.Profile.Steps.Where(s => s.Site == sites[0]).ToArray();
        if (copies.Length == 0 || copies.Any(s => s.Args?[1] != source || s.Args[0] != s.Result) ||
            copies.Select(s => s.Result).Distinct().ToArray() is not [ulong dest] || dest == source || dest == 0) return o;
        var type = projection.Code.Split(" " + projection.Name + "(")[0];
        if (type.Contains('\n')) return o;
        o.CopySite = sites[0];
        o.Addresses[source] = "&global_" + source.ToString("x");
        o.Addresses[dest] = "&resultBuffer";
        o.Types[dest] = o.Types[source] = type;
        return o;
    }

    // Candidate UTF-16 owner: pointer, Num and Max initialization plus a
    // wide-character read. Require a stable receiver returned by the epilogue.
    static readonly System.Runtime.CompilerServices.ConditionalWeakTable<Image,Dictionary<ulong,bool>> strings=new();
    public static bool StringBuilder(Image image,ulong entry,CancellationToken ct)
    {
        var cache=strings.GetOrCreateValue(image);
        if(cache.TryGetValue(entry,out var known))return known;
        var match=Check(image,entry,ct);
        if(cache.Count<256)cache[entry]=match;
        return match;
    }
    static bool Check(Image image, ulong entry, CancellationToken ct)
    {
        var graph = ControlFlow.Discover(image, new JsonObject { ["va"] = Hex(entry), ["limit"] = 96 }, ct, ceiling: image.FunctionRange(entry)?.End);
        if (graph.Blocks.Count == 0) return false;
        Dictionary<string, long> offsets = new() { { "rcx", 0 } };
        HashSet<(long, int)> stores = [];
        var zero = new HashSet<string>();
        foreach (var ins in graph.Blocks[0].Body)
        {
            var v = ins.Native();
            if (ins.IsCall || !v.Plain) return false;
            if (v.Args is not [var d, var s]) continue;
            if (v.Op == "MOV" && d.Kind == "mem" && !d.Indexed && offsets.TryGetValue(d.BaseReg, out long off) && zero.Contains(s.Text))
                stores.Add((off + d.Displacement, d.Bits));
            if (d.Kind != "reg" || v.Op is "TEST" or "CMP") continue;
            offsets.Remove(d.Text);
            if (v.Op == "XOR" && d.Text == s.Text && d.Text == "eax") { zero.Add("eax"); zero.Add("rax"); }
            else if (d.Text is "rax" or "eax") zero.Clear();
            if (v.Op == "LEA" && !s.Indexed && offsets.TryGetValue(s.BaseReg, out var delta)) offsets[d.Text] = delta + s.Displacement;
            if (v.Op == "MOV" && offsets.TryGetValue(s.Text, out var alias)) offsets[d.Text] = alias;
        }
        if (!stores.IsSupersetOf([(0, 64), (8, 32), (12, 32)])) return false;
        var returns = graph.Blocks.Where(b => b.Body[^1].IsReturn).ToArray();
        return returns.Length > 0 && returns.All(b => b.Body.Any(i => i.Native() is { Op: "MOV", Args: [{ Text: "rax" }, var src] } && offsets.GetValueOrDefault(src.Text, -1) == 0)) &&
            graph.Blocks.SelectMany(b => b.Body).Any(i => i.Native() is { Op: "CMP", Args: [{ Kind: "mem", BaseReg: "rdx", Bits: 16 }, _] });
    }
}
