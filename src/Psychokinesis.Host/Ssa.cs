using System.Text.Json.Nodes;
using Psychokinesis.Engine;
using static Wire;

// Pruned register SSA on a sealed CFG. A single ordered memory token keeps
// stores, loads and calls ordered even when aliases are unknown.
static class Ssa
{
    internal record Phi(ulong Block, string Name, string Id, Dictionary<string, string> Incoming);
    internal record Effect(string[] Reads, string[] Writes, bool Opaque);

    internal record Analysis(Dictionary<ulong, Effect> Effects, Dictionary<ulong, string[]> Uses, Phi[] Phis, StackMemory? Stack);
    internal static string Def(ulong va, string name) => $"{name}.{va:x}";
    public static Slice Render(Image image, JsonObject p, Jmap? ue, State? trace, CancellationToken ct)
    {
        var entry = p.A("va", image.Entry);
        var args = new JsonObject
        {
            ["va"] = Hex(entry),
            ["length"] = p.N("length", 4096, 65536),
            ["limit"] = p.N("instructions", 192, 512),
            ["timeout_ms"] = p.N("timeout_ms", 3000, 10000)
        };
        var original = ControlFlow.Discover(image, args, ct, ceiling: image.FunctionRange(entry)?.End);
        var g = ControlFlow.Specialize(original, trace);
        var analysis = Analyze(image, g, ct);
        var effects = analysis.Effects;
        var usesAt = analysis.Uses;
        var live = analysis.Phis.ToLookup(x => x.Block);
        var semantic = p.B("semantic") ? PointerFlow.Project(image, ue, p, original, ct) : null;
        var notes = p["arg_types"] != null || p.B("semantic") ? PointerFlow.Notes(image, ue, p, g, ct) : null;
        var inputTypes = new Dictionary<string, string>();
        var inputSizes = new Dictionary<string, int>();
        string[] registers = ["RCX", "RDX", "R8", "R9"];
        if (p["arg_types"] is JsonArray supplied)
        {
            for (int i = 0; i < supplied.Count; i++)
                if (supplied[i]?.GetValue<string>() is { Length: > 0 } path)
                {
                    inputTypes[registers[i]] = path + "*";
                    inputSizes[registers[i]] = ue!.RecordSize(path);
                }
        }
        if (semantic != null && ue?.FunctionAt(entry) is ReflectedMethod method)
        {
            if (!method.IsStatic && p["arg_types"] == null)
            {
                inputTypes["RCX"] = method.Owner + "*";
                inputSizes["RCX"] = ue.RecordSize(method.Owner);
            }
            if (method.Result is Field field && !inputTypes.ContainsKey("R8"))
            {
                inputTypes["R8"] = field.Type + "*";
                inputSizes["R8"] = field.Size;
            }
        }
        if(p.B("lower"))
            return new("ssa",Element(new{entry=Hex(entry),inputTypes,inputSizes,semantic,lowered=true,complete=g.Exits.Count==0,trace=g.Evidence,
                rows=Page(OutOfSsa.Rows(g,analysis,ct),p.N("cursor",0,int.MaxValue,0),p.N("limit",64,512))}));
        // Dynamic types stay in this view. Only static inputTypes/inputSizes
        // are eligible for seeding a new frame.
        var calls = Summaries.Observations(trace);
        var imports = GuestSpace.Observations(trace);
        var types = inputTypes.ToDictionary(x => x.Key + ".in", x => x.Value);
        if (trace?.Entry == entry)
            foreach (var (reg, type) in trace.InputTypes) types.TryAdd(reg + ".in", type);
        var copies = new List<(string Dest, string[] From)>();
        foreach (var phi in analysis.Phis)
            copies.Add((phi.Id, phi.Incoming.Values.Where(x => x != phi.Id).Distinct().ToArray()));
        foreach (var i in g.Blocks.SelectMany(b => b.Body))
        {
            var e = effects[i.Address];
            if (e.Opaque) continue;
            if (i.IsCall && calls.TryGetValue(i.Address, out var observed) && e.Writes.Contains("RAX"))
                types[Def(i.Address, "RAX")] = observed.ReturnType;
            if (i.Native() is not { Plain: true, Op: "MOV", Width: 64, Args: [{ Kind: "reg" } dst, { Kind: "reg" } src] }) continue;
            int index = Array.IndexOf(e.Reads, src.Text.ToUpperInvariant());
            string target = dst.Text.ToUpperInvariant();
            if (index >= 0 && e.Writes.Contains(target))
                copies.Add((Def(i.Address, target), [usesAt[i.Address][index]]));
        }
        bool changed;
        do
        {
            ct.ThrowIfCancellationRequested();
            changed = false;
            foreach (var (dest, from) in copies)
                if (!types.ContainsKey(dest) && from.Length > 0 && types.TryGetValue(from[0], out var type) &&
                    from.All(v => types.GetValueOrDefault(v) == type))
                {
                    types.Add(dest, type);
                    changed = true;
                }
        } while (changed);
        IEnumerable<object> Rows()
        {
            foreach (var b in g.Blocks)
            {
                foreach (var phi in live[b.Start])
                    yield return new
                    {
                        block = Hex(b.Start),
                        op = "phi",
                        def = phi.Id,
                        type = types.GetValueOrDefault(phi.Id),
                        incoming = phi.Incoming
                    };
                foreach (var i in b.Body)
                {
                    var e = effects[i.Address];
                    yield return new
                    {
                        block = Hex(b.Start),
                        va = Hex(i.Address),
                        op = i.Text,
                        uses = usesAt[i.Address],
                        defs = e.Writes.Select(w => Def(i.Address, w)),
                        types = e.Writes.Select(w => Def(i.Address, w)).Where(types.ContainsKey)
                            .ToDictionary(id => id, id => types[id]),
                        call = i.IsCall ? calls.GetValueOrDefault(i.Address) : null,
                        module = i.IsCall ? imports.GetValueOrDefault(i.Address) : null,
                        e.Opaque,
                        note = semantic?.Roles.GetValueOrDefault(Hex(i.Address)) ?? notes?.GetValueOrDefault(i.Address),
                        successors = i == b.Body[^1] ? b.Next.Select(Hex) : null
                    };
                }
            }
        }
        return new("ssa", Element(new
        {
            entry = Hex(entry),
            inputTypes,
            inputSizes,
            semantic,
            g.Count,
            phiCount = analysis.Phis.Length,
            opaque = effects.Values.Count(x => x.Opaque),
            trace = g.Evidence,
            complete = g.Exits.Count == 0,
            rows = Page(Rows(), p.N("cursor", 0, int.MaxValue, 0), p.N("limit", 64, 512))
        }));
    }

    internal static Analysis Analyze(Image image, ControlFlow.Graph g, CancellationToken ct, bool conservativeCalls = false)
    {
        var entry = g.Entry;
        var pred = g.Blocks.ToDictionary(b => b.Start, _ => new HashSet<ulong>());
        var effects = new Dictionary<ulong, Effect>();
        var universe = new HashSet<string>();
        foreach (var b in g.Blocks)
        {
            ct.ThrowIfCancellationRequested();
            foreach (var next in b.Next) if (pred.TryGetValue(next, out var from)) from.Add(b.Start);
            foreach (var i in b.Body)
            {
                var (uses, defs, opaque) = image.Decode(i.Address).Effects();
                // An unknown helper can preserve the incoming return register
                // (notably MSVC epilogue checks). Keep that input for DCE.
                if (conservativeCalls && i.IsCall && !uses.Contains("RAX")) uses = [.. uses,"RAX"];
                effects.Add(i.Address, new(uses, defs, opaque));
                universe.UnionWith(uses);
                universe.UnionWith(defs);
            }
        }
        // Unknown internal IR branches and side effects are full barriers.
        var stack = conservativeCalls ? new StackMemory(image,g,effects) : null;
        if(stack!=null) foreach(var e in effects.Values) universe.UnionWith(e.Writes);
        var all = universe.Order().ToArray();
        var callerSaved = all.Where(x => x.StartsWith("XMM") || x.StartsWith("YMM") || x.StartsWith("ZMM")).ToArray();
        var ends = new Dictionary<(ulong, string), string>();
        var values = new Dictionary<(ulong, string), string>();
        var phis = new List<Phi>();

        foreach (var b in g.Blocks)
            foreach (var i in b.Body)
            {
                var e = effects[i.Address];
                if (e.Opaque) e = new(all, all, true);
                else if (i.IsCall) e = new(e.Reads.Union(callerSaved).ToArray(), e.Writes.Union(callerSaved).ToArray(), false);
                effects[i.Address] = e;
                foreach (string dst in e.Writes) ends[(b.Start, dst)] = Def(i.Address, dst);
            }
        string Read(ulong head, string name)
        {
            if (values.TryGetValue((head, name), out var id)) return id;
            string End(ulong v) => ends.TryGetValue((v, name), out string? d) ? d : Read(v, name);
            var from = pred[head];
            if (from.Count == 0) return name + ".in";
            if (from.Count == 1 && head != entry) return values[(head, name)] = End(from.First());
            // Bind before walking back-edges. The implicit entry edge also
            // participates when a loop jumps to the first instruction.
            id = values[(head, name)] = $"{name}.phi_{head:x}";
            var incoming = new Dictionary<string, string>();
            if (head == entry) incoming["entry"] = name + ".in";
            phis.Add(new(head, name, id, incoming));
            foreach (var v in from.Order()) incoming[Hex(v)] = End(v);
            return id;
        }
        var usesAt = new Dictionary<ulong, string[]>();
        foreach (var b in g.Blocks)
        {
            ct.ThrowIfCancellationRequested();
            var local = new Dictionary<string, string>();
            foreach (var i in b.Body)
            {
                var e = effects[i.Address];
                usesAt[i.Address] = e.Reads.Select(r => local.TryGetValue(r, out var id) ? id : Read(b.Start, r)).ToArray();
                foreach (var dst in e.Writes) local[dst] = Def(i.Address, dst);
            }
        }
        var alias = new Dictionary<string, string>();
        string Resolve(string v)
        {
            while (alias.TryGetValue(v, out var next)) v = next;
            return v;
        }
        bool changed;
        do
        {
            ct.ThrowIfCancellationRequested();
            changed = false;
            foreach (var phi in phis)
            {
                if (alias.ContainsKey(phi.Id)) continue;
                var inputs = phi.Incoming.Values.Select(Resolve).Where(x => x != phi.Id).Distinct().Take(2).ToArray();
                if (inputs.Length == 1) { alias[phi.Id] = inputs[0]; changed = true; }
            }
        } while (changed);
        return new(effects, usesAt.ToDictionary(x => x.Key, x => x.Value.Select(Resolve).ToArray()),
            phis.Where(x => !alias.ContainsKey(x.Id)).Select(x => x with {
                Incoming = x.Incoming.ToDictionary(k => k.Key, k => Resolve(k.Value)) }).ToArray(),stack);
    }
}
