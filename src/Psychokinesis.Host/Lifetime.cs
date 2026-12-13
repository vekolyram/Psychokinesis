using static Wire;
using static Ssa;
using Psychokinesis.Engine;

// Bounded, per-image facts. Neither execution models nor symbols are mutated.
sealed partial class Image
{
    internal record Lifetime(string Kind, ulong Evidence);
    readonly Dictionary<ulong, Lifetime> lifetimeDb = [];
    public void RecordLifetime(ulong va, string kind, ulong evidence)
    {
        if (lifetimeDb.TryGetValue(va, out var old))
        {
            if (old.Kind != kind) lifetimeDb[va] = new("ambiguous", evidence);
        }
        else if (lifetimeDb.Count < 512) lifetimeDb.Add(va, new(kind, evidence));
    }
    public Lifetime? LifetimeAt(ulong va) => lifetimeDb.GetValueOrDefault(va);
}

sealed partial class Readable
{
    internal record LifetimeRegion(string Name,string Type,ulong Start,ulong[] Ends,bool Reused);
    public readonly List<LifetimeRegion> Lifetimes=[];
    readonly List<object> stackObjects = [], raiiFacts = [];
    readonly List<string> aggregateDeclarations = [];
    readonly HashSet<string> aggregated = [];
    void RecoverObjects(ControlFlow.Graph graph)
    {
        if (!fullStatic || ue == null || a.Stack is not { } stack) return;
        var code = graph.Blocks.SelectMany(b => b.Body).ToArray();
        var calls = code.Where(i => i.IsCall && i.Target.HasValue && !modeled.Contains(i.Address)).ToArray();
        // Trace exact register copies, never through a merge or a call clobber.
        long? Load(ulong site, string reg, int width)
        {
            for (int k = 0; k < 6; k++)
            {
                if (!defs.TryGetValue(Id(site, reg), out var d) ||
                    d.Native() is not { Plain: true, Op: "MOV", Args: [{ Kind: "reg" }, var src] }) break;
                if (src.BaseReg == "rsp" && src.Bits == width && stack.Offsets.TryGetValue(d.Address, out long off)) return off;
                if (src.Kind != "reg" || src.Bits < width) break;
                site = d.Address; reg = src.Text;
            }
            return null;
        }
        var starts = new Dictionary<long, List<ulong>>();
        foreach (var c in calls)
            foreach (var arg in Bindings.GetValueOrDefault(c.Address, []))
                if (arg.StartsWith('&') && stack.Origins.TryGetValue(arg[1..], out long off) && off < 0)
                {
                    if (!starts.ContainsKey(off)) starts[off] = [];
                    starts[off].Add(c.Address);
                }
        var members = code.Where(i => stack.Offsets.ContainsKey(i.Address)).ToArray();
        foreach (var (off, passed) in starts.Take(24))
        {
            if (off % 8 != 0 || off + 16 > 0 || starts.Keys.Any(o => o != off && Math.Abs(o - off) < 16)) continue;
            var slot = stack.Origins.First(x => x.Value == off).Key;
            var sites = members.Where(i => stack.Offsets[i.Address] >= off && stack.Offsets[i.Address] < off + 16).ToArray();
            var ends = calls.Where(c => Load(c.Address, "rcx", 64) == off && image.LifetimeAt(c.Target!.Value)?.Kind == "release_storage").ToArray();
            var destroy = calls.FirstOrDefault(c => Load(c.Address, "rcx", 64) == off && Load(c.Address, "rdx", 32) == off + 8 &&
                image.LifetimeAt(c.Target!.Value)?.Kind == "destroy_elements");
            bool literal = passed.Any(p => Bindings[p].Any(x => x.StartsWith("L\"")));
            // A helper receiving a stack output can forward the returned
            // receiver directly into a delimiter-based array builder.
            bool chained = passed.Any(p => calls.Any(c => Bindings.GetValueOrDefault(c.Address) is [var first, _, var separator, ..] &&
                first == $"result_{p:x}" && separator.StartsWith("L\"") && Bindings[p].Length == 2 &&
                Bindings[p][1] == "&" + slot && Bindings[p][0].StartsWith("&self->")));
            bool length = sites.Any(i => stack.Offsets[i.Address] == off + 8 && i.Native().Args.Any(x => x.BaseReg == "rsp" && x.Bits == 32));
            bool ctor = inferred.GetValueOrDefault(slot) == "FString";
            if (destroy == null && !ctor && !(ends.Length > 0 && (chained || length && literal || passed.Distinct().Count() >= 2 && literal))) continue;
            if (sites.Any(i =>
            {
                var v = i.Native(); long d = stack.Offsets[i.Address] - off;
                if (v.Op == "LEA") return d != 0;
                var m = v.Args.First(x => x.BaseReg == "rsp");
                return v.Op is not ("MOV" or "MOVSXD") || (d, m.Bits) is not ((0, 64) or (8, 32) or (8, 64) or (12, 32));
            })) continue;
            string type = destroy != null ? (literal ? "TArray<FString>" : "TArray<opaque16>") : "FString";
            inferred[slot] = type;
            aggregateDeclarations.Add($"{type} {slot}; /* inferred */");
            foreach (var pair in stack.Origins.Where(x => x.Value >= off && x.Value < off + 16)) aggregated.Add(pair.Key);
            foreach (var i in sites)
            {
                ulong pc = i.Address;
                var v = i.Native();
                if (v.Op == "LEA" || Lines.GetValueOrDefault(pc) == "") continue;
                var m = v.Args.First(x => x.BaseReg == "rsp");
                string field = slot + "." + ((stack.Offsets[pc] - off, m.Bits) switch { (0, _) => "Data", (8, 64) => "NumMax", (8, _) => "Num", _ => "Max" });
                lowered.Remove(pc);
                Lines[pc] = v.Args[0].Kind == "mem" ? $"{field} = {Value(pc, v.Args[1])};" :
                    v.Op == "MOVSXD" ? $"{v.Args[0].Text} = sext({field});" : $"{v.Args[0].Text} = {field};";
            }
            var constructors = calls.Where(c => passed.Contains(c.Address) && image.LifetimeAt(c.Target!.Value)?.Kind == "FString::init").Select(c => c.Address).ToHashSet();
            // Propagate lifetime starts along CFG edges. Constructor calls kill prior generations.
            var atBlock = graph.Blocks.ToDictionary(b => b.Start, b => new HashSet<ulong>());
            atBlock[graph.Entry].Add(0);
            var endVersions = ends.ToDictionary(e => e.Address, e => new HashSet<ulong>());
            var pending = new Queue<ulong>(); pending.Enqueue(graph.Entry);
            var blocks = graph.Blocks.ToDictionary(b => b.Start);
            while (pending.TryDequeue(out var head))
            {
                token.ThrowIfCancellationRequested();
                var active = new HashSet<ulong>(atBlock[head]);
                foreach (var i in blocks[head].Body)
                {
                    if (constructors.Contains(i.Address)) active = [i.Address];
                    else if (passed.Contains(i.Address) && active.Remove(0)) active.Add(i.Address);
                    if (endVersions.TryGetValue(i.Address, out var versions)) { versions.UnionWith(active); active = [0]; }
                }
                foreach (var next in blocks[head].Next)
                    if (atBlock.TryGetValue(next, out var input) && !input.IsSupersetOf(active)) { input.UnionWith(active); pending.Enqueue(next); }
            }
            if(type=="FString" && endVersions.Count>0 && endVersions.Values.All(s=>s.Count==1 && !s.Contains(0)) &&
               endVersions.Values.SelectMany(s=>s).Distinct().ToArray() is [var begin])
                Lifetimes.Add(new(slot,type,begin,endVersions.Keys.ToArray(),constructors.Any(c=>c!=begin)));
            stackObjects.Add(new
            {
                slot,
                type,
                constructors = constructors.Select(Hex),
                releases = endVersions.Select(e => new { site = Hex(e.Key), starts = e.Value.Where(x => x != 0).Take(8).Select(Hex) }),
                offset = off,
                bytes = 16,
                borrows = passed.Distinct().Take(8).Select(Hex),
                cleanup = ends.Select(e => Hex(e.Address)),
                elements = destroy == null ? null : Hex(destroy.Address),
                escaped = true,
                conservativeEnd = "return"
            });
        }
        foreach (var c in calls)
        {
            ulong target = c.Target!.Value, pc = c.Address;
            if (image.LifetimeAt(target) is not { } fact || fact.Kind == "ambiguous") continue;
            if (raiiFacts.Count < 16) raiiFacts.Add(new { site = Hex(pc), target = Hex(target), fact.Kind, evidence = Hex(fact.Evidence) });
            if (fact.Kind != "release_storage" || !Anonymous(target) || !Discarded(pc) ||
                Bindings.GetValueOrDefault(pc) is not [var arg, ..] || !Lines.GetValueOrDefault(pc, "").StartsWith($"sub_{target:x}(")) continue;
            lowered.Remove(pc);
            Lines[pc] = $"release_storage({arg}); /* inferred: sub_{target:x} */";
        }
    }
}
