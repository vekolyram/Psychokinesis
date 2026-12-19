using System.Text.Json.Nodes;
using static Wire;
using Psychokinesis.Engine;

sealed class Session(string root) : IDisposable
{
    record Resource(string ImageId, object Data);
    readonly Dictionary<string, Resource> resources = [];
    readonly Vault vault = new(root);
    readonly Dictionary<string, (long Offset, int Length)> legacy = [];
    int opens;
    static string Id() => Guid.NewGuid().ToString("N");
    Resource Find(string id) => resources.TryGetValue(id, out var value) ? value : throw new KeyNotFoundException("Unknown handle");
    T Get<T>(string id) where T : class => Find(id).Data as T ?? throw new ArgumentException("Expected " + typeof(T).Name);
    record Snapshot(State State);
    static State? Any(object x) => x switch { State s => s, Snapshot f => f.State, _ => null };
    int Pages() => resources.Values.SelectMany(x => Any(x.Data)?.Pages.Values.AsEnumerable() ?? []).Distinct().Count();
    string Add(string img, object obj)
    {
        if (resources.Count >= 2048 || obj is State && resources.Values.Count(x => x.Data is State) >= 8)
        {
            (obj as IDisposable)?.Dispose();
            throw new VmStop("ResourceLimit: unload handles via resource_list");
        }
        var id = Id();
        resources.Add(id, new(img, obj));
        return id;
    }
    string Open(JsonObject p, bool dll = false)
    {
        string path = Path.GetFullPath(p.S("path"));
        if (p.S("isa", "amd64") is not ("amd64" or "x64" or "x86_64")) throw new VmStop("Only AMD64 supported");
        foreach (var (id, res) in resources)
            if (res.Data is Image other && string.Equals(other.Path, path, StringComparison.OrdinalIgnoreCase))
            {
                if (other.Stamp != File.GetLastWriteTimeUtc(path).Ticks) throw new VmStop("Image changed: close first");
                if (dll && !other.IsDll) throw new VmStop("Expected DLL");
                if (p.A("base", other.PreferredBase) != other.Base) continue;
                return id;
            }
        if (resources.Count >= 2048) throw new VmStop("ResourceLimit");
        var requested = p["base"] == null ? (ulong?)null : p.A("base");
        var image = new Image(path, dll ? requested : null);
        if (dll && !image.IsDll) { image.Dispose(); throw new VmStop("Expected DLL"); }
        if (requested.HasValue && requested.Value != image.Base) { image.Dispose(); throw new VmStop("RelocationUnsupported"); }
        string key = Id();
        resources.Add(key, new(key, image));
        opens++;
        return key;
    }
    object Describe(string id)
    {
        var r = Find(id);
        if (r.Data is Image img)
            return new
            {
                handle = id,
                path = img.Path,
                length = img.Length,
                imageBase = Hex(img.Base),
                preferredBase = Hex(img.PreferredBase),
                dll = img.IsDll,
                relocations = img.RelocationCount,
                entry = Hex(img.Entry),
                opens,
                readBytes = img.Reads,
                hashBytes = img.HashBytes,
                xrefBytes = img.Xrefs.Bytes,
                xrefHits = img.Xrefs.Hits,
                lifts = img.Lifts,
                cacheHits = img.Hits,
                cacheEstimate = img.Cached,
                sections = img.Regions.Take(64).Select(s => new { name = s.Name, va = Hex(img.Base + s.Start), length = s.Length, offset = Hex((ulong)s.Raw), s.Execute, s.Write })
            };
        if (Any(r.Data) is State s) return Summary(id, s);
        if (r.Data is Jmap j) return j.Info();
        if (r.Data is GhidraWorker worker) return worker.Info(id);
        return new { handle = id, image = r.ImageId, kind = ((Slice)r.Data).Kind, hot = true };
    }
    static object Summary(string id, State s) => new
    {
        handle = id,
        stop = s.Stop,
        inputTypes = s.InputTypes,
        activeSummary = s.Transfer?.Model.Name,
        space = s.Space?.Info(),
        activeDll = s.Space?.Owner(s.Pc)?.ModuleName,
        va = Hex(s.Pc),
        ir = s.Ir,
        steps = s.Steps,
        instructions = s.Completed,
        depth = s.Depth,
        pages = s.Pages.Count,
        events = s.Events.Count,
        truncated = s.Truncated,
        version = s.Version,
        eventId = s.Pending?.Id,
        pending = ShowEvent(s.Pending?.Event),
        last = ShowEvent(s.Events.LastOrDefault()),
        choices = s.Stop == "SymbolicBranch" ? new[] { true, false } : null
    };
    object Drop(string id)
    {
        var r = Find(id);
        if (r.Data is Image mapped)
        {
            var users = resources.Where(x => x.Key != id && (x.Value.ImageId == id ||
                Any(x.Value.Data)?.Space?.Modules.Contains(mapped) == true)).Select(x => x.Key).ToArray();
            if (users.Length > 0) return new { closed = false, count = users.Length, dependents = users.Take(64) };
        }
        (r.Data as IDisposable)?.Dispose();
        resources.Remove(id); legacy.Remove(id);
        return new { closed = true };
    }
    static void Input(Memory mem, JsonObject p, Origin src)
    {
        int bits = p.N("size", 4, 8) * 8;
        var value = p.B("unknown") ? new Word(bits, 0, 0, (int)Origin.Symbol, "unknown") : Memory.Num(p.A("value"), bits, src);
        mem.Write(p.A("address"), value, src);
    }
    static Watch FieldWatch(Jmap j, JsonObject p)
    {
        var matches = j.Fields(p.S("type")).Where(f => f.Name == p.S("field")).Take(2).ToArray();
        if (matches.Length != 1) throw new VmStop("Field missing or ambiguous; specify declaring type");
        var f = matches[0];
        int index = p.N("index", 0, f.Count - 1, 0);
        return new(checked(p.A("object") + (ulong)f.Offset + (ulong)index * (uint)f.Size), f.Size, (ulong)f.Mask,
            f.Owner + "." + f.Name + (f.Count > 1 ? $"[{index}]" : ""));
    }
    public object Dispatch(string name, JsonObject p, CancellationToken ct)
    {
        int cursor = p.N("cursor", 0, int.MaxValue, 0), limit = p.N("limit", 32, 512);
        if (name == "stats")
        {
            using var self = System.Diagnostics.Process.GetCurrentProcess();
            return new
            {
                privateBytes = self.PrivateMemorySize64,
                workingSet = self.WorkingSet64,
                allocated = GC.GetTotalAllocatedBytes(),
                pages = Pages(),
                handles = resources.Count,
                opens
            };
        }
        if (name == "resource_list")
            return new
            {
                pages = Pages(),
                handles = Page(resources.OrderByDescending(x => Any(x.Value.Data)?.Pages.Count ?? 0)
                .Select(x => new
                {
                    handle = x.Key,
                    image = x.Value.ImageId,
                    kind = x.Value.Data.GetType().Name,
                    pages = Any(x.Value.Data)?.Pages.Count
                }), cursor, limit)
            };
        if (name == "archive_list") return Page(vault.Ids().Select(x => (object)x), cursor, limit);
        if (name == "archive_info") return vault.Info(Guid.Parse(p.S("id")));
        if (name == "archive_delete") { vault.Delete(Guid.Parse(p.S("id"))); return new { deleted = true }; }
        if (name is "image_open" or "analysis/open" or "dll_map")
        {
            var key = Open(p, name == "dll_map");
            if (name == "analysis/open")
            {
                var img = Get<Image>(key);
                long offset = p["offset"] == null ? img.Offset(new(img.Entry))?.Value ?? 0 : checked((long)p.A("offset"));
                int length = p.N("length", 4096, 65536);
                var slice = Add(key, new Slice("legacy", Element(new { offset, length })));
                legacy[slice] = (offset, length);
                return new { Handle = slice, image = key };
            }
            return Describe(key);
        }
        if (name == "plugin/ue-jmap/import" && p["handle"] == null)
        {
            using var standalone = new Jmap(null, p.S("path"), ct);
            return standalone.Info();
        }
        var id = p.S("handle");
        var resource = Find(id);
        var imgId = resource.ImageId;
        var image = Get<Image>(imgId);
        GuestSpace? Space()
        {
            var keys = p["modules"]?.AsArray();
            if (keys == null || keys.Count == 0) return null;
            if (keys.Count > 16) throw new VmStop("ModuleLimit");
            return new GuestSpace(image, keys.Select(x => Get<Image>(x!.GetValue<string>())));
        }
        State Mutable() => Get<State>(id);
        State View() => Any(resource.Data) ?? throw new VmStop("Expected snapshot or frame");
        State[] Paths()
        {
            var keys=p["traces"]!.AsArray();
            if(keys.Count is <1 or >16 || p["trace"]!=null)throw new VmStop("Supply 1..16 traces without trace");
            return keys.Select(k=>{
                var item=Find(k!.GetValue<string>());
                if(item.ImageId!=imgId)throw new VmStop("Different image");
                return Any(item.Data)??throw new VmStop("Expected frame or snapshot");
            }).ToArray();
        }
        State? TraceState()
        {
            if(p["traces"]!=null)
            {
                if(!p.B("observed_only"))throw new VmStop("traces requires observed_only");
                return PathSummary.Merge(Paths());
            }
            if (p["trace"] == null) return null;
            var other = Find(p.S("trace"));
            if (other.ImageId != imgId && Any(other.Data)?.Space?.Modules.Contains(image) != true) throw new VmStop("Different image");
            return Any(other.Data) ?? throw new VmStop("Expected snapshot or frame");
        }
        Vm Machine() => new(image, Mutable(), Pages);
        Jmap Plugin()
        {
            var key = p.S("jmap", id);
            return Find(key).ImageId == imgId ? Get<Jmap>(key) : throw new VmStop("Different image");
        }
        object SliceResult(Slice slice) => new { handle = Add(imgId, slice), kind = slice.Kind, result = slice.Data };
        switch (name)
        {
            case "image_close": Get<Image>(id); return Drop(id);
            case "dll_export":
                {
                    if (!Get<Image>(id).IsDll) throw new VmStop("Expected DLL");
                    var export = image.Export(p.S("symbol")) ?? throw new VmStop("ExportNotFound");
                    return new
                    {
                        module = image.ModuleName,
                        export.Symbol,
                        export.Ordinal,
                        export.Forwarder,
                        va = export.Forwarder == null ? Hex(export.Address) : null,
                        executable = export.Forwarder == null && image.Find(export.Address)?.Execute == true
                    };
                }
            case "analysis/unload":
            case "unload":
                if (resource.Data is Image { IsDll: false }) throw new VmStop("Use image_close explicitly");
                if (p.B("persist"))
                {
                    var saved = Dispatch("save", p, ct);
                    return new { saved, status = Drop(id) };
                }
                return Drop(id);
            case "summary": case "analysis/summary": return Describe(id);
            case "function_summary":
                var view = Any(resource.Data);
                return Summaries.Describe(view?.Owner(image, p.A("va")) ?? image, view, p.A("va"));
            case "image_read":
                {
                    var address = p.A("va");
                    var bytes = new byte[p.N("length", 64, 4096)];
                    int n = image.Read(address, bytes);
                    if (n == 0) throw new VmStop("UnmappedMemory");
                    return new { va = Hex(address), length = n, hex = Convert.ToHexString(bytes.AsSpan(0, n)), partial = n != bytes.Length };
                }
            case "image_translate":
                {
                    var va = p["offset"] != null ? image.Address(new(checked((long)p.A("offset")))) : new GuestVA(p.A("va"));
                    var off = image.Offset(va);
                    return new { va = Hex(va.Value), rva = Hex(image.Relative(va).Value), offset = off.HasValue ? Hex((ulong)off.Value.Value) : null };
                }
            case "analysis/disassemble":
                var old = legacy[id];
                p["va"] = Hex(image.Address(new(old.Offset)).Value);
                p["length"] = old.Length;
                goto case "disassemble";
            case "vm_explore":
            {
                var created=new List<string>();
                try{return Explore.Run(image,View(),p,Pages,s=>{
                    string key=Add(imgId,new Snapshot(s));created.Add(key);return key;
                },ct);}
                catch{foreach(var key in created)resources.Remove(key);throw;}
            }
            case "vm_paths":
            {
                var states=Paths();
                PathSummary.Merge(states);
                return PathSummary.Describe(states,p);
            }
            case "ue_vslot": return new {slots=Plugin().ResolveSlot(p.S("type"),p.N("index",0,8192,0))};
            case "vtable_query": return Get<Image>(id).Vtables(p);
            case "decompile_function": return SliceResult(Decompiler.Render(image, p, p["jmap"] != null ? Plugin() : null, ct, TraceState()));
            case "ue_unwrap": return UeLower.Unwrap(image,Plugin(),p,ct);
            case "ue_lower": return UeLower.Lower(image,Plugin(),p,ct);
            case "hir": return SliceResult(HirGraph.Render(image,p,ct));
            case "ssa": return SliceResult(Ssa.Render(image, p, p["jmap"] != null ? Plugin() : null, TraceState(), ct));
            case "cfg": return SliceResult(ControlFlow.Recover(image, p, p["jmap"] != null ? Plugin() : null, ct));
            case "function_flow": return SliceResult(new PointerFlow(image, p["jmap"] != null ? Plugin() : null, p, ct).Trace(cursor, limit));
            case "ue_layout": return Plugin().Layout(p, cursor, limit, ct);
            case "ghidra_open":
                Get<Image>(id);
                foreach (var (key, item) in resources)
                    if (item.ImageId == id && item.Data is GhidraWorker) return Describe(key);
                return Describe(Add(id, new GhidraWorker(ct)));
            case "ghidra_decompile":
                return SliceResult(Get<GhidraWorker>(id).Decompile(image, p, p["jmap"] != null ? Plugin() : null, ct));
            case "xref": return SliceResult(image.Xrefs.Query(image, p, p["jmap"] != null ? Plugin() : null, ct));
            case "decompile":
            case "disassemble":
                var analysis = Analysis.Scan(image, p, name.StartsWith("analysis/") ? "disassemble" : name, p["jmap"] != null ? Plugin() : null, ct);
                return SliceResult(analysis);
            case "slice_read": return Get<Slice>(id).Data;
            case "frame_create":
                {
                    var state = new State { Pc = p.A("va", image.Entry), Space = Space() };
                    state.Entry = state.Pc;
                    if (p.B("observe")) state.Profile = new();
                    if (p["ssa"] != null)
                    {
                        string key = p.S("ssa");
                        if (Get<Image>(Find(key).ImageId) != state.Owner(image, state.Entry)) throw new VmStop("Different image");
                        var slice = Get<Slice>(key);
                        if (slice.Kind != "ssa" || slice.Data.GetProperty("entry").GetString() != Hex(state.Entry))
                            throw new VmStop("Expected SSA for this entry");
                        foreach (var field in slice.Data.GetProperty("inputTypes").EnumerateObject())
                            state.InputTypes.Add(field.Name, field.Value.GetString()!);
                        foreach (var field in slice.Data.GetProperty("inputSizes").EnumerateObject())
                            state.InputSizes.Add(field.Name, field.Value.GetInt32());
                    }
                    Summaries.Bind(image, state, p["summaries"]?.AsArray());
                    if (state.Owner(image, state.Pc).Find(state.Pc)?.Execute != true) throw new VmStop("ExecuteFault");
                    var vm = new Vm(image, state, () => Pages() + state.Pages.Count);
                    if (p["args"]?.AsArray().Count > 128 || p["regions"]?.AsArray().Count > 256 || p["inputs"]?.AsArray().Count > 4096)
                        throw new VmStop("InputLimit");
                    vm.Init((p["args"]?.AsArray() ?? []).Select(v => Address(v!.ToString())).ToArray());
                    foreach (var region in p["regions"]?.AsArray() ?? [])
                    {
                        var area = region!.AsObject();
                        vm.Mem.Map(area.A("address"), area.A("size"));
                    }
                    foreach (var input in p["inputs"]?.AsArray() ?? []) Input(vm.Mem, input!.AsObject(), Origin.Input);
                    return Summary(Add(imgId, state), state);
                }
            case "snapshot_create":
                return new { handle = Add(imgId, new Snapshot(Mutable().Fork())) };
            case "snapshot_fork":
                var fork = Get<Snapshot>(id).State.Fork();
                return Summary(Add(imgId, fork), fork);
            case "symbol_edit": return Get<Image>(id).EditSymbol(p);
            case "symbol_list": return Get<Image>(id).Edits(p);
            case "memory_dump": return MemoryCommands.Read(image,View(),p,Pages);
            case "memory_write":
            {
                var forked=Mutable().Fork();
                var answer=MemoryCommands.Patch(image,forked,p,()=>Pages()+forked.Pages.Count);
                resources[id]=new(imgId,forked);
                return answer;
            }
            case "itrace": return (View().Profile ?? throw new VmStop("Need observe:true")).TracePage(cursor, limit, p.B("memory"));
            case "trace_up": return image.TraceUp(resource.Data is Image?null:View(),p,ct);
            case "vm_dependencies": return image.Dependencies(View(),p,ct);
            case "memory_read":
                return Show(new Memory(image, View(), Pages).Read(p.A("address"), 8 * p.N("size", 4, 8)))!;
            case "memory_patch":
                // Apply edits to a fork first. A failed edit leaves the pending event consumable.
                var edited = Mutable().Fork();
                var machine = new Vm(image, edited, Pages);
                machine.Rewind();
                Input(machine.Mem, p, Origin.Patch);
                resources[id] = new(imgId, edited);
                return Summary(id, Mutable());
            case "watch_write":
                var watch = p["field"] != null ? FieldWatch(Plugin(), p) : new Watch(p.A("address"), p.N("size", 4, 65536), p.A("mask", 0), "");
                if (watch.Size < 1 || watch.Mask != 0 && watch.Size > 8) throw new VmStop("Invalid watch range");
                _ = checked(watch.Address + (ulong)watch.Size);
                if (Mutable().Watches.Count >= 256) throw new VmStop("WatchLimit");
                Mutable().Watches.Add(watch);
                return new { address = Hex(watch.Address), watch.Size, watch.Mask, watch.Field };
            case "watch_clear": Mutable().Watches.Clear(); return new { cleared = true };
            case "run":
                Machine().Run(p.N("max_steps", 10000, 1000000), p.N("timeout_ms", 100, 10000), p.N("max_depth", 4, 16),
                    p["choice"]?.GetValue<bool>(), ct);
                return Summary(id, Mutable());
            case "resume":
                Machine().Resume(p.S("event"), p.B("skip"));
                return Summary(id, Mutable());
            case "events": return Page(View().Events.Select(ShowEvent), cursor, limit);
            case "registers": return Page(View().Registers.Select(k => new { name = k.Key, word = Show(k.Value) }), cursor, limit);
            case "slice_diff":
                var other = Find(p.S("other"));
                if (other.ImageId != imgId || Any(other.Data) == null) throw new VmStop("Expected same-image frame");
                return SliceResult(Analysis.Diff(View(), Any(other.Data)!));
            case "save":
                var payload = resource.Data switch
                {
                    Snapshot sn => new Payload(sn.State, null),
                    Slice sliceToSave => new Payload(null, sliceToSave),
                    State st => new Payload(st, null),
                    _ => throw new VmStop("Expected frame, snapshot or slice")
                };
                if (payload.Snapshot?.Space is { } space) payload.Snapshot.Modules = space.Manifest(ct);
                return new { id = vault.Save(image, payload, ct) };
            case "restore":
                var data = vault.Restore(image, Guid.Parse(p.S("id")), ct);
                if (data.Snapshot is { } snap)
                {
                    snap.Space = Space();
                    if (!snap.Modules.SequenceEqual(snap.Space?.Manifest(ct) ?? []))
                        throw new VmStop("ModuleMismatch: supply matching DLLs at their saved bases");
                    if (snap.Pages.Count + Pages() > 16384) throw new VmStop("ResourceLimit");
                    return new { handle = Add(imgId, new Snapshot(snap)), kind = "snapshot" };
                }
                if (data.Slice is { Kind: "legacy" } sl)
                {
                    var key = Add(imgId, sl);
                    legacy[key] = (sl.Data.GetProperty("offset").GetInt64(), sl.Data.GetProperty("length").GetInt32());
                    return new { handle = key, kind = sl.Kind };
                }
                return SliceResult(data.Slice!);
            case "ue_import":
            case "plugin/ue-jmap/import":
                var j = new Jmap(image, p.S("path"), ct);
                return new { handle = Add(imgId, j), info = j.Info() };
            case "ue_coverage": return Plugin().Coverage(ct);
            case "ue_search": return Page(Plugin().Search(p.S("query"), p.B("token")), cursor, limit);
            case "ue_type": return Plugin().Describe(p.S("type"));
            case "ue_fields":
                var fields = Plugin().Fields(p.S("type"));
                if (p["offset"] != null)
                {
                    long off = checked((long)p.A("offset"));
                    fields = fields.Where(f => off >= f.Offset && off < f.Offset + (long)f.Size * f.Count);
                }
                return Page(fields, cursor, limit);
            case "ue_functions":
                var query = p.A("va");
                return new { boundary = image.Boundary(query), candidates = Page(Plugin().Candidates(query), cursor, limit) };
            default: throw new NotSupportedException(name);
        }
    }
    public void Trim()
    {
        var images = resources.Values.Select(x => x.Data).OfType<Image>().ToArray();
        foreach (var im in images) { im.Trim((56L << 20) / images.Length); im.Xrefs.Trim((8L << 20) / images.Length); }
    }
    public void Dispose()
    {
        foreach (var r in resources.Values) (r.Data as IDisposable)?.Dispose();
        vault.Dispose();
    }
}
