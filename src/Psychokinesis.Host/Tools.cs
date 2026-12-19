using System.Text.Json.Nodes;

record Tool(string Description, string Parameters)
{
    public static readonly Dictionary<string, Tool> All = new()
    {
        ["stats"] = new("Process memory, cumulative managed allocation and page counts.", ""),
        ["image_open"] = new("Reuse a read-only AMD64 PE at its preferred base.", "path! base"),
        ["dll_map"] = new("Open an AMD64 DLL as a guest image. Optional 64 KiB aligned base uses DIR64 relocations. No host DLL loading.", "path! base"),
        ["dll_export"] = new("Resolve a DLL export by case-sensitive name or #ordinal.", "handle! symbol!"),
        ["image_close"] = new("Close an image if all consumers have been unloaded.", "handle!"),
        ["image_read"] = new("Inspect up to 4096 bytes from the base image by VA, without overlay.", "handle! va! length"),
        ["image_translate"] = new("Convert a VA or file offset. Null offset denotes zero-fill.", "handle! va offset"),
        ["summary"] = new("Show resource metadata and stop state.", "handle!"),
        ["function_summary"] = new("Resolve a guest import site, thunk or a frame-local summary binding.", "handle! va!"),
        ["resource_list"] = new("List live handles and dirty page counts.", "cursor limit"),
        ["unload"] = new("Release a non-image handle. Optional persist saves first.", "handle! persist"),
        ["disassemble"] = new("Decode from VA by instruction length. Optional LowUIR and block stop.", "handle! va length limit block ir jmap timeout_ms"),
        ["decompile"] = new("Local LowUIR pseudocode, one block by default. Set linear to continue.", "handle! va length limit linear ir jmap timeout_ms"),
        ["ghidra_open"] = new("Start or reuse the optional local Ghidra worker for this image. Release its handle with unload.", "handle!"),
        ["ghidra_decompile"] = new("Use a ghidra_open handle to decompile a complete reachable code slice as C. Optional signature lists the return type first. Globals, imports and callees are not mapped.", "handle! va length limit jmap timeout_ms signature"),
        ["vm_explore"] = new("Replay a fresh observe frame, varying one scalar argument (index 0..3). Returns snapshot handles for vm_paths; unload when done.", "handle! index limit timeout_ms max_steps"),
        ["vm_paths"] = new("Compare returned observe frames at one entry. Paged transitive memory effects and per-input results.", "handle! traces! cursor limit"),
        ["ue_vslot"] = new("Check a reflected class instance slot against PE bytes and walk up to eight classes.", "handle! type! index!"),
        ["vtable_query"] = new("Per-image virtual dispatch candidates from readable views. Filter by call va, table base or target. clear resets this index.", "handle! va base target cursor limit clear"),
        ["decompile_function"] = new("Function pseudocode. readable uses LowUIR SSA. high_level (default true) adds range loops, static locals, temporary scopes and isolated VM fingerprint hints to complete static readable views; inline_small with jmap substitutes unnamed leaf expressions; inline_global checks image-wide E8 references and optimized HIR cost for leaves and typed frames; wrapper is an optional UE thunk VA for a candidate native prototype. ue_method disambiguates shared wrappers. observed_only requires an observe trace. semantic with jmap adds static UE name/type and container evidence. trace optionally specializes the low-level view to an observed VM path.", "handle! va length limit jmap timeout_ms ast calls arg_types semantic trace traces high_level readable inline_small inline_global inline_delegate caller inline_cost wrapper ue_method observed_only depth max_functions instructions"),
        ["ue_unwrap"]=new("Dominating FFrame updates and Win64 argument origins at direct calls.","handle! jmap! va! ue_method!"),
        ["ue_lower"]=new("Typed HIR member and call nodes for a native candidate.", "handle! jmap! va! wrapper! ue_method!"),
        ["hir"]=new("Typed register, memory, immediate and SSA operands before presentation. Page by cursor.","handle! va length instructions cursor limit"),
        ["ssa"] = new("Paged LowUIR register and memory SSA with predecessor-labelled phi nodes. lower returns coalesced uses/defs and atomic parallel copies on remaining incoming edges. Optional semantic adds UE roles. trace specializes to observed VM edges only.", "handle! va length instructions jmap arg_types trace semantic depth max_functions timeout_ms cursor limit lower"),
        ["function_flow"] = new("Track Win64 register origins, field accesses and returned aliases across bounded direct calls. Limit pages events. instructions bounds each context.", "handle! va length instructions depth max_functions jmap arg_types timeout_ms cursor limit"),
        ["ue_layout"] = new("Recover paged inherited and inline fields, function parameter roles and return layout. Offset is relative to the root.", "handle! type! depth offset cursor limit"),
        ["cfg"] = new("Reachable blocks with LowUIR pseudocode and successors. Follow branches inside the requested interval, stop at returns, do not enter calls.", "handle! va length limit jmap timeout_ms"),
        ["xref"] = new("Direct calls, jumps and static memory references in a VA range. Filter by target for incoming references. Continue at endExclusive.", "handle! va length limit cursor target jmap timeout_ms"),
        ["slice_read"] = new("Read an immutable analysis slice.", "handle!"),
        ["frame_create"] = new("Create Windows x64 guest. observe records up to 8192 instruction commits for readable decompilation. modules is an optional list of dll_map handles. ssa seeds input types. summaries binds guest functions to models.", "handle! va args regions inputs ssa summaries modules observe"),
        ["snapshot_create"] = new("Freeze frame including pending event.", "handle!"),
        ["snapshot_fork"] = new("Make an independent copy-on-write frame from a snapshot.", "handle!"),
        ["symbol_edit"]=new("Image-scoped override by function VA and original symbol. Omit symbol for function name/return type. clear removes both.", "handle! va! symbol name type clear"),
        ["symbol_list"]=new("List image-local symbol overrides.", "handle! va cursor limit"),
        ["memory_dump"]=new("Read up to 4096 overlay bytes and known-bit masks from frame or snapshot.", "handle! address! length"),
        ["memory_write"]=new("Atomic COW edit of a live frame using 1..4096 hexadecimal bytes.", "handle! address! hex!"),
        ["itrace"]=new("Page committed VM instructions in order on an observe frame or snapshot. memory:true pages recorded accesses by step instead. full means recording reached capacity.", "handle! cursor limit memory"),
        ["trace_up"]=new("Incoming direct calls for image VA, or observed call stack for observe frame/snapshot.", "handle! va depth limit timeout_ms"),
        ["vm_dependencies"]=new("Read-before-write dependencies on an observe frame. resolve scans for candidate initializers.", "handle! resolve limit timeout_ms"),
        ["memory_read"] = new("Inspect 1/2/4/8 bytes without triggering watches.", "handle! address! size"),
        ["memory_patch"] = new("Change a frame at an instruction boundary. Supply value or unknown.", "handle! address! size value unknown"),
        ["watch_write"] = new("Stop before store. Supply address and size, or jmap handle, full type, field and object VA.", "handle! address size mask jmap type field object index"),
        ["watch_clear"] = new("Remove write watches.", "handle!"),
        ["run"] = new("Bounded LowUIR VM. Supply choice only at SymbolicBranch.", "handle! max_steps timeout_ms max_depth choice"),
        ["resume"] = new("Resolve a pending write exactly once. skip suppresses the store.", "handle! event! skip"),
        ["events"] = new("Read a page of branch and write events.", "handle! cursor limit"),
        ["registers"] = new("Read registers, flags and temporaries.", "handle! cursor limit"),
        ["slice_diff"] = new("Compare traces and pending writes of two frames.", "handle! other!"),
        ["save"] = new("Atomically archive frame, snapshot or slice. Returns archive ID.", "handle!"),
        ["restore"] = new("Restore one archive with matching image and optional DLL handles.", "handle! id! modules"),
        ["archive_list"] = new("Page through saved IDs.", "cursor limit"),
        ["archive_info"] = new("Read one archive manifest.", "id!"),
        ["archive_delete"] = new("Delete one persistent archive.", "id!"),
        ["ue_import"] = new("Index a jmap against an image handle.", "handle! path!"),
        ["ue_coverage"] = new("Compare distinct jmap RVAs against PE runtime function boundaries on demand.", "handle!"),
        ["ue_search"] = new("Find paths by substring. Use token for whole identifier words, including camel case.", "handle! query! cursor limit token"),
        ["ue_type"] = new("Describe type or function by full object path.", "handle! type!"),
        ["ue_fields"] = new("Include inherited fields. Filter by byte offset for reverse lookup.", "handle! type! offset cursor limit"),
        ["ue_functions"] = new("Find all reflected functions at an executable VA.", "handle! va! cursor limit")
    };
    static object Property(string key) => key switch
    {
        "arg_types" => new { type = "array", maxItems = 4, items = new { type = "string" }, description = "UE pointee paths for RCX, RDX, R8, R9. Empty strings skip registers." },
        "depth" or "max_functions" or "instructions" => new { type = "integer", minimum = 0 },
        "length" or "size" or "max_steps" or "timeout_ms" or "max_depth" or "cursor" or "limit" or "index" => new { type = "integer", minimum = 0 },
        "inline_global" or "memory" or "ast" or "resolve" or "high_level" or "lower" or "inline_delegate" or "clear" or "inline_small" or "observe" or "readable" or "observed_only" or "semantic" or "calls" or "token" or "choice" or "skip" or "persist" or "block" or "linear" or "ir" or "unknown" => new { type = "boolean" },
        "args" => new { type = "array", items = new { type = "string" }, maxItems = 128 },
        "inline_cost" => new {type="integer",minimum=1,maximum=512},
        "traces" or "modules" => new { type = "array", items = new { type = "string" }, maxItems = 16, uniqueItems = true },
        "summaries" => new { type = "array", maxItems = 64, items = new { type = "object", properties = new { va = new { type = "string" }, model = new { type = "string", @enum = Summaries.Models } }, required = new[] { "va", "model" }, additionalProperties = false } },
        "signature" => new { type = "array", items = new { type = "string", @enum = GhidraWorker.SignatureTypes }, minItems = 1, maxItems = 17 },
        "regions" or "inputs" => new { type = "array", items = new { type = "object", properties = new { address = new { type = "string" }, size = new { type = "integer" }, value = new { type = "string" }, unknown = new { type = "boolean" } }, required = new[] { "address", "size" } } },
        "va" or "address" or "offset" or "base" or "object" or "mask" or "target" or "value" => new { type = "string", description = "0x-prefixed hex or decimal string" },
        _ => new { type = "string" }
    };
    public object Schema(string name)
    {
        var args = Parameters.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return new
        {
            name,
            description = Description,
            inputSchema = new
            {
                type = "object",
                properties = args.ToDictionary(a => a.TrimEnd('!'), a => Property(a.TrimEnd('!'))),
                required = args.Where(a => a.EndsWith('!')).Select(a => a[..^1]),
                additionalProperties = false
            }
        };
    }
}
