using Psychokinesis.Engine;
using static Wire;
using static Ssa;

// Presentation pass. Only immutable expressions (inputs, literals and named
// call results) may be duplicated across blocks. Memory stays at its load site.
sealed partial class Readable
{
    static readonly string[] Abi = ["RCX", "RDX", "R8", "R9"];
    readonly Ssa.Analysis a;
    readonly Image image;
    readonly HashSet<ulong> modeled;
    readonly Dictionary<ulong, int> prefixes = [];
    // Only show a contiguous prefix read before redefinition in a direct
    // callee's entry block. Keep the unfiltered register snapshot in evidence.
    int Prefix(ulong target)
    {
        if (prefixes.TryGetValue(target, out int n)) return n;
        if (prefixes.Count >= 32 || image.Find(target)?.Execute != true) return 0;
        var written = new HashSet<string>();
        var inputs = new HashSet<string>();
        ulong pc = target;
        try
        {
            for (int j = 0; j < 16; j++)
            {
                var i = image.Decode(pc);
                if (i.IsCall || i.IsReturn) break;
                var (reads, writes, opaque) = i.Effects();
                if (opaque) break;
                if (i.Native() is not { Op: "XOR", Args: [{ Kind: "reg" } x, var y] } || x.Text != y.Text)
                    inputs.UnionWith(reads.Where(r => !written.Contains(r)));
                written.UnionWith(writes);
                if (i.Branch) break;
                pc += i.Length;
            }
        }
        catch (Exception e) when (e is VmStop or InvalidOperationException) { }
        return prefixes[target] = Abi.TakeWhile(inputs.Contains).Count();
    }
    string? Literal(ulong address)
    {
        if (image.Find(address) is not { Write: false, Execute: false }) return null;
        Span<byte> buffer = stackalloc byte[160];
        int count = image.Read(address, buffer);
        for (int i = 0; i + 1 < count; i += 2)
        {
            if (buffer[i + 1] != 0) break;
            if (buffer[i] == 0 && i >= 2) return "L\"" + System.Text.Encoding.Unicode.GetString(buffer[..i]) + "\"";
            if (buffer[i] is < 32 or > 126 or 34 or 92) break;
        }
        return null;
    }
    readonly Dictionary<string, string> expr = [];
    readonly Dictionary<string, NativeArg> args = [];
    readonly Dictionary<string, Instruction> defs = [];
    readonly Dictionary<string, int> uses;
    readonly ILookup<ulong, ExecutionProfile.Step>? steps;
    readonly Dictionary<ulong, int> prepared = [];
    readonly HashSet<string> returnOnly = [];
    readonly HashSet<ulong> dead = [];
    readonly List<object> transfers = [];
    readonly bool specialize;
    public readonly Prototype? Signature;
    public readonly Dictionary<ulong, string> Lines = [];
    public readonly Dictionary<ulong, Hir> Conditions = [];
    readonly Dictionary<string, ulong> copies = [];
    readonly HashSet<(ulong Site, string Id)> substituted = [];
    readonly Dictionary<string, string> inherited = [];
    public string? InputNote => inherited.Count == 0 ? null : "// VM fold: inherited " + string.Join(", ", inherited.Select(x => x.Key + "=" + x.Value));
    readonly Dictionary<ulong, (string? Destination, Hir Value)> lowered = [];
    public void Lower(StatementTree tree, ulong pc, string fallback)
    {
        if (!lowered.TryGetValue(pc, out var node)) tree.Machine(this,pc,fallback);
        else if (node.Destination == null) tree.Call(pc, node.Value);
        else tree.Store(pc, node.Destination, node.Value);
    }
    public readonly Regions Regions;
    readonly ObjectFacts objects;
    readonly Dictionary<string, string> inferred = [];
    readonly Dictionary<ulong, int> frequency;
    readonly CancellationToken token;
    readonly HashSet<ulong> simpleResults = [];
    readonly Dictionary<string, int> realUses = [];
    readonly List<object> ancestry = [];
    readonly ExecutionProfile? observedProfile;
    public IEnumerable<(string Type,string Name,bool Inferred)> Locals()
    {
        foreach(var local in registerLocals)yield return (local.Type,local.Name,false);
        foreach(var name in boolLocals)yield return ("bool",name,false);
        foreach(var name in aggregated)
            if(inferred.TryGetValue(name,out var t))yield return(t,name,true);
        foreach(var (type,name) in a.Stack!.Declarations(Lines))
            if(!aggregated.Contains(name))yield return (inferred.GetValueOrDefault(name,type),name,inferred.ContainsKey(name));
    }
    public IEnumerable<string> ObjectNotes=>objects.Addresses.Select(x=>$"/* VM object: {objects.Types[x.Key]} {x.Value[1..]} @ {Hex(x.Key)} */");
    readonly Dictionary<string, Hir> stored = [];
    int forwarded;
    readonly Jmap? ue;
    readonly bool inline;
    readonly int inlineCost;
    readonly Dictionary<ulong,int>? uniqueEdges;
    readonly bool fullStatic;
    public readonly Dictionary<ulong, string> Folds = [];
    public readonly Dictionary<ulong, string> Predicates = [];
    readonly List<object> summaries = [];
    int folded, evaluated;
    public object Report => new
    {
        candidate = Signature?.Header, hiddenResult=Signature?.Sret==true,
        wrapper = Signature?.Wrapper,
        dead = dead.Count,
        folded,
        evaluated,
        forwarded,
        memory = a.Stack!.Report(a, steps),
        regions = Regions.Report,
        dependencies=IR.Dependencies(image,Regions).Take(24),fingerprints,rewrites=Rewrites,variables=Symbols(),webs,objectsOnStack=stackObjects,raii=raiiFacts,summaries,coalesced=boolLocals,
        ancestry,
        inferred,
        inherited,
        transfers,
        scope = specialize ? "observed only" : "static with optional trace hints"
    };

    static string Reg(string text) => text switch
    {
        "al" or "ax" or "eax" => "RAX",
        "cl" or "cx" or "ecx" => "RCX",
        "dl" or "dx" or "edx" => "RDX",
        "bl" or "bx" or "ebx" => "RBX",
        "edi" or "dil" or "di" => "RDI",
        "esi" or "sil" or "si" => "RSI",
        ['r', >= '0' and <= '9', ..] when text[^1] is 'd' or 'w' or 'b' => text[..^1].ToUpperInvariant(),
        _ => text.ToUpperInvariant()
    };
    string Id(ulong pc, string reg)
    {
        int index = Array.IndexOf(a.Effects[pc].Reads, Reg(reg));
        return index < 0 ? "" : a.Uses[pc][index];
    }
    static string Number(ulong x) => x < 10 ? x.ToString() : Hex(x);
    string Value(ulong pc, OperandView op)
    {
        if (op.Kind == "imm") return op.Displacement is >= 0 and < 10 ? op.Displacement.ToString() : op.Text;
        if (op.Kind == "reg")
        {
            var id = Id(pc, op.Text);
            if (!expr.TryGetValue(id, out var x)) return op.Text;
            if (args.TryGetValue(id, out var arg) && !arg.Pointer && arg.Size * 8 == op.Bits) return x;
            return op.Bits == 64 || x == "0" ? x : $"u{op.Bits}({x})";
        }
        if (op.Kind != "mem") return op.Text;
        if(op.BaseReg=="rsp" && op.Indexed==false && a.Stack?.At(pc) is {} temp && LocalDisplayType(temp,inferred.GetValueOrDefault(temp,""))=="FString")return temp+".Data";
        if (op.BaseReg == "rsp" && a.Stack?.At(pc) is string slot) return slot;
        var key = Id(pc, op.BaseReg);
        if (!op.Indexed && op.Displacement == 0 && args.GetValueOrDefault(key) is { Pointer: true } p && p.Size * 8 == op.Bits)
            return "*" + p.Name;
        if(!op.Indexed && args.GetValueOrDefault(key)?.Type=="FString*" && expr.TryGetValue(key,out var text))
        {
            if(op.Displacement==8 && op.Bits==32)return text+"->Num";
            if(op.Displacement==0 && op.Bits==64)return text+"->Data";
        }
        var address = op.RenderAddress(expr.GetValueOrDefault(key,op.BaseReg));
        return $"u{op.Bits}[{address}]";
    }
    Hir? Test(Instruction i, B2R2.FrontEnd.Intel.Opcode op)
    {
        var v=IR[i.Address].Instruction;
        if(Hir.RelationOf(op) is not (Relation.Eq or Relation.Ne))return null;
        return Hir.Condition(v,op,x=>{
            if(x.Tag!=OperandClass.Constant)return new Hir.Atom(Value(i.Address,x),x.Bits);
            if(v.Args[0] is {Tag:OperandClass.Register} left && args.GetValueOrDefault(Id(i.Address,left.Text)) is {} arg &&
               arg.Size*8==left.Bits && arg.Enum?.GetValueOrDefault(x.Displacement) is {} name)return new Hir.Atom(name,x.Bits);
            return new Hir.Integer(x.Displacement,x.Bits,x.Displacement is <0 or >=10);
        });
    }
    public Readable(Image image, ControlFlow.Graph graph, Prototype? signature, ExecutionProfile? profile, bool only, HashSet<ulong> modeledSites, Jmap? plugin, bool inlineSmall, int cost, ObjectFacts facts, CancellationToken ct, Dictionary<ulong,int>? unique=null)
    {
        this.image = image;
        ue = plugin;
        inline = inlineSmall;
        objects = facts;
        observedProfile = only ? profile : null;
        token = ct;
        inlineCost = cost;
        uniqueEdges = unique;
        fullStatic=!only && graph.Evidence==null && graph.Exits.Count==0;
        frequency = graph.Blocks.SelectMany(b => b.Body).Where(i => i.IsCall && i.Target.HasValue).CountBy(i => i.Target!.Value).ToDictionary();
        Regions = new(graph, ct);
        if (signature != null && signature.Name != $"sub_{graph.Entry:x}") image.Remember(graph.Entry, signature.Name);
        modeled = modeledSites;
        entryVa=graph.Entry;
        hasAliases=image.HasEdits(entryVa);
        if(hasAliases)signature??=UserPrototype();
        if(signature!=null)signature=signature with {Args=signature.Args.Select(ApplyType).ToArray()};
        if(image.Override(entryVa,"$function")?.Type is {} resultType)signature=ApplyResult(signature,resultType);
        Signature = signature;
        specialize = only;
        steps = profile?.Steps.ToLookup(s => s.Site);
        a = Analyze(image, graph, ct, conservativeCalls: true);
        IR=new(graph,a);
        var code = graph.Blocks.SelectMany(b => b.Body).ToArray();
        foreach (var i in code)
            foreach (var w in a.Effects[i.Address].Writes) defs[Def(i.Address, w)] = i;
        uses = a.Uses.Values.SelectMany(x => x).Concat(a.Phis.SelectMany(p => p.Incoming.Values)).CountBy(x => x).ToDictionary();
        if (signature != null)
            foreach (var (reg, arg) in Abi.Zip(signature.Args)) { expr[reg + ".in"] = arg.Name; args[reg + ".in"] = arg; }
        if (only && steps != null)
        {
            // Seed a callee only when every observed entry has a matching call.
            var callers = profile!.Steps.Where(s => s.Next == graph.Entry && !s.Modeled && s.Args != null).ToArray();
            if (callers.Length == steps[graph.Entry].Count())
                for (int n = 0; n < Abi.Length; n++)
                    if (Same(callers.Select(s => s.Args![n])) is ulong x)
                    {
                        inherited[Abi[n]] = Hex(x);
                        expr.TryAdd(Abi[n] + ".in", objects.Resolve(x, Number(x)));
                    }
        }
        // Synthetic RAX liveness on calls and RET is not evidence of a
        // consumed C++ result. Keep raw RAX visible at the ABI boundary.
        var abiOnly = code.Where(i => i.IsReturn || i.IsCall && !i.Indirect)
            .Select(i => Id(i.Address, "RAX")).CountBy(id => id).ToDictionary();
        foreach (var (id, count) in abiOnly)
            if (uses.GetValueOrDefault(id) == count) returnOnly.Add(id);
        foreach (var call in code.Where(i => i.IsCall))
        {
            var id = Def(call.Address, "RAX");
            realUses[id] = uses.GetValueOrDefault(id) - abiOnly.GetValueOrDefault(id);
        }
        if(graph.Exits.Count==0)
        {
            // Remove copy-only phi webs whose only sinks are synthetic RAX
            // call inputs. Keep RET for unknown/non-void functions.
            var merges=a.Phis.ToDictionary(x=>x.Id);
            var needed=new HashSet<string>();
            var pending=new Stack<string>();
            foreach(var i in code)
                if(!i.IsCall || i.Indirect)
                    if(!i.IsReturn || signature?.Result!="void" && signature?.Discarded!=true)
                        pending.Push(Id(i.Address,"RAX"));
            while(pending.TryPop(out var id))
                if(needed.Add(id) && merges.TryGetValue(id,out var merge))
                    foreach(var value in merge.Incoming.Values)pending.Push(value);
            foreach(var call in code.Where(i=>i.IsCall))
            {
                var id=Def(call.Address,"RAX");
                if(!needed.Contains(id))returnOnly.Add(id);
            }
            Eliminate(code);
        }
        foreach (var b in graph.Blocks)
        {
            ct.ThrowIfCancellationRequested();
            for (int k = 0; k < b.Body.Count; k++)
            {
                var i = b.Body[k];
                if (i.IsCall)
                {
                    // The final straight-line setup can supply arguments that
                    // the callee forwards or uses beyond its first branch.
                    var setup = new HashSet<string>();
                    for (int j = k - 1; j >= Math.Max(0, k - 6); j--)
                    {
                        var prior = b.Body[j];
                        if (prior.IsCall || prior.Native() is not { Plain: true, Op: "MOV" or "LEA" or "MOVZX", Args: [var dst, _] }) break;
                        if (dst.Kind == "reg" && Id(i.Address, Reg(dst.Text)) == Def(prior.Address, Reg(dst.Text))) setup.Add(Reg(dst.Text));
                    }
                    prepared[i.Address] = Abi.TakeWhile(setup.Contains).Count();
                }
                Visit(b.Body, k);
            }
        }
        // Never drop a copy if an unrendered operation, exit, or phi still needs it.
        if (graph.Exits.Count == 0)
            foreach (var (id, site) in copies)
            {
                if (uses.GetValueOrDefault(id) == 0 || substituted.Count(x => x.Id == id) != uses[id]) continue;
                Lines[site] = "";
                folded++;
            }
        foreach (var site in simpleResults)
        {
            var id = Def(site, "RAX");
            if (substituted.Count(x => x.Id == id) != realUses[id] || !lowered.TryGetValue(site, out var item) || item.Destination == null) continue;
            lowered[site] = (item.Value is Hir.Call { Name: "FString::init" } ? null : "auto result_" + site.ToString("x"), item.Value);
        }
        Frame(graph);
        LowerJoins(graph);
        Cleanup(graph);
        RecoverObjects(graph);
        LowerRegisters(graph);
    }
    // Hide only paired Win64 saves/restores in a fixed stack frame. Keep the
    // allocation (the body can still refer to rsp) and reject dynamic frames.
    void Frame(ControlFlow.Graph graph)
    {
        if (graph.Blocks.Count == 0 || graph.Exits.Count != 0 || graph.Blocks.Any(b => b.Next.Contains(graph.Entry))) return;
        var entry = graph.Blocks[0].Body;
        var saves = new List<(string Reg, long Offset)>();
        var pushes = new List<string>();
        var hide = new HashSet<ulong>();
        static bool Saved(string r) => r is "rbx" or "rbp" or "rsi" or "rdi" or "r12" or "r13" or "r14" or "r15";
        int k = 0;
        while (k < entry.Count && entry[k].Native() is { Plain: true, Op: "MOV", Args: [{ BaseReg: "rsp", Indexed: false, Displacement: >= 8 and <= 32 }, { Kind: "reg" } arg] } && Abi.Contains(Reg(arg.Text))) k++;
        while (k < entry.Count && entry[k].Native() is { Plain: true, Op: "MOV", Args: [{ Kind: "mem", BaseReg: "rsp", Indexed: false, Bits: 64, Displacement: >= 8 and <= 32 } slot, { Kind: "reg" } src] } && Saved(src.Text))
        {
            saves.Add((src.Text, slot.Displacement));
            hide.Add(entry[k++].Address);
        }
        while (k < entry.Count && entry[k].Native() is { Plain: true, Op: "PUSH", Args: [{ Kind: "reg" } reg] } && Saved(reg.Text))
        {
            pushes.Add(reg.Text);
            hide.Add(entry[k++].Address);
        }
        if (hide.Count == 0 || k >= entry.Count || entry[k].Native() is not { Plain: true, Op: "SUB", Args: [{ Text: "rsp" }, { Kind: "imm", Displacement: > 0 and <= 65536 } allocation] }) return;
        long size = allocation.Displacement;
        var begin = entry[k].Address;
        var ends = new HashSet<ulong>();
        foreach (var block in graph.Blocks.Where(b => b.Body[^1].IsReturn))
        {
            int j = block.Body.Count - 1;
            foreach (var reg in pushes)
            {
                if (--j < 0 || block.Body[j].Native() is not { Plain: true, Op: "POP", Args: [var d] } || d.Text != reg) return;
                hide.Add(block.Body[j].Address);
            }
            if(j>0 && block.Body[j-1].Native() is {Plain:true,Op:"MOV",Args:[{Text:"rsp"},{Text:"r11"}]})
            {
                ends.Add(block.Body[--j].Address);
                var saved=saves.ToHashSet();
                for(int t=0;t<saves.Count;t++)
                {
                    if(--j<0 || block.Body[j].Native() is not {Plain:true,Op:"MOV",Args:[var d,{BaseReg:"r11",Bits:64,Indexed:false} src]} ||
                       !saved.Remove((d.Text,src.Displacement-pushes.Count*8)))return;
                    hide.Add(block.Body[j].Address);
                }
                if(--j<0 || block.Body[j].Native() is not {Plain:true,Op:"LEA",Args:[{Text:"r11"},{BaseReg:"rsp",Indexed:false} offset]} || offset.Displacement!=size)return;
                hide.Add(block.Body[j].Address);
                continue;
            }
            if (--j < 0 || block.Body[j].Native() is not { Plain: true, Op: "ADD", Args: [{ Text: "rsp" }, { Kind: "imm" } n] } || n.Displacement != size) return;
            ends.Add(block.Body[j].Address);
            var restore = saves.ToHashSet();
            for (int t = 0; t < saves.Count; t++)
            {
                if (--j < 0 || block.Body[j].Native() is not { Plain: true, Op: "MOV", Args: [var dst, { Kind: "mem", Bits: 64, BaseReg: "rsp", Indexed: false } addr] } ||
                    !restore.Remove((dst.Text, addr.Displacement - size - pushes.Count * 8))) return;
                hide.Add(block.Body[j].Address);
            }
        }
        if (ends.Count == 0) return;
        foreach (var ins in graph.Blocks.SelectMany(b => b.Body))
        {
            var pc = ins.Address;
            if (hide.Contains(pc) || pc == begin || ends.Contains(pc) || ins.IsReturn || ins.IsCall) continue;
            if (a.Effects[pc].Opaque || a.Effects[pc].Writes.Contains("RSP")) return;
            foreach (var m in ins.Native().Args.Where(x => x.BaseReg == "rsp"))
                if (m.Indexed || (m.Displacement >= size && m.Displacement < size + pushes.Count * 8) ||
                    saves.Any(s => Math.Abs(m.Displacement - size - pushes.Count * 8 - s.Offset) < 8)) return;
        }
        foreach (var pc in hide.Concat(ends)) Lines[pc] = "";
        FrameSetup=begin;
        Lines[begin] = $"auto rsp = stack_frame({Hex((ulong)size)}, saved: {pushes.Count + saves.Count});";
        folded += hide.Count + ends.Count;
    }

    // Mark backwards through phi inputs, including flags. Retain potentially
    // faulting reads, ABI-preserved registers, opaque ops and partial slices.
    void Eliminate(Instruction[] code)
    {
        var phi = a.Phis.ToDictionary(p => p.Id);
        var live = new HashSet<ulong>();
        Queue<string> todo = new();
        void Keep(Instruction i)
        {
            if (!live.Add(i.Address)) return;
            foreach (var id in a.Uses[i.Address]) todo.Enqueue(id);
        }
        foreach (var i in code)
        {
            var e = a.Effects[i.Address];
            var v = i.Native();
            if (e.Opaque || !v.Plain || e.Reads.Contains("MEM") || e.Writes.Contains("MEM") ||
                v.Op is not ("MOV" or "LEA" or "MOVZX" or "XOR" or "AND" or "OR" or "ADD" or "SUB") ||
                v.Args is not [{ Kind: "reg" } dst, _] || Reg(dst.Text) is not ("RAX" or "RCX" or "RDX" or "R8" or "R9" or "R10" or "R11")) Keep(i);
        }
        HashSet<string> seen = [];
        while (todo.TryDequeue(out var id))
        {
            if (!seen.Add(id)) continue;
            if (defs.TryGetValue(id, out var producer)) Keep(producer);
            if (phi.TryGetValue(id, out var merge)) foreach (var v in merge.Incoming.Values) todo.Enqueue(v);
        }
        foreach (var i in code) if (!live.Contains(i.Address)) dead.Add(i.Address);
    }
    string OriginId(string id)
    {
        for (int depth = 0; depth < 8 && defs.TryGetValue(id, out var i); depth++)
        {
            if (i.Native() is not { Plain: true, Op: "MOV", Args: [{ Kind: "reg", Bits: 64 }, { Kind: "reg" } src] }) break;
            id = Id(i.Address, src.Text);
        }
        return id;
    }
    static ulong? Same(IEnumerable<ulong?> values) => values.Distinct().Take(2).ToArray() is [var v] ? v : null;
    static string? Show(ulong? v) => v.HasValue ? Hex(v.Value) : null;
    void Transfer(Instruction i, NativeView v)
    {
        var pc = i.Address;
        var samples = steps?[pc].ToArray() ?? [];
        var target = Same(samples.Select(s => s.Modeled ? null : (ulong?)s.Next));
        var slot = Same(samples.Select(s => s.Load is { Bits: 64 } r && r.Value == s.Next ? (ulong?)r.Address : null));
        string? candidate = null, methodHint = null;
        Jmap.Slot[] chain=[];
        if (i.Target == null && v.Args is [{ Kind: "mem", Indexed: false, Displacement: >= 0 and <= 65536 } mem] && mem.Displacement % 8 == 0 &&
            defs.TryGetValue(Id(pc, mem.BaseReg), out var load) && load.Native() is { Plain: true, Op: "MOV", Args: [{ Bits: 64 }, { Kind: "mem", Indexed: false, Displacement: 0, Bits: 64 } src] } &&
            src.BaseReg.Length > 0 && OriginId(Id(load.Address, src.BaseReg)) == OriginId(Id(pc, "rcx")) && Id(pc, "rcx").Length > 0)
        {
            var receiver=args.GetValueOrDefault(OriginId(Id(pc,"rcx")));
            if(ue!=null && receiver?.Name=="self" && Signature?.OwnerPath is {} owner)
                chain=ue.ResolveSlot(owner,(int)(mem.Displacement/8));
            if(chain.Length>0)
                image.RecordSlot(pc,mem.Displacement/8,receiver?.Type,Address(chain[0].Cell),Address(chain[0].Target),true);
            else image.RecordSlot(pc, mem.Displacement / 8, receiver?.Type, null, null);
            if (specialize)
                foreach (var s in samples.Where(s => !s.Modeled && s.Load is { Bits: 64 } r && r.Value == s.Next))
                    image.RecordSlot(pc, mem.Displacement / 8, args.GetValueOrDefault(Id(pc, "rcx"))?.Type, s.Load!.Address, s.Next);
            methodHint = image.MethodHint(args.GetValueOrDefault(Id(pc, "rcx"))?.Type, mem.Displacement / 8, target);
            if (observedProfile != null && ancestry.Count < 16)
                ancestry.Add(new { site = Hex(pc), chain = observedProfile.Upstream(pc, 4) });
            candidate = $"vslot({expr.GetValueOrDefault(Id(pc, "rcx"), "rcx")}, {mem.Displacement / 8})";
        }
        var result = Same(samples.Select(s => s.Result));
        var values = Abi.Select((_, k) => Same(samples.Select(s => s.Args?[k]))).ToArray();
        if (samples.Length > 0 || candidate != null)
            transfers.Add(new
            {
                site = Hex(pc),
                candidate,
                methodHint,chain,
                samples = samples.Length,
                target = Show(target),
                slot = Show(slot),
                registers = values.Select(Show),
                rax = Show(result),
                targets = samples.Select(x => Hex(x.Next)).Distinct().Take(8)
            });
        if (!i.IsCall || modeled.Contains(pc)) return;
        var name = (specialize && slot.HasValue && target.HasValue ? methodHint : null) ?? candidate ?? (i.Target is ulong dest ? $"sub_{dest:x}" : v.Args.Length == 1 ? $"(*{Value(pc, v.Args[0])})" : "indirect");
        List<string> actual = [];
        int count = i.Target is ulong callee ? Prefix(callee) : candidate != null ? 1 : 0;
        count = Math.Max(count, prepared.GetValueOrDefault(pc));
        for (int k = 0; k < count; k++)
        {
            var id = Id(pc, Abi[k]);
            if (specialize && values[k] is ulong n) { actual.Add(objects.Resolve(n, Number(n))); Folds[pc] = "call inputs"; }
            else if (expr.TryGetValue(id, out var arg)) { actual.Add(arg); if (!i.Indirect) substituted.Add((pc, id)); }
            else if (defs.TryGetValue(id, out var def) && !def.IsCall) actual.Add(Abi[k].ToLowerInvariant());
            else if (id.EndsWith(".in", StringComparison.Ordinal)) actual.Add(Abi[k].ToLowerInvariant());
            else break;
        }
        var budget = inlineCost != 0 ? inlineCost : i.Target is ulong direct && frequency.GetValueOrDefault(direct) == 1 && fullStatic ? 20 : 10;
        int sites=i.Target is ulong leafTarget ? uniqueEdges?.GetValueOrDefault(leafTarget)??0 : 0;
        if(uniqueEdges!=null && inlineCost==0)budget=sites==1?192:sites>1?96:budget;
        Hir.Summary? leaf = null;
        if (i.Target is ulong va)
        {
            var names = image.KnownNames(va).Concat(image.ExportName(va) is string export ? new[] { export } : Array.Empty<string>()).Concat(ue?.Candidates(va) ?? []).Distinct().Take(2).ToArray();
            if(image.Override(va,"$function")?.Name is {} custom)name=custom;
            else if (names.Length == 1) name = string.Join("::", names[0].Split('.').Last().Split(':', StringSplitOptions.RemoveEmptyEntries).Select(PointerFlow.Identifier));
            if (image.Override(va,"$function")?.Name==null && names.Length == 0 && image.CanInline && ue != null && summaries.Count < 32 && prefixes.ContainsKey(va))
            {
                try { leaf = Hir.Leaf(image, va, actual.FirstOrDefault() ?? "rcx"); }
                catch (Exception e) when (e is VmStop or InvalidOperationException or OverflowException) { }
                int? rawCost=leaf?.Value.Cost;
                if(leaf!=null && inline)leaf=leaf with { Value=Hir.Reduce(leaf.Value) };
                if (leaf != null) summaries.Add(new { site = Hex(pc), target = Hex(va), rawCost, uniqueDirectSites=sites, leaf.Kind, leaf.Instructions, budget, cost = leaf.Value.Cost, expression = leaf.Value.Emit(), inlined = inline && leaf.Value.Cost <= budget });
            }
        }
        if (i.Target is ulong ctor && actual.Count >= 2 && Arg(pc,0) is {Kind:InputKind.StackAddress,Id:{} receiverSlot} && Arg(pc,1).Kind==InputKind.Literal && LocalDisplayType(receiverSlot,"FString")=="FString" && Anonymous(ctor) && summaries.Count < 32 && ObjectFacts.StringBuilder(image, ctor, token))
        {
            inferred[receiverSlot] = "FString";
            image.RecordLifetime(ctor,"FString::init",pc);
            summaries.Add(new { site = Hex(pc), target = Hex(ctor), kind = "inferred UTF16 constructor", receiver = actual[0] });
            name = "FString::init";
        }
        if(i.Target.HasValue)Bindings[pc]=actual.ToArray();
        actual.Add("...");
        var output = Def(pc, "RAX");
        var local = $"result_{pc:x}";
        bool consumed = uses.ContainsKey(output) && !returnOnly.Contains(output);
        if (consumed && specialize && result.HasValue) Folds[pc] = Folds.GetValueOrDefault(pc, "") + " RAX=" + Number(result.Value);
        if (consumed) expr[output] = specialize && result.HasValue ? objects.Resolve(result.Value, Number(result.Value)) : local;
        if (name == "FString::init" && consumed && !specialize && realUses[output] == 1)
        {
            expr[output] = actual[0];
            lowered[pc] = ("rax", new Hir.Call(name, actual.Select(x => (Hir)new Hir.Atom(x)).ToArray()));
            simpleResults.Add(pc);
            Lines[pc] = $"{name}({string.Join(", ", actual)});";
            return;
        }
        if (objects.CopySite == pc && values[0]==objects.CopyDestination && values[1]==objects.CopySource)
        {
            Lines[pc] = $"resultBuffer = global_{objects.CopySource:x}; /* copy via {name} */";
            Folds[pc] = "returned destination";
            return;
        }
        if (consumed && !i.Indirect && !specialize && realUses[output] > 0)
            simpleResults.Add(pc);

        if (inline && leaf != null && leaf.Value.Cost <= budget)
        {
            lowered[pc] = (consumed ? $"rax = {local}" : "rax", leaf.Value);
            Lines[pc] = (consumed ? $"rax = {local} = " : "rax = ") + leaf.Value.Emit() + ";";
            folded++;
            return;
        }
        string note = candidate == null ? "" : " /* virtual candidate */";
        if(chain.Length>0)note+=" /* instance slot: "+chain[0].Target+(chain.Length>1 && chain[1].Target==chain[0].Target?" shared with parent":"")+" */";
        if (methodHint != null) note += " /* type hint: " + methodHint + " */";
        if (target.HasValue && i.Target == null) note += $" /* VM → {Hex(target.Value)} */";
        if (note.Length == 0) lowered[pc] = (consumed ? $"rax = {local}" : null, new Hir.Call(name, actual.Select(x => (Hir)new Hir.Atom(x)).ToArray()));
        Lines[pc] = (consumed ? $"rax = {local} = " : "") + $"{name}({string.Join(", ", actual)});" + note;
    }
    void Visit(List<Instruction> body, int k)
    {
        var i = body[k];
        var pc = i.Address;
        var v = i.Native();
        if (dead.Contains(pc)) { Lines[pc] = ""; return; }
        if (i.IsCall || i.Indirect && !i.IsReturn) { Transfer(i, v); return; }
        if (i.IsReturn && Signature is { ReturnBytes: > 0 } sig)
        {
            var reg = sig.ReturnBytes switch { 1 => "al", 2 => "ax", 4 => "eax", _ => "rax" };
            var id = Id(pc, "rax");
            // A final helper may preserve RAX. Avoid attributing the return to
            // that call solely because the ABI permits it to clobber RAX.
            string x = defs.GetValueOrDefault(id)?.IsCall != true && expr.TryGetValue(id, out var s) ? sig.ReturnBytes == 8 ? s : $"u{sig.ReturnBytes * 8}({s})" : reg;
            Lines[pc] = sig.Result == "bool" ? $"return {x} != 0;" : $"return {x};";
        }
        if (!v.Plain || a.Effects[pc].Opaque) return;
        if (v is { Op: "LEA", Args: [{ Kind: "reg", Bits: 64 } d, { BaseReg: "rip", Indexed: false } ptr] } && i.Rip(ptr) is ulong literalAddress && Literal(literalAddress) is string literal)
        {
            var output = Def(pc, Reg(d.Text));
            literalSites.Add(pc);
            expr[output] = literal;
            copies[output] = pc;
            Lines[pc] = $"{d.Text} = {literal};";
        }
        if (v.Args is [{ Kind: "reg", Bits: 32 or 64 } dest, ..] && v.Op is "XOR" or "ADD" or "SUB" or "AND" or "OR" or "SHL" or "SHR" or "MOVZX" or "LEA")
        {
            var register = Reg(dest.Text);
            if (v.Op == "XOR" && v.Args is [_, var other] && dest.Text == other.Text) expr[Def(pc, register)] = "0";
            else if (specialize && Same(steps![pc].Select(s => s.Written == register ? s.Data : null)) is ulong number)
            {
                expr[Def(pc, register)] = objects.Resolve(number, Number(number));
                Folds[pc] = register + "=" + Number(number);
                evaluated++;
            }
        }
        if (specialize && k + 2 == body.Count && body[k + 1].Conditional && v.Op is ("CMP" or "TEST") &&
            !a.Effects[pc].Reads.Contains("MEM") && a.Effects[pc].Writes.All(w => uses.GetValueOrDefault(Def(pc, w)) ==
                (a.Uses[body[k + 1].Address].Contains(Def(pc, w)) ? 1 : 0)) && steps![body[k + 1].Address].Select(x => x.Next).Distinct().Count() == 1)
        {
            Lines[pc] = "";
            folded++;
        }
        if (specialize && k + 1 < body.Count && body[k + 1].Conditional && Test(i, body[k + 1].Native().Opcode) is { } predicate)
        {
            var branch = body[k + 1];
            var next = Same(steps![branch.Address].Select(s => (ulong?)s.Next));
            if (next.HasValue) Predicates[branch.Address] = predicate.Emit() + " is " + (next == branch.Target ? "true" : "false") + "; ";
        }
        if (k + 1 < body.Count && Test(i, body[k + 1].Native().Opcode) is { } test)
        {
            Conditions[body[k + 1].Address] = test;
            if (v.Args is [{ Kind: "reg" } reg, var other] && (other.Kind == "imm" || other.Text == reg.Text) && defs.GetValueOrDefault(Id(pc, reg.Text))?.IsCall == true) substituted.Add((pc, Id(pc, reg.Text)));
        }
        if (k + 3 < body.Count && v is { Op: "XOR", Args: [{ Text: "eax" }, { Text: "eax" }] } &&
            body[k + 2].Native() is { Plain: true, Op: "SETZ" or "SETNZ" or "SETE" or "SETNE", Args: [{ Text: "al" }] } set &&
            !a.Uses[body[k + 1].Address].Contains(Def(pc, "RAX")) && Test(body[k + 1], set.Opcode) is {} pred && body[k + 3].Native() is { Plain: true, Op: "MOV", Args: [{ Kind: "mem", Bits: 32 } store, { Text: "eax" }] } &&
            store.BaseReg != "rax" && !store.Indexed && k + 5 == body.Count && body[k + 4].IsReturn && Signature?.ReturnBytes == 0)
        {
            Lines[pc] = Lines[body[k + 1].Address] = Lines[body[k + 2].Address] = "";
            var select = new Hir.Select(pred, new Hir.Integer(1, 32), new Hir.Integer(0, 32));
            lowered[body[k + 3].Address] = (Value(body[k + 3].Address, store), select);
            Lines[body[k + 3].Address] = $"{Value(body[k + 3].Address, store)} = {select.Emit()};";
            folded += 3;
        }
        if(v is {Op:"ADD",Args:[{Kind:"reg",Bits:64} receiver,{Kind:"imm"} offset]} &&
            Signature?.OwnerPath is {} owner && ue!=null && args.GetValueOrDefault(Id(pc,receiver.Text))?.Name=="self" &&
            ue.Fields(owner).Where(f=>f.Offset==offset.Displacement).Take(2).ToArray() is [var field])
        {
            var member="&self->"+PointerFlow.Identifier(field.Name);
            var key=Def(pc,Reg(receiver.Text));
            memberSites.Add(pc);
            expr[key]=member;
            Lines[pc]=$"{receiver.Text} = {member};";
            copies[key]=pc;
        }
        if(v is {Op:"MOV",Args:[var outputMem,var inputReg]} && outputMem.Kind=="mem" && inputReg.Kind=="reg" &&
           !outputMem.Indexed && outputMem.Displacement==0 && args.GetValueOrDefault(Id(pc,outputMem.BaseReg)) is {Pointer:true} destArg &&
           destArg.Size*8==outputMem.Bits && Reg(inputReg.Text)!=Reg(outputMem.BaseReg))
            substituted.Add((pc,Id(pc,outputMem.BaseReg)));
        if (v is { Op: "LEA", Args: [{ Kind: "reg", Bits: 64 } destReg, { BaseReg: "rsp", Indexed: false } addr] } &&
            uses.GetValueOrDefault(Def(pc, Reg(destReg.Text))) == 1 && Reg(destReg.Text) != "RSP")
        {
            var call = body.Skip(k + 1).Take(5).FirstOrDefault(t => t.IsCall);
            if (call != null && Id(call.Address, Reg(destReg.Text)) == Def(pc, Reg(destReg.Text)) &&
                Id(pc, "rsp") == Id(call.Address, "rsp") && Id(pc, "rsp").Length != 0)
            {
                expr[Def(pc, Reg(destReg.Text))] = a.Stack?.At(pc) is { } local ? "&" + local : "(" + addr.Text + ")";
                copies[Def(pc, Reg(destReg.Text))] = pc;
            }
        }
        if (v is { Op: "LEA", Args: [{ Bits: 64 } pointer, { BaseReg: "rsp" }] } && a.Stack?.At(pc) is { } slotName)
            Lines[pc] = $"{pointer.Text} = &{slotName};";
        if (Lines.ContainsKey(pc) || v.Args is not [var dst, var src] || v.Op != "MOV" || src.Kind == "other") return;
        var rhs = Value(pc, src);
        if (dst.Kind == "mem" && !dst.Indexed && src.Kind == "imm" && expr.ContainsKey(Id(pc, dst.BaseReg)))
            substituted.Add((pc, Id(pc, dst.BaseReg)));
        var stackSlot = a.Stack?.At(pc);
        if (stackSlot != null && dst.BaseReg == "rsp" && src.Kind == "reg" && args.TryGetValue(Id(pc, src.Text), out var param) &&
           !param.Pointer && param.Size * 8 == dst.Bits && !param.Type.EndsWith('*') && !param.Type.Contains("::"))
            inferred.TryAdd(stackSlot, param.Type);
        if (stackSlot != null && dst.BaseReg == "rsp" && src.Kind == "imm" && dst.Bits is 32 or 64 && src.Displacement >= 0)
            stored[Def(pc, stackSlot)] = new Hir.Atom(rhs, dst.Bits);
        if (stackSlot != null && src.BaseReg == "rsp" && dst.Kind == "reg" && dst.Bits is 32 or 64)
        {
            int slotIndex = Array.IndexOf(a.Effects[pc].Reads, stackSlot);
            if (slotIndex >= 0 && stored.TryGetValue(a.Uses[pc][slotIndex], out var previous) && previous.Bits == dst.Bits)
            {
                rhs = previous.Emit();
                expr[Def(pc, Reg(dst.Text))] = rhs;
                forwarded++;
            }
        }
        if (dst.Kind == "mem") lowered[pc] = (Value(pc, dst), new Hir.Atom(rhs, dst.Bits));
        if (dst.Kind == "mem") { Lines[pc] = $"{Value(pc, dst)} = {rhs};"; return; }
        if (dst.Kind != "reg" || dst.Bits is not (32 or 64)) return;
        var idOut = Def(pc, Reg(dst.Text));
        var source = Id(pc, src.Text);
        if (src.Kind == "imm" && dst.Bits == 64 || src.Kind == "reg" && dst.Bits == 64 && expr.ContainsKey(source))
        {
            expr[idOut] = rhs;
            if (Reg(dst.Text) != "RSP" && !Reg(dst.Text).StartsWith("XMM")) copies[idOut] = pc;
            if (src.Kind == "reg") substituted.Add((pc, source));
            if (args.TryGetValue(source, out var arg)) args[idOut] = arg;
        }
        if (specialize && src.Kind == "mem" && Same(steps![pc].Select(s => s.Load?.Bits == dst.Bits ? s.Load.Value : null)) is ulong value)
        {
            expr[idOut] = objects.Resolve(value, Number(value));
            rhs = $"{rhs} /* VM fold: load = {Number(value)} */";
            evaluated++;
        }
        Lines[pc] = $"{dst.Text} = {rhs};";
    }
}
