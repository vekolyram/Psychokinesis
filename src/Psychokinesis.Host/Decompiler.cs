using System.Text.Json.Nodes;
using Psychokinesis.Engine;
using static Wire;
using Block = ControlFlow.Block;

// Register names are x64 aliases. Keep side effects in instruction order. In
// particular, do not move a memory read across a store, call or a join.
sealed partial class Decompiler(ControlFlow.Graph graph, Jmap? ue, CancellationToken ct)
{
    readonly Dictionary<ulong, Block> blocks = graph.Blocks.ToDictionary(b => b.Start);
    readonly Dictionary<ulong, int> incoming = graph.Blocks.SelectMany(b => b.Next).CountBy(x => x).ToDictionary();
    readonly HashSet<ulong> nested = [];
    readonly List<string> lines = [], lineVa = [];
    Dictionary<ulong,string>? notes;
    PointerFlow.Projection? semantic;
    Dictionary<ulong, CallFact> observations = [];
    Dictionary<ulong, ModuleTransfer> imports = [];
    Readable? readable;
    readonly Dictionary<ulong,Slice> expansions=[];
    Prototype? ChildPrototype(ulong va)
    {
        if(readable?.Signature is not {} parent)return null;
        var edges=blocks.Values.SelectMany(b=>b.Body).Where(i=>i.IsCall && i.Target==va).ToArray();
        if(edges.Length!=1 || !readable.Bindings.TryGetValue(edges[0].Address,out var actual))return null;
        List<NativeArg> args=[];
        for(int k=0;k<actual.Length;k++)
        {
            var x=actual[k];
            if(parent.Args.FirstOrDefault(a=>a.Name==x) is {} p)args.Add(p);
            else if(x.StartsWith('&') && readable.LocalType(x[1..]) is string type)
                args.Add(new("arg"+k,type+"*",type=="FString"?16:1,true));
            else break;
        }
        if(args.Count==0)return null;
        return new($"sub_{va:x}","unknown",0,args.ToArray(),parent.Wrapper,parent.OwnerPath,readable.Discarded(edges[0].Address));
    }
    void Expand(Image image)
    {
        if(readable==null || graph.Count>48 || graph.Exits.Count!=0)return;
        foreach(var b in graph.Blocks)
        {
            if(!b.Body[^1].Conditional)continue;
            foreach(var call in b.Body.Where(i=>i.IsCall && i.Target!=null))
            {
                ulong dest=call.Target!.Value;
                if(dest==graph.Entry || !readable.Anonymous(dest) || ChildPrototype(dest) is not {} proto ||
                    !readable.Lines.GetValueOrDefault(call.Address,"").StartsWith($"sub_{dest:x}("))continue;
                Slice child;
                try{child=Render(image,new JsonObject{["va"]=Hex(dest),["limit"]=160,["readable"]=true,["high_level"]=readable.Advanced},ue,ct,null,proto);}
                catch(VmStop){continue;}
                if(!child.Data.GetProperty("complete").GetBoolean() || child.Data.GetProperty("instructions").GetInt32()<8 ||
                    child.Data.GetProperty("code").GetString()!.Length>6000)continue;
                expansions[call.Address]=child;
                return;
            }
        }
    }
    int loops, diamonds, xor, byteXor, vectorXor, zero, shifts, indexedReads, fallback;

    public static Slice Render(Image image, JsonObject p, Jmap? ue, CancellationToken ct, State? trace = null,Prototype? inherited=null)
    {
        var start = p.A("va", image.Entry);
        var extent = image.FunctionRange(start);
        bool only = p.B("observed_only");
        if (p["ue_method"] != null && p["wrapper"] == null) throw new VmStop("ue_method requires wrapper");
        if (only && (trace?.Profile is not { Full:false } || trace.Depth != 0 || trace.Truncated || trace.Events.Any(e => e.Kind == "skipped")))
            throw new VmStop("Need a complete observe trace without assumptions or skipped writes");
        var original = ControlFlow.Discover(image, p, ct, ceiling: extent?.End, profile: only ? trace!.Profile : null);
        var graph = only ? original : ControlFlow.Specialize(original, trace);
        var view = new Decompiler(graph, ue, ct)
        {
            observations = Summaries.Observations(trace),
            imports = GuestSpace.Observations(trace)
        };
        if (p["caller"]!=null || p.B("inline_delegate") || p.B("readable") || p.B("inline_small") || only || p["wrapper"] != null)
        {
            var signature=inherited;
            if(p["caller"]!=null)
            {
                var caller=p.A("caller");
                if(ue==null || p["wrapper"]==null)throw new VmStop("caller requires jmap and wrapper");
                var parentGraph=ControlFlow.Discover(image,new JsonObject{["va"]=Hex(caller),["limit"]=256},ct,ceiling:image.FunctionRange(caller)?.End);
                var parent=new Decompiler(parentGraph,ue,ct);
                var owner=ue.Suggest(image,p.A("wrapper"),caller,p["ue_method"]?.GetValue<string>(),ct);
                parent.readable=new(image,parentGraph,owner,null,false,[],ue,false,0,new(),ct);
                signature=parent.ChildPrototype(start)??throw new VmStop("No unique typed call edge");
            }
            else if(p["wrapper"]!=null)signature=(ue ?? throw new VmStop("wrapper requires jmap")).Suggest(image,p.A("wrapper"),start,p["ue_method"]?.GetValue<string>(),ct);
            view.readable = new(image,graph,signature,trace?.Profile is { Full:false } profile ? profile : null,only,[.. view.observations.Keys, .. view.imports.Keys],ue,p.B("inline_small"),p["inline_cost"]==null?0:p.N("inline_cost",10,64),only?ObjectFacts.Infer(image,ue,trace,ct):new(),ct);
        }
        if(trace==null && p["high_level"]?.GetValue<bool>()!=false)view.readable?.HighLevel(graph);
        if (p["arg_types"] != null || p.B("semantic")) view.notes = PointerFlow.Notes(image, ue, p, graph, ct);
        if (p.B("semantic"))
        {
            view.semantic = PointerFlow.Project(image,ue,p,only ? ControlFlow.Discover(image,p,ct,ceiling:extent?.End) : original,ct);
            if(view.semantic is {} hint)
                foreach(var (site,role) in hint.Roles) view.notes![Address(site)]=role;
        }
        if(p.B("inline_delegate") && trace==null)view.Expand(image);
        return view.Emit(extent, p.B("calls") ? image : null);
    }

    static string Label(ulong va) => $"L_{va:x}";
    string Go(ulong va) => blocks.ContainsKey(va) ? $"goto {Label(va)};" : $"exit_to({Hex(va)});";
    readonly StatementTree tree=new();
    void Line(ulong pc,int depth,string text)=>tree.Add(pc,text);
    void Print(ulong pc, int depth, string text)
    {
        if(readable!=null)text=readable.Rename(pc,text);
        if(expansions.TryGetValue(pc,out var expansion) && text.StartsWith("sub_"))
        {
            var child=expansion.Data;
            var split=child.GetProperty("code").GetString()!.Split('\n');
            var addresses=child.GetProperty("lineVa");
            string indent=new(' ',depth*2);
            lines.Add(indent+"inline_frame "+split[0].TrimEnd('{',' ')+" with "+text[text.IndexOf('(')..^1]+" {");lineVa.Add(Hex(pc));
            for(int k=1;k<split.Length-1;k++){lines.Add(indent+split[k]);lineVa.Add(addresses[k].GetString()!);}
            lines.Add(indent+"}");lineVa.Add(Hex(pc));
            return;
        }
        if (depth > 0 && notes?.GetValueOrDefault(pc) is string note)
            text += " /* " + note.Replace("*/", "* /").ReplaceLineEndings(" ") + " */";
        if(depth>0 && readable?.Folds.Remove(pc,out var fold)==true) text+=" /* VM fold: "+fold.Trim()+" */";
        lines.Add(new string(' ', depth * 2) + text);
        lineVa.Add(Hex(pc));
    }

    static string Value(OperandView arg) => arg.Kind == "mem" ? $"u{arg.Bits}[{arg.Text}]" : arg.Text;

    string Statement(Instruction ins, NativeView i)
    {
        var args = i.Args;
        string Raw()
        {
            fallback++;
            return $"asm({ins.Text});";
        }
        if (!i.Plain || args.Any(x => x.Kind == "other")) return Raw();
        if (i.Op == "CDQE") return "rax = sext(eax);";
        string a = args.Length > 0 ? Value(args[0]) : "";
        string b = args.Length > 1 ? Value(args[1]) : "";
        if (args.Length == 1 && i.Op.StartsWith("SET", StringComparison.Ordinal))
            return $"{a} = condition_J{i.Op[3..]}(flags) ? 1 : 0;";
        if (args.Length == 1)
            return i.Op switch
            {
                "INC" => a + "++;", "DEC" => a + "--;",
                "NEG" => $"{a} = -{a};", "NOT" => $"{a} = ~{a};",
                "PUSH" => $"push({a});", "POP" => $"{a} = pop();",
                _ => Raw()
            };
        if (args.Length == 3 && i.Op == "IMUL") return $"{a} = {b} * {Value(args[2])};";
        if (args.Length != 2) return i.Op == "NOP" ? "" : Raw();
        if (i.Op == "LEA" && args[1].Kind == "mem") return $"{a} = {args[1].Text};";
        if (i.Op.StartsWith("CMOV", StringComparison.Ordinal))
            return $"{a} = select(condition_J{i.Op[4..]}(flags), {b}, {a});";
        if (i.Op is "XORPS" or "XORPD" or "PXOR")
        {
            if (a == b) { zero++; return $"{a} = 0;"; }
            vectorXor++;
            return $"{a} ^= {b};";
        }
        // Legacy scalar SSE register moves preserve high lanes. Loading
        // from memory instead zeros the rest of the 128-bit destination.
        if (i.Op is "MOVSS" or "MOVSD")
        {
            int bits = i.Op == "MOVSS" ? 32 : 64;
            if (args[1].Kind == "mem") return $"{a} = zext128({b});";
            if (args[0].Kind == "mem") return $"{a} = low{bits}({b});";
            return $"low{bits}({a}) = low{bits}({b});";
        }
        if (i.Op == "XOR")
        {
            if (a == b && args[0].Kind == "reg") { zero++; return $"{a} = 0;"; }
            xor++;
            if (i.Width == 8) byteXor++;
        }
        if (i.Op is "SHR" or "SAR" or "SHL" or "SAL") shifts++;
        return i.Op switch
        {
            "MOV" or "MOVAPS" or "MOVUPS" or "MOVDQA" or "MOVDQU" or "MOVAPD" or "MOVUPD" => $"{a} = {b};",
            "MOVZX" => $"{a} = zext({b});",
            "MOVSX" or "MOVSXD" => $"{a} = sext({b});",
            "CMP" => $"flags = cmp({a}, {b});",
            "TEST" => $"flags = test({a}, {b});",
            "ADD" => $"{a} += {b};", "SUB" => $"{a} -= {b};", "IMUL" => $"{a} *= {b};",
            "XOR" => $"{a} ^= {b};", "AND" => $"{a} &= {b};", "OR" => $"{a} |= {b};",
            "SHL" or "SAL" => $"{a} <<= {b};", "SHR" => $"{a} >>= {b};",
            "MULSD" or "MULSS" or "ADDSD" or "ADDSS" or "SUBSD" or "SUBSS" or
            "DIVSD" or "DIVSS" or "MULPD" or "MULPS" or "ADDPD" or "ADDPS" or
            "SUBPD" or "SUBPS" or "MOVHLPS" => $"{a} = {i.Op.ToLowerInvariant()}({a}, {b});",
            "CVTPS2PD" or "CVTPD2PS" => $"{a} = {i.Op.ToLowerInvariant()}({b});",
            "SAR" => $"{a} = ashr({a}, {b});",
            "ROL" or "ROR" => $"{a} = {i.Op.ToLowerInvariant()}({a}, {b});",
            _ => Raw()
        };
    }

    // Count indexed memory reads before folding conditions. A memory
    // destination in an arithmetic instruction also reads the old value.
    static bool IndexedRead(NativeView i)
    {
        if (!i.Plain || i.Op is "LEA" or "NOP") return false;
        for (int k = 0; k < i.Args.Length; k++)
        {
            if (i.Args[k] is not { Kind: "mem", Indexed: true }) continue;
            if (k != 0) return true;
            return i.Op is "ADD" or "SUB" or "XOR" or "AND" or "OR" or "NEG" or "NOT" or
                "INC" or "DEC" or "SHL" or "SAL" or "SHR" or "SAR" or "ROL" or "ROR" or
                "CMP" or "TEST" or "PUSH" or "CALL" or "XCHG" or "IMUL" or "MUL" or "DIV" or "IDIV";
        }
        return false;
    }

    // A comparison can be folded only within the same block.
    // Unsigned and signed ordering must not be interchanged.
    internal static string? Compare(NativeView previous, string op)
    {
        if (!previous.Plain || previous.Args.Length != 2 || previous.Op is not ("CMP" or "TEST")) return null;
        string a = Value(previous.Args[0]), b = Value(previous.Args[1]);
        if (previous.Op == "TEST")
        {
            if (op is not ("JE" or "JZ" or "JNE" or "JNZ")) return null;
            if (a != b) a = $"({a} & {b})";
            b = "0";
        }
        return op switch
        {
            "JE" or "JZ" => $"{a} == {b}", "JNE" or "JNZ" => $"{a} != {b}",
            "JB" or "JC" or "JNAE" => $"unsigned({a}) < unsigned({b})",
            "JNB" or "JNC" or "JAE" => $"unsigned({a}) >= unsigned({b})",
            "JBE" or "JNA" => $"unsigned({a}) <= unsigned({b})",
            "JA" or "JNBE" => $"unsigned({a}) > unsigned({b})",
            "JL" or "JNGE" => $"signed({a}) < signed({b})",
            "JGE" or "JNL" => $"signed({a}) >= signed({b})",
            "JLE" or "JNG" => $"signed({a}) <= signed({b})",
            "JG" or "JNLE" => $"signed({a}) > signed({b})",
            _ => null
        };
    }

    string Call(Instruction ins, NativeView view)
    {
        if (imports.TryGetValue(ins.Address,out var imported))
            return $"call {PointerFlow.Identifier(imported.Symbol)}(...); /* VM DLL {PointerFlow.Identifier(imported.Dll)} @ {imported.Target} */";
        if (observations.TryGetValue(ins.Address, out var call))
        {
            string op = call.Model == "return_rcx" ? "rcx" : $"{call.Model}(rcx, rdx, r8)";
            string field = call.Owner == null ? "" : $" {call.Owner.Replace("*/", "* /").ReplaceLineEndings(" ")} + 0x{call.Offset:x}";
            return $"rax = {op}; /* VM {call.Provider}{field} */";
        }
        if (ins.Target is not ulong va)
        {
            if (view.Plain && view.Args is [{ Kind: "reg" or "mem" } target])
                return $"call (*{Value(target)})(...);";
            fallback++;
            return $"asm({ins.Text});";
        }
        var names = ue?.Names(va);
        var name = names?.Count == 1 ? names[0] : $"sub_{va:x}";
        return $"call {name}(...);";
    }

    // A diamond can be inlined only if neither arm has another predecessor.
    bool Arms(Block from, out Block yes, out Block no)
    {
        yes = no = null!;
        if (from.Next.Count != 2 || from.Next[0] == from.Next[1]) return false;
        bool Arm(ulong va) => va > from.Start && incoming[va] == 1 &&
            blocks.TryGetValue(va, out var b) && !b.Body[^1].Conditional &&
            (b.Body[^1].IsReturn || b.Next.Count == 1);
        if (!from.Next.All(Arm)) return false;
        yes = blocks[from.Next[0]];
        no = blocks[from.Next[1]];
        return yes.Next.SequenceEqual(no.Next);
    }

    static bool ClearsFlags(NativeView ins) => ins.Op is "TEST" or "CMP" or "ADD" or
        "SUB" or "XOR" or "OR" or "AND";

    void Body(Block b, int depth, bool arm = false)
    {
        var last = b.Body[^1];
        var views = new NativeView[b.Body.Count];
        for (int k = 0; k < views.Length; k++)
        {
            views[k] = b.Body[k].Native();
            if (IndexedRead(views[k])) indexedReads++;
        }
        bool branch = last.Branch && !last.IsCall;
        int end = b.Body.Count - (branch ? 1 : 0);
        string? cond = null, capture = null;
        int producer = -1;
        if (last.Conditional && last.Target.HasValue && !graph.Choices.ContainsKey(last.Address))
        {
            string op = views[^1].Op;
            for (int k = end - 1; k >= 0; k--)
            {
                var v = views[k];
                if (v.Plain && v.Op is "MOV" or "MOVZX" or "MOVSX" or "MOVSXD" or "LEA" or "NOP") continue;
                var test = Compare(v, op);
                if (test != null)
                {
                    producer = k;
                    cond = readable?.Conditions.GetValueOrDefault(last.Address) ?? test;
                    // An intervening mov may overwrite a tested register or
                    // memory. Capture the predicate where the flags were set.
                    if (k != end - 1)
                    {
                        cond = $"pred_{b.Body[k].Address:x}";
                        capture = $"bool {cond} = {test};";
                    }
                }
                else if (k == end - 1 && v.Plain && v.Args is [{ Kind: "reg" } dst, ..] &&
                    v.Op is "ADD" or "SUB" or "DEC" or "INC" or "XOR" or "AND" or "OR")
                {
                    if (op is "JE" or "JZ") cond = $"{dst.Text} == 0";
                    if (op is "JNE" or "JNZ") cond = $"{dst.Text} != 0";
                }
                break;
            }
            cond ??= $"condition_{op}(flags)";
        }
        bool loop = !arm && cond != null && last.Target == b.Start;
        if (loop)
        {
            loops++;
            tree.BeginLoop(b.Start); depth++;
        }
        for (int ix = 0; ix < end; ix++)
        {
            ct.ThrowIfCancellationRequested();
            var ins = b.Body[ix];
            if(ins.Address==hiddenUpdate)continue;
            if (ix == producer)
            {
                if (capture != null) Line(ins.Address, depth, capture);
                continue;
            }
            var view = views[ix];
            if (readable != null && readable.Lines.TryGetValue(ins.Address,out var rewritten) &&
                !observations.ContainsKey(ins.Address) && !imports.ContainsKey(ins.Address))
            {
                if (rewritten.Length != 0) readable.Lower(tree,ins.Address,rewritten);
                continue;
            }
            if (ix + 1 < end && ix + 1 != producer && view.Op is ("CMP" or "TEST"))
            {
                var consumer = views[ix + 1];
                bool move = consumer.Args.Length == 2 && consumer.Op.StartsWith("CMOV", StringComparison.Ordinal);
                bool set = consumer.Args.Length == 1 && consumer.Op.StartsWith("SET", StringComparison.Ordinal);
                if (consumer.Plain && (move || set) && (ix + 2 == end ? last.IsReturn : ClearsFlags(views[ix + 2])) &&
                    Compare(view, "J" + consumer.Op[(move ? 4 : 3)..]) is string condition)
                {
                    var dest = Value(consumer.Args[0]);
                    Line(b.Body[++ix].Address, depth, move
                        ? $"{dest} = select({condition}, {Value(consumer.Args[1])}, {dest});"
                        : $"{dest} = ({condition}) ? 1 : 0;");
                    continue;
                }
            }
            var text = ins.IsCall ? Call(ins, view) : Statement(ins, view);
            if (text.Length != 0) Line(ins.Address, depth, text);
        }
        ulong pc = last.Address;
        if (last.IsReturn) Line(pc, depth, readable?.Lines.GetValueOrDefault(pc) ?? "return;");
        else if (graph.Choices.TryGetValue(pc, out var observed))
        {
            if (readable != null && observed > b.Start && incoming.GetValueOrDefault(observed) == 1 && blocks.TryGetValue(observed,out var successor))
            {
                Line(pc,depth,$"/* VM fold: {readable.Predicates.GetValueOrDefault(pc)}{Hex(pc)} -> {Hex(observed)} */");
                nested.Add(observed);
                Body(successor,depth);
            }
            else Line(pc, depth, Go(observed) + " /* VM trace only */");
        }
        else if (arm) {armCondition=cond;return;}
        else if(cond!=null && !loop && TryInduction(b,depth))return;
        else if (loop)
        {
            tree.EndLoop(pc,cond!); depth--;
            Line(pc, depth, Go(pc + last.Length));
        }
        else if(readable!=null && cond!=null && b.Next.Count==2 && TrySharedReturn(b,cond,depth))return;
        else if (readable != null && cond != null && b.Next.Count == 2 && b.Next.All(x => x > b.Start && incoming[x] == 1 && blocks.ContainsKey(x)) &&
            blocks[b.Next[1]].Body[^1].IsReturn && (cond.Contains(" != ") || cond.Contains(" == ")) && !cond.Contains("unsigned(") && !cond.Contains("signed("))
        {
            var inverse = cond.Contains(" != ") ? cond.Replace(" != "," == ") : cond.Replace(" == "," != ");
            nested.Add(b.Next[1]);
            nested.Add(b.Next[0]);
            tree.BeginIf(pc,inverse);
            Body(blocks[b.Next[1]],depth+1);
            tree.End();
            Body(blocks[b.Next[0]],depth);
        }
        else if (readable != null && cond!=null && b.Next.Count==2 && TryRegion(b,cond,depth)) return;
        else if (cond != null && Arms(b, out var yes, out var no))
        {
            nested.Add(yes.Start);
            nested.Add(no.Start);
            diamonds++;
            tree.BeginIf(pc,cond);
            Body(yes, depth + 1, true);
            tree.Else();
            Body(no, depth + 1, true);
            tree.End();
            if (yes.Next.Count == 1)
            {
                var join=yes.Next[0];
                if(readable!=null && join>Math.Max(yes.Start,no.Start) && incoming.GetValueOrDefault(join)==2 && blocks.TryGetValue(join,out var continuation) && nested.Add(join))
                    Body(continuation,depth);
                else Line(pc,depth,Go(join));
            }
        }
        else if (cond != null)
            tree.Split(pc,cond,Go(last.Target!.Value),Go(pc + last.Length));
        else if (readable != null && branch && last.Indirect && b.Next.Count != 0)
            Line(pc,depth,"observed_jump(" + string.Join(", ",b.Next.Select(Hex)) + ");");
        else if (branch && !last.Target.HasValue)
        {
            fallback++;
            Line(pc, depth, $"asm({last.Text});");
        }
        else if (b.Next.Count == 1) Line(pc, depth, Go(b.Next[0]));
    }

    // Duplicate only a proven constant boolean return after frame removal.
    readonly Dictionary<ulong,int> expanded=[];
    bool TrySharedReturn(Block b,string cond,int depth)
    {
        if(readable?.Signature?.Result!="bool" || !blocks.TryGetValue(b.Next[0],out var exit) ||
           !blocks.TryGetValue(b.Next[1],out var next) || incoming[exit.Start]<2 ||
           incoming[next.Start]!=1 || next.Start<=b.Start || exit.Start<=b.Start ||
           !exit.Body[^1].IsReturn || exit.Body.Count<2 || exit.Body[0].Native() is not
           {Plain:true,Op:"XOR",Args:[{Text:"al" or "eax"} d,var s]} || d.Text!=s.Text ||
           exit.Body.Skip(1).SkipLast(1).Any(i=>readable.Lines.GetValueOrDefault(i.Address)!=""))return false;
        var pc=b.Body[^1].Address;
        tree.BeginIf(pc,cond);
        tree.Add(exit.Body[^1].Address,"return false;");
        tree.End();
        expanded[exit.Start]=expanded.GetValueOrDefault(exit.Start)+1;
        if(expanded[exit.Start]==incoming[exit.Start])nested.Add(exit.Start);
        nested.Add(next.Start);
        readable.Regions.Structured++;
        Body(next,depth);
        return true;
    }

    // A single-entry chain ending at the immediate postdominator.
    bool TryRegion(Block head,string condition,int depth)
    {
        for(int arm=0;arm<2;arm++)
        {
            var join=head.Next[1-arm];
            var pc=head.Next[arm];
            if(pc<=head.Start || join<=head.Start || pc==join || !blocks.ContainsKey(join) ||
                !blocks.ContainsKey(pc) || !readable!.Regions.Region(head.Start,pc,join))continue;
            List<Block> chain=[];
            while(pc!=join && blocks.TryGetValue(pc,out var block) && incoming[pc]==1 &&
                !nested.Contains(pc) && block.Next.Count==1 && block.Next[0]>pc &&
                !block.Body[^1].Conditional && !block.Body[^1].Indirect)
            {
                chain.Add(block);
                pc=block.Next[0];
            }
            if(pc!=join || chain.Count==0)continue;
            var site=head.Body[^1].Address;
            var test=arm==0?condition:$"!({condition})";
            tree.BeginIf(site,test);
            foreach(var b in chain){nested.Add(b.Start); Body(b,depth+1,true);}
            tree.End();
            readable.Regions.Structured++;
            if(incoming[join]==2 && !nested.Contains(join))
            {
                nested.Add(join);
                Body(blocks[join],depth);
            }
            else Line(site,depth,Go(join));
            return true;
        }
        return false;
    }

    // Collect from decoded blocks, not rendered lines or a linear scan.
    // No callee is decoded until the client requests its own slice.
    object Calls(Image image, ulong? runtimeStart)
    {
        var calls = graph.Blocks.SelectMany(b => b.Body).Where(i => i.IsCall).ToArray();
        // An unconditional jump to a distinct runtime entry can be a tail
        // call. Keep it separate from CALL and retain the uncovered exit.
        var tails = graph.Blocks.Select(b => b.Body[^1])
            .Where(i => !i.IsCall && !i.Conditional && i.Target is ulong dst && dst != runtimeStart &&
                graph.Exits.GetValueOrDefault(dst) == "outside" && i.Native().Op == "JMP")
            .GroupBy(i => i.Target!.Value)
            .Where(g => image.Boundary(g.Key) == "runtime-entry")
            .Select(g => new { target = Hex(g.Key), sites = g.Select(i => Hex(i.Address)) });
        return new
        {
            direct = calls.Where(i => i.Target.HasValue).GroupBy(i => i.Target!.Value)
                .Select(g => new { target = Hex(g.Key), sites = g.Select(i => Hex(i.Address)) }),
            indirect = calls.Where(i => !i.Target.HasValue).Select(i => Hex(i.Address)),
            tailCandidates = tails
        };
    }

    Slice Emit((ulong Start, ulong End)? extent, Image? callImage)
    {
        foreach (var b in graph.Blocks)
        {
            if (nested.Contains(b.Start)) continue;
            if (b.Start==graph.Entry && graph.Evidence != null && readable != null)
            {
                Print(b.Start,0,"// VM observed paths only");
                if(readable.InputNote is {} note)Print(b.Start,0,note);
            }
            if (b.Start==graph.Entry && semantic!=null) Print(b.Start,0,"// "+semantic.Name);
            if (b.Start == graph.Entry && readable?.Signature is {} signature) Print(b.Start,0,signature.Header + " {");
            if (readable == null || b.Start != graph.Entry || incoming.ContainsKey(b.Start)) Line(b.Start, 0, Label(b.Start) + ":");
            if(b.Start==graph.Entry && readable!=null)
                foreach(var local in readable.Locals)Line(b.Start,1,local);
            if(!StaticLocal(b))Body(b, 1);
        }
        tree.Emit(Print,readable);
        if (readable?.Signature != null && blocks.Count != 0) Print(graph.Entry,0,"}");
        var result = Element(new
        {
            entry = Hex(graph.Entry), runtimeEnd = extent.HasValue ? Hex(extent.Value.End) : null,
            endExclusive = Hex(graph.End), instructions = graph.Count, blocks = blocks.Count,
            symbols = ue?.Names(graph.Entry).Take(4),
            calls = callImage == null ? null : Calls(callImage, extent?.Start),
            expanded=expansions.Keys.Select(Hex),trace = graph.Evidence, optimization = readable?.Report,
            semantic,
            code = string.Join('\n', lines), lineVa,
            features = new { induction, loops, diamonds, xor, byteXor, vectorXor, zero, shifts, indexedReads, fallback },
            complete = graph.Exits.Count == 0,
            exits = graph.Exits.Select(x => new { va = Hex(x.Key), reason = x.Value })
        });
        if (result.GetRawText().Length > 30000)
            throw new VmStop("Function exceeds output budget. Lower limit or length.");
        return new("decompile_function", result);
    }
}
