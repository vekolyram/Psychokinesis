using System.Diagnostics;
using System.Text.Json.Nodes;
using Psychokinesis.Engine;
using static Wire;

// Bounded, context-sensitive propagation of Win64 pointer origins. A value
// survives a CFG join only if every incoming path agrees on its definition.
sealed partial class PointerFlow(Image image, Jmap? ue, JsonObject options, CancellationToken ct)
{
    static readonly string[] Args = ["rcx", "rdx", "r8", "r9"];
    static readonly string[] Volatile = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"];
    static readonly string[] Registers = ["rax","rbx","rcx","rdx","rsi","rdi","rsp","rbp",
        "r8","r9","r10","r11","r12","r13","r14","r15"];
    sealed record Value(string Root, long Offset = 0, string? Type = null)
    {
        public Value Shift(long n) => this with { Offset = unchecked(Offset + n) };
        public string Show() => Offset switch
        {
            0 => Root,
            > 0 => $"{Root}+0x{Offset:x}",
            _ => $"{Root}-0x{-Offset:x}"
        };
    }
    sealed class Node(ulong entry, int depth)
    {
        public readonly ulong Entry = entry;
        public readonly int Depth = depth;
        public readonly List<object> Events = [];
        public readonly List<Node> Children = [];
        public readonly List<Edge> Calls = [];
        public readonly List<Access> Accesses = [];
        public Value?[] Arguments = [];
        public readonly Dictionary<ulong, string> Notes = [];
        public Value? Returned;
        public int Instructions;
        public string[] Gaps = [];
    }
    sealed record Key(ulong Entry, int Depth, Value? A, Value? B, Value? C, Value? D);
    readonly Dictionary<Key, Node> memo = [];
    readonly Dictionary<ulong, ControlFlow.Graph> graphs = [];
    readonly Dictionary<string, Field[]> fields = [];
    readonly Dictionary<string, int> sizes = [];
    readonly HashSet<ulong> active = [];
    readonly int maxNodes = options.N("max_functions", 12, 32);
    readonly long until = Stopwatch.GetTimestamp() + Stopwatch.Frequency * options.N("timeout_ms", 3000, 10000) / 1000;
    bool capped;
    void Check()
    {
        ct.ThrowIfCancellationRequested();
        if (Stopwatch.GetTimestamp() >= until) throw new VmStop("FlowTimeout");
    }

    Value?[] Inputs(ulong entry)
    {
        var contract = provider?.FunctionAt(entry);
        var types = options["arg_types"]?.AsArray();
        if (types?.Count > 4) throw new VmStop("At most four Win64 register arguments");
        var result = new Value?[4];
        for (int i = 0; i < 4; i++)
        {
            string? t = types != null && i < types.Count ? types[i]?.GetValue<string>() : null;
            if (types == null && i == 0 && contract is { IsStatic: false }) t = contract.Owner;
            if (string.IsNullOrEmpty(t)) t = null;
            if (t != null && ue?.IsRecord(t) != true) throw new VmStop("arg_types requires a jmap and full class or struct paths");
            result[i] = new Value($"arg{i}", 0, t);
        }
        return result;
    }

    Field? FieldAt(Value? ptr, int bytes)
    {
        if (ptr?.Type is not string type || ptr.Offset < 0 || ue == null) return null;
        if (!fields.TryGetValue(type, out var all)) fields[type] = all = ue.Fields(type).ToArray();
        var matches = all.Where(f => f.Offset == ptr.Offset && f.Mask == 0 && f.Count == 1 &&
            (bytes == 0 || f.Size == bytes)).Take(2).ToArray();
        if(matches.Length!=0)return matches.Length==1?matches[0]:null;
        var parts=all.Where(f=>ptr.Offset>=f.Offset && ptr.Offset-f.Offset<f.Size)
            .Select(f=>provider!.ContainerField(f,ptr.Offset,bytes)).OfType<Field>().Take(2).ToArray();
        return parts.Length==1?parts[0]:null;
    }

    Node? Analyze(ulong va, int depth, Value?[] args)
    {
        Check();
        if (active.Contains(va)) return null;
        var key = new Key(va, depth, args[0], args[1], args[2], args[3]);
        if (memo.TryGetValue(key, out var found)) return found;
        if (memo.Count >= maxNodes) { capped = true; return null; }
        active.Add(va);
        var node = memo[key] = new Node(va, depth) { Arguments=args };
        if (!graphs.TryGetValue(va, out var graph))
        {
            var query = new JsonObject
            {
                ["va"] = Hex(va),
                ["length"] = options.N("length", 4096, 65536),
                ["limit"] = options.N("instructions", 192, 512),
                ["timeout_ms"] = options.N("timeout_ms", 3000, 10000)
            };
            graph = graphs[va] = ControlFlow.Discover(image, query, ct, ceiling: image.FunctionRange(va)?.End);
        }
        node.Instructions = graph.Count;
        node.Gaps = graph.Exits.Values.Distinct().ToArray();
        var initial = new Dictionary<string, Value> { ["rsp"] = new($"sp@{Hex(va)}") };
        for (int i = 0; i < 4; i++) if (args[i] is Value a) initial[Args[i]] = a;
        var starts = new Dictionary<ulong, Dictionary<string, Value>> { [va] = initial };
        var blocks = graph.Blocks.ToDictionary(b => b.Start);
        var work = new Queue<ulong>();
        if (blocks.ContainsKey(va)) work.Enqueue(va);
        var returns = new List<Value?>();
        var views = graph.Blocks.SelectMany(b => b.Body).ToDictionary(i => i.Address, i => i.Native());

        Dictionary<string, Value> Run(ControlFlow.Block block, bool emit)
        {
            Check();
            Dictionary<string, Value> regs = new(starts[block.Start]);
            Value? Get(string r) => regs.GetValueOrDefault(r);
            void Set(string r, Value? value)
            {
                if (value == null) regs.Remove(r); else regs[r] = value;
            }
            foreach (var ins in block.Body)
            {
                var pc = ins.Address;
                string site = Hex(pc);
                var v = views[pc];
                var ops = v.Args;
                if (ins.IsReturn) { if (emit) returns.Add(Get("rax")); break; }
                if (ins.IsCall)
                {
                    var passed = Args.Select(Get).ToArray();
                    Node? child = null;
                    string status = "indirect";
                    if (ins.Target is ulong target)
                    {
                        if (depth == 0) status = "depth";
                        else if (active.Contains(target)) status = "recursive";
                        else if (image.Find(target)?.Execute != true) status = "unmapped";
                        else
                        {
                            child = Analyze(target, depth - 1, passed);
                            status = child == null ? "budget" : child.Gaps.Length == 0 ? "analyzed" : "partial";
                        }
                    }
                    if (emit)
                    {
                        if (child != null) node.Children.Add(child);
                        node.Calls.Add(new(pc, ins.Target, passed, child));
                        var inputs = Args.Select((reg, i) => (reg, value: passed[i]?.Show())).Where(x => x.value != null)
                            .ToDictionary(x => x.reg, x => x.value);
                        node.Events.Add(new
                        {
                            site,
                            kind = "call",
                            target = ins.Target is ulong dest ? Hex(dest) : null,
                            status,
                            registers = inputs,
                            rax = child?.Returned?.Show()
                        });
                    }
                    foreach (var reg in Volatile) regs.Remove(reg);
                    Set("rax", child?.Returned);
                    continue;
                }
                if (ins.Branch) break;
                if (!v.Plain) { regs.Clear(); continue; }
                Value? AddressOf(OperandView op)
                {
                    if (op.Indexed || op.Kind != "mem") return null;
                    if (op.BaseReg == "rip") return new Value(Hex(unchecked(pc + ins.Length + (ulong)op.Displacement)));
                    return Get(op.BaseReg)?.Shift(op.Displacement);
                }
                for (int k = 0; emit && k < ops.Length; k++)
                {
                    if (AddressOf(ops[k]) is not Value ptr) continue;
                    if (v.Op is "MOV" or "MOVZX" or "MOVSX" or "MOVSXD")
                        node.Accesses.Add(new(pc,ptr,k==0,ops[k].Bits/8));
                    var field = FieldAt(ptr, v.Op == "LEA" ? 0 : ops[k].Bits / 8);
                    if (field != null)
                    {
                        var note = provider!.Member(field);
                        node.Notes[pc] = note;
                        node.Events.Add(new { site, kind = "field", address = ptr.Show(), field, operation = v.Op });
                    }
                    else if (ptr.Type is string owner && ptr.Offset > 0 && ue != null)
                    {
                        if (!sizes.TryGetValue(owner, out var size)) sizes[owner] = size = ue.RecordSize(owner);
                        int width = v.Op == "LEA" ? 0 : ops[k].Bits / 8;
                        if (ptr.Offset < size && ptr.Offset + width <= size)
                        {
                            node.Notes[pc] = $"{owner} + {Hex((ulong)ptr.Offset)} (unresolved)";
                            node.Events.Add(new { site, kind = "offset", owner, offset = ptr.Offset, width, operation = v.Op });
                        }
                    }
                    if (ops[k].BaseReg == "rip")
                    {
                        var dst = Address(ptr.Root);
                        node.Events.Add(new
                        {
                            site,
                            kind = "static",
                            address = ptr.Root,
                            section = image.Find(dst)?.Name,
                            operation = v.Op == "LEA" ? "address" : "memory"
                        });
                    }
                }
                if (v.Op is "CMP" or "TEST" or "NOP" or "ENDBR64") continue;
                if (v.Op is "CBW" or "CWDE" or "CDQE") { regs.Remove("rax"); continue; }
                if (v.Op is "CWD" or "CDQ" or "CQO") { regs.Remove("rdx"); continue; }
                if (v.Op is "PUSH" or "POP")
                {
                    Set("rsp", Get("rsp")?.Shift(v.Op == "PUSH" ? -8 : 8));
                    if (v.Op == "POP" && ops.Length > 0) regs.Remove(ops[0].Text);
                    continue;
                }
                if (ops.Length == 0 || v.Op is "XCHG" or "MUL" or "DIV" or "IDIV" or "CMPXCHG" ||
                    v.Op == "IMUL" && ops.Length == 1) { regs.Clear(); continue; }
                if (ops[0].Kind != "reg") continue;
                var destReg = ops[0].Text;
                if (!Registers.Contains(destReg))
                {
                    if (destReg.StartsWith("xmm") || destReg.StartsWith("ymm") || destReg.StartsWith("zmm")) continue;
                    var full = destReg switch
                    {
                        "al" or "ah" or "ax" or "eax" => "rax",
                        "bl" or "bh" or "bx" or "ebx" => "rbx",
                        "cl" or "ch" or "cx" or "ecx" => "rcx",
                        "dl" or "dh" or "dx" or "edx" => "rdx",
                        "si" or "sil" or "esi" => "rsi",
                        "di" or "dil" or "edi" => "rdi",
                        "bp" or "bpl" or "ebp" => "rbp",
                        "sp" or "spl" or "esp" => "rsp",
                        _ => destReg.TrimEnd('d', 'w', 'b')
                    };
                    regs.Remove(full);
                    continue;
                }
                Value? result = null;
                if (ops.Length == 2)
                {
                    var src = ops[1];
                    if (v.Op == "MOV" && src.Kind == "reg") result = Get(src.Text);
                    else if (v.Op == "LEA") result = AddressOf(src);
                    else if (v.Op is "ADD" or "SUB" && src.Kind == "imm")
                        result = Get(destReg)?.Shift(v.Op == "ADD" ? src.Displacement : -src.Displacement);
                    else if ((probing || binding?.Load==pc) && v.Op=="MOV" && src.Kind=="mem" &&
                        destReg=="rdx" && src.Bits==64 && AddressOf(src) is Value stack && stack.Root.StartsWith("sp@"))
                    {
                        if(binding?.Load==pc && binding.Slot==stack)
                            result=new Value(StackLoad(pc),0,binding.Param.Type[..^1]);
                        else if(probing) result=new Value(StackLoad(pc));
                    }
                    else if (v.Op == "MOV" && src.Kind == "mem" && FieldAt(AddressOf(src), 8) is Field f &&
                        f.Type.StartsWith('/') && f.Type.EndsWith('*') && ue!.IsRecord(f.Type[..^1]))
                        result = new Value($"load@{site}", 0, f.Type[..^1]);
                }
                Set(destReg, result);
            }
            return regs;
        }

        while (work.TryDequeue(out var head))
        {
            var block = blocks[head];
            var output = Run(block, false);
            foreach (var next in block.Next.Where(blocks.ContainsKey))
            {
                if (!starts.TryGetValue(next, out var state))
                { starts[next] = new(output); work.Enqueue(next); continue; }
                var lost = state.Where(kv => output.GetValueOrDefault(kv.Key) != kv.Value).Select(kv => kv.Key).ToArray();
                foreach (var r in lost) state.Remove(r);
                if (lost.Length > 0) work.Enqueue(next);
            }
        }
        foreach (var block in graph.Blocks)
            if (starts.ContainsKey(block.Start)) Run(block, true);
        if (node.Gaps.Length == 0 && returns.Count > 0 && returns.All(r => r == returns[0]) &&
            returns[0] is Value ret && (args.Any(a => a?.Root == ret.Root) || ret.Root.StartsWith("0x")))
            node.Returned = ret;
        active.Remove(va);
        return node;
    }

    public static Dictionary<ulong, string> Notes(Image image, Jmap? ue, JsonObject p, ControlFlow.Graph graph, CancellationToken ct)
    {
        var flow = new PointerFlow(image, ue, p, ct);
        flow.graphs.Add(graph.Entry, graph);
        return flow.Analyze(graph.Entry, 0, flow.Inputs(graph.Entry))!.Notes;
    }

    public Slice Trace(int cursor, int limit)
    {
        int depth = options.N("depth", 1, 4, 0);
        var entry = options.A("va", image.Entry);
        var root = AnalyzeRoot(entry,depth);
        var hints = Infer(root);
        var seen = new HashSet<Node>();
        var queue = new Queue<Node>();
        queue.Enqueue(root);
        var events = new List<object>();
        while (queue.TryDequeue(out var n))
        {
            if (!seen.Add(n)) continue;
            var fn = Hex(n.Entry);
            events.Add(new
            {
                fn,
                depth = depth - n.Depth,
                kind = "function",
                registerTypes = TypesAt(n.Arguments),
                instructions = n.Instructions,
                returns = n.Returned?.Show(),
                gaps = n.Gaps,
                symbols = ue?.Names(n.Entry).Take(3)
            });
            foreach (var ev in n.Events) events.Add(new { fn, detail = ev });
            foreach (var child in n.Children) queue.Enqueue(child);
        }
        return new("function_flow", Element(new
        {
            entry = Hex(entry),
            contexts = seen.Count,
            hints,
            capped,
            argTypes = options["arg_types"],
            scope = "Win64 register origins only. Register contents do not imply argument count.",
            events = Page(events, cursor, limit)
        }));
    }
}
