using static Wire;
using System.Text.Json.Nodes;
using Psychokinesis.Engine;
using Op = B2R2.FrontEnd.Intel.Opcode;
using Reg = B2R2.FrontEnd.Intel.Register;

// A bounded backward slice over register SSA. Require all phi arms to agree.
// A stack load is a location, not a claim about the value stored there.
sealed class UeLower
{
    readonly ControlFlow.Graph graph;
    readonly Ssa.Analysis a;
    readonly HirGraph ir;
    readonly Dictionary<string, ulong> defs = [];
    readonly Dictionary<string, Ssa.Phi> joins;
    readonly Dictionary<string, Source?> memo = [];
    readonly record struct Source(string Kind, string Name, long Offset = 0);
    static readonly string[] abi = ["RCX", "RDX", "R8", "R9"];
    int budget = 8192;
    UeLower(Image image, ulong va, CancellationToken ct)
    {
        graph = ControlFlow.Discover(image, new() { ["va"] = Hex(va), ["limit"] = 512, ["length"] = 65536 }, ct, ceiling: image.FunctionRange(va)?.End);
        a = Ssa.Analyze(image, graph, ct, true);
        ir = new(graph, a);
        joins = a.Phis.ToDictionary(p => p.Id);
        foreach (var (pc, e) in a.Effects)
            foreach (var w in e.Writes) defs[Ssa.Def(pc, w)] = pc;
    }
    Source? Input(ulong pc, string name, int depth = 0)
    {
        int k = Array.IndexOf(a.Effects[pc].Reads, name);
        return k < 0 ? null : Resolve(a.Uses[pc][k], depth);
    }
    Source? Resolve(string id, int depth)
    {
        if (depth > 32 || --budget < 0) return null;
        if (memo.TryGetValue(id, out var v)) return v;
        memo[id] = null;
        if (joins.TryGetValue(id, out var phi))
        {
            var choices = phi.Incoming.Values.Distinct().Select(x => Resolve(x, depth + 1)).Distinct().Take(2).ToArray();
            return memo[id] = choices.Length == 1 ? choices[0] : null;
        }
        if (!defs.TryGetValue(id, out var pc))
        {
            foreach (var reg in abi) if (id == reg + ".in") return memo[id] = new Source("input", reg);
            return null;
        }
        if (ir[pc].Barrier || ir[pc].Instruction is not { Plain: true, Args: [{ Tag: OperandClass.Register } dst, var src] } ins) return null;
        if (ins.Opcode is not (Op.MOV or Op.LEA or Op.MOVZX or Op.MOVSXD)) return null;
        if (src.Tag == OperandClass.Register && dst.Bits == 64 && ins.Opcode == Op.MOV)
            return memo[id] = Input(pc, src.Register.ToString()!, depth + 1);
        if (src.Tag == OperandClass.Constant) return memo[id] = new Source("constant", "", src.Displacement);
        if (src.Tag != OperandClass.Memory || src.Indexed) return null;
        bool address = ins.Opcode == Op.LEA;
        if (src.Register == Reg.RSP && a.Stack!.At(pc) is { } slot)
            return memo[id] = new Source(address ? "address" : "load", slot);
        if (src.Register is { } r && Input(pc, r.ToString(), depth + 1) is { Kind: "input" } origin)
            return memo[id] = new Source(address ? "memberAddress" : "memberLoad", origin.Name, src.Displacement);
        return null;
    }
    public static bool HiddenBuffer(Image image,ulong wrapper,ulong target,bool isStatic,CancellationToken ct)
    {
        var w=new UeLower(image,wrapper,ct);
        var edges=w.graph.Blocks.SelectMany(b=>b.Body).Where(i=>i.IsCall&&i.Target==target).ToArray();
        string slot=isStatic?"RCX":"RDX";
        if(edges is not [var edge] || w.Input(edge.Address,slot) is not {Kind:"address"} ||
           !isStatic && w.Input(edge.Address,"RCX") is not {Kind:"input",Name:"RCX"})return false;
        var n=new UeLower(image,target,ct);
        var exits=n.graph.Blocks.SelectMany(b=>b.Body).Where(i=>i.IsReturn).ToArray();
        return n.graph.Exits.Count==0 && exits.Length>0 &&
            exits.All(i=>n.Input(i.Address,"RAX") is {Kind:"input"} result && result.Name==slot);
    }
    public static object Unwrap(Image image, Jmap ue, JsonObject p, CancellationToken ct)
    {
        ulong va = p.A("va");
        var method = ue.FunctionAt(va, p.S("ue_method")) ?? throw new VmStop("Not a native wrapper");
        var flow = new UeLower(image, va, ct);
        var g = flow.graph;
        var dom = new Regions(g, ct);
        List<(ulong Block, ulong Site)> advances = [];
        foreach (var b in g.Blocks)
            foreach (var i in b.Body)
                if (flow.ir[i.Address].Instruction is { Plain: true, Opcode: Op.MOV, Args: [{ Tag: OperandClass.Memory, Register: { } r, Indexed: false, Displacement: 32, Bits: 64 }, _] } &&
                    flow.Input(i.Address, r.ToString()) is { Kind: "input", Name: "RDX" })
                    advances.Add((b.Start, i.Address));
        List<object> edges = [];
        foreach (var b in g.Blocks)
            foreach (var i in b.Body)
            {
                if (!i.IsCall || i.Target is not ulong target) continue;
                var found = advances.Where(x => x.Block == b.Start ? x.Site < i.Address : dom.Dominates(x.Block, b.Start)).ToArray();
                if (found.Length == 0) continue;
                var args = abi.Select(r => flow.Input(i.Address, r)).ToArray();
                edges.Add(new
                {
                    site = Hex(i.Address),
                    targetVa = Hex(target),
                    args,
                    receiver = args[0] is { Kind: "input", Name: "RCX" },
                    crossBlock = found.All(x => x.Block != b.Start),
                    advance = Hex(found[^1].Site)
                });
            }
        return new { complete = g.Exits.Count == 0, method.IsStatic, method.Owner, edges };
    }
    public static object Lower(Image image, Jmap ue, JsonObject p, CancellationToken ct)
    {
        var method = ue.FunctionAt(p.A("wrapper"), p.S("ue_method")) ?? throw new VmStop("Unknown wrapper");
        var start = p.A("va");
        if (!ControlFlow.Discover(image, new() { ["va"] = Hex(p.A("wrapper")), ["limit"] = 512 }, ct, ceiling: image.FunctionRange(p.A("wrapper"))?.End)
            .Blocks.Any(b => b.Body.Any(i => i.IsCall && i.Target == start))) throw new VmStop("Not a direct callee");
        var f = new UeLower(image, start, ct);
        var fields = method.IsStatic ? [] : ue.Fields(method.Owner).Where(x => x.Mask == 0 && x.Count == 1).ToArray();
        List<object> nodes = [];
        foreach (var b in f.graph.Blocks)
            foreach (var i in b.Body)
            {
                var pc = i.Address;
                var v = f.ir[pc].Instruction;
                if (!v.Plain || f.ir[pc].Barrier) continue;
                if (i.IsCall && i.Target is ulong t)
                {
                    var args = abi.Select(r => f.Input(pc, r)).ToArray();
                    var container = args[0] is { Kind: "memberAddress", Name: "RCX" } origin ?
                        fields.FirstOrDefault(x => x.Offset == origin.Offset && ue.Container(x) != null) : null;
                    nodes.Add(new { site = Hex(pc), kind = "call", target = Hex(t), args, container });
                    continue;
                }
                foreach (var x in v.Args)
                {
                    if (x.Tag != OperandClass.Memory || x.Indexed || x.Register is not { } r ||
                        f.Input(pc, r.ToString()) is not { Kind: "input", Name: "RCX" }) continue;
                    var width = x.Bits / 8;
                    var matches = fields.Where(y => y.Offset <= x.Displacement && y.Offset + y.Size > x.Displacement).ToArray();
                    if (matches is not [var field]) continue;
                    bool addr = v.Opcode == Op.LEA;
                    string? part = null;
                    if (field.Offset != x.Displacement || !addr && field.Size != width)
                    {
                        if (addr) continue;
                        if (ue.ContainerField(field, x.Displacement, width) is { } sub) part = sub.Name[(field.Name.Length + 1)..];
                        else if (field.Type == "FString" && (x.Displacement - field.Offset, width) == (8, 4)) part = "Num";
                        else continue;
                    }
                    nodes.Add(new { site = Hex(pc), kind = addr ? "address" : "field", field.Name, field.Type, part, bits = x.Bits, register = x.BaseReg, offset = x.Displacement, op = v.Op });
                }
            }
        var ops = f.graph.Count <= 24 && f.graph.Blocks.Count == 1 && f.graph.Exits.Count == 0 ?
            f.graph.Blocks[0].Body.Select(i =>
            {
                var v = f.ir[i.Address].Instruction;
                return new
                {
                    site = Hex(i.Address),
                    op = v.Opcode.ToString(),
                    plain = v.Plain && !f.ir[i.Address].Barrier,
                    args = v.Args.Select(x => new { kind = x.Tag.ToString(), reg = x.Register?.ToString(), x.Bits, x.Indexed, x.Displacement })
                };
            }).ToArray() : null;
        return new { complete = f.graph.Exits.Count == 0, nodes, ops };
    }
}
