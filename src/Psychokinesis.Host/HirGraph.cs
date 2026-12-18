using Psychokinesis.Engine;
using System.Text.Json.Nodes;
using static Wire;
using Opcode = B2R2.FrontEnd.Intel.Opcode;
using RegId = B2R2.FrontEnd.Intel.Register;

static class Addressing
{
    public static ulong? Rip(this Instruction ins, OperandView operand) =>
        operand is { Tag: OperandClass.Memory, Register: RegId.RIP, Indexed: false }
        ? unchecked(ins.Address + ins.Length + (ulong)operand.Displacement) : null;

    public static bool ReadsTls(this Instruction ins) => ins.Native() is
    {
        Prefixes: B2R2.FrontEnd.Intel.Prefix.GS, Opcode: Opcode.MOV, Args: [_,
        { Tag: OperandClass.Memory, Register: null, Indexed: false, Displacement: 88 }]
    };
}

// Intern the SSA boundary once. Passes use typed operands and definition
// identities, never lex formatted instructions or rendered HIR.
sealed class HirGraph
{
    public readonly record struct Value(int Id);
    public record Node(ulong Pc, NativeView Instruction, Value[] Inputs, Value[] Outputs, ulong? Target, bool Barrier);
    readonly Dictionary<string, Value> ids = [];
    readonly Dictionary<ulong, Node> nodes = [];
    readonly Dictionary<ulong, ulong> comparisons = [];
    readonly Ssa.Analysis analysis;
    readonly ControlFlow.Graph graph;
    Value Intern(string id)
    {
        if (!ids.TryGetValue(id, out var value)) ids[id] = value = new(ids.Count + 1);
        return value;
    }
    public Node this[ulong pc] => nodes[pc];
    public NativeView? Test(ulong branch) => comparisons.TryGetValue(branch, out var pc) ? nodes[pc].Instruction : null;
    public HirGraph(ControlFlow.Graph g, Ssa.Analysis a)
    {
        analysis = a; graph = g;
        foreach (var b in g.Blocks)
        {
            foreach (var i in b.Body)
            {
                var e = a.Effects[i.Address];
                nodes[i.Address] = new(i.Address, i.Native(), a.Uses[i.Address].Select(Intern).ToArray(),
                    e.Writes.Select(w => Intern(Ssa.Def(i.Address, w))).ToArray(), i.Target, e.Opaque);
            }
            if (b.Body.Count >= 2 && b.Body[^1].Conditional) comparisons[b.Body[^1].Address] = b.Body[^2].Address;
        }
    }
    readonly record struct Reference(ulong Block, ulong Pc, ulong Address, int Bits, bool Read, bool Store, bool Taken);

    // A writable zero in the file can be legitimate. Report dependencies
    // without assuming a value or running a candidate initializer.
    public IEnumerable<object> Dependencies(Image image, Regions regions)
    {
        List<Reference> refs = [];
        foreach (var b in graph.Blocks)
            foreach (var ins in b.Body)
            {
                var v = nodes[ins.Address].Instruction;
                if (!v.Plain || ins.IsCall || ins.Branch) continue;
                foreach (var m in v.Args)
                {
                    if (ins.Rip(m) is not ulong addr || image.Find(addr)?.Write != true) continue;
                    var effect = analysis.Effects[ins.Address];
                    if (effect.Opaque) continue;
                    bool take = v.Opcode == Opcode.LEA;
                    bool store = !take && v.Args[0] == m && effect.Writes.Contains("MEM");
                    bool read = !take && effect.Reads.Contains("MEM") && (!store || Hir.Arithmetic(v.Opcode) != null || v.Opcode is Opcode.INC or Opcode.DEC);
                    if (read || store || take) refs.Add(new(b.Start, ins.Address, addr, m.Bits, read, store, take));
                }
            }
        var buf = new byte[8];
        foreach (var group in refs.GroupBy(x => x.Address))
        {
            var writes = group.Where(x => x.Store).ToArray();
            var reads = group.Where(x => x.Read && x.Bits is 8 or 16 or 32 or 64 &&
                !writes.Any(w => w.Bits >= x.Bits && (w.Block == x.Block ? w.Pc < x.Pc : regions.Dominates(w.Block, x.Block)))).ToArray();
            if (reads.Length == 0) continue;
            int n = reads.Max(x => x.Bits) / 8;
            var known = image.Read(group.Key, buf.AsSpan(0, n)) == n;
            if (known && buf.AsSpan(0, n).ContainsAnyExcept((byte)0)) continue;
            yield return new
            {
                address = Hex(group.Key),
                evidence = !known ? "unknown" : image.Offset(new(group.Key)) == null ? "zero-fill" : "file zero",
                reads = reads.Take(8).Select(r => new { site = Hex(r.Pc), r.Bits }),
                candidates = group.Where(r => r.Store || r.Taken).Take(8).Select(r => new { site = Hex(r.Pc), kind = r.Store ? "store" : "address taken" })
            };
        }
    }
    IEnumerable<object> Statements(Image image)
    {
        var phis = analysis.Phis.ToLookup(p => p.Block);
        foreach (var b in graph.Blocks)
        {
            foreach (var phi in phis[b.Start])
                yield return new
                {
                    op = "phi",
                    block = Hex(b.Start),
                    result = Intern(phi.Id).Id,
                    location = phi.Name,
                    inputs = phi.Incoming.ToDictionary(p => p.Key, p => Intern(p.Value).Id)
                };
            foreach (var ins in b.Body)
            {
                var pc = ins.Address;
                var n = nodes[pc];
                var v = n.Instruction;
                var effect = analysis.Effects[pc];
                yield return new
                {
                    va = Hex(pc),
                    block = Hex(b.Start),
                    op = v.Opcode.ToString(),
                    prefixes = v.Prefixes.ToString(),
                    v.Width,
                    n.Barrier,
                    target = n.Target is ulong t ? Hex(t) : null,
                    callee = ins.IsCall && n.Target is ulong dest ? image.LabelAt(dest) : null,
                    operands = v.Args.Select(x => new
                    {
                        kind = x.Tag.ToString(),
                        x.Bits,
                        register = x.Register?.ToString(),
                        index = x.Index?.ToString(),
                        x.Scale,
                        x.Displacement,
                        rawHex = Hex(unchecked((ulong)x.Displacement)),
                        address = ins.Rip(x) is ulong resolved ? Hex(resolved) : null
                    }),
                    uses = effect.Reads.Zip(n.Inputs, (key, value) => new { key, value.Id }),
                    defs = effect.Writes.Zip(n.Outputs, (key, value) => new { key, value.Id }),
                    next = ins == b.Body[^1] ? b.Next.Select(Hex) : null
                };
            }
        }
    }
    public static Slice Render(Image image, JsonObject p, CancellationToken ct)
    {
        var entry = p.A("va", image.Entry);
        var args = new JsonObject { ["va"] = Hex(entry), ["length"] = p.N("length", 4096, 65536), ["limit"] = p.N("instructions", 192, 512) };
        var g = ControlFlow.Discover(image, args, ct, ceiling: image.FunctionRange(entry)?.End);
        var ir = new HirGraph(g, Ssa.Analyze(image, g, ct, true));
        return new("hir", Element(new { entry = Hex(entry), complete = g.Exits.Count == 0, rows = Page(ir.Statements(image), p.N("cursor", 0, int.MaxValue, 0), p.N("limit", 32, 256)) }));
    }
}

sealed partial class Readable
{
    public readonly HirGraph IR;
    public readonly Dictionary<ulong, (string Symbol, bool Value)> BooleanWrites = [];
    public readonly Dictionary<ulong, string> FlagJoins = [];
    public readonly HashSet<ulong> CompareCalls = [];
    public readonly Dictionary<ulong, ulong> Releases = [];
    public ulong? FrameSetup;
    public bool IsRelease(ulong pc) => Releases.ContainsKey(pc);
    public bool HasNameMap(ulong site) => renames.ContainsKey(site);
    public string? MergeTarget(ulong site)
    {
        if (!renames.TryGetValue(site, out var map)) return null;
        var v = IR[site].Instruction;
        if (!v.Plain || v.Args is not [{ Tag: OperandClass.Register } dst, var rhs]) return null;
        bool pure = v.Opcode switch
        {
            Opcode.MOV => rhs.Tag is OperandClass.Register or OperandClass.Constant,
            Opcode.LEA => !rhs.Indexed,
            Opcode.XOR => rhs.Register == dst.Register && rhs.Tag == OperandClass.Register,
            _ => false
        };
        return pure ? map.GetValueOrDefault(dst.Text) : null;
    }
    public bool IsZeroGuard(ulong pc, RegId? r)
        => IR[pc].Instruction.Opcode is Opcode.JZ or Opcode.JE && IR.Test(pc) is { Opcode: Opcode.TEST, Args: [var x, var y] } && x.Register == r && y.Register == r;
}

sealed partial class Readable
{
    public bool RequiresStackPointer() => a.Effects.Any(kv => kv.Key != FrameSetup && !kv.Value.Opaque &&
        !IR[kv.Key].Instruction.Args.Any(x => x.Tag == OperandClass.Unknown) &&
        kv.Value.Reads.Contains("RSP") && !Lines.ContainsKey(kv.Key) &&
        IR[kv.Key].Instruction.Args.Any(x => x.Register == RegId.RSP));
    public string? MoveToReceiver(ulong pc, ulong test)
    {
        if (IR[pc].Instruction is not { Opcode: Opcode.MOV, Args: [{ Register: RegId.RCX }, { Tag: OperandClass.Register } source] }) return null;
        return IsZeroGuard(test, source.Register) ? source.Text : null;
    }
    public Hir? PureSource(ulong pc)
    {
        var v = IR[pc].Instruction;
        if (MergeTarget(pc) == null) return null;
        var rhs = v.Args[1];
        return v.Opcode switch
        {
            Opcode.XOR => new Hir.Integer(0, v.Width),
            Opcode.MOV => new Hir.Atom(Value(pc, rhs), v.Width),
            Opcode.LEA when rhs.Register == RegId.RIP => new Hir.Atom(Hex(unchecked(pc + image.Decode(pc).Length + (ulong)rhs.Displacement))),
            Opcode.LEA => new Hir.Atom(rhs.Text, v.Width),
            _ => null
        };
    }
    public bool DataLoad(ulong pc, string name) => IR[pc].Instruction is { Opcode: Opcode.MOV, Args: [{ Register: RegId.RCX }, { Tag: OperandClass.Memory, Register: RegId.RSP }] } && a.Stack!.At(pc) == name;
    public Hir LoadSource(ulong pc) => new Hir.Atom(Value(pc, IR[pc].Instruction.Args[1]));
    public bool PointerLoad(ulong pc) => IR[pc].Instruction is { Opcode: Opcode.MOV, Args: [{ Register: RegId.RDX }, { Tag: OperandClass.Memory, Displacement: 0, Indexed: false } m] } && args.GetValueOrDefault(Id(pc, m.BaseReg))?.Type == "FString*";
    public bool Sum(ulong pc) => IR[pc].Instruction is { Opcode: Opcode.ADD, Args: [{ Register: RegId.EAX }, { Register: RegId.ECX, Tag: OperandClass.Register }] };
    public bool ComparesLengths(ulong branch) => IR[branch].Instruction.Opcode is Opcode.JE or Opcode.JZ &&
        IR.Test(branch) is { Opcode: Opcode.CMP, Args: [{ Register: RegId.EAX }, { Register: RegId.ECX, Tag: OperandClass.Register }] };
    public bool ZeroReturn(ulong pc) => IR[pc].Instruction is { Opcode: Opcode.TEST, Args: [{ Register: RegId.EAX }, { Register: RegId.EAX }] };
}

sealed partial class Readable
{
    public enum InputKind { Unknown, Parameter, StackAddress, MemberAddress, Literal, Result }
    public record Argument(InputKind Kind, string? Id = null, ulong? Site = null);
    public Argument Arg(ulong site, int k)
    {
        if ((uint)k >= Abi.Length) return new(InputKind.Unknown);
        var key = OriginId(Id(site, Abi[k]));
        if (args.TryGetValue(key, out var param)) return new(InputKind.Parameter, param.Name);
        if (!defs.TryGetValue(key, out var d)) return new(InputKind.Unknown);
        if (d.IsCall)
        {
            if (d.Target is ulong va && image.LifetimeAt(va)?.Kind == "FString::init" &&
               defs.TryGetValue(OriginId(Id(d.Address, "rcx")), out var receiver) && a.Stack!.At(receiver.Address) is { } storage &&
               receiver.Native().Opcode == Opcode.LEA) return new(InputKind.StackAddress, storage, d.Address);
            return new(InputKind.Result, null, d.Address);
        }
        var v = IR[d.Address].Instruction;
        if (v.Opcode == Opcode.LEA && v.Args is [_, { Register: RegId.RSP, Indexed: false }] && a.Stack!.At(d.Address) is { } slot)
            return new(InputKind.StackAddress, slot);
        if (v.Opcode == Opcode.LEA && v.Args is [_, { Register: RegId.RIP }] && literalSites.Contains(d.Address))
            return new(InputKind.Literal);
        if (memberSites.Contains(d.Address)) return new(InputKind.MemberAddress);
        return new(InputKind.Unknown);
    }
    readonly HashSet<ulong> literalSites = [], memberSites = [];
    public bool CanExpand(ulong pc) => lowered.TryGetValue(pc, out var n) && n.Destination == null && n.Value is Hir.Call && !Releases.ContainsKey(pc);
}
