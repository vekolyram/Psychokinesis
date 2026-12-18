using System.Text.Json.Nodes;
using static Wire;

// Plugin facts are separate from instruction text and never passed as commands.
record ReflectedMethod(string Path, string Owner, string Name, bool IsStatic, bool ReturnOnly, Field? Result, Field? SingleObject);
interface IPseudocodeProvider
{
    ReflectedMethod? FunctionAt(ulong va);
    string? Container(Field field);
    Field? ContainerField(Field field, long offset, int width);
    string Member(Field field);
}

sealed partial class Jmap : IPseudocodeProvider
{
    public ReflectedMethod? FunctionAt(ulong va) => FunctionAt(va,null);
    internal ReflectedMethod? FunctionAt(ulong va, string? path)
    {
        var names = Names(va);
        if (path == null ? names.Count != 1 : !names.Contains(path)) return null;
        var name = path ?? names[0];
        using var doc = Read(name);
        var o = doc.RootElement;
        var flags = Str(o, "function_flags");
        var owner = Str(o, "outer");
        if (!flags.Contains("FUNC_Native") || !IsRecord(owner)) return null;
        Field? result = null;
        if (o.TryGetProperty("properties", out var props))
            foreach (var prop in props.EnumerateArray())
                if (Str(prop, "flags").Contains("CPF_ReturnParm"))
                {
                    result = new(name, Str(prop, "name"), Int(prop, "offset"), Int(prop, "size"),
                        Int(prop, "array_dim", 1), 0, TypeName(prop));
                    break;
                }
        Field? argument = null;
        if (result == null && props.ValueKind == System.Text.Json.JsonValueKind.Array && props.GetArrayLength() == 1)
        {
            var a = props[0];
            var flagsA = Str(a, "flags");
            if (Str(a, "type") == "ObjectProperty" && Int(a, "size") == 8 && Int(a, "array_dim", 1) == 1 &&
                flagsA.Contains("CPF_Parm") && !flagsA.Contains("CPF_OutParm") &&
                !flagsA.Contains("CPF_ReferenceParm") && IsRecord(Str(a, "property_class")))
                argument = new(name, Str(a, "name"), Int(a, "offset"), 8, 1, 0, TypeName(a));
        }
        return new(name, owner, name[(name.LastIndexOf(':') + 1)..], flags.Contains("FUNC_Static"),
            result != null && props.GetArrayLength() == 1, result, argument);
    }

    public string Member(Field field) => $"{field.Owner}.{field.Name} ({field.Type})";
    public Field? ContainerField(Field field, long offset, int width)
    {
        if (field.Mask != 0 || field.Size != 16 || Container(field) != "TArray") return null;
        Field Part(string name, int size, string type) => new(field.Owner, field.Name + "." + name,
            (int)offset, size, 1, 0, type);
        return (offset - field.Offset, width) switch
        {
            (0, 8) => Part("Data", 8, field.Type[7..^1] + "*"),
            (8, 4 or 0) => Part("Num", 4, "int32"),
            (12, 4 or 0) => Part("Max", 4, "int32"),
            _ => null
        };
    }
    public string? Container(Field f)
    {
        if (f.Count != 1) return null;
        foreach (string kind in new[] { "TArray", "TMap", "TSet" })
            if (f.Type.StartsWith(kind + "<", StringComparison.Ordinal)) return kind;
        return null;
    }
}

sealed partial class PointerFlow
{
    sealed record Edge(ulong Site, ulong? Target, Value?[] Args, Node? Child);
    sealed record Access(ulong Site, Value Pointer, bool Write, int Bytes);
    internal record CopyEvidence(ulong Site,ulong Source,string Type);
    internal record Projection(string Name, string? ResultType, string? Container, string? Code,
        string? Source, object[] Evidence, Dictionary<string, string> Roles)
    {
        internal CopyEvidence? Copy { get; init; }
    }
    IPseudocodeProvider? provider => ue;
    readonly Dictionary<Value, string> inferred = [];
    readonly HashSet<Value> ambiguous = [];
    sealed record Binding(ulong Load, ulong Call, Value Slot, Field Param);
    Binding? binding;
    bool probing;
    static string StackLoad(ulong site) => "slot@" + Hex(site);

    // A single by-value UObject parameter. Both FFrame decoder arms must
    // pass the same local by address, then reload it into RDX for this.
    Node AnalyzeRoot(ulong entry, int depth)
    {
        var args = Inputs(entry);
        Node Normal() => Analyze(entry, depth, args)!;
        if (options["arg_types"] != null || provider?.FunctionAt(entry) is not
            { IsStatic: false, SingleObject: Field param }) return Normal();
        probing = true;
        var probe = Analyze(entry, 0, args)!;
        probing = false;
        var graph = graphs[entry];
        if (probe.Gaps.Length == 0)
            foreach (var join in graph.Blocks)
            {
                var pred = graph.Blocks.Where(b => b.Next.Contains(join.Start)).ToArray();
                if (pred.Length != 2 || pred.Any(b => b.Next.Count != 1)) continue;
                var prev = pred.Select(b => probe.Calls.LastOrDefault(c => b.Body.Any(i => i.Address == c.Site))).ToArray();
                if (prev.Any(c => c?.Target == null || c.Args[0] != args[1])) continue;
                var a = prev[0]!;
                var b = prev[1]!;
                if (a.Target == b.Target) continue;
                Value? slot = a.Args[2] != null && a.Args[2] == b.Args[1] ? a.Args[2] :
                    b.Args[2] != null && b.Args[2] == a.Args[1] ? b.Args[2] : null;
                if (slot == null || !slot.Root.StartsWith("sp@")) continue;
                var call = probe.Calls.FirstOrDefault(c => join.Body.Any(i => i.Address == c.Site));
                if (call?.Target == null || call.Args[0] != args[0]) continue;
                bool Overwritten(ulong start, ulong end) => probe.Accesses.Any(x => x.Site >= start && x.Site < end &&
                    x.Write && x.Pointer.Root == slot.Root && x.Pointer.Offset < slot.Offset + 8 && x.Pointer.Offset + x.Bytes > slot.Offset);
                if (pred.Select((block, k) => Overwritten(prev[k]!.Site, block.Body[^1].Address + 1)).Any(x => x) ||
                    Overwritten(join.Start, call.Site)) continue;
                var loads = probe.Accesses.Where(x => x.Site >= join.Start && x.Site < call.Site && x.Pointer == slot &&
                    x.Bytes == 8 && !x.Write).ToArray();
                if (loads.Length != 1 || call.Args[1]?.Root != StackLoad(loads[0].Site)) continue;
                binding = new(loads[0].Site, call.Site, slot, param);
                break;
            }
        memo.Clear();
        return Normal();
    }

    void Constrain(Value? ptr, string type)
    {
        if (ptr == null || ambiguous.Contains(ptr)) return;
        if (inferred.TryGetValue(ptr, out var old) && old != type)
        { inferred.Remove(ptr); ambiguous.Add(ptr); }
        else inferred[ptr] = type;
    }

    Dictionary<string, string> TypesAt(Value?[] args)
    {
        var types = new Dictionary<string, string>();
        for (int i = 0; i < args.Length; i++)
            if (args[i] is Value v)
            {
                if (inferred.TryGetValue(v, out var t)) types[Args[i]] = t;
                else if (v.Offset == 0 && v.Type != null) types[Args[i]] = v.Type + "*";
            }
        return types;
    }

    static bool At(Node n, Value p, int offset, bool write, int size) =>
        n.Accesses.Any(a => a.Write == write && a.Bytes == size && a.Pointer == p.Shift(offset));

    internal static string Identifier(string s) =>
        new(s.Select(c => char.IsAsciiLetterOrDigit(c) || c == '_' ? c : '_').ToArray());

    // Infer backwards from the reflected result slot through a verified
    // transfer, then forward into a helper operating on that same address.
    Projection? Infer(Node root)
    {
        if (provider?.FunctionAt(root.Entry) is not ReflectedMethod method) return null;
        var roles = new Dictionary<string, string>();
        var facts = new List<object>();
        Field? output = method.Result;
        var kind = output == null ? null : provider.Container(output);
        string name = Identifier(method.Owner.Split('.').Last()) + "::" + Identifier(method.Name);
        string? code = null, global = null;
        CopyEvidence? transfer=null;
        Projection Summary() => new(name, output?.Type, kind, code, global, facts.ToArray(), roles){Copy=transfer};
        if (binding is { } arg)
        {
            roles[Hex(arg.Load)] = $"{arg.Param.Type} {Identifier(arg.Param.Name)}";
            roles[Hex(arg.Call)] = $"this, {Identifier(arg.Param.Name)}";
            facts.Add(new
            {
                kind = "objectArgument",
                site = Hex(arg.Call),
                load = Hex(arg.Load),
                slot = arg.Slot.Show(),
                arg.Param.Name,
                arg.Param.Type,
                register = "rdx"
            });
        }
        if (output == null || root.Arguments[2] is not Value slot) return Summary();
        var pointer = output.Type + "*";
        Constrain(slot, pointer);
        facts.Add(new { kind = "reflection", method.Path, output.Type, output.Size, slot = "r8" });
        if (kind == null || root.Gaps.Length != 0) return Summary();

        foreach (var produce in root.Calls)
        {
            if (produce.Child is not Node builder || builder.Returned is not Value temp ||
                !temp.Root.StartsWith("sp@") || produce.Args[0] != temp) continue;
            var moves = root.Calls.Where(c => c.Site > produce.Site && c.Args[0] == slot && c.Args[1] == temp &&
                c.Child is Node m && m.Returned == slot && At(m, temp, 0, false, 8) && At(m, slot, 0, true, 8) &&
                At(m, temp, 0, true, 8)).ToArray();
            if (moves.Length != 1) continue;
            var move = moves[0];
            Constrain(temp, pointer);
            roles[Hex(produce.Site)] = $"build {output.Type} in {temp.Show()}";
            roles[Hex(move.Site)] = $"transfer {temp.Show()} to result";
            facts.Add(new
            {
                kind = "resultTransfer",
                producer = Hex(builder.Entry),
                slot = temp.Show(),
                via = Hex(move.Child!.Entry),
                site = Hex(move.Site)
            });

            // Require an independent size/layout match before assigning a
            // container type to global memory. Do not treat any helper call
            // taking two addresses as evidence of a container copy.
            if (kind is not ("TMap" or "TSet") || output.Size != 80 || builder.Calls.Count != 1) continue;
            var copy = builder.Calls[0];
            if (copy.Child is not Node helper || copy.Args[0] != temp || helper.Returned != temp ||
                copy.Args[1] is not { Offset: 0 } src || !src.Root.StartsWith("0x") ||
                image.Find(Address(src.Root)) is not { Execute: false } ||
                !At(builder, temp, 0, true, 8) || !At(builder, temp, 0x30, true, 4) ||
                !At(builder, temp, 0x48, true, 4)) continue;
            int[] offsets = [0x30, 0x34, 0x48];
            if (!offsets.All(off => At(helper, src, off, false, 4) && At(helper, temp, off, true, 4)) ||
                !At(helper, src, 0, false, 8) || !At(helper, src, 8, false, 4)) continue;
            Constrain(src, pointer);
            global = src.Root;
            roles[Hex(copy.Site)] = $"copy {output.Type} from {global}";
            facts.Add(new
            {
                kind = "containerCopy",
                site = Hex(copy.Site),
                target = Hex(helper.Entry),
                source = global,
                destination = temp.Show(),
                matchingOffsets = offsets,
                size = output.Size
            });
            var type = System.Text.RegularExpressions.Regex.Replace(output.Type, @"/Script/[A-Za-z0-9_]+\.", "");
            if (method.IsStatic && method.ReturnOnly && builder.Accesses.All(a => !a.Write || a.Pointer.Root == temp.Root)
                && type.All(c => char.IsAsciiLetterOrDigit(c) || "_<>, *".Contains(c)))
            {
                transfer=new(copy.Site,Address(global),type);
                var label = "global_" + global[2..];
                code = $"{type} {name}()\n{{\n    {type} result;\n    result = {label};\n    return result;\n}}";
            }
            break;
        }
        return Summary();
    }

    public static Projection? Project(Image image, Jmap? ue, JsonObject p, ControlFlow.Graph graph, CancellationToken ct)
    {
        if (ue == null) throw new VmStop("semantic requires a jmap handle");
        var flow = new PointerFlow(image, ue, p, ct);
        flow.graphs.Add(graph.Entry, graph);
        var root = flow.AnalyzeRoot(graph.Entry, p.N("depth", 2, 4, 0));
        return flow.Infer(root);
    }
}
