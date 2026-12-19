using System.Text.Json.Nodes;
using static Wire;
using static PointerFlow;

record NativeArg(string Name, string Type, int Size, bool Pointer, Dictionary<long, string>? Enum = null);
record Prototype(string Name, string Result, int ReturnBytes, NativeArg[] Args, string Wrapper,string? OwnerPath=null,bool Discarded=false,bool Sret=false)
{
    public string Header => $"{Result} {Name}({string.Join(", ", Args.Select(a => a.Type + " " + a.Name))})";
}

sealed partial class Jmap
{
    // A reflected thunk also calls helpers. Require an explicit caller hint and
    // a real call edge. This is a suggested ABI, never an execution constraint.
    public Prototype Suggest(Image image, ulong wrapper, ulong target, string? pathHint, CancellationToken ct)
    {
        var m = FunctionAt(wrapper, pathHint) ?? throw new VmStop("Need a unique native UE wrapper or matching ue_method path");
        var graph = ControlFlow.Discover(image, new JsonObject { ["va"] = Hex(wrapper), ["limit"] = 256 }, ct,
            ceiling: image.FunctionRange(wrapper)?.End);
        if (!graph.Blocks.SelectMany(b => b.Body).Any(i => i.IsCall && i.Target == target))
            throw new VmStop("Wrapper has no direct call to requested native entry");
        using var doc = Read(m.Path);
        var owner = Identifier(m.Owner.Split('.').Last());
        List<NativeArg> args = [];
        if (!m.IsStatic) args.Add(new("self", owner + "*", 8, false));
        string result = "void";
        int bytes = 0; bool sret=false;
        if (doc.RootElement.TryGetProperty("properties", out var properties))
            foreach (var a in properties.EnumerateArray())
            {
                var flags = Str(a, "flags");
                if (!flags.Contains("CPF_Parm")) continue;
                int size = Int(a, "size");
                var path = TypeName(a);
                var type = Identifier(path.TrimEnd('*').Split('.').Last()) + (path.EndsWith('*') ? "*" : "");
                if (type == "Bool") type = "bool";
                if (type is "Float" or "Double" || Int(a, "array_dim", 1) != 1) throw new VmStop("Unsupported native ABI");
                if (flags.Contains("CPF_ReturnParm"))
                {
                    if (size is not (1 or 2 or 4 or 8) || Str(a, "type") == "StructProperty")
                    {
                        if(!UeLower.HiddenBuffer(image,wrapper,target,m.IsStatic,ct))
                            throw new VmStop("Possible hidden return buffer");
                        type=System.Text.RegularExpressions.Regex.Replace(path,@"/Script/\w+\.","");
                        if(!System.Text.RegularExpressions.Regex.IsMatch(type,@"^[\w<>, *]+$"))throw new VmStop("Possible hidden return buffer");
                        args.Insert(m.IsStatic?0:1,new("resultBuffer",type+"*",size,true));
                        sret=true;result=type;bytes=-1;
                        continue;
                    }
                    result = type;
                    bytes = size;
                    continue;
                }
                bool indirect = flags.Contains("CPF_OutParm") || flags.Contains("CPF_ReferenceParm") || size is not (1 or 2 or 4 or 8);
                Dictionary<long, string>? names = null;
                if (!indirect && Str(a, "type") == "EnumProperty" && entries.ContainsKey(path))
                {
                    using var e = Read(path);
                    if (e.RootElement.TryGetProperty("names", out var values))
                        names = values.EnumerateArray().Take(1024).GroupBy(x => x[1].GetInt64()).Where(g => g.Count() == 1)
                            .ToDictionary(g => g.Key, g => type + "::" + Identifier(g.First()[0].GetString()!.Split(':').Last()));
                }
                args.Add(new(Identifier(Str(a, "name")), type + (indirect ? "*" : ""), size, indirect, names));
            }
        return new(owner + "::" + Identifier(m.Name), result, bytes, args.ToArray(), Hex(wrapper),m.Owner,Sret:sret);
    }
}
