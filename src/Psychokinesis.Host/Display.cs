using System.Text.RegularExpressions;

sealed partial class Readable
{
    readonly bool hasAliases;
    readonly ulong entryVa;
    Prototype? UserPrototype()
    {
        int last = Abi.Length - 1;
        while (last >= 0 && image.Override(entryVa, "arg" + last) == null) last--;
        if (last < 0) return null;
        var args = Enumerable.Range(0, last + 1).Select(i => new NativeArg("arg" + i, "unknown", 0, false)).ToArray();
        return new($"sub_{entryVa:x}", "unknown", -1, args, "manual");
    }
    Prototype ApplyResult(Prototype? sig, string type)
    {
        int width = type switch
        {
            "bool" or "u8" or "i8" or "char" => 1,
            "u16" or "i16" => 2,
            "u32" or "i32" or "int" => 4,
            "u64" or "i64" => 8,
            "void" => 0,
            _ when type.EndsWith('*') || type.EndsWith('&') => 8,
            _ => -1
        };
        sig ??= new($"sub_{entryVa:x}", "unknown", -1, [], "manual");
        return sig with { Result = type, ReturnBytes = width, Discarded = width == 0 };
    }
    NativeArg ApplyType(NativeArg arg)
    {
        if (image.Override(entryVa, arg.Name)?.Type is not { } type) return arg;
        var size = type.TrimEnd('*') switch
        {
            "bool" or "u8" or "i8" or "char" => 1,
            "u16" or "i16" => 2,
            "u32" or "i32" or "int" or "float" => 4,
            "u64" or "i64" or "double" => 8,
            "FString" => 16,
            _ => type == arg.Type ? arg.Size : 0
        };
        return arg with { Type = type, Pointer = type.EndsWith('*'), Size = size, Enum = null };
    }
    public string LocalDisplayType(string name, string type) => image.Override(entryVa, name)?.Type ?? type;
    public string? Header
    {
        get
        {
            var edit = image.Override(entryVa, "$function");
            if (edit == null && Signature?.Wrapper != "manual") return Signature?.Header;
            var parameters = Signature == null ? "..." : string.Join(", ", Signature.Args.Select(x => x.Type + " " + x.Name));
            if (Signature?.Wrapper == "manual") parameters = parameters.Length == 0 ? "..." : parameters + ", ...";
            return $"{edit?.Type ?? Signature?.Result ?? "unknown"} {edit?.Name ?? Signature?.Name ?? $"sub_{entryVa:x}"}({parameters})";
        }
    }
    public IEnumerable<object> Symbols()
    {
        foreach (var arg in Signature?.Args ?? [])
            yield return new { id = arg.Name, type = arg.Type, name = image.Override(entryVa, arg.Name)?.Name ?? arg.Name };
        foreach (var slot in Locals().Take(48))
            yield return new { id = slot.Name, type = LocalDisplayType(slot.Name, slot.Type), name = image.Override(entryVa, slot.Name)?.Name ?? slot.Name };
    }
    // Transitional backend atoms can contain several machine operands. Apply
    // presentation aliases only at the last boundary, after all passes.
    static readonly Regex Tokens = new("\"[^\"]*\"|/\\*.*?\\*/|//.*|(?<![.>:\\w])[_a-zA-Z]\\w*");
    HashSet<string>? editable;
    public string Display(ulong pc, string line)
    {
        line = Rename(pc, line);
        if (!hasAliases) return line;
        editable ??= (Signature?.Args ?? []).Select(a => a.Name).Concat(Locals().Select(l => l.Name)).ToHashSet();
        return Tokens.Replace(line, m => editable.Contains(m.Value) ? image.Override(entryVa, m.Value)?.Name ?? m.Value : m.Value);
    }
}
