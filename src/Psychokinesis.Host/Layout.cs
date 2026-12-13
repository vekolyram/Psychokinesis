using System.Text.Json.Nodes;
using static Wire;

sealed partial class Jmap
{
    public bool IsRecord(string path)
    {
        if (!entries.ContainsKey(path)) return false;
        using var doc = Read(path);
        return Str(doc.RootElement, "type") is "Class" or "ScriptStruct";
    }
    public int RecordSize(string path)
    {
        using var doc = Read(path);
        return Int(doc.RootElement, "properties_size");
    }

    // Only inline structs occupy their own size in the enclosing object.
    public object Layout(JsonObject p, int cursor, int limit, CancellationToken ct)
    {
        string type = p.S("type");
        int depth = p.N("depth", 1, 4, 0);
        using var doc = Read(type);
        var root = doc.RootElement;
        string kind = Str(root, "type");
        if (kind is not ("Class" or "ScriptStruct" or "Function")) throw new VmStop("Expected a UE record or function");
        int size = Int(root, "properties_size"), raw = Int(root, "min_alignment");
        long? offset = p["offset"] == null ? null : checked((long)p.A("offset"));
        var chain = new List<string>();
        for (string t = type; t != "";)
        {
            if (chain.Count >= 128 || chain.Contains(t)) throw new VmStop("Invalid superclass chain");
            chain.Add(t);
            using var item = Read(t);
            t = Str(item.RootElement, "super_struct");
        }
        var flags = kind == "Function" ? Str(root, "function_flags") : null;
        var roles = new Dictionary<string, string>();
        if (kind == "Function" && root.TryGetProperty("properties", out var parms))
            foreach (var field in parms.EnumerateArray())
            {
                var f = Str(field, "flags");
                roles[Str(field, "name")] = f.Contains("CPF_ReturnParm") ? "return" :
                    f.Contains("CPF_OutParm") ? "out" : "parameter";
            }
        int scanned = 0;
        IEnumerable<object> Walk(string owner, int origin, string prefix, int level)
        {
            foreach (var f in Fields(owner))
            {
                ct.ThrowIfCancellationRequested();
                if (++scanned > 8192) throw new VmStop("Layout expansion limit. Reduce depth.");
                int at = checked(origin + f.Offset), end = checked(at + f.Size * f.Count);
                if (offset.HasValue && !(at <= offset && offset < end)) continue;
                var name = prefix + f.Name;
                yield return new
                {
                    path = name,
                    f.Owner,
                    offset = at,
                    endExclusive = end,
                    f.Size,
                    f.Count,
                    f.Mask,
                    f.Type,
                    level,
                    inBounds = at >= 0 && end > at && end <= size,
                    role = level == 0 ? roles.GetValueOrDefault(f.Name) : null
                };
                if (level < depth && f.Count == 1 && f.Type.StartsWith('/') && IsRecord(f.Type))
                    foreach (var nested in Walk(f.Type, at, name + ".", level + 1)) yield return nested;
            }
        }
        return new
        {
            type,
            kind,
            size,
            chain,
            flags,
            rawAlignment = raw,
            alignment = raw > 0 && (raw & (raw - 1)) == 0 ? (int?)raw : null,
            fields = Page(Walk(type, 0, "", 0), cursor, limit)
        };
    }
}
