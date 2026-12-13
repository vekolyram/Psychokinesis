using System.IO.MemoryMappedFiles;
using System.Text.Json;
using static Wire;

interface IReversePlugin : IDisposable
{
    string Name { get; }
    object Info();
}
record Field(string Owner, string Name, int Offset, int Size, int Count, int Mask, string Type);
sealed partial class Jmap : IReversePlugin
{
    public string Name => "ue-jmap";
    readonly record struct Item(long Pos, int Length);
    readonly Dictionary<string, Item> entries = new(StringComparer.Ordinal);
    readonly Dictionary<ulong, List<string>> functions = [];
    readonly Dictionary<ulong,Item> tables=[];
    readonly FileStream source;
    readonly Image? image;
    ulong? original;
    string sourceName = "";
    int classes, structs, methods, unbound, properties;
    public object Coverage(CancellationToken ct) => image!.Coverage(functions.Keys, ct);
    public object Info() => new
    {
        plugin = Name,
        sourceName,
        originalBase = original.HasValue ? Hex(original.Value) : null,
        objects = entries.Count,
        classes,
        structs,
        methods,
        properties,
        unbound,
        distinctCodeAddresses = functions.Count,
        binding = "RVA + executable section; build identity not asserted"
    };
    public Jmap(Image? image, string path, CancellationToken ct)
    {
        this.image = image;
        source = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try { Index(ct); } catch { source.Dispose(); throw; }
    }
    // The mapping is scoped to ingestion. Only paths and byte ranges survive.
    unsafe void Index(CancellationToken ct)
    {
        int length = checked((int)source.Length);
        using var map = MemoryMappedFile.CreateFromFile(source, null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, true);
        using var view = map.CreateViewAccessor(0, length, MemoryMappedFileAccess.Read);
        byte* ptr = null;
        view.SafeMemoryMappedViewHandle.AcquirePointer(ref ptr);
        try
        {
            var r = new Utf8JsonReader(new ReadOnlySpan<byte>(ptr, length));
            if (!r.Read() || r.TokenType != JsonTokenType.StartObject) throw new JsonException();
            var pending = new List<(string, ulong)>();
            while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
            {
                var key = r.GetString();
                r.Read();
                if (key == "metadata")
                {
                    using var meta = JsonDocument.ParseValue(ref r);
                    sourceName = Str(meta.RootElement, "source");
                }
                else if (key == "image_base_address") original = Address(r.GetString()!);
                else if (key == "objects" && r.TokenType == JsonTokenType.StartObject)
                {
                    while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
                    {
                        ct.ThrowIfCancellationRequested();
                        var path = r.GetString()!;
                        r.Read();
                        var start = r.TokenStartIndex;
                        using var doc = JsonDocument.ParseValue(ref r);
                        entries.Add(path, new(start, checked((int)(r.BytesConsumed - start))));
                        var obj = doc.RootElement;
                        switch (Str(obj, "type"))
                        {
                            case "Class": classes++; break;
                            case "ScriptStruct": structs++; break;
                            case "Function":
                                methods++;
                                if (Str(obj, "func") is { Length: > 0 } func) pending.Add((path, Address(func)));
                                else unbound++;
                                break;
                        }
                        if (obj.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Array)
                            properties += props.GetArrayLength();
                    }
                }
                else if(key=="vtables" && r.TokenType==JsonTokenType.StartObject)
                {
                    while(r.Read() && r.TokenType==JsonTokenType.PropertyName)
                    {
                        ct.ThrowIfCancellationRequested();
                        var address=r.GetString()!;
                        r.Read();
                        long pos=r.TokenStartIndex;
                        r.Skip();
                        if(address.StartsWith("0x") && ulong.TryParse(address.AsSpan(2),System.Globalization.NumberStyles.HexNumber,null,out var va))
                            tables[va]=new(pos,checked((int)(r.BytesConsumed-pos)));
                    }
                }
                else r.Skip();
            }
            if (entries.Count == 0 || r.TokenType != JsonTokenType.EndObject || r.Read()) throw new JsonException("Invalid jmap");
            foreach (var (path, a) in pending)
            {
                if (image == null || original == null || a - original.Value >= image.Size) { unbound++; continue; }
                ulong va = image.Base + (a - original.Value);
                if (image.Find(va)?.Execute != true) { unbound++; continue; }
                if (!functions.TryGetValue(va, out var names)) functions[va] = names = [];
                names.Add(path);
            }
        }
        finally { view.SafeMemoryMappedViewHandle.ReleasePointer(); }
    }
    public List<string> Candidates(ulong va) => functions.TryGetValue(va, out var names) ? names : [];
    public List<string> Names(ulong va) => functions.ContainsKey(va) && image?.Boundary(va) == "runtime-entry" ? Candidates(va) : [];
    static string Str(JsonElement e, string k) => e.TryGetProperty(k, out var p) ? p.ToString() : "";
    static int Int(JsonElement e, string k, int fallback = 0) => e.TryGetProperty(k, out var p) ? p.GetInt32() : fallback;
    static string TypeName(JsonElement p)
    {
        string kind = Str(p, "type").Replace("Property", "");
        return kind switch
        {
            "Struct" => Str(p, "struct"),
            "Enum" => Str(p, "enum"),
            "Object" or "Class" => Str(p, "property_class") + "*",
            "WeakObject" or "SoftObject" or "LazyObject" => "T" + kind + "Ptr<" + Str(p, "property_class") + ">",
            "Array" or "Optional" => "T" + kind + "<" + TypeName(p.GetProperty("inner")) + ">",
            "Set" => "TSet<" + TypeName(p.GetProperty("key_prop")) + ">",
            "Map" => "TMap<" + TypeName(p.GetProperty("key_prop")) + ", " + TypeName(p.GetProperty("value_prop")) + ">",
            "Str" => "FString",
            "Name" => "FName",
            "Text" => "FText",
            "Int" => "int32",
            "Byte" => "uint8",
            _ => kind
        };
    }
    JsonDocument Read(string path)
    {
        if (!entries.TryGetValue(path, out var item)) throw new KeyNotFoundException("Unknown jmap path " + path);
        return ReadItem(item);
    }
    JsonDocument ReadItem(Item item)
    {
        byte[] data = new byte[item.Length];
        for (int i = 0; i < data.Length;)
        {
            int n = RandomAccess.Read(source.SafeFileHandle, data.AsSpan(i), item.Pos + i);
            if (n == 0) throw new EndOfStreamException();
            i += n;
        }
        return JsonDocument.Parse(data);
    }
    public IEnumerable<Field> Fields(string path)
    {
        HashSet<string> seen = [];
        while (path != "")
        {
            if (!seen.Add(path)) throw new InvalidDataException("Inheritance cycle");
            using var doc = Read(path);
            var o = doc.RootElement;
            if (o.TryGetProperty("properties", out var props))
                foreach (var prop in props.EnumerateArray())
                {
                    int mask = Int(prop, "field_mask");
                    yield return new(path, Str(prop, "name"), checked(Int(prop, "offset") + Int(prop, "byte_offset")),
                        Int(prop, "size"), Int(prop, "array_dim", 1), mask == 255 ? 0 : mask, TypeName(prop));
                }
            path = Str(o, "super_struct");
        }
    }
    public object Describe(string path)
    {
        using var doc = Read(path);
        var obj = doc.RootElement;
        string raw = Str(obj, "func");
        ulong? va = image != null && raw != "" && original.HasValue && Address(raw) - original.Value < image.Size
            ? image.Base + (Address(raw) - original.Value) : null;
        return new
        {
            path,
            kind = Str(obj, "type"),
            parent = Str(obj, "super_struct"),
            size = Int(obj, "properties_size"),
            alignment = Int(obj, "min_alignment"),
            candidateVa = va.HasValue ? Hex(va.Value) : null,
            boundary = va.HasValue ? image!.Boundary(va.Value) : null,
            functionVa = va.HasValue && Names(va.Value).Contains(path) ? Hex(va.Value) : null
        };
    }
    // Permit a boundary between an acronym and a following title-case word.
    static bool Boundary(string s, int i) => i == 0 || i == s.Length ||
        !char.IsLetterOrDigit(s[i - 1]) || !char.IsLetterOrDigit(s[i]) ||
        char.IsUpper(s[i]) && (!char.IsUpper(s[i - 1]) || i + 1 < s.Length && char.IsLower(s[i + 1]));

    static bool ContainsTerm(string s, string q)
    {
        for (int i = 0; (i = s.IndexOf(q, i, StringComparison.OrdinalIgnoreCase)) >= 0; i++)
            if (Boundary(s, i) && Boundary(s, i + q.Length)) return true;
        return false;
    }
    public IEnumerable<string> Search(string q, bool token) => entries.Keys.Where(k =>
        token && q.Length != 0 ? ContainsTerm(k, q) : k.Contains(q, StringComparison.OrdinalIgnoreCase));
    public void Dispose() => source.Dispose();
}
