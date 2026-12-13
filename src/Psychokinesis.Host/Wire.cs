using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Psychokinesis.Engine;

static class Wire
{
    public static string Hex(ulong v) => "0x" + v.ToString("x");
    public static ulong Address(string s) => s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
        ? ulong.Parse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)
        : ulong.Parse(s, NumberStyles.None, CultureInfo.InvariantCulture);
    public static string S(this JsonObject p, string key, string? fallback = null) =>
        p[key]?.GetValue<string>() ?? fallback ?? throw new ArgumentException("Missing " + key);
    public static int N(this JsonObject p, string key, int fallback, int max, int min = 1)
    {
        int n = p[key]?.GetValue<int>() ?? fallback;
        return n >= min && n <= max ? n : throw new ArgumentOutOfRangeException(key);
    }
    public static ulong A(this JsonObject p, string key, ulong? fallback = null) =>
        p[key] is { } node ? Address(node.ToString()) : fallback ?? throw new ArgumentException("Missing " + key);
    public static bool B(this JsonObject p, string key) => p[key]?.GetValue<bool>() ?? false;
    public static object? Show(Word? w) => w == null ? null : new
    {
        bits = w.Bits,
        value = w.Concrete ? Hex(w.Value) : null,
        knownMask = Hex(w.Known),
        knownValue = Hex(w.Value),
        source = ((Origin)w.Source).ToString(),
        formula = w.Formula
    };
    public static object? ShowEvent(Trace? e) => e == null ? null : new
    {
        kind = e.Kind,
        va = Hex(e.Va),
        ir = e.Ir,
        detail = e.Detail,
        call = e.Call,
        module = e.Module,
        address = Hex(e.Address),
        old = Show(e.Old),
        value = Show(e.Value),
        taken = e.Taken,
        field = e.Field
    };
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    public static JsonElement Element(object? data) => JsonSerializer.SerializeToElement(data, Json);
    public static object Page(IEnumerable<object?> rows, int start, int limit)
    {
        List<JsonElement> values = [];
        int used = 0;
        foreach (var row in rows.Skip(start).Take(limit + 1))
        {
            var item = Element(row);
            int size = System.Text.Encoding.UTF8.GetByteCount(item.GetRawText()) + 1;
            if (size > 30000) throw new InvalidDataException("Row exceeds output budget");
            if (values.Count >= limit || used + size > 30000) return new { items = values, next = start + values.Count };
            values.Add(item); used += size;
        }
        return new { items = values, next = (int?)null };
    }
}
record Slice(string Kind, JsonElement Data);
