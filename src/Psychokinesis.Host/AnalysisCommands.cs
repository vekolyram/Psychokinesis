using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using static Wire;

sealed partial class Image
{
    internal record Edit(string? Name, string? Type);
    readonly Dictionary<(ulong Va, string Symbol), Edit> edits = [];
    public Edit? Override(ulong va, string symbol) => edits.GetValueOrDefault((va, symbol));
    public object EditSymbol(JsonObject p)
    {
        var va = p.A("va");
        if (Find(va)?.Execute != true) throw new VmStop("Expected executable VA");
        var symbol = p.S("symbol", "$function");
        static bool Identifier(string name) => Regex.IsMatch(name, @"\A[A-Za-z_]\w{0,95}\z", RegexOptions.CultureInvariant);
        if (symbol != "$function" && !Identifier(symbol)) throw new VmStop("Use the original symbol ID");
        var key = (va, symbol);
        if (p.B("clear")) return new { removed = edits.Remove(key) };
        var old = Override(va, symbol);
        var name = p["name"]?.GetValue<string>() ?? old?.Name;
        var type = p["type"]?.GetValue<string>() ?? old?.Type;
        if (name == null && type == null) throw new VmStop("Supply name, type or clear");
        if (name != null && (!Identifier(name) || name is "return" or "if" or "else" or "while" or "do" or "for" or "break" or "goto" or "true" or "false" or "void" or "int" or "bool" || edits.Any(x => x.Key != key && x.Value.Name == name &&
            (x.Key.Va == va || symbol == "$function" && x.Key.Symbol == "$function")))) throw new VmStop("Invalid or duplicate name");
        if (type != null && (type.Length > 128 || type.Any(char.IsControl) || !Regex.IsMatch(type, @"\A(?:const )?[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*(?:<[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)?>)?[*&]*\z")))
            throw new VmStop("Invalid type spelling");
        if (old == null && edits.Count >= 4096) throw new VmStop("EditLimit");
        edits[key] = new(name, type);
        return new { va = Hex(va), symbol, name, type };
    }
    public object Edits(JsonObject p) => Page(edits.Where(e => p["va"] == null || e.Key.Va == p.A("va"))
        .OrderBy(e => e.Key.Va).ThenBy(e => e.Key.Symbol).Select(e => new { va = Hex(e.Key.Va), symbol = e.Key.Symbol, e.Value.Name, e.Value.Type }),
        p.N("cursor", 0, int.MaxValue, 0), p.N("limit", 64, 256));
    public string? LabelAt(ulong va) => Override(va, "$function")?.Name ?? KnownNames(va).FirstOrDefault();
    public bool HasEdits(ulong va) => edits.Keys.Any(e => e.Va == va);
}

static class MemoryCommands
{
    public static object Read(Image image, State s, JsonObject p, Func<int> pages)
    {
        var address = p.A("address");
        int n = p.N("length", 64, 4096);
        var bytes = new byte[n]; var known = new byte[n];
        var mem = new Memory(image, s, pages);
        for (int k = 0; k < n; k++)
        {
            var value = mem.Read(checked(address + (ulong)k), 8);
            bytes[k] = (byte)value.Value; known[k] = (byte)value.Known;
        }
        return new { address = Hex(address), length = n, hex = Convert.ToHexString(bytes), knownMask = Convert.ToHexString(known) };
    }
    public static object Patch(Image image, State s, JsonObject p, Func<int> pages)
    {
        var address = p.A("address");
        var text = p.S("hex");
        if (text.Length is 0 or > 8192 || text.Length % 2 != 0 || !text.All(Uri.IsHexDigit)) throw new VmStop("Expected 1..4096 hex bytes");
        var bytes = Convert.FromHexString(text);
        var vm = new Vm(image, s, pages);
        vm.Rewind();
        for (int i = 0; i < bytes.Length; i++) vm.Mem.Validate(checked(address + (ulong)i), 8);
        for (int i = 0; i < bytes.Length; i++) vm.Mem.Write(checked(address + (ulong)i), Memory.Num(bytes[i], 8, Origin.Patch), Origin.Patch);
        return new { address = Hex(address), written = bytes.Length };
    }
}
