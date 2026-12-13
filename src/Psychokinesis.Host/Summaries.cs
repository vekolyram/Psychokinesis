using System.Reflection.PortableExecutable;
using System.Text;
using System.Text.Json.Nodes;
using Psychokinesis.Engine;
using static Wire;

record ImportSymbol(string Dll, string Name, ulong Slot, ulong Unbound);

// Resolve only the queried IAT cell. Accept normal PE32+ named imports with
// matching, unbound lookup and address entries. Never open the named library.
sealed class ImportTable(Image image, DirectoryEntry directory)
{
    readonly Dictionary<ulong, ImportSymbol?> cache = [];
    string? Text(ulong rva)
    {
        if (rva >= image.Size) return null;
        Span<byte> buf = stackalloc byte[128];
        var bytes = buf[..image.Read(image.Base + rva, buf)];
        int n = bytes.IndexOf((byte)0);
        if (n <= 0) return null;
        foreach (byte c in bytes[..n]) if (c < 32 || c > 126) return null;
        return Encoding.ASCII.GetString(bytes[..n]);
    }
    ImportSymbol? Lookup(ulong slot)
    {
        if (directory.RelativeVirtualAddress <= 0 || directory.Size < 20 || slot - image.Base >= image.Size) return null;
        Span<byte> desc = stackalloc byte[20], cell = stackalloc byte[8];
        uint lookup = 0, name = 0;
        ulong delta = 65536 * 8;
        for (int i = 0; i < Math.Min(directory.Size / 20, 1024); i++)
        {
            ulong rva = (uint)directory.RelativeVirtualAddress + (ulong)i * 20;
            if (rva + 20 > image.Size || image.Read(image.Base + rva, desc) != 20) return null;
            uint dllName = BitConverter.ToUInt32(desc[12..]), iat = BitConverter.ToUInt32(desc[16..]);
            if (iat == 0 || dllName == 0) break;
            ulong distance = slot - image.Base - iat;
            if (distance % 8 != 0 || distance >= delta) continue;
            delta = distance;
            name = dllName;
            lookup = BitConverter.ToUInt32(desc);
            if (lookup == 0) lookup = iat;
        }
        if (lookup == 0 || lookup + delta + 8 > image.Size) return null;
        // Check the nearest descriptor in bounded chunks. A null lookup
        // before the requested cell means the slot is outside this import.
        Span<byte> block = stackalloc byte[1024];
        ulong value = 0;
        for (ulong j = 0; j <= delta;)
        {
            int n = (int)Math.Min((ulong)block.Length, delta + 8 - j);
            if (image.Read(image.Base + lookup + j, block[..n]) != n) return null;
            for (int k = 0; k < n; k += 8)
            {
                value = BitConverter.ToUInt64(block[k..]);
                if (value == 0) return null;
            }
            j += (uint)n;
        }
        if (image.Read(slot, cell) != 8 || BitConverter.ToUInt64(cell) != value) return null;
        return Text(name) is string dll && Symbol(value) is string symbol ? new(dll, symbol, slot, value) : null;
    }
    string? Symbol(ulong value) => (value >> 63) != 0 ? $"#{value & 65535}" :
        value < image.Size ? Text(value + 2) : null;

    public void ForModules(Dictionary<string, Image> modules, Action<ImportSymbol> bind)
    {
        if (directory.RelativeVirtualAddress <= 0) return;
        Span<byte> row = stackalloc byte[20], word = stackalloc byte[8];
        int budget = 65536;
        for (int i = 0; i < Math.Min(directory.Size / 20, 1024); i++)
        {
            ulong rva = (uint)directory.RelativeVirtualAddress + (ulong)i * 20;
            if (rva + 20 > image.Size || image.Read(image.Base + rva, row) != 20) throw new VmStop("Invalid imports");
            uint name = BitConverter.ToUInt32(row[12..]), iat = BitConverter.ToUInt32(row[16..]);
            if (name == 0 || iat == 0) break;
            if (Text(name) is not string dll || !modules.ContainsKey(dll)) continue;
            uint lookup = BitConverter.ToUInt32(row);
            if (lookup == 0) lookup = iat;
            for (ulong j = 0; ; j += 8)
            {
                if (--budget < 0 || lookup + j + 8 > image.Size || iat + j + 8 > image.Size ||
                    image.Read(image.Base + lookup + j, word) != 8) throw new VmStop("Invalid import table");
                ulong raw = BitConverter.ToUInt64(word);
                if (raw == 0) break;
                ulong slot = image.Base + iat + j;
                if (slot % 8 != 0 || image.Read(slot, word) != 8 || BitConverter.ToUInt64(word) != raw)
                    throw new VmStop("Expected an unbound AMD64 import table");
                if (Symbol(raw) is string symbol) bind(new(dll, symbol, slot, raw));
            }
        }
    }
    public ImportSymbol? At(Instruction ins)
    {
        if (!ins.Indirect || ins.Native() is not
            {
                Plain: true, Op: "CALL" or "JMP",
                Args: [{ Kind: "mem", BaseReg: "rip", Indexed: false } op]
            }) return null;
        ulong slot = unchecked(ins.Address + ins.Length + (ulong)op.Displacement);
        if (cache.TryGetValue(slot, out var hit)) return hit;
        var symbol = Lookup(slot);
        if (cache.Count < 512) cache[slot] = symbol;
        return symbol;
    }
}

record Model(string Provider, string Name, ImportSymbol? Import = null);
record TypedRange(ulong Start, int Size, string Type);
record CallFact(string Site, string Provider, string Model, string Destination, string ReturnType, int Bytes, string? Owner, int? Offset, bool Edited);
record Transfer(Model Model, ulong Site, ulong Dest, ulong Source, int Size, int Done, bool Backward,
    ulong Next, bool Pop, string ReturnType, string? Owner, int? Offset, bool Edited = false);

interface ISummaryProvider
{
    Model? Resolve(Image image, State? frame, Instruction instruction);
}

sealed class FrameBindings : ISummaryProvider
{
    public Model? Resolve(Image image, State? frame, Instruction instruction) =>
        frame?.Bindings.TryGetValue(instruction.Address, out string? name) == true ? new("binding", name) : null;
}

sealed class CrtImports : ISummaryProvider
{
    public Model? Resolve(Image image, State? frame, Instruction instruction)
    {
        var imp = image.Imports.At(instruction);
        if (imp == null || imp.Name is not ("memmove" or "memcpy" or "memset")) return null;
        return imp.Dll.ToLowerInvariant() is "vcruntime140.dll" or "msvcrt.dll" or "ucrtbase.dll" or
            "api-ms-win-crt-string-l1-1-0.dll" ? new("crt", imp.Name, imp) : null;
    }
}

static class Summaries
{
    static readonly ISummaryProvider[] Providers = [new FrameBindings(), new CrtImports()];
    public static Dictionary<ulong, CallFact> Observations(State? trace)
    {
        if (trace == null) return [];
        return trace.Events.Select(x => x.Call).OfType<CallFact>().GroupBy(x => Address(x.Site))
            .Where(g => !g.First().Edited && g.Distinct().Take(2).Count() == 1).ToDictionary(g => g.Key, g => g.First());
    }
    public static readonly string[] Models = ["memmove", "memcpy", "memset", "return_rcx"];
    public static void Bind(Image image, State state, JsonArray? items)
    {
        if (items == null) return;
        if (items.Count > 64) throw new VmStop("SummaryLimit");
        foreach (var item in items)
        {
            var row = item!.AsObject();
            var va = row.A("va");
            var model = row.S("model");
            if (!Models.Contains(model) || state.Owner(image, va).Find(va)?.Execute != true || !state.Bindings.TryAdd(va, model))
                throw new VmStop("InvalidSummaryBinding");
        }
    }
    public static Model? Resolve(Image image, State? frame, Instruction ins)
    {
        foreach (var provider in Providers)
            if (provider.Resolve(image, frame, ins) is Model m) return m;
        return null;
    }
    public static object Describe(Image image, State? frame, ulong va)
    {
        var ins = image.Decode(va, lift: false);
        var model = Resolve(image, frame, ins);
        if (model == null && ins.IsCall && ins.Target is ulong target && image.Find(target)?.Execute == true)
        {
            var head = image.Decode(target, lift: false);
            if (head.Native().Op == "JMP" || frame?.Bindings.ContainsKey(target) == true)
            {
                ins = head;
                model = Resolve(image, frame, ins);
            }
        }
        var imp = image.Imports.At(ins);
        var link = imp == null ? null : frame?.Space?.Link(imp.Slot);
        bool mapped = imp != null && frame?.Space?.Includes(imp.Dll) == true;
        if (mapped && model?.Provider != "binding") model = null;
        return new
        {
            va = Hex(va),
            entry = Hex(ins.Address),
            dll = imp?.Dll,
            symbol = imp?.Name,
            slot = imp == null ? null : Hex(imp.Slot),
            provider = model?.Provider ?? (link != null ? "dll" : mapped ? "unresolved" : null),
            guestTarget = link == null ? null : Hex(link.Target),
            model = model?.Name,
            returns = model == null ? null : "rcx",
            writes = model == null || model.Name == "return_rcx" ? null : "[rcx, rcx+r8)"
        };
    }
}
