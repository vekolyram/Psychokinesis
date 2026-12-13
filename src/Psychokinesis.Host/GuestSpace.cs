using static Wire;

record ModuleStamp(string Name, ulong Base, string Digest);
record GuestLink(ImportSymbol Import, ulong Target);
record ModuleTransfer(string Site, string Dll, string Symbol, string Target);

// A frame opts into an immutable view. Only user-supplied image handles
// participate. No loader search, native entry callbacks or host IAT writes.
sealed class GuestSpace
{
    readonly Dictionary<string, Image> modules = new(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<ulong, GuestLink> links = [];
    public IEnumerable<Image> Modules => modules.Values;
    public Image? Owner(ulong va)
    {
        foreach (var m in modules.Values) if (va - m.Base < m.Size) return m;
        return null;
    }
    public bool Includes(string dll) => modules.ContainsKey(dll);
    public static Dictionary<ulong, ModuleTransfer> Observations(State? trace)
    {
        if (trace?.Space == null) return [];
        return trace.Events.Select(x => x.Module).OfType<ModuleTransfer>().GroupBy(m => Address(m.Site))
            .Where(g => g.Distinct().Take(2).Count() == 1).ToDictionary(g => g.Key, g => g.First());
    }
    public bool Overlaps(ulong start, ulong end) => Modules.Any(m => start < m.Base + m.Size && end > m.Base);
    public GuestLink? Link(ulong slot) => links.GetValueOrDefault(slot);

    public GuestSpace(Image main, IEnumerable<Image> dlls)
    {
        foreach (var m in dlls)
        {
            if (!m.IsDll) throw new VmStop("Expected DLL handle");
            if (modules.Count >= 16) throw new VmStop("ModuleLimit");
            ulong end = m.Base + m.Size;
            if (m.Base < main.Base + main.Size && end > main.Base || Overlaps(m.Base, end) ||
                m.Base < State.Stack + 65536 && end > State.Stack || end > State.Sentinel)
                throw new VmStop("ModuleOverlap: choose another dll_map base");
            if (!modules.TryAdd(m.ModuleName, m)) throw new VmStop("Duplicate DLL name");
        }
        foreach (var img in Modules.Prepend(main))
            img.Imports.ForModules(modules, imp =>
            {
                if (Resolve(imp.Dll, imp.Name) is ulong target)
                {
                    if (links.Count >= 65536) throw new VmStop("ModuleLinkLimit");
                    links.Add(imp.Slot, new(imp, target));
                }
            });
    }

    ulong? Resolve(string name, string symbol)
    {
        for (int n = 0; n < 8 && modules.TryGetValue(name, out var dll); n++)
        {
            if (dll.Export(symbol) is not { } export) return null;
            if (export.Forwarder is not string forward)
                return dll.Find(export.Address) != null ? export.Address : null;
            int dot = forward.LastIndexOf('.');
            if (dot <= 0 || dot == forward.Length - 1) return null;
            name = forward[..dot];
            if (!name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) name += ".dll";
            symbol = forward[(dot + 1)..];
        }
        return null;
    }
    public ModuleStamp[] Manifest(CancellationToken ct) => Modules.OrderBy(x => x.Base)
        .Select(m => new ModuleStamp(m.ModuleName.ToUpperInvariant(), m.Base, m.Digest(ct))).ToArray();
    public object Info() => new
    {
        modules = Modules.Select(m => new { name = m.ModuleName, imageBase = Hex(m.Base), m.Size }),
        linkedSlots = links.Count
    };
}
