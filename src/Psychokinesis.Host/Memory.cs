using Psychokinesis.Engine;

[Flags]
enum Origin { Constant = 0, Image = 1, ZeroFill = 2, Input = 4, Patch = 8, Store = 16, Symbol = 32, Assumption = 64, Stack = 128 }
record Area(ulong Start, ulong Size);
readonly record struct Cell(byte Value, byte Known, int Source, string Symbol);
sealed class Page
{
    // Small scattered writes stay sparse. Promote dense pages to packed byte planes.
    public Dictionary<int, Cell>? Sparse { get; set; } = [];
    public byte[]? Data { get; set; }
    public Dictionary<int, string>? Unknown { get; set; }
    public Page Copy() => new()
    {
        Sparse = Sparse == null ? null : new(Sparse),
        Data = Data?.ToArray(),
        Unknown = Unknown == null ? null : new(Unknown)
    };
    public bool TryGet(int offset, out Cell value)
    {
        if (Sparse != null) return Sparse.TryGetValue(offset, out value);
        var data = Data!;
        value = new(data[offset], data[offset + 4096], data[offset + 8192], Unknown?.GetValueOrDefault(offset) ?? "");
        return data[offset + 8192] != 0;
    }
    public void Set(int offset, Cell cell)
    {
        if (Sparse != null)
        {
            Sparse[offset] = cell;
            if (Sparse.Count < 192) return;
            var old = Sparse;
            Data = new byte[12288];
            Sparse = null;
            foreach (var (key, v) in old) Set(key, v);
            return;
        }
        Data![offset] = cell.Value;
        Data[offset + 4096] = cell.Known;
        // Every explicit write carries at least one origin bit.
        Data[offset + 8192] = checked((byte)cell.Source);
        if (cell.Known != 255) (Unknown ??= [])[offset] = cell.Symbol;
        else Unknown?.Remove(offset);
    }
    [System.Text.Json.Serialization.JsonIgnore] public bool Shared;
}
record Watch(ulong Address, int Size, ulong Mask, string Field);
record Trace(string Kind, ulong Va, int Ir, string Detail, ulong Address, Word? Old, Word? Value, bool? Taken, string Field, CallFact? Call = null, ModuleTransfer? Module = null);
record Pending(string Id, long Version, Trace Event);
sealed class State
{
    [System.Text.Json.Serialization.JsonIgnore] public GuestSpace? Space { get; set; }
    public ModuleStamp[] Modules { get; set; } = [];
    public Image Owner(Image main, ulong va) => Space == null || va - main.Base < main.Size ? main : Space.Owner(va) ?? main;
    public const ulong Stack = 0x7fff00000000, Sentinel = 0xfffffffffffffff0;
    public ulong Pc { get; set; }
    public ulong Entry { get; set; }
    public ExecutionProfile? Profile { get; set; }
    public ulong? Caller { get; set; }
    public Dictionary<ulong, string> Bindings { get; set; } = [];
    public Dictionary<string, string> InputTypes { get; set; } = [];
    public Dictionary<string, int> InputSizes { get; set; } = [];
    public List<TypedRange> Objects { get; set; } = [];
    public Transfer? Transfer { get; set; }
    public int Ir { get; set; }
    public long Steps { get; set; }
    public long Completed { get; set; }
    // Only journal register deltas until the current instruction commits.
    public Dictionary<string, Word?> Before { get; set; } = [];
    public long InstructionVersion { get; set; }
    public int EventStart { get; set; }
    public int DepthStart { get; set; }
    public long Version { get; set; }
    public int FreshId { get; set; }
    public int Depth { get; set; }
    public string Stop { get; set; } = "Ready";
    public Dictionary<string, Word> Registers { get; set; } = [];
    public Dictionary<string, bool> Conditions { get; set; } = [];
    public List<Area> Areas { get; set; } = [];
    public Dictionary<ulong, Page> Pages { get; set; } = [];
    public List<Watch> Watches { get; set; } = [];
    public List<Trace> Events { get; set; } = [];
    public Pending? Pending { get; set; }
    public bool Truncated { get; set; }
    public State Fork()
    {
        foreach (var page in Pages.Values) page.Shared = true;
        var copy = (State)MemberwiseClone();
        copy.Profile = Profile?.Fork();
        copy.Registers = new(Registers);
        copy.Bindings = new(Bindings);
        copy.InputTypes = new(InputTypes);
        copy.InputSizes = new(InputSizes);
        copy.Objects = [.. Objects];
        copy.Before = new(Before);
        copy.Conditions = new(Conditions);
        copy.Pages = new(Pages);
        copy.Areas = [.. Areas];
        copy.Watches = [.. Watches];
        copy.Events = [.. Events];
        if (Pending != null) copy.Pending = Pending with { Id = Guid.NewGuid().ToString("N") };
        return copy;
    }
    public void Log(Trace ev)
    {
        if (Events.Count < 4096) Events.Add(ev);
        else Truncated = true;
    }
}

sealed class Memory(Image image, State state, Func<int> totalPages)
{
    public static Word Num(ulong v, int bits, Origin source) => new(bits, v & Word.Mask(bits), Word.Mask(bits), (int)source, "");
    public void Map(ulong start, ulong size)
    {
        ulong end = checked(start + size);
        if (size == 0 || (start < image.Base + image.Size && end > image.Base) || state.Space?.Overlaps(start, end) == true
            || state.Areas.Any(x => start < x.Start + x.Size && end > x.Start))
            throw new VmStop("InvalidMapping");
        state.Areas.Add(new(start, size));
    }
    static int Width(int bits) => bits is 8 or 16 or 32 or 64 ? bits / 8 : throw new VmStop("UnsupportedMemoryWidth");
    void Check(ulong addr, int n, bool write)
    {
        _ = checked(addr + (uint)n - 1);
        for (int i = 0; i < n; i++)
        {
            ulong a = addr + (uint)i;
            if (state.Owner(image, a).Find(a) is Region r)
            {
                if (write && r.Execute) throw new VmStop("CodeWrite");
                if (write && !r.Write) throw new VmStop("ReadOnly");
            }
            else if (!state.Areas.Any(x => a - x.Start < x.Size)) throw new VmStop("UnmappedMemory");
        }
    }
    public Word Read(ulong addr, int bits)
    {
        int n = Width(bits);
        Check(addr, n, false);
        ulong v = 0, k = 0;
        int src = 0;
        Span<byte> raw = stackalloc byte[8];
        bool read = false;
        string? symbol = null;
        for (int i = 0; i < n; i++)
        {
            ulong a = addr + (uint)i;
            byte b, known;
            if (state.Pages.TryGetValue(a >> 12, out var p) && p.TryGet((int)(a & 4095), out var c))
            {
                b = c.Value; known = c.Known; src |= c.Source;
                if (known != 255) symbol += $"{i}:{c.Symbol}|";
            }
            else if (state.Space?.Link(a & ~7UL) is GuestLink link)
            {
                b = (byte)(link.Target >> ((int)(a & 7) * 8));
                known = 255;
                src |= (int)Origin.Image;
            }
            else if (state.Owner(image, a) is Image owner && owner.Find(a) != null)
            {
                if (!read) { if (owner.Read(addr, raw[..n]) != n) throw new VmStop("UnmappedMemory"); read = true; }
                b = raw[i]; known = 255;
                src |= (int)(owner.Offset(new(a)) == null ? Origin.ZeroFill : Origin.Image);
            }
            else
            {
                b = known = 0;
                src |= (int)Origin.Symbol;
                symbol += $"{i}:m{a:x}|";
            }
            v |= (ulong)b << (8 * i); k |= (ulong)known << (8 * i);
        }
        return new(bits, v, k, src, symbol == null ? "" : $"mem{bits}.{v:x}.{k:x}({symbol})");
    }
    public void Validate(ulong addr, int bits) => Check(addr, Width(bits), true);
    public void Write(ulong addr, Word w, Origin source)
    {
        int n = Width(w.Bits);
        Check(addr, n, true);
        ulong first = addr >> 12, last = (addr + (uint)n - 1) >> 12;
        int newly = 0, privatePages = 0;
        for (ulong j = first; j <= last; j++)
        {
            if (!state.Pages.TryGetValue(j, out var page)) { newly++; privatePages++; }
            else if (page.Shared) privatePages++;
        }
        if (state.Pages.Count + newly > 4096 || (privatePages > 0 && totalPages() + privatePages > 16384))
            throw new VmStop("ResourceLimit");
        for (int i = 0; i < n; i++)
        {
            ulong a = addr + (uint)i;
            if (!state.Pages.TryGetValue(a >> 12, out var page)) state.Pages[a >> 12] = page = new();
            else if (page.Shared) state.Pages[a >> 12] = page = page.Copy();
            page.Set((int)(a & 4095), new((byte)(w.Value >> (8 * i)), (byte)(w.Known >> (8 * i)),
                w.Source | (int)source, w.Concrete ? "" : $"w{state.Version}.{i}"));
        }
        state.Version++;
    }
    public Watch? Match(ulong addr, Word old, Word next)
    {
        foreach (var watch in state.Watches)
        {
            ulong lo = Math.Max(addr, watch.Address), hi = Math.Min(addr + (uint)next.Bits / 8, watch.Address + (uint)watch.Size);
            if (lo >= hi) continue;
            if (watch.Mask == 0) return watch;
            for (ulong i = lo; i < hi; i++)
            {
                int shift = (int)(i - addr) * 8;
                byte mask = (byte)(watch.Mask >> ((int)(i - watch.Address) * 8));
                if ((((old.Value ^ next.Value) | ~(old.Known & next.Known)) >> shift & mask) != 0) return watch;
            }
        }
        return null;
    }
}
