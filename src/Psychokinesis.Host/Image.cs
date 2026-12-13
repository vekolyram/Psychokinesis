using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using Psychokinesis.Engine;

readonly record struct GuestVA(ulong Value);
readonly record struct Rva(uint Value);
readonly record struct FileOffset(long Value);
readonly record struct Region(uint Start, uint Length, long Raw, uint Stored, bool Execute, bool Write, string Name);

sealed partial class Image : IDisposable
{
    public readonly string Path;
    public readonly long Length, Stamp;
    public readonly ulong Base, Entry;
    public readonly uint Size;
    readonly uint unwindRva;
    readonly int unwindCount;
    public readonly ImportTable Imports;
    public readonly List<Region> Regions = [];
    readonly FileStream file;
    public readonly ReferenceIndex Xrefs = new();
    readonly Decoder decoder = new();
    readonly Dictionary<ulong, LinkedListNode<(ulong Va, Instruction Ins, long Cost)>> cache = [];
    readonly LinkedList<(ulong Va, Instruction Ins, long Cost)> lru = [];
    public long Reads, Hits, Cached, HashBytes, Lifts;
    readonly byte[] window = new byte[4096];
    ulong windowBase;
    int windowCount;
    string? digest;

    public Image(string path, ulong? dllBase = null)
    {
        Path = path;
        Stamp = File.GetLastWriteTimeUtc(path).Ticks;
        file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            Length = file.Length;
            using var pe = new PEReader(file, PEStreamOptions.LeaveOpen);
            var h = pe.PEHeaders;
            var p = h.PEHeader ?? throw new InvalidDataException("Missing PE header");
            if (h.CoffHeader.Machine != Machine.Amd64 || p.Magic != PEMagic.PE32Plus)
                throw new NotSupportedException("Expected AMD64 PE32+");
            unwindRva = checked((uint)p.ExceptionTableDirectory.RelativeVirtualAddress);
            unwindCount = p.ExceptionTableDirectory.Size / 12;
            IsDll = (h.CoffHeader.Characteristics & Characteristics.Dll) != 0;
            if (dllBase.HasValue && !IsDll) throw new VmStop("Expected DLL");
            PreferredBase = p.ImageBase;
            Base = dllBase ?? PreferredBase;
            if (dllBase.HasValue && (Base < 65536 || Base % 65536 != 0)) throw new VmStop("Expected aligned DLL base");
            exports = p.ExportTableDirectory;
            Entry = checked(Base + (uint)p.AddressOfEntryPoint);
            Size = checked((uint)p.SizeOfImage);
            Imports = new(this, p.ImportTableDirectory);
            _ = checked(Base + Size);
            var header = checked((uint)p.SizeOfHeaders);
            Regions.Add(new(0, header, 0, header, false, false, "headers"));
            foreach (var s in h.SectionHeaders)
            {
                var length = checked((uint)(s.VirtualSize == 0 ? s.SizeOfRawData : s.VirtualSize));
                if (length == 0) continue;
                Regions.Add(new(checked((uint)s.VirtualAddress), length, s.PointerToRawData,
                    Math.Min(checked((uint)s.SizeOfRawData), length),
                    s.SectionCharacteristics.HasFlag(SectionCharacteristics.MemExecute),
                    s.SectionCharacteristics.HasFlag(SectionCharacteristics.MemWrite), s.Name));
            }
            Regions.Sort((a, b) => a.Start.CompareTo(b.Start));
            ulong end = 0;
            foreach (var r in Regions)
            {
                end = r.Start < end ? throw new InvalidDataException("Overlapping sections") : (ulong)r.Start + r.Length;
                if (end > Size || r.Raw < 0 || r.Raw + r.Stored > Length)
                    throw new InvalidDataException("Section outside image or truncated PE");
            }
            Reads = file.Position;
            if (Base != PreferredBase) LoadRelocations(p.BaseRelocationTableDirectory);
        }
        catch { file.Dispose(); throw; }
    }

    public string Digest(CancellationToken ct)
    {
        if (digest != null) return digest;
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buf = new byte[131072];
        for (long pos = 0; pos < Length;)
        {
            ct.ThrowIfCancellationRequested();
            int n = RandomAccess.Read(file.SafeFileHandle, buf, pos);
            if (n == 0) throw new EndOfStreamException();
            sha.AppendData(buf, 0, n);
            pos += n;
            HashBytes += n;
        }
        return digest = Convert.ToHexString(sha.GetHashAndReset());
    }

    public Rva Relative(GuestVA va) => va.Value - Base < Size
        ? new((uint)(va.Value - Base)) : throw new InvalidDataException("Unmapped VA");
    public GuestVA Address(FileOffset offset)
    {
        foreach (var r in Regions)
            if (offset.Value >= r.Raw && offset.Value < r.Raw + r.Stored)
                return new(Base + r.Start + (ulong)(offset.Value - r.Raw));
        throw new InvalidDataException("File offset outside mapped PE sections");
    }
    public Region? Find(ulong va)
    {
        ulong offset = va - Base;
        foreach (var r in Regions)
            if (offset - r.Start < r.Length) return r;
        return null;
    }
    public FileOffset? Offset(GuestVA va)
    {
        var r = Find(va.Value) ?? throw new InvalidDataException("Unmapped VA");
        uint delta = Relative(va).Value - r.Start;
        return delta < r.Stored ? new(r.Raw + delta) : null;
    }
    public int Read(ulong va, Span<byte> dst, bool code = false)
    {
        int count = ReadRaw(va, dst, code);
        if (relocations.Length != 0 && count != 0) ApplyRelocations(va, dst[..count]);
        return count;
    }
    int ReadRaw(ulong va, Span<byte> dst, bool code = false)
    {
        int total = 0;
        while (!dst.IsEmpty && Find(va) is Region r && (!code || r.Execute))
        {
            uint d = (uint)(va - Base) - r.Start;
            int n = (int)Math.Min((uint)dst.Length, (d < r.Stored ? r.Stored : r.Length) - d);
            if (d >= r.Stored) dst[..n].Clear();
            else
            {
                n = RandomAccess.Read(file.SafeFileHandle, dst[..n], r.Raw + d);
                if (n == 0) throw new EndOfStreamException();
                Reads += n;
            }
            total += n;
            dst = dst[n..];
            va += (uint)n;
        }
        return total;
    }
    public object Coverage(IEnumerable<ulong> candidates, CancellationToken ct)
    {
        int exact = 0, inside = 0, unknown = 0;
        int index = 0, loaded = 0;
        ulong start = 0, end = 0;
        var chunk = new byte[12 * 2048];
        foreach (ulong va in candidates.Order())
        {
            ct.ThrowIfCancellationRequested();
            while (index < unwindCount && end <= va)
            {
                int row = index % 2048;
                if (row == 0)
                {
                    loaded = Math.Min(unwindCount - index, 2048) * 12;
                    if (Read(Base + unwindRva + (uint)index * 12, chunk.AsSpan(0, loaded)) != loaded)
                        throw new InvalidDataException("Truncated exception directory");
                }
                start = Base + BitConverter.ToUInt32(chunk, row * 12);
                end = Base + BitConverter.ToUInt32(chunk, row * 12 + 4);
                index++;
            }
            if (start == va && va < end) exact++;
            else if (start < va && va < end) inside++;
            else unknown++;
        }
        return new { runtimeEntries = exact, insideOtherFunctions = inside, unknown, unwindCount };
    }
    public string Boundary(ulong va)
    {
        if (Find(va)?.Execute != true) return "not-code";
        return RuntimeRange(va) is { } range
            ? va == range.Start ? "runtime-entry" : "inside-function"
            : "unknown";
    }
    public (ulong Start, ulong End)? RuntimeRange(ulong va)
        => Lookup(va, out _) is { } row ? (Base + row.Begin, Base + row.End) : null;

    readonly record struct RuntimeRecord(uint Begin, uint End, uint Unwind)
    {
        public static RuntimeRecord Parse(ReadOnlySpan<byte> bytes) =>
            new(BitConverter.ToUInt32(bytes), BitConverter.ToUInt32(bytes[4..]), BitConverter.ToUInt32(bytes[8..]));
    }
    RuntimeRecord? Lookup(ulong va, out int index)
    {
        index = -1;
        int lo = 0, hi = unwindCount - 1;
        Span<byte> row = stackalloc byte[12];
        while (lo <= hi)
        {
            int mid = lo + (hi - lo) / 2;
            if (Read(Base + unwindRva + (uint)mid * 12, row) != 12) return null;
            ulong begin = Base + BitConverter.ToUInt32(row), end = Base + BitConverter.ToUInt32(row[4..]);
            if (va < begin) hi = mid - 1;
            else if (va >= end) lo = mid + 1;
            else { index = mid; return RuntimeRecord.Parse(row); }
        }
        return null;
    }
    // Windows x64 shrink-wrapping can split a function into contiguous
    // RUNTIME_FUNCTIONs. Never join purely because the RVAs are adjacent.
    public (ulong Start, ulong End)? FunctionRange(ulong va)
    {
        if (Lookup(va, out int index) is not { } first) return null;
        var members = new HashSet<RuntimeRecord> { first };
        uint end = first.End;
        Span<byte> bytes = stackalloc byte[12];
        while (++index < unwindCount && members.Count < 32)
        {
            if (Read(Base + unwindRva + (uint)index * 12, bytes) != 12) break;
            var next = RuntimeRecord.Parse(bytes);
            if (next.Begin != end || next.End <= end || next.End > Size ||
                next.Unwind == 0 || next.Unwind >= Size || Read(Base + next.Unwind, bytes[..4]) != 4) break;
            if (bytes[0] is not (0x21 or 0x22)) break;
            uint skip = 4u + 2u * ((uint)(bytes[2] + 1) & ~1u);
            if (Read(Base + next.Unwind + skip, bytes) != 12 || !members.Contains(RuntimeRecord.Parse(bytes))) break;
            members.Add(next);
            end = next.End;
        }
        return (Base + first.Begin, Base + end);
    }
    public Instruction Decode(ulong va, bool lift = true)
    {
        if (cache.TryGetValue(va, out var node))
        {
            Hits++;
            lru.Remove(node);
            lru.AddFirst(node);
            var found = node.Value.Ins;
            if (lift && !found.IsLifted)
            {
                Lifts++;
                long extra = found.Count * 1024L;
                node.Value = (va, found, node.Value.Cost + extra);
                Cached += extra;
                Trim(64L << 20);
            }
            return found;
        }
        if (va < windowBase || va - windowBase >= (ulong)windowCount || windowCount - (int)(va - windowBase) < 15)
        {
            windowBase = va;
            windowCount = Read(va, window, true);
        }
        if (windowCount == 0) throw new VmStop("ExecuteFault");
        int offset = (int)(va - windowBase);
        var ins = decoder.Decode(window.AsSpan(offset, Math.Min(15, windowCount - offset)), va);
        if (lift) Lifts++;
        long cost = 768 + (lift ? ins.Count * 1024L : 0L);
        cache.Add(va, lru.AddFirst((va, ins, cost)));
        Cached += cost;
        Trim(64L << 20);
        return ins;
    }
    public void Trim(long limit)
    {
        while (Cached > limit && lru.Last is { } n)
        {
            cache.Remove(n.Value.Va);
            Cached -= n.Value.Cost;
            lru.RemoveLast();
        }
    }
    public void Dispose() => file.Dispose();
}
sealed class VmStop(string reason) : Exception(reason);
