using System.Reflection.PortableExecutable;
using System.Text;

record DllExport(string Symbol, uint Ordinal, ulong Address, string? Forwarder);

sealed partial class Image
{
    public readonly bool IsDll;
    public readonly ulong PreferredBase;
    public string ModuleName => System.IO.Path.GetFileName(Path);
    readonly DirectoryEntry exports;
    uint[] relocations = [];
    public int RelocationCount => relocations.Length;

    void ReadAt(ulong rva, Span<byte> data)
    {
        if (rva >= Size || (ulong)data.Length > Size - rva || ReadRaw(Base + rva, data, false) != data.Length)
            throw new VmStop("Invalid DLL directory");
    }
    void LoadRelocations(DirectoryEntry dir)
    {
        if (dir.RelativeVirtualAddress <= 0 || dir.Size is < 8 or > 16777216) throw new VmStop("Missing or excessive DLL relocations");
        var entries = new List<uint>();
        Span<byte> header = stackalloc byte[8];
        var block = new byte[8192];
        int i = 0;
        while (i < dir.Size)
        {
            ulong rva = (uint)dir.RelativeVirtualAddress + (uint)i;
            ReadAt(rva, header);
            uint page = BitConverter.ToUInt32(header);
            int size = BitConverter.ToInt32(header[4..]);
            if (size < 8 || size > dir.Size - i || size > block.Length + 8 || size % 2 != 0 || page % 4096 != 0)
                throw new VmStop("Invalid relocation block");
            ReadAt(rva + 8, block.AsSpan(0, size - 8));
            for (int j = 0; j < size - 8; j += 2)
            {
                int item = BitConverter.ToUInt16(block, j);
                if (item >> 12 == 0) continue;
                if (item >> 12 != 10) throw new VmStop("Only AMD64 DIR64 relocations are supported");
                uint target = page + (uint)(item & 4095);
                if ((ulong)target + 8 > Size || entries.Count >= 1048576) throw new VmStop("Invalid relocation");
                entries.Add(target);
            }
            i += size;
        }
        entries.Sort();
        for (int j = 1; j < entries.Count; j++)
            if (entries[j] - entries[j - 1] < 8) throw new VmStop("Overlapping relocations");
        relocations = entries.ToArray();
    }
    // Keep the file immutable. Only patch DIR64 words intersecting the read,
    // including reads that touch a single byte of the relocated pointer.
    void ApplyRelocations(ulong va, Span<byte> bytes)
    {
        uint start = (uint)(va - Base);
        int i = Array.BinarySearch(relocations, start < 7 ? 0 : start - 7);
        if (i < 0) i = ~i;
        Span<byte> word = stackalloc byte[8];
        for (; i < relocations.Length && relocations[i] < (ulong)start + (uint)bytes.Length; i++)
        {
            uint pos = relocations[i];
            ReadAt(pos, word);
            BitConverter.TryWriteBytes(word, unchecked(BitConverter.ToUInt64(word) + Base - PreferredBase));
            int from = (int)(Math.Max(start, pos) - pos), to = (int)(Math.Max(start, pos) - start);
            word.Slice(from, Math.Min(8 - from, bytes.Length - to)).CopyTo(bytes[to..]);
        }
    }

    uint NumberAt(ulong rva, int size = 4)
    {
        Span<byte> buf = stackalloc byte[4];
        ReadAt(rva, buf[..size]);
        return size == 4 ? BitConverter.ToUInt32(buf) : BitConverter.ToUInt16(buf);
    }
    string ExportText(uint rva)
    {
        Span<byte> buf = stackalloc byte[512];
        if (rva >= Size) throw new VmStop("Invalid export name");
        int n = ReadRaw(Base + rva, buf, false);
        int end = buf[..n].IndexOf((byte)0);
        if (end <= 0) throw new VmStop("Invalid export name");
        return Encoding.ASCII.GetString(buf[..end]);
    }
    public DllExport? Export(string symbol)
    {
        if (exports.RelativeVirtualAddress <= 0 || exports.Size < 40) return null;
        ulong table = (uint)exports.RelativeVirtualAddress;
        Span<byte> data = stackalloc byte[40];
        ReadAt(table, data);
        uint first = BitConverter.ToUInt32(data[16..]), count = BitConverter.ToUInt32(data[20..]), names = BitConverter.ToUInt32(data[24..]);
        ulong functions = BitConverter.ToUInt32(data[28..]), strings = BitConverter.ToUInt32(data[32..]), indices = BitConverter.ToUInt32(data[36..]);
        uint index = uint.MaxValue;
        if (symbol.StartsWith('#') && uint.TryParse(symbol.AsSpan(1), out var ordinal))
        {
            if (ordinal < first) return null;
            index = ordinal - first;
        }
        else
        {
            ulong lo = 0, hi = names;
            while (lo < hi)
            {
                ulong mid = (lo + hi) / 2;
                int cmp = string.CompareOrdinal(ExportText(NumberAt(strings + mid * 4)), symbol);
                if (cmp < 0) lo = mid + 1;
                else if (cmp > 0) hi = mid;
                else { index = NumberAt(indices + mid * 2, 2); break; }
            }
        }
        if (index >= count) return null;
        uint rva = NumberAt(functions + index * 4UL);
        if (rva == 0 || rva >= Size) return null;
        var forward = rva >= table && rva < table + (uint)exports.Size ? ExportText(rva) : null;
        return new(symbol, checked(first + index), Base + rva, forward);
    }
}
