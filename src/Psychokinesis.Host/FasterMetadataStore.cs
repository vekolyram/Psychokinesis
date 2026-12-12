using FASTER.core;
using System.Security.Cryptography;
using System.Text.Json;
using System.IO.Compression;
using System.Buffers.Binary;

// Immutable archives are authoritative. FASTER is a small, rebuildable directory.
readonly record struct IndexEntry(long Length, ulong Prefix, byte Kind);
sealed class FasterMetadataStore : IDisposable
{
    readonly FasterKV<Guid, IndexEntry>? store;
    readonly Dictionary<Guid, IndexEntry> plain = [];
    public FasterMetadataStore(bool enabled)
    {
        if (enabled) store = new(1L << 10, new LogSettings
        {
            LogDevice = new NullDevice(),
            PageSizeBits = 14,
            MemorySizeBits = 21,
            SegmentSizeBits = 22
        });
    }
    public void Put(Guid id, IndexEntry entry)
    {
        if (store == null) { plain[id] = entry; return; }
        using var s = store.NewSession(new SimpleFunctions<Guid, IndexEntry>());
        var status = s.Upsert(ref id, ref entry);
        if (status.IsPending) s.CompletePending(true);
    }
    public IndexEntry? Get(Guid id)
    {
        if (store == null) return plain.TryGetValue(id, out var value) ? value : null;
        using var s = store.NewSession(new SimpleFunctions<Guid, IndexEntry>());
        IndexEntry result = default;
        return s.Read(ref id, ref result).Found ? result : null;
    }
    public void Remove(Guid id)
    {
        if (store == null) { plain.Remove(id); return; }
        using var s = store.NewSession(new SimpleFunctions<Guid, IndexEntry>());
        s.Delete(ref id);
    }
    public void Dispose() => store?.Dispose();
}
record Manifest(Guid Id, string Kind, string ImageHash, ulong Base, string Format, long Bytes, string Sha);
record Payload(State? Snapshot, Slice? Slice);
sealed class Vault(string root) : IDisposable
{
    static readonly string Format = "pk2.2/amd64/" + typeof(B2R2.FrontEnd.BinHandle).Assembly.GetName().Version;
    readonly bool faster = Environment.GetEnvironmentVariable("PK_FASTER") == "1";
    FasterMetadataStore? directory;
    string FileFor(Guid id, string ext) => Path.Combine(root, id.ToString("N") + ext);
    static IndexEntry Entry(Manifest m) => new(m.Bytes, BinaryPrimitives.ReadUInt64LittleEndian(Convert.FromHexString(m.Sha)), (byte)(m.Kind == "snapshot" ? 1 : 2));
    Manifest Read(Guid id)
    {
        var m = JsonSerializer.Deserialize<Manifest>(File.ReadAllBytes(FileFor(id, ".json")))!;
        return m.Id == id ? m : throw new InvalidDataException("Archive ID mismatch");
    }
    FasterMetadataStore Index
    {
        get
        {
            if (directory != null) return directory;
            Directory.CreateDirectory(root);
            var d = new FasterMetadataStore(faster);
            // Rehydrate only the requested manifest, even in a large workspace.
            return directory = d;
        }
    }
    public IEnumerable<Guid> Ids() => Directory.Exists(root)
        ? Directory.EnumerateFiles(root, "*.json").Select(Path.GetFileNameWithoutExtension)
            .Where(x => Guid.TryParseExact(x, "N", out _)).Select(x => Guid.Parse(x!)) : [];
    public object Info(Guid id)
    {
        var entry = Index.Get(id);
        if (entry == null || !File.Exists(FileFor(id, ".json")))
        {
            var m = Read(id);
            if (m.Format != Format) throw new InvalidDataException("Incompatible archive version");
            entry = Entry(m);
            Index.Put(id, entry.Value);
        }
        return new
        {
            id,
            kind = entry.Value.Kind == 1 ? "snapshot" : "slice",
            format = Format,
            bytes = entry.Value.Length,
            index = faster ? "FASTER" : "Dictionary",
            indexed = Index.Get(id) == entry
        };
    }
    static string Hash(string file)
    {
        using var stream = File.OpenRead(file);
        return Convert.ToHexString(SHA256.HashData(stream));
    }
    public Guid Save(Image img, Payload payload, CancellationToken ct)
    {
        var digest = img.Digest(ct);
        var id = Guid.NewGuid();
        var index = Index;
        string data = FileFor(id, ".br"), temp = data + ".tmp", header = FileFor(id, ".json");
        try
        {
            using (var f = File.Create(temp))
            {
                using (var zip = new BrotliStream(f, CompressionLevel.Fastest, true))
                    JsonSerializer.Serialize(zip, payload);
                f.Flush(true);
            }
            var m = new Manifest(id, payload.Snapshot != null ? "snapshot" : "slice", digest, img.Base, Format,
                new FileInfo(temp).Length, Hash(temp));
            ct.ThrowIfCancellationRequested();
            using (var h = File.Create(header + ".tmp")) { JsonSerializer.Serialize(h, m); h.Flush(true); }
            File.Move(temp, data);
            if (Hash(data) != m.Sha) throw new InvalidDataException("Archive write failed");
            File.Move(header + ".tmp", header);
            index.Put(id, Entry(m));
            return id;
        }
        finally
        {
            File.Delete(temp);
            File.Delete(header + ".tmp");
            if (!File.Exists(header)) File.Delete(data);
        }
    }
    public Payload Restore(Image img, Guid id, CancellationToken ct)
    {
        var m = Read(id);
        var key = Entry(m);
        if (Index.Get(id) != key) Index.Put(id, key);
        if (m.Format != Format || m.Base != img.Base || m.ImageHash != img.Digest(ct))
            throw new InvalidDataException("Image or engine mismatch");
        string data = FileFor(id, ".br");
        if (new FileInfo(data).Length != m.Bytes || Hash(data) != m.Sha)
            throw new InvalidDataException("Corrupt archive");
        using var stream = File.OpenRead(data);
        using var zip = new BrotliStream(stream, CompressionMode.Decompress);
        return JsonSerializer.Deserialize<Payload>(zip)!;
    }
    public void Delete(Guid id)
    {
        Index.Remove(id);
        File.Delete(FileFor(id, ".json"));
        File.Delete(FileFor(id, ".br"));
    }
    public void Dispose() => directory?.Dispose();
}
