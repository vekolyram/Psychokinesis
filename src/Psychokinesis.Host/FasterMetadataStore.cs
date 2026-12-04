using FASTER.core;

sealed class FasterMetadataStore : IDisposable
{
    private readonly FasterKV<long, string> store;
    private readonly dynamic session;
    public FasterMetadataStore(string root)
    {
        Directory.CreateDirectory(root);
        store = new FasterKV<long, string>(new FasterKVSettings<long, string>(root));
        session = store.NewSession(new SimpleFunctions<long, string>());
    }
    public void Put(long key, string value) => session.Upsert(ref key, ref value);
    public void Dispose() { session.Dispose(); store.Dispose(); }
}
