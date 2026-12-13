using System.Text.Json.Nodes;
using static Wire;

// Bounded per-image index. Never inject path-specific dispatch into static code.
sealed partial class Image
{
    record DispatchRow(ulong Site, long Index, string? Owner, ulong? Table, ulong? Target,bool FromDump);
    readonly HashSet<DispatchRow> dispatch = [];
    readonly Dictionary<ulong, HashSet<string>> nativeNames = [];
    public void Remember(ulong va, string name)
    {
        if (!nativeNames.TryGetValue(va, out var names))
        {
            if (nativeNames.Count >= 4096) return;
            nativeNames[va] = names = [];
        }
        if (names.Count < 4) names.Add(name);
    }
    public IEnumerable<string> KnownNames(ulong va) => nativeNames.GetValueOrDefault(va) ?? [];
    Dictionary<ulong, string>? exportNames;
    public string? ExportName(ulong va)
    {
        if (exports.Size == 0) return null;
        if (exportNames == null)
        {
            if (exports.Size < 40) return "unknown_export";
            Span<byte> header = stackalloc byte[40];
            ReadAt((uint)exports.RelativeVirtualAddress, header);
            uint count = BitConverter.ToUInt32(header[20..]), names = BitConverter.ToUInt32(header[24..]);
            ulong funcs = BitConverter.ToUInt32(header[28..]), strings = BitConverter.ToUInt32(header[32..]), indices = BitConverter.ToUInt32(header[36..]);
            if (names > 8192) return "unknown_export";
            Dictionary<ulong, string> map = [];
            for (ulong n = 0; n < names; n++)
            {
                uint idx = NumberAt(indices + n * 2, 2);
                if (idx < count) map.TryAdd(Base + NumberAt(funcs + idx * 4UL), ExportText(NumberAt(strings + n * 4)));
            }
            exportNames = map;
        }
        return exportNames.GetValueOrDefault(va);
    }
    public bool CanInline => nativeNames.Count < 4096;
    public void RecordSlot(ulong site, long index, string? owner, ulong? slot, ulong? target,bool fromDump=false)
    {
        if (dispatch.Count >= 4096) return;
        ulong delta = (ulong)index * 8;
        ulong? table = slot >= delta ? slot - delta : null;
        dispatch.Add(new(site, index, owner, table, target,fromDump));
    }
    public string? MethodHint(string? owner,long index,ulong? observed=null)
    {
        if(owner==null || dispatch.Count>=4096)return null;
        var targets=dispatch.Where(x=>x.Owner==owner && x.Index==index && x.Table!=null && x.Target!=null)
            .Select(x=>x.Target!.Value).Distinct().Take(2).ToArray();
        if(targets.Length!=1 || observed!=null && observed!=targets[0])return null;
        var names=KnownNames(targets[0]).ToArray();
        return names.Length==1 && names[0].StartsWith(owner.TrimEnd('*')+"::",StringComparison.Ordinal)?names[0]:null;
    }
    public object Vtables(JsonObject p)
    {
        if (p.B("clear")) dispatch.Clear();
        var rows = dispatch.AsEnumerable();
        if (p["va"] != null) rows = rows.Where(x => x.Site == p.A("va"));
        if (p["target"] != null) rows = rows.Where(x => x.Target == p.A("target"));
        if (p["base"] != null) rows = rows.Where(x => x.Table == p.A("base"));
        return new
        {
            capped = dispatch.Count >= 4096,
            rows = Page(rows.OrderBy(x => x.Site).Select(x => new
            {
                site = Hex(x.Site),
                x.Owner,
                x.Index,
                methodHint=MethodHint(x.Owner,x.Index,x.Target),
                offset = Hex((ulong)x.Index * 8),
                table = x.Table is ulong t ? Hex(t) : null,
                target = x.Target is ulong d ? Hex(d) : null,
                evidence = x.FromDump?"instance_vtable + PE":x.Table == null ? "candidate" : "observed slot"
            }), p.N("cursor", 0, int.MaxValue, 0), p.N("limit", 64, 512))
        };
    }
}
