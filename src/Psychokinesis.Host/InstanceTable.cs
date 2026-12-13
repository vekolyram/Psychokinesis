using static Wire;
using System.Text.Json;

sealed partial class Jmap
{
    public record Slot(string Owner,string Table,string Cell,string Target,string? Name);
    // The vtable of UClass describes reflection itself. Only instance_vtable
    // is eligible, and both the dump and the current PE must agree.
    public Slot[] ResolveSlot(string path,int index)
    {
        if(image==null || original==null || index is <0 or >8192)return [];
        List<Slot> chain=[];
        Span<byte> bytes=stackalloc byte[8];
        for(int depth=0;depth<8 && entries.ContainsKey(path);depth++)
        {
            using var doc=Read(path);
            var obj=doc.RootElement;
            var raw=Str(obj,"instance_vtable");
            if(raw.Length==0)break;
            var table=Address(raw);
            if(table-original.Value>=image.Size || !tables.TryGetValue(table,out var item) || item.Length>1048576)break;
            using var dump=ReadItem(item);
            var list=dump.RootElement;
            if(list.ValueKind!=JsonValueKind.Array || index>=list.GetArrayLength())break;
            var va=image.Base+(table-original.Value);
            var cell=va+8UL*(uint)index;
            var dest=Address(list[index].ToString());
            if(dest-original.Value>=image.Size || image.Find(cell) is not {Execute:false,Write:false} || image.Read(cell,bytes)!=8)break;
            var target=image.Base+(dest-original.Value);
            if(BitConverter.ToUInt64(bytes)!=target || image.Find(target)?.Execute!=true)break;
            var names=image.KnownNames(target).Concat(Names(target)).Distinct().Take(2).ToArray();
            chain.Add(new(path,Hex(va),Hex(cell),Hex(target),names.Length==1?names[0]:null));
            path=Str(obj,"super_struct");
        }
        return chain.ToArray();
    }
}
