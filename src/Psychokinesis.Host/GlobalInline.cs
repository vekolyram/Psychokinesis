using System.Diagnostics;

sealed partial class Image
{
    // Bound cache lifetime to the immutable image, independent of symbol edits.
    // Only cache single-site queries. Multiple sites need an exact set comparison.
    readonly Dictionary<ulong,ulong> singleDirectSites=[];
    // Confirm only the current CFG's known sites. Any other E8 encoding,
    // including a false positive in embedded data, vetoes a uniqueness bonus.
    public Dictionary<ulong,int> UniqueEdges(ControlFlow.Graph graph, CancellationToken ct)
    {
        var sites = graph.Blocks.SelectMany(b=>b.Body).Where(i=>i.IsCall && i.Target.HasValue && i.Target!=graph.Entry)
            .GroupBy(i=>i.Target!.Value).Take(64).ToDictionary(g=>g.Key,g=>g.Select(i=>i.Address).ToHashSet());
        if (graph.Exits.Count!=0 || graph.Evidence!=null || sites.Count==0) return [];
        Dictionary<ulong,int> confirmed=[];
        foreach(var (target,known) in sites.ToArray())
        {
            if(known.Count!=1 || !singleDirectSites.TryGetValue(target,out var pc))continue;
            if(known.Contains(pc))confirmed[target]=1;
            sites.Remove(target);
        }
        if(sites.Count==0)return confirmed;
        var singles=sites.Where(x=>x.Value.Count==1).ToDictionary(x=>x.Key,x=>x.Value.First());
        var deadline=Stopwatch.GetTimestamp()+Stopwatch.Frequency;
        var buffer=new byte[131072+4];
        ulong low=sites.Keys.Min(), high=sites.Keys.Max();
        var found=new HashSet<ulong>();
        foreach(var section in Regions.Where(r=>r.Execute))
        for(ulong pos=0;pos<section.Stored;pos+=131072)
        {
            ct.ThrowIfCancellationRequested();
            if(Stopwatch.GetTimestamp()>=deadline)return confirmed;
            if(sites.Count==0)break;
            ulong va=Base+section.Start+pos;
            int len=(int)Math.Min((ulong)buffer.Length,section.Stored-pos);
            if(Read(va,buffer.AsSpan(0,len),true)!=len)return [];
            for(int j=0;j<len-4;j++)
            {
                int offset=buffer.AsSpan(j,len-4-j).IndexOf((byte)0xe8);
                if(offset<0)break;
                j+=offset;
                var pc=va+(uint)j;
                ulong target=unchecked(pc+5+(ulong)BitConverter.ToInt32(buffer,j+1));
                if(target<low || target>high || !sites.TryGetValue(target,out var known))continue;
                if(!known.Contains(pc))sites.Remove(target);
                else found.Add(pc);
            }
        }
        foreach(var (target,known) in sites)
            if(known.IsSubsetOf(found))confirmed[target]=known.Count;
        if(singleDirectSites.Count+singles.Count>4096)singleDirectSites.Clear();
        foreach(var (target,pc) in singles)
            if(confirmed.ContainsKey(target))singleDirectSites[target]=pc;
        return confirmed;
    }
}

sealed partial class StatementTree
{
    public int InlineCost => root.Sum(Weight);
    static int Weight(Stmt node) => node switch
    {
        If s => 2+s.Condition.Cost+s.Yes.Sum(Weight)+s.No.Sum(Weight),
        Loop s => 4+(s.Test?.Cost??1)+s.Body.Sum(Weight),
        Branch s => 3+s.Test.Cost,
        Return s => 1+(s.Result?.Cost??0),
        Assign s => 1+s.Target.Cost+s.Value.Cost,
        Invoke s => 1+s.Call.Cost,
        StaticInit s => 4+s.Body.Sum(Weight),
        Scope s => 3+s.Body.Sum(Weight),
        Guard s => 2+s.Test.Cost,
        Raw or Native => 5,
        _ => 2
    };
}
