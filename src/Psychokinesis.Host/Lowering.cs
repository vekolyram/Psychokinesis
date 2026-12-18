using static Wire;
using static Ssa;
using Psychokinesis.Engine;

sealed partial class Readable
{
    public readonly Dictionary<ulong,string[]> Bindings=[];
    readonly List<string> boolLocals=[];
    public bool Discarded(ulong pc)=>returnOnly.Contains(Def(pc,"RAX"));
    public string? LocalType(string name)=>image.Override(entryVa,name)?.Type??inferred.GetValueOrDefault(name) ??
        a.Stack!.Declarations(Lines).FirstOrDefault(x=>x.Name==name).Type;

    // Coalesce disjoint boolean definitions at the original write sites.
    // Low-byte phi lowering requires no parallel copies on critical edges.
    void LowerJoins(ControlFlow.Graph graph)
    {
        foreach(var phi in a.Phis)
        {
            if(phi.Name!="RAX" || phi.Incoming.Count!=2)continue;
            if(a.Phis.Any(p=>p.Incoming.ContainsValue(phi.Id)) ||
                graph.Blocks.SelectMany(b=>b.Body).Any(i=>i.Address!=phi.Block && a.Uses[i.Address].Contains(phi.Id) && !(i.IsCall && !i.Indirect)))continue;
            var dst=graph.Blocks.First(b=>b.Start==phi.Block).Body[0];
            if(dst.Native() is not {Plain:true,Op:"MOV",Args:[{Kind:"mem",Bits:8} store,{Text:"al"}]} ||
                Id(dst.Address,"al")!=phi.Id || store.Indexed || store.BaseReg=="rax")continue;
            Dictionary<ulong,bool> assignments=[];
            foreach(var id in phi.Incoming.Values)
            {
                if(!defs.TryGetValue(id,out var i) || uses.GetValueOrDefault(id)!=1 ||
                   a.Effects[i.Address].Writes.Any(r=>r!="RAX" && uses.ContainsKey(Def(i.Address,r))))break;
                if(i.Native() is {Plain:true,Op:"MOV",Args:[{Text:"al"},{Kind:"imm",Displacement:0 or 1} x]})
                    assignments[i.Address]=x.Displacement!=0;
                else if(i.Native() is {Plain:true,Op:"XOR",Args:[{Text:"al"},{Text:"al"}]})assignments[i.Address]=false;
            }
            if(assignments.Count!=2)continue;
            string name=$"matched_{phi.Block:x}";
            boolLocals.Add(name);
            foreach(var (va,value) in assignments)
            {
                BooleanWrites[va]=(name,value);
                lowered.Remove(va);
                Lines[va]=$"{name} = {(value?"true":"false")};";
            }
            lowered.Remove(dst.Address);
            Lines[dst.Address]=$"{Value(dst.Address,store)} = {name};";
        }
    }

    // Fold a null-guarded cleanup only after matching a loop freeing each
    // pointer in a 16-byte element. The call and its edge remain in the CFG.
    void Cleanup(ControlFlow.Graph graph)
    {
        if(!fullStatic || ue==null)return;
        var calls=graph.Blocks.SelectMany(b=>b.Body).Where(i=>i.IsCall&&i.Target!=null).ToArray();
        var repeated=calls.GroupBy(i=>i.Target!.Value).Where(g=>g.Count()>=2).Select(g=>g.Key).ToHashSet();
        if(repeated.Count==0)return;
        foreach(var i in calls.Where(x=>!repeated.Contains(x.Target!.Value)).Take(12))
        {
            var target=i.Target!.Value;
            if(!Bindings.TryGetValue(i.Address,out var actual)||actual.Length<2||!Anonymous(target))continue;
            var child=ControlFlow.Discover(image,new System.Text.Json.Nodes.JsonObject{["va"]=Hex(target),["limit"]=36},token,ceiling:image.FunctionRange(target)?.End);
            if(child.Exits.Count!=0 || !child.Blocks.Any(b=>b.Next.Any(n=>n<b.Start)))continue;
            var body=child.Blocks.SelectMany(b=>b.Body).ToArray();
            var inner=body.Where(t=>t.IsCall).ToArray();
            if(!returnOnly.Contains(Def(i.Address,"RAX")))continue;
            if(inner.Length!=1 || inner[0].Target is not ulong release || !repeated.Contains(release) ||
               !body.Any(t=>t.Native() is {Op:"ADD",Args:[{Text:"rbx"},{Displacement:16}]}) ||
               !body.Any(t=>t.Native() is {Op:"MOV",Args:[{Text:"rcx"},{BaseReg:"rbx",Displacement:0}]}) ||
               !body.Any(t=>t.Native() is {Op:"SUB",Args:[{Text:"edi"},{Displacement:1}]}))continue;
            image.RecordLifetime(target,"destroy_elements",i.Address);
            image.RecordLifetime(release,"release_storage",inner[0].Address);
            summaries.Add(new{kind="element cleanup candidate",site=Hex(i.Address),stride=16,release=Hex(release)});
            lowered.Remove(i.Address);
            Lines[i.Address]=$"destroy_elements({actual[0]}, {actual[1]}); /* inferred: sub_{target:x}, stride 16 */";
            if(!Anonymous(release))continue;
            foreach(var free in calls.Where(c=>c.Target==release))
            {
                Releases[free.Address]=release;
                if(!returnOnly.Contains(Def(free.Address,"RAX")))
                {
                    if(lowered.TryGetValue(free.Address,out var node) && node.Value is Hir.Call call)
                    {
                        lowered.Remove(free.Address);
                        Lines[free.Address]=(node.Destination==null?"":node.Destination+" = ")+(call with{Name="release_storage"}).Emit()+$"; /* inferred: sub_{release:x} */";
                    }
                    continue;
                }
                if(!Bindings.TryGetValue(free.Address,out var argv)||argv.Length==0)continue;
                lowered.Remove(free.Address);
                Lines[free.Address]=$"release_storage({argv[0]}); /* inferred: sub_{release:x} */";
            }
            break;
        }
    }
    public bool Anonymous(ulong va)=>image.Override(va,"$function")?.Name==null && ue!=null && ue.Candidates(va).Count==0 && !image.KnownNames(va).Any() && image.ExportName(va)==null;
}
