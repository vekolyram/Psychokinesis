using CUE4Parse.FileProvider;
using CUE4Parse.UE4.Versions;
using CUE4Parse.UE4.Objects.Core.Misc;
using CUE4Parse.Encryption.Aes;
using CUE4Parse.MappingsProvider.Jmap;
using CUE4Parse.UE4.Objects.UObject;
using Newtonsoft.Json;
using CUE4Parse.UE4.Assets;
using System.Diagnostics;

if(args.Length<3)throw new ArgumentException("PaksFolder map.jmap output [path filter]");
string root=Path.GetFullPath(args[2]);
Directory.CreateDirectory(root);
using var p=new DefaultFileProvider(args[0],SearchOption.TopDirectoryOnly,new VersionContainer(EGame.GAME_UE5_6));
p.ReadScriptData=true;
p.SkipReferencedTextures=true;
p.MappingsContainer=new JmapTypeMappingsProvider(args[1]);
p.Initialize();
p.SubmitKey(new FGuid(),new FAesKey((Console.ReadLine()??throw new ArgumentException("Provide key via stdin")).Trim()));
p.PostMount();
var files=p.Files.Values.Where(f=>f.Path.EndsWith(".uasset",StringComparison.OrdinalIgnoreCase)||f.Path.EndsWith(".umap",StringComparison.OrdinalIgnoreCase)).Where(f=>args.Length<4||f.Path.Contains(args[3],StringComparison.OrdinalIgnoreCase)).ToArray();
if(files.Length==0)throw new InvalidDataException("No matching packages mounted");
var sw=Stopwatch.StartNew();
using var index=new StreamWriter(Path.Combine(root,"packages.tsv")){AutoFlush=true};
int count=0,total=0,errors=0;
Parallel.ForEach(files,new ParallelOptions{MaxDegreeOfParallelism=4},f=>{
    string status="other";
    try{
        var data=f.Read();
        if(!Contains(data,"BlueprintGeneratedClass")&&!Contains(data,"ExecuteUbergraph"))return;
        var pkg=(Package)p.LoadPackage(f);
        var exports=pkg.ExportMap.Select((e,i)=>(e,i)).Where(x=>x.e.ObjectName.Text.StartsWith("Default__")||
            x.e.ClassIndex.ResolvedObject?.Name.Text is "Function" or "BlueprintGeneratedClass" or "WidgetBlueprintGeneratedClass").ToList();
        if(exports.Count==0)return;
        var objects=exports.Select(x=>pkg.ExportsLazy[x.i].Value).ToList();
        if(!objects.Any(o=>o is UFunction||o.Name.StartsWith("Default__")))return;
        var dest=Path.GetFullPath(Path.Combine(root,"raw",f.Path+".json"));
        if(!dest.StartsWith(Path.Combine(root,"raw")+Path.DirectorySeparatorChar,StringComparison.Ordinal))throw new InvalidDataException("Invalid package path");
        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
        File.WriteAllText(dest+".tmp",JsonConvert.SerializeObject(objects));
        File.Move(dest+".tmp",dest,true);
        Interlocked.Increment(ref total);
        status="blueprint";
    }catch(Exception e){
        status="error: "+e.GetType().Name+" "+e.Message.ReplaceLineEndings(" ");
        Interlocked.Increment(ref errors);
    }finally{
        lock(index)index.WriteLine(f.Path+"\t"+status);
        if(Interlocked.Increment(ref count)%1000==0)Console.WriteLine($"{count}/{files.Length} {total} blueprints, {errors} errors, {sw.Elapsed.TotalSeconds:F1}s");
    }
});
Console.WriteLine($"Total {count}, blueprints {total}, errors {errors}, {sw.Elapsed.TotalSeconds:F1}s");
static bool Contains(byte[] bytes,string text)=>bytes.AsSpan().IndexOf(System.Text.Encoding.ASCII.GetBytes(text))>=0 || bytes.AsSpan().IndexOf(System.Text.Encoding.Unicode.GetBytes(text))>=0;
