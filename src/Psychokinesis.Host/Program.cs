using System.Text.Json;
using System.Text.Json.Nodes;
using Psychokinesis.Engine;

var root = Path.Combine(AppContext.BaseDirectory, "data");
using var engine = new Engine(root);
using var metadataStore = new FasterMetadataStore(Path.Combine(root, "hot"));
var plugins = new IReversePlugin[] { new UeJmapPlugin(engine) };

string? line;
while ((line = Console.ReadLine()) is not null)
{
    if (string.IsNullOrWhiteSpace(line)) continue;
    JsonObject? request;
    try { request = JsonNode.Parse(line)?.AsObject(); }
    catch (JsonException ex) { Write(null, null, new { code = -32700, message = ex.Message }); continue; }
    if (request is null) continue;
    var id = request["id"]?.DeepClone();
    var method = request["method"]?.GetValue<string>() ?? "";
    var p = request["params"]?.AsObject();
    try { Write(id, Dispatch(method, p), null); }
    catch (Exception ex) { Write(id, null, new { code = -32000, message = ex.Message }); }
}

object Dispatch(string method, JsonObject? p) => method switch
{
    "initialize" => new { protocolVersion = "2025-06-18", serverInfo = new { name = "Psychokinesis", version = "0.1.0" } },
    "tools/list" => new { tools = new[] {
        new { name = "analysis/open", description = "Open a narrow binary slice", inputSchema = new { type = "object" } },
        new { name = "analysis/disassemble", description = "Disassemble one loaded slice", inputSchema = new { type = "object" } },
        new { name = "analysis/summary", description = "Read one slice summary", inputSchema = new { type = "object" } },
        new { name = "analysis/unload", description = "Unload a slice, optionally persisting it", inputSchema = new { type = "object" } },
        new { name = "plugin/ue-jmap/import", description = "Import UE reflection jmap metadata", inputSchema = new { type = "object" } }
    } },
    "analysis/open" => OpenSlice(p, engine, metadataStore),
    "analysis/disassemble" => engine.Disassemble(p!["handle"]!.GetValue<string>()),
    "analysis/summary" => engine.Summary(p!["handle"]!.GetValue<string>()) ?? throw new KeyNotFoundException("unknown handle"),
    "analysis/unload" => engine.Unload(p!["handle"]!.GetValue<string>(), p["persist"]?.GetValue<bool>() ?? true),
    "plugin/ue-jmap/import" => plugins[0].Run(p!["path"]!.GetValue<string>()),
    _ => throw new NotSupportedException($"Unknown method: {method}")
};

static object OpenSlice(JsonObject? p, Engine engine, FasterMetadataStore metadata)
{
    var slice = engine.Open(p!["path"]!.GetValue<string>(), p["isa"]?.GetValue<string>() ?? "amd64", p["offset"]?.GetValue<ulong>() ?? 0, p["length"]?.GetValue<int>() ?? 4096);
    metadata.Put(slice.Handle.GetHashCode(), slice.Summary);
    return slice;
}

static void Write(JsonNode? id, object? result, object? error)
{
    var response = new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id };
    if (error is null) response["result"] = JsonSerializer.SerializeToNode(result);
    else response["error"] = JsonSerializer.SerializeToNode(error);
    Console.WriteLine(response.ToJsonString(new JsonSerializerOptions { WriteIndented = false }));
    Console.Out.Flush();
}

interface IReversePlugin { string Name { get; } object Run(string path); }
sealed class UeJmapPlugin(Engine engine) : IReversePlugin
{
    public string Name => "ue-jmap";
    public object Run(string path) => engine.ImportUeJmap(path);
}
