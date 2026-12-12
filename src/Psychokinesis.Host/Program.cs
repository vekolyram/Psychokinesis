using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using static Wire;

Console.InputEncoding = Console.OutputEncoding = new UTF8Encoding(false);
string root = Environment.GetEnvironmentVariable("PK_DATA") ??
    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Psychokinesis", "vault");
using var server = new Session(root);
var requests = Channel.CreateBounded<(JsonObject Request, CancellationTokenSource Cancel)>(128);
var running = new ConcurrentDictionary<string, CancellationTokenSource>();
void Send(JsonNode? id, object? result, int code = 0, string message = "")
{
    object output = code == 0 ? new { jsonrpc = "2.0", id, result } : new { jsonrpc = "2.0", id, error = new { code, message } };
    Console.WriteLine(JsonSerializer.Serialize(output, Json));
}
object Call(JsonObject p, CancellationToken ct)
{
    string name = p.S("name");
    if (!Tool.All.TryGetValue(name, out var tool)) throw new ArgumentException("Unknown tool " + name);
    var args = p["arguments"]?.AsObject() ?? new();
    try
    {
        var keys = tool.Parameters.Split(' ');
        if (keys.Any(k => k.EndsWith('!') && args[k[..^1]] == null) ||
            args.Any(k => !keys.Contains(k.Key) && !keys.Contains(k.Key + "!"))) throw new ArgumentException("Invalid tool arguments: " + tool.Parameters);
        ct.ThrowIfCancellationRequested();
        var data = server.Dispatch(name, args, ct);
        return new { content = new[] { new { type = "text", text = JsonSerializer.Serialize(data, Json) } }, isError = false };
    }
    catch (Exception e) { return new { content = new[] { new { type = "text", text = e.Message } }, isError = true }; }
    finally { server.Trim(); }
}
// A single owner serializes mutations. The transport remains available for cancellation.
var worker = Task.Run(async () =>
{
    await foreach (var (req, cancel) in requests.Reader.ReadAllAsync())
    {
        var id = req["id"]!;
        try
        {
            var p = req["params"]?.AsObject() ?? new();
            var method = req.S("method");
            object response = method switch
            {
                "initialize" => new
                {
                    protocolVersion = "2025-06-18",
                    capabilities = new { tools = new { listChanged = false } },
                    serverInfo = new { name = "Psychokinesis", version = "0.2.0" }
                },
                "ping" => new { },
                "tools/list" => new { tools = Tool.All.Select(x => x.Value.Schema(x.Key)) },
                "tools/call" => Call(p, cancel.Token),
                "analysis/open" or "analysis/disassemble" or "analysis/summary" or "analysis/unload" or
                    "plugin/ue-jmap/import" => server.Dispatch(method, p, cancel.Token),
                _ => throw new NotSupportedException("Unknown method")
            };
            Send(id, response);
        }
        catch (Exception e) { Send(id, null, e is NotSupportedException ? -32601 : -32602, e.Message); }
        finally { running.TryRemove(id.ToJsonString(), out _); cancel.Dispose(); }
    }
});
while (await Console.In.ReadLineAsync() is { } line)
{
    try
    {
        if (JsonNode.Parse(line) is not JsonObject req || req.S("jsonrpc", "") != "2.0" || req["method"] == null)
        { Send(null, null, -32600, "Invalid request"); continue; }
        if (req["id"] == null)
        {
            if (req.S("method") == "notifications/cancelled" && req["params"]?["requestId"] is { } key &&
                running.TryGetValue(key.ToJsonString(), out var cts))
                try { cts.Cancel(); } catch (ObjectDisposedException) { }
            continue;
        }
        var keyId = req["id"]!.ToJsonString();
        var token = new CancellationTokenSource();
        if (!running.TryAdd(keyId, token)) { Send(req["id"], null, -32600, "Duplicate ID"); token.Dispose(); continue; }
        if (!requests.Writer.TryWrite((req, token)))
        { running.TryRemove(keyId, out _); token.Dispose(); Send(req["id"], null, -32000, "Queue full"); }
    }
    catch (JsonException) { Send(null, null, -32700, "Parse error"); }
    catch (Exception e) { Send(null, null, -32600, e.Message); }
}
requests.Writer.Complete();
await worker;
