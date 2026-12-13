using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using static Wire;

// Private r2pipe session. The worker sees an anonymous memory map only.
// No path, name or command from the input image or MCP enters the command language.
sealed class GhidraWorker : IDisposable
{
    const string Language = "x86:LE:64:default:windows";
    readonly string home;
    readonly byte[] buffer = new byte[8192];
    Process? process;
    int starts, requests;
    static readonly Dictionary<string, string> Types = new(StringComparer.Ordinal)
    {
        ["void"] = "void", ["ptr"] = "void *",
        ["u8"] = "uint8_t", ["u16"] = "uint16_t", ["u32"] = "uint32_t", ["u64"] = "uint64_t",
        ["i8"] = "int8_t", ["i16"] = "int16_t", ["i32"] = "int32_t", ["i64"] = "int64_t",
        ["u8*"] = "uint8_t *", ["u16*"] = "uint16_t *", ["u32*"] = "uint32_t *", ["u64*"] = "uint64_t *"
    };
    public static IEnumerable<string> SignatureTypes => Types.Keys;

    // Only canonical constants and generated parameter names reach afs.
    static string? Signature(JsonNode? input)
    {
        if (input == null) return null;
        if (input is not JsonArray list || list.Count is < 1 or > 17)
            throw new VmStop("Expected a return type and at most 16 argument types");
        var types = list.Select((x, index) =>
        {
            if (!Types.TryGetValue(x?.GetValue<string>() ?? "", out var type) || index > 0 && type == "void")
                throw new VmStop("Unsupported signature type");
            return index == 0 ? type : $"{type} arg{index}";
        }).ToArray();
        return $"{types[0]} pk_signature({string.Join(", ", types.Skip(1))})";
    }

    public GhidraWorker(CancellationToken ct)
    {
        home = Environment.GetEnvironmentVariable("PK_GHIDRA_HOME") ?? "";
        if (!Path.IsPathFullyQualified(home) || !File.Exists(Exe) ||
            !File.Exists(Path.Combine(home, "plugins", "core_r2ghidra.dll")) ||
            !File.Exists(Path.Combine(home, "plugins", "r2ghidra_sleigh", "x86-64.sla")))
            throw new VmStop("Configure PK_GHIDRA_HOME using tools/install-ghidra.ps1");
        WithTimeout(10000, ct, () => true);
    }

    string Exe => Path.Combine(home, "radare2-6.2.6-w64", "bin", "radare2.exe");

    public object Info(string handle)
    {
        var p = process;
        bool running = p != null && !p.HasExited;
        if (running) p!.Refresh();
        return new { handle, kind = "r2ghidra", language = Language, running, starts, requests,
            privateBytes = running ? p!.PrivateMemorySize64 : 0 };
    }

    void Start()
    {
        var info = new ProcessStartInfo(Exe)
        {
            WorkingDirectory = home, CreateNoWindow = true, UseShellExecute = false,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false)
        };
        foreach (string arg in new[] { "-NN", "-q0", "-n", "-w", "-a", "x86", "-b", "64", "malloc://65536" })
            info.ArgumentList.Add(arg);
        info.Environment["SLEIGHHOME"] = Path.Combine(home, "plugins", "r2ghidra_sleigh");
        process = Process.Start(info) ?? throw new VmStop("Cannot start Ghidra worker");
        starts++;
        process.StandardInput.NewLine = "\n";
        _ = process.StandardError.BaseStream.CopyToAsync(Stream.Null);
    }

    void Kill()
    {
        try { if (process is { HasExited: false } p) p.Kill(entireProcessTree: true); }
        catch (InvalidOperationException) { }
        catch (System.ComponentModel.Win32Exception) { }
    }

    public void Dispose()
    {
        if (process == null) return;
        Kill();
        process.WaitForExit(2000);
        process.Dispose();
        process = null;
    }

    T WithTimeout<T>(int ms, CancellationToken ct, Func<T> action)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(ms);
        ct.ThrowIfCancellationRequested();
        try
        {
            bool fresh = process == null || process.HasExited;
            if (fresh) { Dispose(); Start(); }
            // Closing the child also unblocks synchronous pipe I/O on Windows.
            using var abort = deadline.Token.Register(Kill);
            if (fresh)
            {
                Exchange(null);
                var arch = Exchange("L ./plugins/core_r2ghidra.dll;e r2ghidra.sleighhome=./plugins/r2ghidra_sleigh;" +
                    "e r2ghidra.compiler=windows;e r2ghidra.casts=true;e r2ghidra.vars=false;e asm.os=windows;pdgss");
                if (arch.Trim() != Language) throw new VmStop("Ghidra x64 language unavailable");
            }
            var value = action();
            deadline.Token.ThrowIfCancellationRequested();
            return value;
        }
        catch
        {
            Dispose();
            ct.ThrowIfCancellationRequested();
            if (deadline.IsCancellationRequested) throw new VmStop("GhidraTimeout");
            throw;
        }
    }

    string Exchange(string? command)
    {
        if (command != null) process!.StandardInput.WriteLine(command);
        using var data = new MemoryStream();
        var stream = process!.StandardOutput.BaseStream;
        while (true)
        {
            int n = stream.Read(buffer);
            if (n == 0) throw new VmStop("Ghidra worker closed its pipe");
            if (data.Length + n > 4 << 20) throw new VmStop("Ghidra response too large");
            int end = Array.IndexOf(buffer, (byte)0, 0, n);
            if (end >= 0 && end != n - 1) throw new VmStop("Unexpected Ghidra pipe framing");
            data.Write(buffer, 0, end < 0 ? n : end);
            if (end >= 0) return Encoding.UTF8.GetString(data.GetBuffer(), 0, (int)data.Length);
        }
    }

    string Translate(ulong entry, byte[] code, string? signature)
    {
        var va = Hex(entry);
        // The only open descriptor in this pinned -NN -n configuration is
        // fd 3. Map exactly this span, overwrite it and verify before analysis.
        Exchange($"af-*;f-*;ax-*;om-*;om 3 {va} {code.Length} 0 rwx;s {va}");
        for (int i = 0; i < code.Length; i += 1024)
        {
            var part = Convert.ToHexString(code.AsSpan(i, Math.Min(1024, code.Length - i)));
            Exchange($"wx {part} @ {Hex(entry + (uint)i)}");
        }
        if (!Exchange($"p8 {code.Length}").Trim().Equals(Convert.ToHexString(code), StringComparison.OrdinalIgnoreCase))
            throw new VmStop("Ghidra byte verification failed");
        if (signature != null)
        {
            Exchange("af;afn pk_signature");
            Exchange("afs " + signature);
        }
        var json = Exchange(signature == null ? "af;pdgj" : "pdgj");
        if (signature != null) Exchange("t- pk_signature");
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("code", out var value) || string.IsNullOrWhiteSpace(value.GetString()))
            throw new VmStop("Ghidra returned no code");
        requests++;
        return value.GetString()!.Trim();
    }

    public Slice Decompile(Image image, JsonObject p, Jmap? ue, CancellationToken ct)
    {
        ulong entry = p.A("va", image.Entry);
        var signature = Signature(p["signature"]);
        var graph = ControlFlow.Discover(image, p, ct, ceiling: image.FunctionRange(entry)?.End);
        if (graph.Count == 0 || graph.Exits.Count != 0)
            throw new VmStop("Incomplete CFG: " + string.Join(", ", graph.Exits.Values.Distinct().Take(3)) +
                ". Inspect decompile_function before requesting Ghidra.");
        var last = graph.Blocks[^1].Body[^1];
        var code = new byte[checked((int)(last.Address + last.Length - entry))];
        Array.Fill(code, (byte)0xcc);
        int copied = 0;
        foreach (var block in graph.Blocks)
        {
            ct.ThrowIfCancellationRequested();
            var tail = block.Body[^1];
            int size = checked((int)(tail.Address + tail.Length - block.Start));
            var span = code.AsSpan((int)(block.Start - entry), size);
            if (image.Read(block.Start, span, code: true) != size) throw new VmStop("Short code read");
            copied += size;
        }
        string source = WithTimeout(p.N("timeout_ms", 3000, 10000), ct, () => Translate(entry, code, signature));
        var result = Element(new
        {
            entry = Hex(entry), backend = "r2ghidra", language = Language,
            symbols = ue?.Names(entry).Take(4), instructions = graph.Count,
            copiedBytes = copied, mappedBytes = code.Length, code = source,
            signatureSource = signature == null ? "inferred" : "caller", requestedSignature = signature,
            scope = "Reachable code only. No global data, imports or callee bodies."
        });
        if (result.GetRawText().Length > 30000) throw new VmStop("Ghidra output exceeds result budget");
        return new("ghidra_decompile", result);
    }
}
