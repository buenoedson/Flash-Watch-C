using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Xml;
using FlashWatch.Models;
using FlashWatch.Native;

namespace FlashWatch.Services;

public class EtwException : Exception
{
    public int Code { get; }
    public string Output { get; }

    public EtwException(string message, int code = 0, string output = "")
        : base(message)
    {
        Code = code;
        Output = output;
    }
}

public sealed class EtwSessionConflictException : EtwException
{
    public EtwSessionConflictException(string message, int code = 0, string output = "")
        : base(message, code, output)
    {
    }
}

/// <summary>Controle da sessão ETW NT Kernel Logger (logman/tracerpt) e parser streaming XML/CSV.</summary>
public sealed class EtwKernelSession
{
    public const string SessionName = "NT Kernel Logger";
    public const string ProcessGuid = "{3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c}";
    public const string LockName = ".etw_session.lock";

    private static readonly Encoding Utf8NoBom = new UTF8Encoding(false);

    private static readonly Dictionary<int, string> OpcodeMap = new()
    {
        [1] = "Start",
        [2] = "End",
        [3] = "DCStart",
        [4] = "DCEnd"
    };

    private static readonly Dictionary<string, string> OpcodeTextMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["start"] = "Start",
        ["end"] = "End",
        ["dcstart"] = "DCStart",
        ["dcend"] = "DCEnd"
    };

    private static readonly string[] ProcessV4Fields =
    [
        "UniqueProcessKey", "ProcessId", "ParentId", "SessionId", "ExitStatus", "DirectoryTableBase",
        "Flags", "UserSID", "ImageFileName", "CommandLine", "PackageFullName", "ApplicationId"
    ];

    private readonly Action<string, string, int>? _onError;
    private readonly Func<string, IReadOnlyList<string>, TimeSpan, CancellationToken, Task<(int Code, string Output)>> _runner;

    public EtwKernelSession(
        string sessionDir,
        Action<string, string, int>? onError = null,
        Func<string, IReadOnlyList<string>, TimeSpan, CancellationToken, Task<(int Code, string Output)>>? runner = null)
    {
        SessionDir = sessionDir;
        EtlDir = Path.Combine(sessionDir, "etl");
        EtlPath = Path.Combine(EtlDir, "kernel.etl");
        XmlPath = Path.Combine(EtlDir, "kernel.xml");
        LockPath = Path.Combine(sessionDir, LockName);
        _onError = onError;
        _runner = runner ?? RunToolAsync;
    }

    public string SessionDir { get; }
    public string EtlDir { get; }
    public string EtlPath { get; }
    public string XmlPath { get; }
    public string LockPath { get; }
    public bool Running { get; private set; }

    public static int? ParseInt(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var s = value.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return int.TryParse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int hex)
                ? hex
                : throw new FormatException($"Inteiro hexadecimal inválido: '{value}'");
        }

        return int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int dec)
            ? dec
            : throw new FormatException($"Inteiro inválido: '{value}'");
    }

    private static string? NormalizeOpcode(int? num, string? text)
    {
        if (num.HasValue && OpcodeMap.TryGetValue(num.Value, out var byNum))
        {
            return byNum;
        }

        if (!string.IsNullOrWhiteSpace(text))
        {
            var norm = text.Trim().Replace("_", string.Empty, StringComparison.Ordinal).Replace(" ", string.Empty, StringComparison.Ordinal);
            if (OpcodeTextMap.TryGetValue(norm, out var byText))
            {
                return byText;
            }
        }
        return null;
    }

    private static EtwProcessEvent MakeEvent(string opcode, long tFt, Dictionary<string, string> data)
    {
        bool isStart = opcode is "Start" or "DCStart";
        string kind = isStart ? "start" : "end";
        int? exitStatus = ParseInt(data.GetValueOrDefault("ExitStatus"));
        return new EtwProcessEvent
        {
            Kind = kind,
            Opcode = opcode,
            TFt = tFt,
            Pid = ParseInt(data.GetValueOrDefault("ProcessId")),
            Ppid = ParseInt(data.GetValueOrDefault("ParentId")),
            SessionId = ParseInt(data.GetValueOrDefault("SessionId")),
            ExitCode = kind == "end" ? exitStatus : null,
            UserSid = (data.GetValueOrDefault("UserSID") ?? string.Empty).Trim(),
            Image = (data.GetValueOrDefault("ImageFileName") ?? string.Empty).Trim(),
            Cmdline = (data.GetValueOrDefault("CommandLine") ?? string.Empty).Trim(),
            PackageFullName = (data.GetValueOrDefault("PackageFullName") ?? string.Empty).Trim(),
            ApplicationId = (data.GetValueOrDefault("ApplicationId") ?? string.Empty).Trim(),
            Source = "etw_kernel"
        };
    }

    /// <summary>Decodifica kernel.xml em streaming O(1) de memória mesmo quando há caracteres inválidos de controle.</summary>
    public static List<EtwProcessEvent> ParseKernelXml(string path, Action<string, string, int>? onError = null)
    {
        var events = new List<EtwProcessEvent>();
        var settings = new XmlReaderSettings
        {
            CheckCharacters = false,
            IgnoreWhitespace = true,
            IgnoreComments = true,
            DtdProcessing = DtdProcessing.Prohibit
        };

        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = XmlReader.Create(fs, settings);

        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "Event")
            {
                try
                {
                    var ev = ReadEventElement(reader);
                    if (ev is not null)
                    {
                        events.Add(ev);
                    }
                }
                catch (Exception ex) when (ex is FormatException or XmlException)
                {
                    onError?.Invoke("etw.parse_event", $"Evento Process com campo inválido: {ex.Message}", 0);
                }
            }
        }

        return events;
    }

    private static EtwProcessEvent? ReadEventElement(XmlReader reader)
    {
        if (reader.IsEmptyElement)
        {
            return null;
        }

        int? opcodeNum = null;
        string? opcodeText = null;
        string? taskText = null;
        string? eventName = null;
        string? eventGuid = null;
        string? providerGuid = null;
        string? systemTime = null;
        var data = new Dictionary<string, string>(StringComparer.Ordinal);

        string section = string.Empty;
        int eventDepth = reader.Depth;

        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == eventDepth && reader.LocalName == "Event")
            {
                break;
            }

            if (reader.NodeType != XmlNodeType.Element)
            {
                continue;
            }

            int depth = reader.Depth;
            string name = reader.LocalName;

            if (depth == eventDepth + 1)
            {
                section = name;
                continue;
            }

            if (section == "System")
            {
                if (name == "Opcode")
                {
                    var raw = reader.ReadElementContentAsString();
                    try { opcodeNum = ParseInt(raw); } catch (FormatException) { opcodeNum = null; }
                }
                else if (name == "TimeCreated")
                {
                    systemTime = reader.GetAttribute("SystemTime");
                }
                else if (name == "Provider")
                {
                    providerGuid = (reader.GetAttribute("Guid") ?? string.Empty).Trim().ToLowerInvariant();
                }
            }
            else if (section == "EventData" && name == "Data")
            {
                var key = reader.GetAttribute("Name");
                if (!string.IsNullOrEmpty(key))
                {
                    data[key] = reader.IsEmptyElement ? string.Empty : reader.ReadElementContentAsString();
                }
            }
            else if (section == "RenderingInfo")
            {
                if (name == "Opcode") opcodeText = reader.ReadElementContentAsString();
                else if (name == "Task") taskText = reader.ReadElementContentAsString();
                else if (name == "EventName") eventName = reader.ReadElementContentAsString();
            }
            else if (section == "ExtendedTracingInfo" && name == "EventGuid")
            {
                eventGuid = reader.ReadElementContentAsString().Trim().ToLowerInvariant();
            }
        }

        bool isProcess =
            eventGuid == ProcessGuid
            || providerGuid == ProcessGuid
            || string.Equals(eventName?.Trim(), "Process", StringComparison.Ordinal)
            || string.Equals(taskText?.Trim(), "Process", StringComparison.Ordinal)
            || (data.ContainsKey("ProcessId") && data.ContainsKey("ImageFileName"));

        if (!isProcess || !data.ContainsKey("ProcessId"))
        {
            return null;
        }

        var opcode = NormalizeOpcode(opcodeNum, opcodeText);
        if (opcode is null && opcodeNum is null)
        {
            opcode = NormalizeOpcode(null, taskText);
        }

        if (opcode is null || string.IsNullOrWhiteSpace(systemTime))
        {
            return null;
        }

        return MakeEvent(opcode, FileTimeHelper.IsoToFileTime(systemTime), data);
    }

    public static List<EtwProcessEvent> ParseKernelCsv(string path, Action<string, string, int>? onError = null)
    {
        var raw = File.ReadAllBytes(path);
        var text = DecodeTextWithFallback(raw);
        var events = new List<EtwProcessEvent>();

        int? clockIdx = null;
        int? udIdx = null;
        int? opcodeIdx = null;

        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            if (string.IsNullOrWhiteSpace(line)) continue;

            var row = ParseCsvLine(line);
            if (row.Count == 0) continue;

            var cols = row.Select(c => c.Trim()).ToList();
            if (cols[0] == "Event Name")
            {
                clockIdx = cols.IndexOf("Clock-Time") is var ci && ci >= 0 ? ci : null;
                udIdx = cols.IndexOf("User Data") is var ui && ui >= 0 ? ui : null;
                opcodeIdx = cols.IndexOf("Opcode") is var oi && oi >= 0 ? oi : null;
                continue;
            }

            if (cols[0] != "Process" || clockIdx is null || udIdx is null)
            {
                continue;
            }

            var opcode = NormalizeOpcode(null, cols.Count > 1 ? cols[1] : null);
            if (opcode is null && opcodeIdx is not null && cols.Count > opcodeIdx.Value)
            {
                try { opcode = NormalizeOpcode(ParseInt(cols[opcodeIdx.Value]), null); }
                catch (FormatException) { opcode = null; }
            }

            if (opcode is null) continue;

            if (clockIdx.Value >= cols.Count || !long.TryParse(cols[clockIdx.Value], NumberStyles.Integer, CultureInfo.InvariantCulture, out long tFt))
            {
                onError?.Invoke("etw.parse_csv", "Clock-Time inválido", 0);
                continue;
            }

            var data = new Dictionary<string, string>(StringComparer.Ordinal);
            for (int i = 0; i < ProcessV4Fields.Length; i++)
            {
                int srcIdx = udIdx.Value + i;
                var val = srcIdx < row.Count ? row[srcIdx].Trim().Trim('"') : string.Empty;
                data[ProcessV4Fields[i]] = val;
            }

            try
            {
                events.Add(MakeEvent(opcode, tFt, data));
            }
            catch (FormatException ex)
            {
                onError?.Invoke("etw.parse_csv", $"Linha Process inválida: {ex.Message}", 0);
            }
        }

        return events;
    }

    private static string DecodeTextWithFallback(byte[] raw)
    {
        if (raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF)
            return Encoding.UTF8.GetString(raw, 3, raw.Length - 3);
        if (raw.Length >= 2 && raw[0] == 0xFF && raw[1] == 0xFE)
            return Encoding.Unicode.GetString(raw, 2, raw.Length - 2);
        if (raw.Length >= 2 && raw[0] == 0xFE && raw[1] == 0xFF)
            return Encoding.BigEndianUnicode.GetString(raw, 2, raw.Length - 2);

        return Encoding.UTF8.GetString(raw);
    }

    private static List<string> ParseCsvLine(string line)
    {
        var result = new List<string>();
        var sb = new StringBuilder();
        bool inQuotes = false;

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    sb.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (c == ',' && !inQuotes)
            {
                result.Add(sb.ToString());
                sb.Clear();
            }
            else
            {
                if (sb.Length == 0 && char.IsWhiteSpace(c) && !inQuotes)
                {
                    continue;
                }
                sb.Append(c);
            }
        }
        result.Add(sb.ToString());
        return result;
    }

    public static async Task<(int Code, string Output)> RunToolAsync(
        string fileName,
        IReadOnlyList<string> args,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"Falha ao iniciar processo '{fileName}'.");

        using var msOut = new MemoryStream();
        using var msErr = new MemoryStream();

        var copyOut = proc.StandardOutput.BaseStream.CopyToAsync(msOut, ct);
        var copyErr = proc.StandardError.BaseStream.CopyToAsync(msErr, ct);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);

        try
        {
            await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            await Task.WhenAll(copyOut, copyErr).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
            }

            if (ct.IsCancellationRequested)
            {
                throw;
            }
            throw new TimeoutException($"Subprocesso '{fileName}' excedeu timeout de {timeout.TotalSeconds:0.#}s.");
        }

        var stdout = Win32WindowHelper.DecodeOemBytes(msOut.ToArray());
        var stderr = Win32WindowHelper.DecodeOemBytes(msErr.ToArray());
        return (proc.ExitCode, stdout + stderr);
    }

    public static bool IsConflict(int code, string? output)
    {
        uint ucode = unchecked((uint)code);
        var low = (output ?? string.Empty).ToLowerInvariant();
        return ucode is 0x800700B7 or 0xB7 or 0x80300101
            || low.Contains("0x800700b7", StringComparison.Ordinal)
            || low.Contains("already", StringComparison.Ordinal)
            || low.Contains("já existe", StringComparison.Ordinal)
            || low.Contains("ja existe", StringComparison.Ordinal)
            || low.Contains("em execução", StringComparison.Ordinal);
    }

    public async Task StartAsync(bool forceRestart = false, CancellationToken ct = default)
    {
        Directory.CreateDirectory(EtlDir);
        if (forceRestart)
        {
            var (stopCode, stopOut) = await _runner(
                "logman", ["stop", SessionName, "-ets"], TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
            if (stopCode != 0)
            {
                _onError?.Invoke("etw.force_stop", Truncate(stopOut.Trim(), 500), stopCode);
            }
        }

        var (code, outText) = await _runner(
            "logman",
            ["start", SessionName, "-p", "Windows Kernel Trace", "(process)", "-o", EtlPath, "-ets"],
            TimeSpan.FromSeconds(30),
            ct).ConfigureAwait(false);

        if (code != 0)
        {
            if (IsConflict(code, outText))
            {
                throw new EtwSessionConflictException("Sessão 'NT Kernel Logger' já está em uso", code, outText);
            }
            throw new EtwException($"logman start falhou (código {code})", code, outText);
        }

        Running = true;
        int selfPid = Environment.ProcessId;
        var nativeSelf = Win32WindowHelper.QueryProcess(selfPid, withCmdline: false);
        var lockPayload = JsonSerializer.Serialize(new
        {
            pid = selfPid,
            create_ft = nativeSelf.CreateFt,
            etl = EtlPath,
            started_ft = FileTimeHelper.NowFileTime()
        });
        await File.WriteAllTextAsync(LockPath, lockPayload, Utf8NoBom, ct).ConfigureAwait(false);
    }

    public async Task<(int Code, string Output)> StopAsync(CancellationToken ct = default)
    {
        var (code, outText) = await _runner(
            "logman", ["stop", SessionName, "-ets"], TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
        Running = false;
        if (code != 0)
        {
            _onError?.Invoke("etw.stop", Truncate(outText.Trim(), 500), code);
        }
        try
        {
            if (File.Exists(LockPath))
            {
                File.Delete(LockPath);
            }
        }
        catch (IOException ex)
        {
            _onError?.Invoke("etw.lock_remove", ex.Message, ex.HResult);
        }
        return (code, outText);
    }

    public void EmergencyStopSync()
    {
        if (!Running) return;
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "logman",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            psi.ArgumentList.Add("stop");
            psi.ArgumentList.Add(SessionName);
            psi.ArgumentList.Add("-ets");
            using var proc = Process.Start(psi);
            proc?.WaitForExit(5000);
        }
        catch
        {
        }
        finally
        {
            Running = false;
            try
            {
                if (File.Exists(LockPath))
                {
                    File.Delete(LockPath);
                }
            }
            catch
            {
            }
        }
    }

    public async Task<string> DecodeAsync(string? etl = null, string? xmlOut = null, CancellationToken ct = default)
    {
        etl ??= EtlPath;
        xmlOut ??= XmlPath;
        var (code, outText) = await _runner(
            "tracerpt", [etl, "-o", xmlOut, "-of", "XML", "-y"], TimeSpan.FromSeconds(180), ct).ConfigureAwait(false);
        if (code != 0 || !File.Exists(xmlOut))
        {
            throw new EtwException($"tracerpt falhou (código {code})", code, outText);
        }
        return xmlOut;
    }

    public async Task<(string? XmlPath, double Seconds, string Diag)> FlushAndDecodePartialAsync(int index, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var (code, outText) = await _runner(
            "logman", ["update", SessionName, "-fd", "-ets"], TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
        if (code != 0)
        {
            return (null, sw.Elapsed.TotalSeconds, $"logman update -fd falhou ({code}): {Truncate(outText.Trim(), 200)}");
        }

        var partial = Path.Combine(EtlDir, $"partial_{index:D4}.xml");
        (code, outText) = await _runner(
            "tracerpt", [EtlPath, "-o", partial, "-of", "XML", "-y"], TimeSpan.FromSeconds(120), ct).ConfigureAwait(false);
        if (code != 0 || !File.Exists(partial))
        {
            return (null, sw.Elapsed.TotalSeconds, $"tracerpt em ETL ativo falhou ({code}): {Truncate(outText.Trim(), 200)}");
        }

        return (partial, sw.Elapsed.TotalSeconds, "ok");
    }

    public static async Task<List<string>> CleanupOrphanSessionsAsync(
        string baseDir,
        Action<string, string, int>? onError = null,
        Func<string, IReadOnlyList<string>, TimeSpan, CancellationToken, Task<(int Code, string Output)>>? runner = null,
        CancellationToken ct = default)
    {
        var actions = new List<string>();
        if (!Directory.Exists(baseDir))
        {
            return actions;
        }

        runner ??= RunToolAsync;
        bool stopped = false;
        int selfPid = Environment.ProcessId;

        foreach (var lockFile in Directory.EnumerateFiles(baseDir, LockName, SearchOption.AllDirectories).OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            var folderName = Path.GetFileName(Path.GetDirectoryName(lockFile) ?? string.Empty);
            int? pid = null;
            long createFt = 0;
            try
            {
                var json = await File.ReadAllTextAsync(lockFile, Utf8NoBom, ct).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.TryGetProperty("pid", out var pidEl) && pidEl.TryGetInt32(out int p))
                {
                    pid = p;
                }
                if (doc.RootElement.TryGetProperty("create_ft", out var cfEl) && cfEl.TryGetInt64(out long cf))
                {
                    createFt = cf;
                }
            }
            catch (Exception ex) when (ex is IOException or JsonException)
            {
                onError?.Invoke("etw.orphan_lock_read", $"{folderName}: {ex.Message}", 0);
            }

            bool alive = false;
            if (pid.HasValue && pid.Value > 0 && pid.Value != selfPid)
            {
                var info = Win32WindowHelper.QueryProcess(pid.Value, withCmdline: false);
                if (string.IsNullOrEmpty(info.Error) && info.CreateFt > 0 && createFt > 0)
                {
                    alive = Math.Abs(info.CreateFt - createFt) <= 10_000_000L;
                }
            }

            if (alive)
            {
                actions.Add($"lock {folderName}: instância viva (pid {pid}) — preservada");
                continue;
            }

            if (!stopped)
            {
                var (code, outText) = await runner(
                    "logman", ["stop", SessionName, "-ets"], TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
                stopped = true;
                actions.Add($"logman stop (órfã de {folderName}) -> código {code}");
                if (code != 0)
                {
                    onError?.Invoke("etw.orphan_stop", Truncate(outText.Trim(), 300), code);
                }
            }

            try
            {
                File.Delete(lockFile);
                actions.Add($"lock removido: {folderName}");
            }
            catch (IOException ex)
            {
                onError?.Invoke("etw.orphan_lock_remove", ex.Message, ex.HResult);
            }
        }

        return actions;
    }

    private static string Truncate(string text, int maxLen)
        => text.Length <= maxLen ? text : text[..maxLen];
}
