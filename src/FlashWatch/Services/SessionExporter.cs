using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using FlashWatch.Models;
using FlashWatch.Native;

namespace FlashWatch.Services;

public sealed record ExportResult(
    string JsonPath,
    string WindowsCsvPath,
    string ProcessesCsvPath,
    string HtmlPath,
    SessionExportData Data);

/// <summary>Reconstrói a sessão a partir do JSONL e exporta eventos.json, CSVs (UTF-8 BOM) e relatorio.html.</summary>
public static class SessionExporter
{
    public const string JsonName = "eventos.json";
    public const string WindowsCsvName = "janelas.csv";
    public const string ProcessesCsvName = "processos.csv";

    private static readonly Encoding Utf8NoBom = new UTF8Encoding(false);
    private static readonly Encoding Utf8Bom = new UTF8Encoding(true);

    private static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = true
    };

    private static readonly JsonSerializerOptions ReadJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static bool ClassifyFast(double? firstVisibleMs, double? lifetimeMs, bool? ended, double limiteS, string metric)
    {
        if (ended == false)
        {
            return false;
        }

        double limitMs = limiteS * 1000.0;
        double? val = metric == AppConfig.MetricLifetime ? lifetimeMs : firstVisibleMs;
        return val.HasValue && val.Value <= limitMs;
    }

    public static SessionExportData BuildSession(
        string jsonlPath,
        double? limiteS = null,
        string? metric = null,
        TrustEvaluator? trustEvaluator = null)
    {
        trustEvaluator ??= new TrustEvaluator();

        var session = new SessionMeta();
        var sessionStop = new Dictionary<string, object?>();
        var windows = new Dictionary<string, WindowRecord>(StringComparer.Ordinal);
        var order = new List<string>();
        var procs = new Dictionary<string, ProcessExportRecord>(StringComparer.Ordinal);
        var procPrio = new Dictionary<string, int>(StringComparer.Ordinal);
        var errors = new List<ErrorRecord>();
        int eventsTotal = 0;

        using (var fs = new FileStream(jsonlPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var sr = new StreamReader(fs, Utf8NoBom))
        {
            int lineNum = 0;
            string? line;
            while ((line = sr.ReadLine()) is not null)
            {
                lineNum++;
                line = line.Trim();
                if (line.Length == 0) continue;

                JsonDocument doc;
                try
                {
                    doc = JsonDocument.Parse(line);
                }
                catch (JsonException ex)
                {
                    errors.Add(new ErrorRecord
                    {
                        Where = "storage.read_jsonl",
                        Message = $"linha {lineNum}: {ex.Message}"
                    });
                    continue;
                }

                using (doc)
                {
                    eventsTotal++;
                    var root = doc.RootElement;
                    var t = GetStr(root, "type");
                    switch (t)
                    {
                        case "session_start":
                            session = new SessionMeta
                            {
                                TFt = GetLong(root, "t_ft"),
                                Version = GetStr(root, "version") is { Length: > 0 } v ? v : AppConfig.Version,
                                WindowsBuild = GetInt(root, "windows_build") ?? 0,
                                IsAdmin = GetBool(root, "is_admin") ?? false,
                                LimiteS = GetDouble(root, "limite_s") ?? 5.0,
                                Metric = GetStr(root, "metric") is { Length: > 0 } m ? m : AppConfig.MetricVisible,
                                CaptureMode = GetStr(root, "capture_mode") is { Length: > 0 } cm ? cm : AppConfig.CaptureCallback,
                                ProcessSource = GetStr(root, "process_source")
                            };
                            break;

                        case "session_stop":
                            foreach (var prop in root.EnumerateObject())
                            {
                                if (prop.Name == "schema_version") continue;
                                sessionStop[prop.Name] = DeserializeDynamic(prop.Value);
                            }
                            break;

                        case "window_show":
                        {
                            var wid = GetStr(root, "wid");
                            if (string.IsNullOrEmpty(wid)) break;
                            if (GetBool(root, "reshow") == true)
                            {
                                if (windows.TryGetValue(wid, out var existing))
                                {
                                    existing.Reshows++;
                                }
                                break;
                            }

                            long tFt = GetLong(root, "t_ft") ?? 0;
                            var title = GetStr(root, "title");
                            var flags = root.TryGetProperty("flags", out var flEl) && flEl.ValueKind == JsonValueKind.Object
                                ? flEl.Deserialize<WindowFlags>(ReadJsonOptions) ?? new WindowFlags()
                                : new WindowFlags();
                            var nat = root.TryGetProperty("native_proc", out var npEl) && npEl.ValueKind == JsonValueKind.Object
                                ? npEl.Deserialize<NativeProcessInfo>(ReadJsonOptions) ?? new NativeProcessInfo()
                                : new NativeProcessInfo();
                            var shot = root.TryGetProperty("shot", out var shEl) && shEl.ValueKind == JsonValueKind.Object
                                ? shEl.Deserialize<ShotInfo>(ReadJsonOptions) ?? new ShotInfo()
                                : new ShotInfo();
                            int[]? rect = root.TryGetProperty("rect", out var rcEl) && rcEl.ValueKind == JsonValueKind.Array
                                ? rcEl.Deserialize<int[]>(ReadJsonOptions)
                                : null;

                            var win = new WindowRecord
                            {
                                Wid = wid,
                                Hwnd = GetLong(root, "hwnd"),
                                Pid = GetInt(root, "pid") ?? 0,
                                TFt = tFt,
                                Hora = FileTimeHelper.FileTimeToLocalString(tFt),
                                ClassName = GetStr(root, "class_name"),
                                Title = title,
                                TitleHistory = [title],
                                Rect = rect,
                                Flags = flags,
                                NativeProc = nat,
                                Shot = shot
                            };
                            windows[wid] = win;
                            order.Add(wid);
                            break;
                        }

                        case "window_hide":
                        {
                            var wid = GetStr(root, "wid");
                            if (windows.TryGetValue(wid, out var win) && win.FirstVisibleMs is null && GetBool(root, "first") == true)
                            {
                                win.FirstVisibleMs = GetDouble(root, "visible_interval_ms");
                            }
                            break;
                        }

                        case "window_destroy":
                        {
                            var wid = GetStr(root, "wid");
                            if (windows.TryGetValue(wid, out var win))
                            {
                                if (GetDouble(root, "first_visible_ms") is { } fvm) win.FirstVisibleMs = fvm;
                                if (GetDouble(root, "visible_total_ms") is { } vtm) win.VisibleTotalMs = vtm;
                                if (GetDouble(root, "lifetime_ms") is { } lm) win.LifetimeMs = lm;
                                if (GetBool(root, "ended") is { } endVal) win.Ended = endVal;
                                if (GetBool(root, "is_fast") is { } fastVal) win.IsFast = fastVal;
                                if (root.TryGetProperty("title_history", out var thEl) && thEl.ValueKind == JsonValueKind.Array)
                                {
                                    var th = thEl.Deserialize<List<string>>(ReadJsonOptions);
                                    if (th is { Count: > 0 }) win.TitleHistory = th;
                                }
                            }
                            break;
                        }

                        case "window_title":
                        {
                            var wid = GetStr(root, "wid");
                            if (windows.TryGetValue(wid, out var win))
                            {
                                var nt = GetStr(root, "new_title");
                                win.Title = nt;
                                if (win.TitleHistory.Count == 0 || win.TitleHistory[^1] != nt)
                                {
                                    win.TitleHistory.Add(nt);
                                }
                            }
                            break;
                        }

                        case "window_shot":
                        {
                            var wid = GetStr(root, "wid");
                            if (windows.TryGetValue(wid, out var win)
                                && root.TryGetProperty("shot", out var shEl)
                                && shEl.ValueKind == JsonValueKind.Object)
                            {
                                var updated = shEl.Deserialize<ShotInfo>(ReadJsonOptions);
                                if (updated is not null)
                                {
                                    win.Shot.MergeFrom(updated);
                                }
                            }
                            break;
                        }

                        case "correlation":
                        {
                            var wid = GetStr(root, "wid");
                            if (windows.TryGetValue(wid, out var win))
                            {
                                var corr = root.Deserialize<CorrelationResult>(ReadJsonOptions);
                                if (corr is not null)
                                {
                                    win.Correlation = corr;
                                }
                            }
                            break;
                        }

                        case "process_start":
                        {
                            var key = GetStr(root, "instance_key");
                            if (string.IsNullOrEmpty(key)) break;
                            var source = GetStr(root, "source");
                            int prio = ProcessRegistry.SourcePriority.GetValueOrDefault(source, 0);

                            if (!procs.TryGetValue(key, out var cur))
                            {
                                cur = new ProcessExportRecord
                                {
                                    InstanceKey = key,
                                    Pid = GetInt(root, "pid") ?? 0,
                                    Ppid = GetInt(root, "ppid"),
                                    StartFt = GetLong(root, "start_ft") ?? GetLong(root, "t_ft")
                                };
                                procs[key] = cur;
                                procPrio[key] = -1;
                            }

                            if (!string.IsNullOrEmpty(source) && !cur.Sources.Contains(source))
                            {
                                cur.Sources.Add(source);
                            }

                            bool stronger = prio > procPrio[key];
                            if (GetInt(root, "ppid") is { } ppidVal && (cur.Ppid is null || stronger)) cur.Ppid = ppidVal;
                            var img = GetStr(root, "image");
                            if (!string.IsNullOrEmpty(img) && (string.IsNullOrEmpty(cur.Image) || stronger)) cur.Image = img;
                            var exe = GetStr(root, "exe");
                            if (!string.IsNullOrEmpty(exe) && (string.IsNullOrEmpty(cur.Exe) || stronger)) cur.Exe = exe;
                            var cmd = GetStr(root, "cmdline");
                            if (!string.IsNullOrEmpty(cmd) && (string.IsNullOrEmpty(cur.Cmdline) || stronger)) cur.Cmdline = cmd;
                            var sid = GetStr(root, "user_sid");
                            if (!string.IsNullOrEmpty(sid) && (string.IsNullOrEmpty(cur.UserSid) || stronger)) cur.UserSid = sid;

                            if (stronger)
                            {
                                procPrio[key] = prio;
                                if (GetLong(root, "start_ft") is { } sft)
                                {
                                    cur.StartFt = sft;
                                }
                                cur.StartIsRundown = GetBool(root, "start_is_rundown") ?? false;
                            }

                            if (GetBool(root, "created_in_session") == true)
                            {
                                cur.CreatedInSession = true;
                            }
                            break;
                        }

                        case "process_stop":
                        {
                            var key = GetStr(root, "instance_key");
                            if (procs.TryGetValue(key, out var cur))
                            {
                                bool precise = GetBool(root, "end_is_estimate") != true;
                                if (cur.EndFt is null || precise)
                                {
                                    cur.EndFt = GetLong(root, "end_ft") ?? GetLong(root, "t_ft");
                                    cur.LifetimeMs = GetDouble(root, "lifetime_ms");
                                    cur.EndIsEstimate = !precise;
                                }
                                if (GetInt(root, "exit_code") is { } ec)
                                {
                                    cur.ExitCode = ec;
                                }
                            }
                            break;
                        }

                        case "erro":
                            errors.Add(new ErrorRecord
                            {
                                Where = GetStr(root, "where"),
                                Win32Code = GetInt(root, "win32_code") ?? 0,
                                Message = GetStr(root, "message"),
                                Wid = root.TryGetProperty("wid", out var wEl) && wEl.ValueKind == JsonValueKind.String ? wEl.GetString() : null,
                                Pid = GetInt(root, "pid")
                            });
                            break;
                    }
                }
            }
        }

        double effLimite = limiteS ?? (session.LimiteS > 0 ? session.LimiteS : 5.0);
        string effMetric = !string.IsNullOrEmpty(metric) ? metric : session.Metric;
        double limitMs = effLimite * 1000.0;

        var windowedKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var win in windows.Values)
        {
            var key = win.Correlation.InstanceKey;
            if (!string.IsNullOrEmpty(key))
            {
                windowedKeys.Add(key);
                if (procs.TryGetValue(key, out var p))
                {
                    win.ProcessLifetimeMs = p.LifetimeMs;
                }
            }

            win.IsFast = ClassifyFast(win.FirstVisibleMs, win.LifetimeMs, win.Ended, effLimite, effMetric);
            win.Exe = !string.IsNullOrEmpty(win.Correlation.Exe) ? win.Correlation.Exe : win.NativeProc.Exe;
            win.Correlation.Trust ??= trustEvaluator.Evaluate(
                exePath: win.Exe,
                cmdline: win.Correlation.Cmdline,
                realCommand: win.Correlation.RealCommand);
            win.Noise = win.Flags.IsNoise;
        }

        var procList = new List<ProcessExportRecord>(procs.Count);
        foreach (var p in procs.Values)
        {
            p.Hora = FileTimeHelper.FileTimeToLocalString(p.StartFt);
            p.HadWindow = windowedKeys.Contains(p.InstanceKey);
            p.IsShort = p.CreatedInSession && ((p.LifetimeMs.HasValue && p.LifetimeMs.Value < limitMs) || !p.HadWindow);
            p.Trust = trustEvaluator.Evaluate(exePath: p.Exe, image: p.Image, cmdline: p.Cmdline);
            procList.Add(p);
        }
        procList.Sort((a, b) => (a.StartFt ?? 0).CompareTo(b.StartFt ?? 0));

        var winList = order.Select(id => windows[id]).ToList();
        var stats = new SessionStats
        {
            TotalWindows = winList.Count,
            FastWindows = winList.Count(x => x.IsFast),
            NoiseWindows = winList.Count(x => x.Noise),
            ShortProcesses = procList.Count(p => p.IsShort),
            ProcessesTotal = procList.Count,
            ShotsSaved = winList.Count(x => x.Shot.Status == ShotStatuses.Ok),
            PendingCmdline = winList.Count(x => x.Correlation.Pending),
            ErrorsCount = errors.Count,
            EventsTotal = eventsTotal
        };

        return new SessionExportData
        {
            SchemaVersion = AppConfig.SchemaVersion,
            Session = session,
            SessionStop = sessionStop,
            LimiteS = effLimite,
            Metric = effMetric,
            Stats = stats,
            Windows = winList,
            Processes = procList,
            Errors = errors
        };
    }

    public static ExportResult ExportSession(string sessionDir, double? limiteS = null, string? metric = null)
    {
        var jsonlPath = Path.Combine(sessionDir, JsonlSessionWriter.FileName);
        var data = BuildSession(jsonlPath, limiteS, metric);

        var jsonPath = Path.Combine(sessionDir, JsonName);
        var jsonText = JsonSerializer.Serialize(data, PrettyJsonOptions);
        File.WriteAllText(jsonPath, jsonText, Utf8NoBom);

        var winCsvPath = Path.Combine(sessionDir, WindowsCsvName);
        WriteWindowsCsv(winCsvPath, data.Windows);

        var procCsvPath = Path.Combine(sessionDir, ProcessesCsvName);
        WriteProcessesCsv(procCsvPath, data.Processes);

        var htmlPath = HtmlReportGenerator.WriteReport(sessionDir, data);

        return new ExportResult(jsonPath, winCsvPath, procCsvPath, htmlPath, data);
    }

    private static void WriteWindowsCsv(string path, IReadOnlyList<WindowRecord> windows)
    {
        string[] headers =
        [
            "wid", "Hora", "Visível (ms)", "Visível Total (ms)", "Vida Total (ms)", "Vida Processo (ms)",
            "Fim", "Rápida", "Executável", "PID", "Confiabilidade", "Signatário", "SHA-256",
            "Motivos Confiabilidade", "Comando / Processo Real", "Linha de Comando", "PID Pai",
            "Processo Pai", "Comando do Pai", "Título da Janela", "Histórico de Títulos", "Classe",
            "Ruído", "Print", "Arquivo do Print", "Latência Print (ms)", "Método Correlação",
            "Ambíguo", "Cadeia de Console", "Erro"
        ];

        var rows = windows.Select(w =>
        {
            var c = w.Correlation;
            var t = c.Trust;
            var s = w.Shot;
            var chain = string.Join(" > ", c.ConsoleChain.Select(x => $"{x.Role}:{x.Image}({x.Pid})"));
            var reasons = string.Join(" | ", t?.Reasons ?? []);
            var titles = string.Join(" | ", w.TitleHistory.Where(x => !string.IsNullOrEmpty(x)));
            return new object?[]
            {
                w.Wid, w.Hora, w.FirstVisibleMs, w.VisibleTotalMs, w.LifetimeMs, w.ProcessLifetimeMs,
                w.Ended, w.IsFast, w.Exe, w.Pid, t?.Label ?? "", t?.Signer ?? "", t?.Sha256 ?? "",
                reasons, c.RealCommand, c.Cmdline, c.ParentPid, c.ParentImage, c.ParentCmdline,
                w.Title, titles, w.ClassName, w.Noise, s.Status, s.Path, s.LatencyMs,
                c.Method, c.Ambiguous, chain, c.Error
            };
        });

        WriteCsv(path, headers, rows);
    }

    private static void WriteProcessesCsv(string path, IReadOnlyList<ProcessExportRecord> processes)
    {
        string[] headers =
        [
            "instance_key", "Hora", "Duração (ms)", "PID", "PPID", "Imagem", "Executável",
            "Confiabilidade", "Signatário", "Linha de Comando", "Usuário/SID", "Código de Saída",
            "Teve Janela?", "Processo Curto", "Criado na Sessão", "Fontes"
        ];

        var rows = processes.Select(p => new object?[]
        {
            p.InstanceKey, p.Hora, p.LifetimeMs, p.Pid, p.Ppid, p.Image, p.Exe,
            p.Trust.Label, p.Trust.Signer, p.Cmdline, p.UserSid, p.ExitCode,
            p.HadWindow, p.IsShort, p.CreatedInSession, string.Join(", ", p.Sources)
        });

        WriteCsv(path, headers, rows);
    }

    public static void WriteCsv(string path, IReadOnlyList<string> headers, IEnumerable<object?[]> rows)
    {
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
        using var sw = new StreamWriter(fs, Utf8Bom) { NewLine = "\r\n" };
        sw.WriteLine(string.Join(';', headers.Select(h => QuoteCsvField(CsvSafe(h)))));
        foreach (var row in rows)
        {
            sw.WriteLine(string.Join(';', row.Select(v => QuoteCsvField(CsvSafe(v)))));
        }
    }

    public static string CsvSafe(object? value)
    {
        if (value is null) return string.Empty;
        if (value is bool b) return b ? "sim" : "não";
        var s = value switch
        {
            double d => d.ToString(CultureInfo.InvariantCulture),
            float f => f.ToString(CultureInfo.InvariantCulture),
            IFormattable fmt => fmt.ToString(null, CultureInfo.InvariantCulture),
            _ => value.ToString() ?? string.Empty
        };

        if (s.Length == 0) return string.Empty;

        char first = s[0];
        if (first is '=' or '+' or '@' or '\t' or '\r')
        {
            return "'" + s;
        }
        if (first == '-' && !double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out _))
        {
            return "'" + s;
        }
        return s;
    }

    private static string QuoteCsvField(string field)
    {
        if (field.IndexOfAny([';', '"', '\n', '\r']) < 0)
        {
            return field;
        }
        return "\"" + field.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }

    private static string GetStr(JsonElement el, string prop)
        => el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? string.Empty : string.Empty;

    private static int? GetInt(JsonElement el, string prop)
        => el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int i) ? i : null;

    private static long? GetLong(JsonElement el, string prop)
        => el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out long l) ? l : null;

    private static double? GetDouble(JsonElement el, string prop)
        => el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out double d) ? d : null;

    private static bool? GetBool(JsonElement el, string prop)
        => el.TryGetProperty(prop, out var v) && (v.ValueKind == JsonValueKind.True || v.ValueKind == JsonValueKind.False) ? v.GetBoolean() : null;

    private static object? DeserializeDynamic(JsonElement el) => el.ValueKind switch
    {
        JsonValueKind.String => el.GetString(),
        JsonValueKind.Number => el.TryGetInt64(out long l) ? l : el.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null => null,
        _ => JsonSerializer.Deserialize<object>(el.GetRawText())
    };
}
