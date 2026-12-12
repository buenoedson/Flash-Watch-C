using System.Text.Json.Serialization;

namespace FlashWatch.Models;

public sealed class ErrorRecord
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = "erro";

    [JsonPropertyName("where")]
    public string Where { get; set; } = string.Empty;

    [JsonPropertyName("win32_code")]
    public int Win32Code { get; set; }

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;

    [JsonPropertyName("wid")]
    public string? Wid { get; set; }

    [JsonPropertyName("pid")]
    public int? Pid { get; set; }
}

public sealed class SessionStats
{
    [JsonPropertyName("total_windows")]
    public int TotalWindows { get; set; }

    [JsonPropertyName("fast_windows")]
    public int FastWindows { get; set; }

    [JsonPropertyName("noise_windows")]
    public int NoiseWindows { get; set; }

    [JsonPropertyName("short_processes")]
    public int ShortProcesses { get; set; }

    [JsonPropertyName("processes_total")]
    public int ProcessesTotal { get; set; }

    [JsonPropertyName("shots_saved")]
    public int ShotsSaved { get; set; }

    [JsonPropertyName("pending_cmdline")]
    public int PendingCmdline { get; set; }

    [JsonPropertyName("errors_count")]
    public int ErrorsCount { get; set; }

    [JsonPropertyName("events_total")]
    public int EventsTotal { get; set; }
}

public sealed class SessionMeta
{
    [JsonPropertyName("t_ft")]
    public long? TFt { get; set; }

    [JsonPropertyName("version")]
    public string Version { get; set; } = AppConfig.Version;

    [JsonPropertyName("windows_build")]
    public int WindowsBuild { get; set; }

    [JsonPropertyName("is_admin")]
    public bool IsAdmin { get; set; }

    [JsonPropertyName("limite_s")]
    public double LimiteS { get; set; }

    [JsonPropertyName("metric")]
    public string Metric { get; set; } = AppConfig.MetricVisible;

    [JsonPropertyName("capture_mode")]
    public string CaptureMode { get; set; } = AppConfig.CaptureCallback;

    [JsonPropertyName("process_source")]
    public string ProcessSource { get; set; } = string.Empty;
}

public sealed class EtwSummary
{
    [JsonPropertyName("used")]
    public bool Used { get; set; }

    [JsonPropertyName("stop_code")]
    public int? StopCode { get; set; }

    [JsonPropertyName("events")]
    public int Events { get; set; }

    [JsonPropertyName("starts")]
    public int Starts { get; set; }

    [JsonPropertyName("ends")]
    public int Ends { get; set; }

    [JsonPropertyName("dcstarts")]
    public int DcStarts { get; set; }

    [JsonPropertyName("dcends")]
    public int DcEnds { get; set; }

    [JsonPropertyName("seconds")]
    public double Seconds { get; set; }

    [JsonPropertyName("decode_error")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? DecodeError { get; set; }
}

public sealed class SessionExportData
{
    [JsonPropertyName("schema_version")]
    public string SchemaVersion { get; set; } = AppConfig.SchemaVersion;

    [JsonPropertyName("session")]
    public SessionMeta Session { get; set; } = new();

    [JsonPropertyName("session_stop")]
    public Dictionary<string, object?> SessionStop { get; set; } = [];

    [JsonPropertyName("limite_s")]
    public double LimiteS { get; set; }

    [JsonPropertyName("metric")]
    public string Metric { get; set; } = AppConfig.MetricVisible;

    [JsonPropertyName("stats")]
    public SessionStats Stats { get; set; } = new();

    [JsonPropertyName("windows")]
    public List<WindowRecord> Windows { get; set; } = [];

    [JsonPropertyName("processes")]
    public List<ProcessExportRecord> Processes { get; set; } = [];

    [JsonPropertyName("errors")]
    public List<ErrorRecord> Errors { get; set; } = [];
}

public sealed class SessionStopResult
{
    public string SessionDir { get; init; } = string.Empty;
    public string? HtmlPath { get; init; }
    public string? ExportError { get; init; }
    public EtwSummary Etw { get; init; } = new();
    public int TotalEvents { get; init; }
    public int TotalWindows { get; init; }
    public int FastWindows { get; init; }
    public int ShortProcesses { get; init; }
    public int ShotsSaved { get; init; }
    public int ErrorsCount { get; init; }
    public int Pending { get; init; }
}

public sealed class UiWindowRowData
{
    public required string Wid { get; init; }
    public long TFt { get; init; }
    public string Hora { get; init; } = string.Empty;
    public double? FirstVisibleMs { get; init; }
    public double? VisibleTotalMs { get; init; }
    public double? LifetimeMs { get; init; }
    public double? ProcessLifetimeMs { get; init; }
    public bool? Ended { get; init; }
    public int Pid { get; init; }
    public string Exe { get; init; } = string.Empty;
    public string RealCommand { get; init; } = string.Empty;
    public string Parent { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public TrustResult Trust { get; init; } = new();
    public ShotInfo Shot { get; init; } = new();
    public bool Noise { get; init; }
    public string SessionDir { get; init; } = string.Empty;
    public long? Hwnd { get; init; }
    public string ClassName { get; init; } = string.Empty;
    public int[]? Rect { get; init; }
    public WindowFlags Flags { get; init; } = new();
    public NativeProcessInfo NativeProc { get; init; } = new();
    public List<string> TitleHistory { get; init; } = [];
    public CorrelationResult Correlation { get; init; } = new();
}

public sealed class UiKpiSnapshot
{
    public int TotalWindows { get; init; }
    public int FastWindows { get; init; }
    public int ShortProcesses { get; init; }
    public int ShotsSaved { get; init; }
    public int Errors { get; init; }
    public int Pending { get; init; }
}

public abstract record UiMessage
{
    public sealed record Status(string Text) : UiMessage;
    public sealed record Started(string SessionDir, bool EtwActive, bool IsAdmin, string Mode) : UiMessage;
    public sealed record WindowUpsert(UiWindowRowData Row) : UiMessage;
    public sealed record WindowsFinal(IReadOnlyList<UiWindowRowData> Rows) : UiMessage;
    public sealed record ProcessUpsert(ProcessExportRecord Row) : UiMessage;
    public sealed record ProcessesFinal(IReadOnlyList<ProcessExportRecord> Rows) : UiMessage;
    public sealed record Kpi(UiKpiSnapshot Snapshot) : UiMessage;
    public sealed record Error(ErrorRecord Record, int TotalErrors) : UiMessage;
    public sealed record Paused : UiMessage;
    public sealed record Resumed : UiMessage;
    public sealed record Stopped(SessionStopResult Result) : UiMessage;
}
