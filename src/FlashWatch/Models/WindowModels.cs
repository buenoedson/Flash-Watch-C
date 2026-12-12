using System.Diagnostics;
using System.Text.Json.Serialization;

namespace FlashWatch.Models;

public sealed class WindowFlags
{
    [JsonPropertyName("tool_window")]
    public bool ToolWindow { get; set; }

    [JsonPropertyName("no_activate")]
    public bool NoActivate { get; set; }

    [JsonPropertyName("cloaked")]
    public bool Cloaked { get; set; }

    [JsonPropertyName("noise_class")]
    public bool NoiseClass { get; set; }

    public bool IsNoise => NoiseClass || Cloaked || ToolWindow;
}

public sealed class NativeProcessInfo
{
    [JsonPropertyName("exe")]
    public string Exe { get; set; } = string.Empty;

    [JsonPropertyName("create_ft")]
    public long CreateFt { get; set; }

    [JsonPropertyName("exit_ft")]
    public long ExitFt { get; set; }

    [JsonPropertyName("exit_code")]
    public int? ExitCode { get; set; }

    [JsonPropertyName("ppid")]
    public int? Ppid { get; set; }

    [JsonPropertyName("cmdline")]
    public string? Cmdline { get; set; }

    [JsonPropertyName("user_sid")]
    public string UserSid { get; set; } = string.Empty;

    [JsonPropertyName("error")]
    public string Error { get; set; } = string.Empty;

    [JsonPropertyName("win32_code")]
    public int Win32Code { get; set; }

    [JsonPropertyName("cmdline_error")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CmdlineError { get; set; }

    [JsonPropertyName("enrich_error")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EnrichError { get; set; }
}

public sealed class WindowMetadata
{
    [JsonPropertyName("hwnd")]
    public long Hwnd { get; set; }

    [JsonPropertyName("pid")]
    public int Pid { get; set; }

    [JsonPropertyName("tid")]
    public int Tid { get; set; }

    [JsonPropertyName("class_name")]
    public string ClassName { get; set; } = string.Empty;

    [JsonPropertyName("title")]
    public string Title { get; set; } = string.Empty;

    [JsonPropertyName("style")]
    public uint Style { get; set; }

    [JsonPropertyName("exstyle")]
    public uint ExStyle { get; set; }

    [JsonPropertyName("cloaked")]
    public bool Cloaked { get; set; }

    [JsonPropertyName("rect")]
    public int[] Rect { get; set; } = [0, 0, 0, 0];

    [JsonPropertyName("rect_source")]
    public string RectSource { get; set; } = string.Empty;

    [JsonPropertyName("flags")]
    public WindowFlags Flags { get; set; } = new();

    [JsonPropertyName("native_proc")]
    public NativeProcessInfo NativeProc { get; set; } = new();

    [JsonPropertyName("event_tick_ms")]
    public uint EventTickMs { get; set; }
}

public static class ShotStatuses
{
    public const string Ok = "ok";
    public const string Discarded = "descartado_acima_limite";
    public const string NotCaptured = "nao_capturado";
    public const string Cloaked = "cloaked";
    public const string TooSmall = "muito_pequena";
    public const string Error = "erro";
    public const string InRam = "em_ram";
    public const string Queued = "em_fila";
}

public static class ShotMethods
{
    public const string GdiCallback = "gdi_callback";
    public const string GdiThread = "gdi_thread";
}

public sealed class ShotInfo
{
    [JsonPropertyName("status")]
    public string Status { get; set; } = ShotStatuses.NotCaptured;

    [JsonPropertyName("method")]
    public string Method { get; set; } = string.Empty;

    [JsonPropertyName("latency_ms")]
    public double? LatencyMs { get; set; }

    [JsonPropertyName("path")]
    public string Path { get; set; } = string.Empty;

    [JsonPropertyName("visible_after_grab")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? VisibleAfterGrab { get; set; }

    [JsonPropertyName("width")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Width { get; set; }

    [JsonPropertyName("height")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Height { get; set; }

    [JsonPropertyName("refreshed")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Refreshed { get; set; }

    [JsonPropertyName("message")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Message { get; set; }

    [JsonPropertyName("reason")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Reason { get; set; }

    public ShotInfo Clone() => new()
    {
        Status = Status,
        Method = Method,
        LatencyMs = LatencyMs,
        Path = Path,
        VisibleAfterGrab = VisibleAfterGrab,
        Width = Width,
        Height = Height,
        Refreshed = Refreshed,
        Message = Message,
        Reason = Reason
    };

    public void MergeFrom(ShotInfo other)
    {
        if (!string.IsNullOrEmpty(other.Status)) Status = other.Status;
        if (!string.IsNullOrEmpty(other.Method)) Method = other.Method;
        if (other.LatencyMs.HasValue) LatencyMs = other.LatencyMs;
        if (other.Path is not null) Path = other.Path;
        if (other.VisibleAfterGrab.HasValue) VisibleAfterGrab = other.VisibleAfterGrab;
        if (other.Width.HasValue) Width = other.Width;
        if (other.Height.HasValue) Height = other.Height;
        if (other.Refreshed.HasValue) Refreshed = other.Refreshed;
        if (other.Message is not null) Message = other.Message;
        if (other.Reason is not null) Reason = other.Reason;
    }
}

public sealed class WindowInterval
{
    public long ShowTicks { get; }
    public long? HideTicks { get; set; }

    public WindowInterval(long showTicks, long? hideTicks = null)
    {
        ShowTicks = showTicks;
        HideTicks = hideTicks;
    }
}

public sealed class WindowState
{
    public string Wid { get; }
    public long Hwnd { get; }
    public int Pid { get; }
    public long? CreateTicks { get; }
    public long FirstShowTicks { get; }
    public long FirstShowFt { get; }
    public string Title { get; set; }
    public List<WindowInterval> Intervals { get; } = [];
    public List<string> TitleHistory { get; } = [];
    public long? VisibleSinceTicks { get; set; }
    public bool FirstClosed { get; set; }

    public WindowState(string wid, long hwnd, int pid, long? createTicks, long firstShowTicks, long firstShowFt, string title)
    {
        Wid = wid;
        Hwnd = hwnd;
        Pid = pid;
        CreateTicks = createTicks;
        FirstShowTicks = firstShowTicks;
        FirstShowFt = firstShowFt;
        Title = title;
        VisibleSinceTicks = firstShowTicks;
    }

    public static double TicksToMs(long deltaTicks)
        => Math.Round(deltaTicks * 1000.0 / Stopwatch.Frequency, 3);

    public double? FirstVisibleMs(long? nowTicks = null)
    {
        if (Intervals.Count == 0) return null;
        var first = Intervals[0];
        var end = first.HideTicks ?? nowTicks;
        if (end is null) return null;
        return TicksToMs(end.Value - first.ShowTicks);
    }

    public double VisibleTotalMs(long nowTicks)
    {
        long total = 0;
        foreach (var iv in Intervals)
        {
            total += (iv.HideTicks ?? nowTicks) - iv.ShowTicks;
        }
        return TicksToMs(total);
    }

    public double LifetimeMs(long nowTicks)
    {
        var start = CreateTicks ?? FirstShowTicks;
        return TicksToMs(nowTicks - start);
    }
}

public sealed class WindowEvent
{
    public required string Type { get; init; }
    public required string Wid { get; init; }
    public long Hwnd { get; init; }
    public int Pid { get; init; }
    public long TFt { get; init; }
    public long TMonoNs { get; init; }
    public bool Reshow { get; init; }
    public string Title { get; init; } = string.Empty;
    public WindowMetadata? Meta { get; init; }
    public ShotInfo? Shot { get; init; }

    // window_hide
    public double? VisibleIntervalMs { get; init; }
    public bool First { get; init; }
    public double? FirstVisibleMs { get; init; }

    // window_destroy
    public bool Ended { get; init; } = true;
    public double? VisibleTotalMs { get; init; }
    public double? LifetimeMs { get; init; }
    public int IntervalsCount { get; init; }
    public bool FirstClose { get; init; }
    public List<string>? TitleHistory { get; init; }

    // window_title
    public string NewTitle { get; init; } = string.Empty;
}

public sealed class WindowRecord
{
    [JsonPropertyName("wid")]
    public string Wid { get; set; } = string.Empty;

    [JsonPropertyName("hwnd")]
    public long? Hwnd { get; set; }

    [JsonPropertyName("pid")]
    public int Pid { get; set; }

    [JsonPropertyName("t_ft")]
    public long TFt { get; set; }

    [JsonPropertyName("hora")]
    public string Hora { get; set; } = string.Empty;

    [JsonPropertyName("class_name")]
    public string ClassName { get; set; } = string.Empty;

    [JsonPropertyName("title")]
    public string Title { get; set; } = string.Empty;

    [JsonPropertyName("title_history")]
    public List<string> TitleHistory { get; set; } = [];

    [JsonPropertyName("rect")]
    public int[]? Rect { get; set; }

    [JsonPropertyName("flags")]
    public WindowFlags Flags { get; set; } = new();

    [JsonPropertyName("native_proc")]
    public NativeProcessInfo NativeProc { get; set; } = new();

    [JsonPropertyName("shot")]
    public ShotInfo Shot { get; set; } = new();

    [JsonPropertyName("first_visible_ms")]
    public double? FirstVisibleMs { get; set; }

    [JsonPropertyName("visible_total_ms")]
    public double? VisibleTotalMs { get; set; }

    [JsonPropertyName("lifetime_ms")]
    public double? LifetimeMs { get; set; }

    [JsonPropertyName("process_lifetime_ms")]
    public double? ProcessLifetimeMs { get; set; }

    [JsonPropertyName("ended")]
    public bool? Ended { get; set; }

    [JsonPropertyName("is_fast")]
    public bool IsFast { get; set; }

    [JsonPropertyName("noise")]
    public bool Noise { get; set; }

    [JsonPropertyName("exe")]
    public string Exe { get; set; } = string.Empty;

    [JsonPropertyName("correlation")]
    public CorrelationResult Correlation { get; set; } = new();

    [JsonPropertyName("reshows")]
    public int Reshows { get; set; }
}
