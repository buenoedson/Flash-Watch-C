using System.Globalization;
using System.IO;
using System.Text.Json.Serialization;

namespace FlashWatch.Models;

/// <summary>Configuração de runtime e constantes de domínio do FlashWatch.</summary>
public sealed class AppConfig
{
    public const string Version = "1.1.0";
    public const string SchemaVersion = "1.1";

    public const string MetricVisible = "visible";
    public const string MetricLifetime = "lifetime";

    public const string CaptureCallback = "callback";
    public const string CaptureThread = "thread";

    public static readonly string[] DefaultNoiseClasses =
    [
        "tooltips_class32",
        "IME",
        "MSCTFIME UI",
        "SysShadow",
        "Xaml_WindowedPopupClass",
        "#32768",
        "Shell_TrayWnd",
        "NotifyIconOverflowWindow",
        "TaskListThumbnailWnd",
        "ForegroundStaging",
        "MultitaskingViewFrame",
        "XamlExplorerHostIslandWindow",
        "Windows.UI.Core.CoreWindow",
        "DummyDWMListenerWindow",
        "EdgeUiInputTopWndClass",
        "Chrome_WidgetWin_2"
    ];

    public static readonly HashSet<string> ConsoleHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "conhost.exe",
        "openconsole.exe",
        "windowsterminal.exe"
    };

    public static readonly HashSet<string> ConsoleWindowClasses = new(StringComparer.OrdinalIgnoreCase)
    {
        "ConsoleWindowClass",
        "CASCADIA_HOSTING_WINDOW_CLASS",
        "PseudoConsoleWindow"
    };

    [JsonPropertyName("limite_s")]
    public double LimiteSeconds { get; set; } = 5.0;

    [JsonPropertyName("metric")]
    public string Metric { get; set; } = MetricVisible;

    [JsonPropertyName("capture_mode")]
    public string CaptureMode { get; set; } = CaptureCallback;

    [JsonPropertyName("capture_max_pixels_callback")]
    public int CaptureMaxPixelsCallback { get; set; } = 1920 * 1080;

    [JsonPropertyName("capture_min_side_px")]
    public int CaptureMinSidePx { get; set; } = 4;

    [JsonPropertyName("output_dir")]
    public string OutputDir { get; set; } = DefaultOutputDir();

    [JsonPropertyName("live_poll_ms")]
    public int LivePollMs { get; set; } = 100;

    [JsonPropertyName("etw_live_decode")]
    public bool EtwLiveDecode { get; set; } = false;

    [JsonPropertyName("etw_live_decode_interval_s")]
    public double EtwLiveDecodeIntervalSeconds { get; set; } = 3.0;

    [JsonPropertyName("max_tree_rows")]
    public int MaxTreeRows { get; set; } = 10_000;

    [JsonPropertyName("sweeper_interval_ms")]
    public int SweeperIntervalMs { get; set; } = 250;

    [JsonPropertyName("noise_classes")]
    public List<string> NoiseClasses { get; set; } = [.. DefaultNoiseClasses];

    public double LimiteMs() => LimiteSeconds * 1000.0;

    public static string DefaultOutputDir()
    {
        var docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        if (string.IsNullOrWhiteSpace(docs))
        {
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            docs = Path.Combine(profile, "Documents");
        }
        return Path.Combine(docs, "FlashWatch", "sessoes");
    }

    public string NewSessionDir(DateTime? now = null)
    {
        var ts = now ?? DateTime.Now;
        var baseDir = OutputDir;
        Directory.CreateDirectory(baseDir);

        var name = ts.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture);
        var candidate = Path.Combine(baseDir, name);
        var suffix = 1;
        while (Directory.Exists(candidate))
        {
            candidate = Path.Combine(baseDir, $"{name}_{suffix}");
            suffix++;
        }

        Directory.CreateDirectory(Path.Combine(candidate, "shots"));
        Directory.CreateDirectory(Path.Combine(candidate, "etl"));
        return candidate;
    }

    public Dictionary<string, object?> ToDictionary() => new()
    {
        ["limite_s"] = LimiteSeconds,
        ["metric"] = Metric,
        ["capture_mode"] = CaptureMode,
        ["capture_max_pixels_callback"] = CaptureMaxPixelsCallback,
        ["capture_min_side_px"] = CaptureMinSidePx,
        ["output_dir"] = OutputDir,
        ["live_poll_ms"] = LivePollMs,
        ["etw_live_decode"] = EtwLiveDecode,
        ["etw_live_decode_interval_s"] = EtwLiveDecodeIntervalSeconds,
        ["max_tree_rows"] = MaxTreeRows,
        ["sweeper_interval_ms"] = SweeperIntervalMs,
        ["noise_classes"] = NoiseClasses.ToArray()
    };
}
