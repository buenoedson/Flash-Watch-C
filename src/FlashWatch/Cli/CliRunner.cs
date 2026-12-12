using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using FlashWatch.Models;
using FlashWatch.Native;
using FlashWatch.Services;

namespace FlashWatch.Cli;

public sealed class CliOptions
{
    public bool ShowHelp { get; set; }
    public bool ShowVersion { get; set; }
    public double Limite { get; set; } = 5.0;
    public string Metric { get; set; } = AppConfig.MetricVisible;
    public string CaptureMode { get; set; } = AppConfig.CaptureCallback;
    public string? OutputDir { get; set; }
    public bool EtwLiveDecode { get; set; }

    public double? HeadlessSeconds { get; set; }
    public double? FlashWindowMs { get; set; }
    public bool ProbeForeground { get; set; }
    public string? ExportSessionDir { get; set; }

    public string Title { get; set; } = "FLASHWATCH_FLASH";
    public string? RenameTo { get; set; }

    public bool IsCliMode =>
        ShowHelp || ShowVersion || HeadlessSeconds.HasValue || FlashWindowMs.HasValue
        || ProbeForeground || !string.IsNullOrEmpty(ExportSessionDir);

    public AppConfig ToConfig()
    {
        var cfg = new AppConfig
        {
            LimiteSeconds = Limite,
            Metric = Metric,
            CaptureMode = CaptureMode,
            EtwLiveDecode = EtwLiveDecode
        };
        if (!string.IsNullOrWhiteSpace(OutputDir))
        {
            cfg.OutputDir = OutputDir;
        }
        return cfg;
    }
}

public static class CliRunner
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = true
    };

    public static bool TryParse(string[] args, out CliOptions opts, out string? error)
    {
        opts = new CliOptions();
        error = null;
        int exclusiveModes = 0;

        for (int i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "-h":
                case "--help":
                    opts.ShowHelp = true;
                    break;

                case "--version":
                    opts.ShowVersion = true;
                    break;

                case "--limite":
                    if (!TryReadNextDouble(args, ref i, out double lim) || lim <= 0)
                    {
                        error = "--limite exige um número positivo.";
                        return false;
                    }
                    opts.Limite = lim;
                    break;

                case "--metric":
                    if (!TryReadNext(args, ref i, out var met) || met is not (AppConfig.MetricVisible or AppConfig.MetricLifetime))
                    {
                        error = "--metric deve ser 'visible' ou 'lifetime'.";
                        return false;
                    }
                    opts.Metric = met;
                    break;

                case "--capture-mode":
                    if (!TryReadNext(args, ref i, out var cm) || cm is not (AppConfig.CaptureCallback or AppConfig.CaptureThread))
                    {
                        error = "--capture-mode deve ser 'callback' ou 'thread'.";
                        return false;
                    }
                    opts.CaptureMode = cm;
                    break;

                case "--output-dir":
                    if (!TryReadNext(args, ref i, out var outDir))
                    {
                        error = "--output-dir exige um caminho.";
                        return false;
                    }
                    opts.OutputDir = outDir;
                    break;

                case "--etw-live-decode":
                    opts.EtwLiveDecode = true;
                    break;

                case "--headless":
                    if (!TryReadNextDouble(args, ref i, out double sec) || sec < 0)
                    {
                        error = "--headless exige SEGUNDOS >= 0.";
                        return false;
                    }
                    opts.HeadlessSeconds = sec;
                    exclusiveModes++;
                    break;

                case "--flash-window":
                    if (!TryReadNextDouble(args, ref i, out double ms) || ms < 0)
                    {
                        error = "--flash-window exige MS >= 0.";
                        return false;
                    }
                    opts.FlashWindowMs = ms;
                    exclusiveModes++;
                    break;

                case "--probe-foreground":
                    opts.ProbeForeground = true;
                    exclusiveModes++;
                    break;

                case "--export":
                    if (!TryReadNext(args, ref i, out var expDir))
                    {
                        error = "--export exige PASTA_SESSAO.";
                        return false;
                    }
                    opts.ExportSessionDir = expDir;
                    exclusiveModes++;
                    break;

                case "--title":
                    if (!TryReadNext(args, ref i, out var title))
                    {
                        error = "--title exige um texto.";
                        return false;
                    }
                    opts.Title = title;
                    break;

                case "--rename-to":
                    if (!TryReadNext(args, ref i, out var ren))
                    {
                        error = "--rename-to exige um texto.";
                        return false;
                    }
                    opts.RenameTo = ren;
                    break;

                default:
                    error = $"Argumento desconhecido: {arg}";
                    return false;
            }
        }

        if (exclusiveModes > 1)
        {
            error = "--headless, --flash-window, --probe-foreground e --export são mutuamente exclusivos.";
            return false;
        }

        return true;
    }

    public static async Task<int> RunAsync(CliOptions opts)
    {
        if (opts.ShowVersion)
        {
            Console.WriteLine($"FlashWatch {AppConfig.Version}");
            return 0;
        }

        if (opts.ShowHelp)
        {
            PrintHelp();
            return 0;
        }

        if (!string.IsNullOrEmpty(opts.ExportSessionDir))
        {
            var res = SessionExporter.ExportSession(opts.ExportSessionDir, opts.Limite, opts.Metric);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                json = res.JsonPath,
                windows_csv = res.WindowsCsvPath,
                processes_csv = res.ProcessesCsvPath,
                html = res.HtmlPath
            }, JsonOptions));
            return 0;
        }

        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("FlashWatch requer Windows 10/11.");
            return 2;
        }

        string dpi = Win32WindowHelper.SetDpiAwareness();

        if (opts.FlashWindowMs.HasValue)
        {
            var (ok, _, _, _) = WindowFlasher.FlashWindow(opts.FlashWindowMs.Value, opts.Title, renameTo: opts.RenameTo);
            return ok ? 0 : 1;
        }

        if (opts.ProbeForeground)
        {
            var info = Win32WindowHelper.ProbeForegroundWindow();
            info["dpi_mode"] = dpi;
            Console.WriteLine(JsonSerializer.Serialize(info, JsonOptions));
            return 0;
        }

        if (opts.HeadlessSeconds.HasValue)
        {
            var cfg = opts.ToConfig();
            await using var engine = new FlashWatchEngine(cfg, askRestartEtw: (_, _) => Task.FromResult(false));
            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                cts.Cancel();
            };

            var sdir = await engine.StartAsync(cts.Token);
            Console.WriteLine($"Sessão: {sdir} | admin={engine.IsAdmin} | ETW={(engine.IsEtwActive ? "sim" : "não")}");

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(opts.HeadlessSeconds.Value), cts.Token);
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("Interrompido; finalizando…");
            }

            var stopRes = await engine.StopAsync(export: true, CancellationToken.None);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                session_dir = stopRes.SessionDir,
                html = stopRes.HtmlPath,
                export_error = stopRes.ExportError,
                etw = stopRes.Etw,
                total_events = stopRes.TotalEvents,
                total_windows = stopRes.TotalWindows,
                fast_windows = stopRes.FastWindows,
                short_processes = stopRes.ShortProcesses,
                shots_saved = stopRes.ShotsSaved,
                errors_count = stopRes.ErrorsCount,
                pending = stopRes.Pending
            }, JsonOptions));
            return 0;
        }

        return 0;
    }

    public static void PrintHelp()
    {
        Console.WriteLine("""
            FlashWatch — descobre qual programa abre janelas efêmeras (flash de console) no Windows 11.

            Opções:
              --version                   Exibe a versão e sai
              --help, -h                  Exibe esta ajuda
              --limite SEGUNDOS           Limite de janela rápida em segundos (padrão 5.0)
              --metric {visible|lifetime} Métrica de classificação (padrão visible)
              --capture-mode {callback|thread}
              --output-dir PASTA          Pasta base das sessões
              --etw-live-decode           [experimental] decodificação parcial periódica do ETL ativo
              --headless SEGUNDOS         Monitora sem GUI por N segundos, exporta e imprime resumo JSON
              --flash-window MS           Exibe uma janela controlada por MS milissegundos e sai
              --title TEXTO               Título da janela de --flash-window
              --rename-to TEXTO           Renomeia a janela na metade do tempo (teste NAMECHANGE)
              --probe-foreground          Lê metadados Win32 da janela em primeiro plano (JSON)
              --export PASTA_SESSAO       Regenera eventos.json/CSVs/relatorio.html a partir do JSONL
            """);
    }

    private static bool TryReadNext(string[] args, ref int idx, out string value)
    {
        if (idx + 1 >= args.Length)
        {
            value = string.Empty;
            return false;
        }
        value = args[++idx];
        return true;
    }

    private static bool TryReadNextDouble(string[] args, ref int idx, out double value)
    {
        value = 0;
        if (!TryReadNext(args, ref idx, out var raw)) return false;
        return double.TryParse(raw.Replace(',', '.'), NumberStyles.Float, CultureInfo.InvariantCulture, out value);
    }
}
