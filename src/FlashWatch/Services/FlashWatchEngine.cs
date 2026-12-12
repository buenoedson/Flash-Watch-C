using System.Diagnostics;
using System.IO;
using System.Threading.Channels;
using FlashWatch.Models;
using FlashWatch.Native;

namespace FlashWatch.Services;

public enum EngineState
{
    Idle,
    Running,
    Paused,
    Stopping
}

/// <summary>Orquestrador de sessão: hooks Win32, captura em RAM, poller, ETW, correlação e JSONL.</summary>
public sealed class FlashWatchEngine : IAsyncDisposable, IDisposable
{
    private abstract record EngineItem
    {
        public sealed record Win(WindowEvent Event) : EngineItem;
        public sealed record Proc(LiveProcessEvent Event) : EngineItem;
        public sealed record Shot(string Wid, ShotInfo Info) : EngineItem;
        public sealed record EtwPartial(IReadOnlyList<EtwProcessEvent> Events) : EngineItem;
        public sealed record Stop : EngineItem;
    }

    public static readonly int[] S4DurationsMs = [10, 50, 200, 1000];

    private readonly Func<string, CancellationToken, Task<bool>>? _askRestartEtw;
    private readonly Channel<UiMessage>? _uiChannel;
    private readonly TrustEvaluator _trustEvaluator = new();
    private readonly object _stateLock = new();
    private readonly List<Dictionary<string, object?>> _g1Results = [];

    private NativeMethods.ConsoleCtrlHandlerRoutine? _consoleHandler;
    private Channel<EngineItem> _workerChannel = Channel.CreateUnbounded<EngineItem>();
    private Task? _workerTask;
    private CancellationTokenSource? _g1Cts;
    private Task? _g1Task;

    private JsonlSessionWriter? _writer;
    private ProcessRegistry? _registry;
    private ScreenCaptureService? _capture;
    private WindowMonitor? _monitor;
    private LiveProcessPoller? _poller;
    private EtwKernelSession? _etw;

    private readonly Dictionary<string, WindowRecord> _windows = new(StringComparer.Ordinal);
    private int _widSeq;
    private int _errorsCount;
    private long _lastSweepTicks;
    private bool _disposed;

    public FlashWatchEngine(
        AppConfig? config = null,
        Channel<UiMessage>? uiChannel = null,
        Func<string, CancellationToken, Task<bool>>? askRestartEtw = null)
    {
        Config = config ?? new AppConfig();
        _uiChannel = uiChannel;
        _askRestartEtw = askRestartEtw;
        IsAdmin = Win32WindowHelper.IsAdmin();
        InstallConsoleHandler();
    }

    public AppConfig Config { get; }
    public EngineState State { get; private set; } = EngineState.Idle;
    public string? SessionDir { get; private set; }
    public bool IsAdmin { get; private set; }
    public bool IsEtwActive => _etw is not null;
    public bool HasRegistry => _registry is not null;
    public int ErrorsCount => Volatile.Read(ref _errorsCount);

    private void InstallConsoleHandler()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        _consoleHandler = ctrlType =>
        {
            EmergencyCleanup($"console_ctrl_{ctrlType}");
            return false;
        };
        NativeMethods.SetConsoleCtrlHandler(_consoleHandler, true);
    }

    private void EmitUi(UiMessage msg) => _uiChannel?.Writer.TryWrite(msg);

    public void RecordError(string where, string message, int win32Code = 0, string? wid = null, int? pid = null)
    {
        int totalErrors = Interlocked.Increment(ref _errorsCount);
        var truncated = message.Length > 2000 ? message[..2000] : message;
        var rec = new ErrorRecord
        {
            Where = where,
            Win32Code = win32Code,
            Message = truncated,
            Wid = wid,
            Pid = pid
        };

        var writer = _writer;
        if (writer is not null && !writer.Closed)
        {
            try
            {
                writer.Write(new Dictionary<string, object?>
                {
                    ["type"] = "erro",
                    ["where"] = where,
                    ["win32_code"] = win32Code,
                    ["message"] = truncated,
                    ["wid"] = wid,
                    ["pid"] = pid
                });
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                Console.Error.WriteLine($"[FlashWatch] falha ao gravar erro: {ex.Message}");
            }
        }
        else
        {
            Console.Error.WriteLine($"[FlashWatch] erro fora de sessão [{where}]: {truncated}");
        }

        EmitUi(new UiMessage.Error(rec, totalErrors));
    }

    private void WriteJsonl(Dictionary<string, object?> rec)
    {
        var writer = _writer;
        if (writer is null || writer.Closed)
        {
            return;
        }

        try
        {
            writer.Write(rec);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            int total = Interlocked.Increment(ref _errorsCount);
            Console.Error.WriteLine($"[FlashWatch] falha de escrita JSONL: {ex.Message}");
            EmitUi(new UiMessage.Error(new ErrorRecord { Where = "storage.write", Message = ex.Message }, total));
        }
    }

    public async Task<string> StartAsync(CancellationToken ct = default)
    {
        lock (_stateLock)
        {
            if (State != EngineState.Idle)
            {
                throw new InvalidOperationException($"Engine já está em estado {State}");
            }
            State = EngineState.Running;
        }

        try
        {
            return await StartCoreAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            EmergencyCleanup("start_failed");
            lock (_stateLock)
            {
                State = EngineState.Idle;
            }
            throw;
        }
    }

    private async Task<string> StartCoreAsync(CancellationToken ct)
    {
        IsAdmin = Win32WindowHelper.IsAdmin();
        _windows.Clear();
        Interlocked.Exchange(ref _errorsCount, 0);
        _widSeq = 0;
        _g1Results.Clear();
        _lastSweepTicks = Stopwatch.GetTimestamp();

        _workerChannel = Channel.CreateUnbounded<EngineItem>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = false
        });

        SessionDir = Config.NewSessionDir();
        _writer = new JsonlSessionWriter(Path.Combine(SessionDir, JsonlSessionWriter.FileName));
        long startFt = FileTimeHelper.NowFileTime();
        _registry = new ProcessRegistry(startFt);

        var orphanActions = new List<string>();
        if (IsAdmin)
        {
            orphanActions = await EtwKernelSession.CleanupOrphanSessionsAsync(
                Config.OutputDir,
                onError: (w, m, c) => RecordError(w, m, c),
                ct: ct).ConfigureAwait(false);
        }

        WriteJsonl(new Dictionary<string, object?>
        {
            ["type"] = "session_start",
            ["t_ft"] = startFt,
            ["version"] = AppConfig.Version,
            ["windows_build"] = Win32WindowHelper.WindowsBuild,
            ["is_admin"] = IsAdmin,
            ["limite_s"] = Config.LimiteSeconds,
            ["metric"] = Config.Metric,
            ["capture_mode"] = Config.CaptureMode,
            ["process_source"] = IsAdmin ? "etw_kernel" : "psutil_live",
            ["orphan_cleanup"] = orphanActions,
            ["config"] = Config.ToDictionary()
        });

        EmitUi(new UiMessage.Status("Snapshot inicial de processos…"));

        var snap = await Task.Run(ProcessSnapshotService.TakeSnapshot, ct).ConfigureAwait(false);
        foreach (var p in snap)
        {
            var (inst, _) = _registry.UpsertStart(
                p.Pid,
                p.StartFt,
                ppid: p.Ppid,
                image: p.Image,
                exe: p.Exe,
                cmdline: p.Cmdline,
                userSid: p.UserSid,
                source: "snapshot");
            WriteProcessStart(inst, "snapshot", p.StartFt);
        }

        if (IsAdmin)
        {
            _etw = new EtwKernelSession(SessionDir, onError: (w, m, c) => RecordError(w, m, c));
            try
            {
                await _etw.StartAsync(ct: ct).ConfigureAwait(false);
            }
            catch (EtwSessionConflictException ex)
            {
                bool restart = _askRestartEtw is not null && await _askRestartEtw(ex.Output, ct).ConfigureAwait(false);
                RecordError("etw.conflict", $"Sessão NT Kernel Logger já existente. Reiniciar={restart}. {Truncate(ex.Output.Trim(), 400)}", ex.Code);
                if (restart)
                {
                    try
                    {
                        await _etw.StartAsync(forceRestart: true, ct: ct).ConfigureAwait(false);
                    }
                    catch (EtwException ex2)
                    {
                        RecordError("etw.start", $"{ex2.Message} {Truncate(ex2.Output.Trim(), 400)}", ex2.Code);
                        _etw = null;
                    }
                }
                else
                {
                    _etw = null;
                }
            }
            catch (EtwException ex)
            {
                RecordError("etw.start", $"{ex.Message} {Truncate(ex.Output.Trim(), 400)}", ex.Code);
                _etw = null;
            }
        }
        else
        {
            _etw = null;
        }

        _capture = new ScreenCaptureService(
            Path.Combine(SessionDir, "shots"),
            Config.CaptureMode,
            Config.CaptureMaxPixelsCallback,
            Config.CaptureMinSidePx,
            onError: (w, m, c, wid) => RecordError(w, m, c, wid),
            onResult: (wid, shot) => _workerChannel.Writer.TryWrite(new EngineItem.Shot(wid, shot)));
        _capture.Start();

        _workerTask = Task.Run(WorkerLoopAsync, CancellationToken.None);

        _poller = new LiveProcessPoller(
            ev => _workerChannel.Writer.TryWrite(new EngineItem.Proc(ev)),
            Config.LivePollMs,
            onError: (w, m, c) => RecordError(w, m, c),
            initialPids: snap.Select(p => p.Pid));
        _poller.Start();

        StartMonitor();

        if (_etw is not null && Config.EtwLiveDecode)
        {
            _g1Cts = new CancellationTokenSource();
            var g1Token = _g1Cts.Token;
            _g1Task = Task.Run(() => G1LoopAsync(g1Token), g1Token);
        }

        string mode = _etw is not null ? "ETW" : "LIMITADO";
        EmitUi(new UiMessage.Started(SessionDir, _etw is not null, IsAdmin, mode));
        return SessionDir;
    }

    private void StartMonitor()
    {
        _monitor = new WindowMonitor(
            ev => _workerChannel.Writer.TryWrite(new EngineItem.Win(ev)),
            (w, m, c, wid) => RecordError(w, m, c, wid),
            _capture,
            Config.NoiseClasses,
            startSeq: _widSeq);

        if (!_monitor.StartAndWait())
        {
            throw new InvalidOperationException($"Falha ao instalar hooks de janela: {_monitor.FailedReason}");
        }
    }

    private void StopMonitor()
    {
        if (_monitor is null) return;
        _monitor.Stop(TimeSpan.FromSeconds(5));
        _widSeq = _monitor.CurrentSequence;
        if (_monitor.IsAlive)
        {
            RecordError("window_monitor.stop", "Thread do hook não encerrou em 5 s");
        }
        _monitor.Dispose();
        _monitor = null;
    }

    public Task PauseAsync()
    {
        lock (_stateLock)
        {
            if (State != EngineState.Running) return Task.CompletedTask;
            State = EngineState.Paused;
        }

        StopMonitor();
        WriteJsonl(new Dictionary<string, object?> { ["type"] = "session_pause" });
        EmitUi(new UiMessage.Paused());
        return Task.CompletedTask;
    }

    public Task ResumeAsync()
    {
        lock (_stateLock)
        {
            if (State != EngineState.Paused) return Task.CompletedTask;
            State = EngineState.Running;
        }

        StartMonitor();
        WriteJsonl(new Dictionary<string, object?> { ["type"] = "session_resume" });
        EmitUi(new UiMessage.Resumed());
        return Task.CompletedTask;
    }

    public async Task<SessionStopResult> StopAsync(bool export = true, CancellationToken ct = default)
    {
        lock (_stateLock)
        {
            if (State is not (EngineState.Running or EngineState.Paused))
            {
                return new SessionStopResult();
            }
            State = EngineState.Stopping;
        }

        EtwSummary etwInfo = new();
        string? htmlPath = null;
        string? exportError = null;
        UiKpiSnapshot stats = new();
        int totalEvents = 0;

        try
        {
            EmitUi(new UiMessage.Status("Parando hooks…"));
            await Task.Run(StopMonitor, ct).ConfigureAwait(false);

            if (_poller is not null)
            {
                await _poller.DisposeAsync().ConfigureAwait(false);
                _poller = null;
            }

            if (_g1Cts is not null)
            {
                await _g1Cts.CancelAsync().ConfigureAwait(false);
                if (_g1Task is not null)
                {
                    try { await _g1Task.WaitAsync(TimeSpan.FromSeconds(30), ct).ConfigureAwait(false); }
                    catch { }
                }
                _g1Cts.Dispose();
                _g1Cts = null;
                _g1Task = null;
            }

            _workerChannel.Writer.TryWrite(new EngineItem.Stop());
            if (_workerTask is not null)
            {
                try
                {
                    await _workerTask.WaitAsync(TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    RecordError("engine.worker", "Worker não encerrou em 30 s");
                }
                _workerTask = null;
            }

            if (_capture is not null)
            {
                await _capture.StopAsync().ConfigureAwait(false);
                _capture.Dispose();
                _capture = null;
            }

            DrainSync();

            etwInfo = await FinalizeEtwAsync(ct).ConfigureAwait(false);
            RecorrelateAll(final: true);
            DrainSync();

            if (_registry is not null)
            {
                var keys = WindowedKeys();
                var procs = _registry.All()
                    .Where(inst => IsShort(inst, keys))
                    .Select(inst => ToProcessExportRecord(inst, keys))
                    .OrderBy(p => p.StartFt ?? 0)
                    .ToList();
                EmitUi(new UiMessage.ProcessesFinal(procs));
            }

            stats = ComputeKpis();
            totalEvents = (_writer?.Count ?? 0) + 1;

            WriteJsonl(new Dictionary<string, object?>
            {
                ["type"] = "session_stop",
                ["total_events"] = totalEvents,
                ["fast_windows"] = stats.FastWindows,
                ["short_processes"] = stats.ShortProcesses,
                ["shots_saved"] = stats.ShotsSaved,
                ["errors_count"] = ErrorsCount,
                ["total_windows"] = stats.TotalWindows,
                ["pending"] = stats.Pending,
                ["etw"] = etwInfo,
                ["g1_results"] = _g1Results.TakeLast(20).ToList()
            });

            _writer?.Dispose();
            _writer = null;

            if (export && !string.IsNullOrEmpty(SessionDir))
            {
                EmitUi(new UiMessage.Status("Exportando JSON/CSV/HTML…"));
                try
                {
                    var dir = SessionDir;
                    double lim = Config.LimiteSeconds;
                    string met = Config.Metric;
                    var res = await Task.Run(() => SessionExporter.ExportSession(dir, lim, met), ct).ConfigureAwait(false);
                    htmlPath = res.HtmlPath;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    Interlocked.Increment(ref _errorsCount);
                    exportError = $"{ex.GetType().Name}: {ex.Message}";
                    Console.Error.WriteLine($"[FlashWatch] exportação falhou: {ex}");
                }
            }
        }
        finally
        {
            if (_etw is not null && _etw.Running)
            {
                try { await _etw.StopAsync(CancellationToken.None).ConfigureAwait(false); }
                catch { _etw.EmergencyStopSync(); }
            }
            _etw = null;

            lock (_stateLock)
            {
                State = EngineState.Idle;
            }
        }

        var stopResult = new SessionStopResult
        {
            SessionDir = SessionDir ?? string.Empty,
            HtmlPath = htmlPath,
            ExportError = exportError,
            Etw = etwInfo,
            TotalEvents = totalEvents,
            TotalWindows = stats.TotalWindows,
            FastWindows = stats.FastWindows,
            ShortProcesses = stats.ShortProcesses,
            ShotsSaved = stats.ShotsSaved,
            ErrorsCount = ErrorsCount,
            Pending = stats.Pending
        };

        EmitUi(new UiMessage.Stopped(stopResult));
        return stopResult;
    }

    public void EmergencyCleanup(string reason = "")
    {
        try
        {
            if (_monitor is not null && _monitor.IsAlive)
            {
                _monitor.Stop(TimeSpan.FromSeconds(2));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FlashWatch] cleanup monitor ({reason}): {ex.Message}");
        }

        try
        {
            _etw?.EmergencyStopSync();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FlashWatch] cleanup ETW ({reason}): {ex.Message}");
        }
    }

    private async Task WorkerLoopAsync()
    {
        int sweepMs = Math.Max(50, Config.SweeperIntervalMs);
        double sweepSeconds = sweepMs / 1000.0;

        while (true)
        {
            EngineItem? item = null;
            using var delayCts = new CancellationTokenSource(sweepMs);
            try
            {
                item = await _workerChannel.Reader.ReadAsync(delayCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                item = null;
            }
            catch (ChannelClosedException)
            {
                break;
            }

            if (item is EngineItem.Stop)
            {
                break;
            }

            try
            {
                if (item is not null)
                {
                    HandleItem(item);
                }

                long now = Stopwatch.GetTimestamp();
                if ((now - _lastSweepTicks) / (double)Stopwatch.Frequency >= sweepSeconds)
                {
                    _lastSweepTicks = now;
                    Sweep();
                }
            }
            catch (Exception ex)
            {
                RecordError("engine.worker", $"{ex.GetType().Name}: {ex.Message}");
            }
        }
    }

    private void DrainSync()
    {
        while (_workerChannel.Reader.TryRead(out var item))
        {
            if (item is EngineItem.Stop) continue;
            try
            {
                HandleItem(item);
            }
            catch (Exception ex)
            {
                RecordError("engine.drain", $"{ex.GetType().Name}: {ex.Message}");
            }
        }
    }

    private void Sweep()
    {
        if (_capture is null) return;
        foreach (var (wid, shot) in _capture.Sweep(Stopwatch.GetTimestamp(), Config.LimiteMs()))
        {
            ApplyShot(wid, shot);
        }
        EmitUi(new UiMessage.Kpi(ComputeKpis()));
    }

    private void HandleItem(EngineItem item)
    {
        switch (item)
        {
            case EngineItem.Win w:
                switch (w.Event.Type)
                {
                    case "window_show": OnWindowShow(w.Event); break;
                    case "window_hide": OnWindowHide(w.Event); break;
                    case "window_destroy": OnWindowDestroy(w.Event); break;
                    case "window_title": OnWindowTitle(w.Event); break;
                }
                break;

            case EngineItem.Proc p:
                if (p.Event.Type == "process_start") OnLiveProcessStart(p.Event);
                else if (p.Event.Type == "process_stop") OnLiveProcessStop(p.Event);
                break;

            case EngineItem.Shot s:
                ApplyShot(s.Wid, s.Info);
                break;

            case EngineItem.EtwPartial ep when _registry is not null:
                var touched = _registry.ApplyEtwEvents(ep.Events);
                foreach (var inst in touched)
                {
                    WriteProcessStart(inst, "etw_kernel", inst.StartFt);
                }
                RecorrelatePending();
                break;
        }
    }

    private void OnWindowShow(WindowEvent ev)
    {
        var wid = ev.Wid;
        if (ev.Reshow)
        {
            WriteJsonl(new Dictionary<string, object?>
            {
                ["type"] = "window_show",
                ["wid"] = wid,
                ["hwnd"] = ev.Hwnd,
                ["pid"] = ev.Pid,
                ["t_ft"] = ev.TFt,
                ["t_mono_ns"] = ev.TMonoNs,
                ["reshow"] = true,
                ["title"] = ev.Title
            });
            if (_windows.TryGetValue(wid, out var existing))
            {
                existing.Reshows++;
            }
            return;
        }

        var reg = _registry!;
        var meta = ev.Meta ?? new WindowMetadata();
        var native = meta.NativeProc;
        int pid = meta.Pid;

        if (native.CreateFt > 0)
        {
            reg.UpsertStart(pid, native.CreateFt, exe: native.Exe, cmdline: native.Cmdline ?? string.Empty, source: "native");
        }

        var (inst, _) = reg.Resolve(pid, ev.TFt, native.CreateFt > 0 ? native.CreateFt : null);
        if (inst is null || string.IsNullOrEmpty(inst.Cmdline) || inst.Ppid is null)
        {
            var info = ProcessSnapshotService.EnrichPid(pid);
            if (info.StartFt.HasValue)
            {
                var (inst2, _) = reg.UpsertStart(
                    pid,
                    info.StartFt,
                    ppid: info.Ppid,
                    image: info.Image,
                    exe: info.Exe,
                    cmdline: info.Cmdline,
                    userSid: info.UserSid,
                    source: info.Source);
                WriteProcessStart(inst2, info.Source, inst2.StartFt);
            }
            else if (!string.IsNullOrEmpty(info.Error) && string.IsNullOrEmpty(native.Cmdline))
            {
                native.EnrichError ??= info.Error;
            }
        }

        var shot = ev.Shot ?? new ShotInfo();
        WriteJsonl(new Dictionary<string, object?>
        {
            ["type"] = "window_show",
            ["wid"] = wid,
            ["t_ft"] = ev.TFt,
            ["t_mono_ns"] = ev.TMonoNs,
            ["reshow"] = false,
            ["hwnd"] = meta.Hwnd,
            ["pid"] = pid,
            ["tid"] = meta.Tid,
            ["class_name"] = meta.ClassName,
            ["title"] = meta.Title,
            ["style"] = $"0x{meta.Style:X8}",
            ["exstyle"] = $"0x{meta.ExStyle:X8}",
            ["cloaked"] = meta.Cloaked,
            ["rect"] = meta.Rect,
            ["rect_source"] = meta.RectSource,
            ["flags"] = meta.Flags,
            ["native_proc"] = native,
            ["event_tick_ms"] = meta.EventTickMs,
            ["shot"] = shot
        });

        var win = new WindowRecord
        {
            Wid = wid,
            Hwnd = meta.Hwnd,
            Pid = pid,
            TFt = ev.TFt,
            Hora = FileTimeHelper.FileTimeToLocalString(ev.TFt),
            ClassName = meta.ClassName,
            Title = meta.Title,
            TitleHistory = [meta.Title],
            Rect = meta.Rect,
            Flags = meta.Flags,
            NativeProc = native,
            Shot = shot,
            Noise = meta.Flags.IsNoise
        };
        _windows[wid] = win;

        var corr = CorrelatorService.Correlate(win, reg, _trustEvaluator);
        SetCorrelation(win, corr, final: false);
        if (corr.Pending && !string.IsNullOrEmpty(corr.Error))
        {
            RecordError("correlator.live", $"Linha de comando indisponível ao vivo: {corr.Error}", native.Win32Code, wid, pid);
        }

        EmitUi(new UiMessage.WindowUpsert(ToUiWindowRow(win)));
    }

    private void OnWindowHide(WindowEvent ev)
    {
        WriteJsonl(new Dictionary<string, object?>
        {
            ["type"] = "window_hide",
            ["wid"] = ev.Wid,
            ["t_ft"] = ev.TFt,
            ["t_mono_ns"] = ev.TMonoNs,
            ["visible_interval_ms"] = ev.VisibleIntervalMs,
            ["first"] = ev.First,
            ["first_visible_ms"] = ev.FirstVisibleMs
        });

        if (!_windows.TryGetValue(ev.Wid, out var win)) return;

        if (ev.First)
        {
            win.FirstVisibleMs = ev.VisibleIntervalMs;
            if (Config.Metric == AppConfig.MetricVisible)
            {
                FinalizeShot(win);
            }
        }
        EmitUi(new UiMessage.WindowUpsert(ToUiWindowRow(win)));
    }

    private void OnWindowDestroy(WindowEvent ev)
    {
        bool isFast = ev.Ended && SessionExporter.ClassifyFast(ev.FirstVisibleMs, ev.LifetimeMs, ev.Ended, Config.LimiteSeconds, Config.Metric);

        WriteJsonl(new Dictionary<string, object?>
        {
            ["type"] = "window_destroy",
            ["wid"] = ev.Wid,
            ["t_ft"] = ev.TFt,
            ["t_mono_ns"] = ev.TMonoNs,
            ["ended"] = ev.Ended,
            ["first_visible_ms"] = ev.FirstVisibleMs,
            ["visible_total_ms"] = ev.VisibleTotalMs,
            ["lifetime_ms"] = ev.LifetimeMs,
            ["intervals_count"] = ev.IntervalsCount,
            ["first_close"] = ev.FirstClose,
            ["title_history"] = ev.TitleHistory ?? [],
            ["is_fast"] = isFast
        });

        if (!_windows.TryGetValue(ev.Wid, out var win)) return;

        win.FirstVisibleMs = ev.FirstVisibleMs;
        win.VisibleTotalMs = ev.VisibleTotalMs;
        win.LifetimeMs = ev.LifetimeMs;
        win.Ended = ev.Ended;
        win.IsFast = isFast;
        if (ev.TitleHistory is { Count: > 0 })
        {
            win.TitleHistory = ev.TitleHistory;
        }

        if (win.Shot.Status is ShotStatuses.InRam or ShotStatuses.Queued)
        {
            FinalizeShot(win);
        }

        EmitUi(new UiMessage.WindowUpsert(ToUiWindowRow(win)));
    }

    private void OnWindowTitle(WindowEvent ev)
    {
        WriteJsonl(new Dictionary<string, object?>
        {
            ["type"] = "window_title",
            ["wid"] = ev.Wid,
            ["t_ft"] = ev.TFt,
            ["t_mono_ns"] = ev.TMonoNs,
            ["new_title"] = ev.NewTitle
        });

        if (!_windows.TryGetValue(ev.Wid, out var win)) return;
        win.Title = ev.NewTitle;
        win.TitleHistory.Add(ev.NewTitle);
        _capture?.RefreshIfVisible(ev.Wid);
        EmitUi(new UiMessage.WindowUpsert(ToUiWindowRow(win)));
    }

    private void FinalizeShot(WindowRecord win)
    {
        if (_capture is null || win.Shot.Status is not (ShotStatuses.InRam or ShotStatuses.Queued))
        {
            return;
        }

        bool fast = SessionExporter.ClassifyFast(win.FirstVisibleMs, win.LifetimeMs, win.Ended, Config.LimiteSeconds, Config.Metric);
        var shot = _capture.Finalize(win.Wid, fast);
        if (shot is not null)
        {
            ApplyShot(win.Wid, shot);
        }
    }

    private void ApplyShot(string wid, ShotInfo shot)
    {
        WriteJsonl(new Dictionary<string, object?>
        {
            ["type"] = "window_shot",
            ["wid"] = wid,
            ["shot"] = shot
        });

        if (_windows.TryGetValue(wid, out var win))
        {
            win.Shot.MergeFrom(shot);
            EmitUi(new UiMessage.WindowUpsert(ToUiWindowRow(win)));
        }
    }

    private bool SetCorrelation(WindowRecord win, CorrelationResult corr, bool final)
    {
        if (corr.EquivalentTo(win.Correlation))
        {
            return false;
        }

        win.Correlation = corr;
        win.Exe = !string.IsNullOrEmpty(corr.Exe) ? corr.Exe : win.NativeProc.Exe;
        WriteJsonl(new Dictionary<string, object?>
        {
            ["type"] = "correlation",
            ["final"] = final,
            ["wid"] = corr.Wid,
            ["instance_key"] = corr.InstanceKey,
            ["method"] = corr.Method,
            ["ambiguous"] = corr.Ambiguous,
            ["exe"] = corr.Exe,
            ["cmdline"] = corr.Cmdline,
            ["parent_pid"] = corr.ParentPid,
            ["parent_image"] = corr.ParentImage,
            ["parent_cmdline"] = corr.ParentCmdline,
            ["grandparent_image"] = corr.GrandparentImage,
            ["grandparent_cmdline"] = corr.GrandparentCmdline,
            ["real_command"] = corr.RealCommand,
            ["console_chain"] = corr.ConsoleChain,
            ["pending"] = corr.Pending,
            ["error"] = corr.Error,
            ["trust"] = corr.Trust
        });
        return true;
    }

    private void RecorrelatePending()
    {
        if (_registry is null) return;
        foreach (var win in _windows.Values)
        {
            if (win.Correlation.Pending || string.IsNullOrEmpty(win.Correlation.InstanceKey))
            {
                var corr = CorrelatorService.Correlate(win, _registry, _trustEvaluator);
                if (SetCorrelation(win, corr, final: false))
                {
                    EmitUi(new UiMessage.WindowUpsert(ToUiWindowRow(win)));
                }
            }
        }
    }

    private void RecorrelateAll(bool final)
    {
        if (_registry is null) return;
        var rows = new List<UiWindowRowData>(_windows.Count);
        foreach (var win in _windows.Values)
        {
            var corr = CorrelatorService.Correlate(win, _registry, _trustEvaluator);
            if (corr.Pending && final)
            {
                RecordError("correlator.final", "Linha de comando não resolvida nem após decodificação ETW", 0, win.Wid, win.Pid);
            }
            SetCorrelation(win, corr, final);
            var inst = !string.IsNullOrEmpty(corr.InstanceKey) ? _registry.Get(corr.InstanceKey) : null;
            win.ProcessLifetimeMs = inst?.LifetimeMs;
            rows.Add(ToUiWindowRow(win));
        }
        EmitUi(new UiMessage.WindowsFinal(rows));
    }

    private void WriteProcessStart(ProcessInstance inst, string source, long? tFt)
    {
        WriteJsonl(new Dictionary<string, object?>
        {
            ["type"] = "process_start",
            ["t_ft"] = tFt ?? inst.StartFt ?? FileTimeHelper.NowFileTime(),
            ["pid"] = inst.Pid,
            ["ppid"] = inst.Ppid,
            ["image"] = inst.Image,
            ["exe"] = inst.Exe,
            ["cmdline"] = inst.Cmdline,
            ["user_sid"] = inst.UserSid,
            ["source"] = source,
            ["instance_key"] = inst.Key,
            ["start_ft"] = inst.StartFt,
            ["created_in_session"] = inst.CreatedInSession,
            ["start_is_rundown"] = inst.StartIsRundown,
            ["start_is_estimate"] = inst.StartIsEstimate
        });
    }

    private void WriteProcessStop(ProcessInstance inst)
    {
        WriteJsonl(new Dictionary<string, object?>
        {
            ["type"] = "process_stop",
            ["t_ft"] = inst.EndFt,
            ["pid"] = inst.Pid,
            ["instance_key"] = inst.Key,
            ["exit_code"] = inst.ExitCode,
            ["lifetime_ms"] = inst.LifetimeMs,
            ["end_ft"] = inst.EndFt,
            ["end_is_estimate"] = inst.EndIsEstimate,
            ["source"] = inst.EndSource
        });
    }

    private void OnLiveProcessStart(LiveProcessEvent ev)
    {
        if (_registry is null) return;
        var (inst, changed) = _registry.UpsertStart(
            ev.Pid,
            ev.StartFt,
            ppid: ev.Ppid,
            image: ev.Image,
            exe: ev.Exe,
            cmdline: ev.Cmdline,
            userSid: ev.UserSid,
            source: ev.Source,
            startIsEstimate: ev.StartIsEstimate);
        if (changed)
        {
            WriteProcessStart(inst, ev.Source, inst.StartFt);
        }
        if (_windows.Values.Any(w => w.Pid == inst.Pid))
        {
            RecorrelatePending();
        }
    }

    private void OnLiveProcessStop(LiveProcessEvent ev)
    {
        if (_registry is null) return;
        var inst = _registry.MarkEnd(ev.Pid, ev.EndFt ?? FileTimeHelper.NowFileTime(), ev.ExitCode, "psutil_live", isEstimate: true);
        if (inst is null) return;
        WriteProcessStop(inst);
        if (IsShort(inst))
        {
            EmitUi(new UiMessage.ProcessUpsert(ToProcessExportRecord(inst)));
        }
    }

    private HashSet<string> WindowedKeys()
        => _windows.Values
            .Select(w => w.Correlation.InstanceKey)
            .Where(k => !string.IsNullOrEmpty(k))
            .Select(k => k!)
            .ToHashSet(StringComparer.Ordinal);

    private bool HadWindow(string key, HashSet<string>? keys = null)
        => keys is not null
            ? keys.Contains(key)
            : _windows.Values.Any(w => w.Correlation.InstanceKey == key);

    private bool IsShort(ProcessInstance inst, HashSet<string>? keys = null)
    {
        if (!inst.CreatedInSession) return false;
        var lt = inst.LifetimeMs;
        return (lt.HasValue && lt.Value < Config.LimiteMs()) || !HadWindow(inst.Key, keys);
    }

    private async Task<EtwSummary> FinalizeEtwAsync(CancellationToken ct)
    {
        if (_etw is null || _registry is null)
        {
            return new EtwSummary { Used = false };
        }

        var sw = Stopwatch.StartNew();
        EmitUi(new UiMessage.Status("Parando NT Kernel Logger…"));
        var (stopCode, _) = await _etw.StopAsync(ct).ConfigureAwait(false);

        List<EtwProcessEvent> events;
        try
        {
            EmitUi(new UiMessage.Status("Decodificando ETL (tracerpt)…"));
            var xmlPath = await _etw.DecodeAsync(ct: ct).ConfigureAwait(false);
            events = await Task.Run(() => EtwKernelSession.ParseKernelXml(xmlPath, (w, m, c) => RecordError(w, m, c)), ct)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is EtwException or IOException or TimeoutException)
        {
            int code = ex is EtwException etwEx ? etwEx.Code : 0;
            string extraOut = ex is EtwException etwEx2 ? Truncate(etwEx2.Output, 400) : string.Empty;
            RecordError("etw.decode", $"{ex.Message} {extraOut}".Trim(), code);
            return new EtwSummary
            {
                Used = true,
                StopCode = stopCode,
                DecodeError = ex.Message
            };
        }

        var touched = _registry.ApplyEtwEvents(events);
        foreach (var inst in touched)
        {
            WriteProcessStart(inst, "etw_kernel", inst.StartFt);
            if (inst.EndFt.HasValue && inst.EndSource == "etw_kernel")
            {
                WriteProcessStop(inst);
            }
        }

        return new EtwSummary
        {
            Used = true,
            StopCode = stopCode,
            Events = events.Count,
            Starts = events.Count(e => e.Opcode == "Start"),
            Ends = events.Count(e => e.Opcode == "End"),
            DcStarts = events.Count(e => e.Opcode == "DCStart"),
            DcEnds = events.Count(e => e.Opcode == "DCEnd"),
            Seconds = Math.Round(sw.Elapsed.TotalSeconds, 3)
        };
    }

    private async Task G1LoopAsync(CancellationToken ct)
    {
        int idx = 0;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(0.5, Config.EtwLiveDecodeIntervalSeconds)));
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (_etw is null || !_etw.Running) return;
                idx++;
                var (xml, secs, diag) = await _etw.FlushAndDecodePartialAsync(idx, ct).ConfigureAwait(false);
                var res = new Dictionary<string, object?>
                {
                    ["index"] = idx,
                    ["seconds"] = Math.Round(secs, 3),
                    ["diag"] = diag,
                    ["events"] = 0
                };
                if (xml is not null)
                {
                    try
                    {
                        var events = EtwKernelSession.ParseKernelXml(xml, (w, m, c) => RecordError(w, m, c));
                        res["events"] = events.Count;
                        _workerChannel.Writer.TryWrite(new EngineItem.EtwPartial(events));
                    }
                    catch (IOException ex)
                    {
                        res["diag"] = $"parse falhou: {ex.Message}";
                    }
                    finally
                    {
                        try { File.Delete(xml); }
                        catch (IOException ex) { RecordError("etw.g1_cleanup", ex.Message); }
                    }
                }
                _g1Results.Add(res);
                WriteJsonl(new Dictionary<string, object?>(res) { ["type"] = "etw_live_probe" });
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    public UiKpiSnapshot ComputeKpis()
    {
        var wins = _windows.Values.ToList();
        int fast = wins.Count(w => SessionExporter.ClassifyFast(w.FirstVisibleMs, w.LifetimeMs, w.Ended, Config.LimiteSeconds, Config.Metric));
        int shorts = 0;
        if (_registry is not null)
        {
            var keys = WindowedKeys();
            shorts = _registry.All().Count(i => IsShort(i, keys));
        }

        return new UiKpiSnapshot
        {
            TotalWindows = wins.Count,
            FastWindows = fast,
            ShortProcesses = shorts,
            ShotsSaved = wins.Count(w => w.Shot.Status == ShotStatuses.Ok),
            Errors = ErrorsCount,
            Pending = wins.Count(w => w.Correlation.Pending)
        };
    }

    private UiWindowRowData ToUiWindowRow(WindowRecord win)
    {
        var corr = win.Correlation;
        return new UiWindowRowData
        {
            Wid = win.Wid,
            TFt = win.TFt,
            Hora = win.Hora,
            FirstVisibleMs = win.FirstVisibleMs,
            VisibleTotalMs = win.VisibleTotalMs,
            LifetimeMs = win.LifetimeMs,
            ProcessLifetimeMs = win.ProcessLifetimeMs,
            Ended = win.Ended,
            Pid = win.Pid,
            Exe = !string.IsNullOrEmpty(corr.Exe) ? corr.Exe : win.NativeProc.Exe,
            RealCommand = !string.IsNullOrEmpty(corr.RealCommand) ? corr.RealCommand : corr.Cmdline,
            Parent = corr.ParentImage,
            Title = win.Title,
            Trust = corr.Trust ?? new TrustResult(),
            Shot = win.Shot.Clone(),
            Noise = win.Noise,
            SessionDir = SessionDir ?? string.Empty,
            Hwnd = win.Hwnd,
            ClassName = win.ClassName,
            Rect = win.Rect,
            Flags = win.Flags,
            NativeProc = win.NativeProc,
            TitleHistory = [.. win.TitleHistory],
            Correlation = corr
        };
    }

    private ProcessExportRecord ToProcessExportRecord(ProcessInstance inst, HashSet<string>? keys = null) => new()
    {
        InstanceKey = inst.Key,
        Pid = inst.Pid,
        Ppid = inst.Ppid,
        Image = inst.Image,
        Exe = inst.Exe,
        Cmdline = inst.Cmdline,
        UserSid = inst.UserSid,
        StartFt = inst.StartFt,
        EndFt = inst.EndFt,
        ExitCode = inst.ExitCode,
        LifetimeMs = inst.LifetimeMs,
        Sources = [.. inst.Sources.OrderBy(s => s, StringComparer.Ordinal)],
        CreatedInSession = inst.CreatedInSession,
        StartIsRundown = inst.StartIsRundown,
        EndIsEstimate = inst.EndIsEstimate,
        Hora = FileTimeHelper.FileTimeToLocalString(inst.StartFt),
        HadWindow = HadWindow(inst.Key, keys),
        Trust = _trustEvaluator.Evaluate(exePath: inst.Exe, image: inst.Image, cmdline: inst.Cmdline)
    };

    public Task RunAutotestS4Async(IReadOnlyList<int>? durations = null, double gapSeconds = 0.6, CancellationToken ct = default)
    {
        durations ??= S4DurationsMs;
        return Task.Run(async () =>
        {
            var exePath = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exePath))
            {
                RecordError("autotest.spawn", "Environment.ProcessPath indisponível");
                return;
            }

            foreach (var ms in durations)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = exePath,
                        WorkingDirectory = AppContext.BaseDirectory,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    };
                    psi.ArgumentList.Add("--flash-window");
                    psi.ArgumentList.Add(ms.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    psi.ArgumentList.Add("--title");
                    psi.ArgumentList.Add($"FLASHWATCH_S4_{ms}ms");

                    using var proc = Process.Start(psi);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    RecordError("autotest.spawn", ex.Message, ex.HResult);
                }

                await Task.Delay(TimeSpan.FromSeconds(gapSeconds + ms / 1000.0), ct).ConfigureAwait(false);
            }

            EmitUi(new UiMessage.Status("Autoteste S4 concluído (10/50/200/1000 ms)"));
        }, ct);
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        if (State is EngineState.Running or EngineState.Paused)
        {
            try { await StopAsync(export: true).ConfigureAwait(false); }
            catch { EmergencyCleanup("dispose_async"); }
        }
        else
        {
            EmergencyCleanup("dispose_idle");
        }
        RemoveConsoleHandler();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        EmergencyCleanup("dispose");
        _writer?.Dispose();
        _monitor?.Dispose();
        _capture?.Dispose();
        RemoveConsoleHandler();
    }

    private void RemoveConsoleHandler()
    {
        if (_consoleHandler is not null && OperatingSystem.IsWindows())
        {
            NativeMethods.SetConsoleCtrlHandler(_consoleHandler, false);
            _consoleHandler = null;
        }
    }

    private static string Truncate(string text, int maxLen)
        => text.Length <= maxLen ? text : text[..maxLen];
}
