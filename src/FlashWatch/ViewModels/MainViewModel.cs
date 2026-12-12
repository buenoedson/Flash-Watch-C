using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Threading.Channels;
using System.Windows;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using FlashWatch.Models;
using FlashWatch.Native;
using FlashWatch.Services;
using Microsoft.Win32;

namespace FlashWatch.ViewModels;

public sealed class MainViewModel : ObservableObject, IDisposable
{
    private const int UiBatchSize = 500;

    private readonly Channel<UiMessage> _uiChannel = Channel.CreateUnbounded<UiMessage>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
    private readonly Dispatcher _dispatcher;
    private readonly DispatcherTimer _pollTimer;
    private readonly Dictionary<string, WindowRowViewModel> _allWindows = new(StringComparer.Ordinal);
    private readonly List<string> _windowOrder = [];
    private readonly Dictionary<string, ProcessRowViewModel> _allProcs = new(StringComparer.Ordinal);
    private readonly List<string> _procOrder = [];

    private CancellationTokenSource _lifecycleCts = new();
    private CancellationTokenSource? _thumbCts;

    private bool _busy;
    private bool _closing;
    private string? _sessionDir;
    private string? _lastHtmlPath;
    private string? _currentThumbPath;
    private BitmapSource? _thumbnailImage;
    private string _thumbnailPlaceholder = "(sem print)";
    private string _detailText = string.Empty;
    private string _statusText = "Pronto.";

    private string _limitText;
    private string _selectedMetricDisplay = "Visível (SHOW->HIDE)";
    private bool _onlyFast;
    private bool _hideNoise = true;
    private bool _onlyUntrusted;

    private int _kpiTotalWindows;
    private int _kpiFastWindows;
    private int _kpiShortProcesses;
    private int _kpiShotsSaved;
    private string _kpiErrorsText = "0 / 0";

    private WindowRowViewModel? _selectedWindow;
    private ProcessRowViewModel? _selectedProcess;
    private int _selectedTabIndex;

    public MainViewModel(AppConfig? config = null)
    {
        Config = config ?? new AppConfig();
        _limitText = Config.LimiteSeconds.ToString("0.0", CultureInfo.InvariantCulture);
        if (Config.Metric == AppConfig.MetricLifetime)
        {
            _selectedMetricDisplay = "Vida Total (SHOW->DESTROY)";
        }

        _dispatcher = Application.Current?.Dispatcher ?? Dispatcher.CurrentDispatcher;
        Engine = new FlashWatchEngine(Config, _uiChannel, AskRestartEtwAsync);

        ToggleStartCommand = new AsyncRelayCommand(ToggleStartAsync, () => !_busy);
        TogglePauseCommand = new AsyncRelayCommand(TogglePauseAsync, () => !_busy && Engine.State is EngineState.Running or EngineState.Paused);
        ExportOpenCommand = new AsyncRelayCommand(ExportAndOpenAsync, () => !_busy);
        OpenFolderCommand = new RelayCommand(OpenSessionFolder);
        ChangeOutputDirCommand = new RelayCommand(ChangeOutputDirectory);
        AutotestCommand = new AsyncRelayCommand(RunAutotestAsync, () => Engine.State == EngineState.Running);
        RelaunchAdminCommand = new RelayCommand(RelaunchAsAdmin);
        OpenThumbnailCommand = new RelayCommand(OpenCurrentThumbnail);

        _pollTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(100), DispatcherPriority.Background, (_, _) => DrainUiQueue(), _dispatcher);
        _pollTimer.Start();
    }

    public AppConfig Config { get; }
    public FlashWatchEngine Engine { get; }

    public ObservableCollection<WindowRowViewModel> Windows { get; } = [];
    public ObservableCollection<ProcessRowViewModel> Processes { get; } = [];

    public IReadOnlyList<string> MetricOptions { get; } = ["Visível (SHOW->HIDE)", "Vida Total (SHOW->DESTROY)"];

    public AsyncRelayCommand ToggleStartCommand { get; }
    public AsyncRelayCommand TogglePauseCommand { get; }
    public AsyncRelayCommand ExportOpenCommand { get; }
    public RelayCommand OpenFolderCommand { get; }
    public RelayCommand ChangeOutputDirCommand { get; }
    public AsyncRelayCommand AutotestCommand { get; }
    public RelayCommand RelaunchAdminCommand { get; }
    public RelayCommand OpenThumbnailCommand { get; }

    public bool IsAdmin => Engine.IsAdmin;
    public bool ShowLimitedBanner => !Engine.IsAdmin;
    public string AdminBadgeText => Engine.IsAdmin ? "ADMIN ATIVO (ETW)" : "MODO LIMITADO (SEM ADMIN)";
    public string WindowTitle => $"FlashWatch {AppConfig.Version} — Detector de Janelas Efêmeras";

    public string StartButtonText => Engine.State switch
    {
        EngineState.Running or EngineState.Paused => "⏹ Parar e Decodificar ETW",
        EngineState.Stopping => "Decodificando…",
        _ => "▶ Iniciar Monitoramento"
    };

    public string PauseButtonText => Engine.State == EngineState.Paused ? "▶ Retomar" : "⏸ Pausar";

    public string LimitText
    {
        get => _limitText;
        set
        {
            if (SetProperty(ref _limitText, value))
            {
                ApplyLimitFromText();
            }
        }
    }

    public string SelectedMetricDisplay
    {
        get => _selectedMetricDisplay;
        set
        {
            if (SetProperty(ref _selectedMetricDisplay, value))
            {
                Config.Metric = value.StartsWith("Vida", StringComparison.Ordinal)
                    ? AppConfig.MetricLifetime
                    : AppConfig.MetricVisible;
                RefreshWindowsFilterAndKpis();
            }
        }
    }

    public bool OnlyFast
    {
        get => _onlyFast;
        set
        {
            if (SetProperty(ref _onlyFast, value))
            {
                RebuildWindowsCollection();
            }
        }
    }

    public bool HideNoise
    {
        get => _hideNoise;
        set
        {
            if (SetProperty(ref _hideNoise, value))
            {
                RebuildWindowsCollection();
            }
        }
    }

    public bool OnlyUntrusted
    {
        get => _onlyUntrusted;
        set
        {
            if (SetProperty(ref _onlyUntrusted, value))
            {
                RebuildWindowsCollection();
                RebuildProcessesCollection();
            }
        }
    }

    public int KpiTotalWindows { get => _kpiTotalWindows; private set => SetProperty(ref _kpiTotalWindows, value); }
    public int KpiFastWindows { get => _kpiFastWindows; private set => SetProperty(ref _kpiFastWindows, value); }
    public int KpiShortProcesses { get => _kpiShortProcesses; private set => SetProperty(ref _kpiShortProcesses, value); }
    public int KpiShotsSaved { get => _kpiShotsSaved; private set => SetProperty(ref _kpiShotsSaved, value); }
    public string KpiErrorsText { get => _kpiErrorsText; private set => SetProperty(ref _kpiErrorsText, value); }

    public string StatusText { get => _statusText; private set => SetProperty(ref _statusText, value); }
    public string DetailText { get => _detailText; private set => SetProperty(ref _detailText, value); }
    public BitmapSource? ThumbnailImage { get => _thumbnailImage; private set => SetProperty(ref _thumbnailImage, value); }
    public string ThumbnailPlaceholder { get => _thumbnailPlaceholder; private set => SetProperty(ref _thumbnailPlaceholder, value); }
    public bool HasThumbnail => ThumbnailImage is not null;

    public int SelectedTabIndex
    {
        get => _selectedTabIndex;
        set => SetProperty(ref _selectedTabIndex, value);
    }

    public WindowRowViewModel? SelectedWindow
    {
        get => _selectedWindow;
        set
        {
            if (SetProperty(ref _selectedWindow, value) && value is not null)
            {
                DetailText = value.BuildDetailText();
                _ = LoadThumbnailAsync(value);
            }
        }
    }

    public ProcessRowViewModel? SelectedProcess
    {
        get => _selectedProcess;
        set
        {
            if (SetProperty(ref _selectedProcess, value) && value is not null)
            {
                DetailText = value.BuildDetailText();
                ClearThumbnail("(sem print)");
            }
        }
    }

    public event Action? RequestCloseWindow;

    public void ApplyLimitFromText()
    {
        var normalized = _limitText.Trim().Replace(',', '.');
        if (!double.TryParse(normalized, NumberStyles.Float, CultureInfo.InvariantCulture, out double val) || val <= 0)
        {
            _limitText = Config.LimiteSeconds.ToString("0.0", CultureInfo.InvariantCulture);
            OnPropertyChanged(nameof(LimitText));
            return;
        }

        Config.LimiteSeconds = val;
        RefreshWindowsFilterAndKpis();
    }

    private void RefreshWindowsFilterAndKpis()
    {
        foreach (var row in _allWindows.Values)
        {
            row.UpdateSeverity(Config.LimiteSeconds, Config.Metric);
        }
        RebuildWindowsCollection();
        RecalculateKpisFromUiCache();
    }

    private void RecalculateKpisFromUiCache()
    {
        int total = _allWindows.Count;
        int fast = _allWindows.Values.Count(w =>
            SessionExporter.ClassifyFast(w.Data.FirstVisibleMs, w.Data.LifetimeMs, w.Data.Ended, Config.LimiteSeconds, Config.Metric));
        int shots = _allWindows.Values.Count(w => w.Data.Shot.Status == ShotStatuses.Ok);
        int pending = _allWindows.Values.Count(w => w.Data.Correlation.Pending);

        KpiTotalWindows = total;
        KpiFastWindows = fast;
        KpiShotsSaved = shots;
        KpiErrorsText = $"{Engine.ErrorsCount} / {pending}";
    }

    private void DrainUiQueue()
    {
        for (int i = 0; i < UiBatchSize; i++)
        {
            if (!_uiChannel.Reader.TryRead(out var msg))
            {
                break;
            }
            DispatchUiMessage(msg);
        }

        if (_closing && Engine.State == EngineState.Idle)
        {
            _pollTimer.Stop();
            RequestCloseWindow?.Invoke();
        }
    }

    private void DispatchUiMessage(UiMessage msg)
    {
        switch (msg)
        {
            case UiMessage.Status s:
                StatusText = s.Text;
                break;

            case UiMessage.Started st:
                _sessionDir = st.SessionDir;
                StatusText = $"Monitorando ({st.Mode}) — sessão: {st.SessionDir}";
                _busy = false;
                RefreshCommandStates();
                break;

            case UiMessage.WindowUpsert w:
                UpsertWindow(w.Row);
                break;

            case UiMessage.WindowsFinal wf:
                foreach (var row in wf.Rows)
                {
                    if (_allWindows.TryGetValue(row.Wid, out var vm))
                    {
                        vm.Update(row, Config.LimiteSeconds, Config.Metric);
                    }
                    else
                    {
                        _allWindows[row.Wid] = new WindowRowViewModel(row, Config.LimiteSeconds, Config.Metric);
                        _windowOrder.Add(row.Wid);
                    }
                }
                RebuildWindowsCollection();
                break;

            case UiMessage.ProcessUpsert p:
                UpsertProcess(p.Row);
                break;

            case UiMessage.ProcessesFinal pf:
                _allProcs.Clear();
                _procOrder.Clear();
                Processes.Clear();
                foreach (var row in pf.Rows)
                {
                    UpsertProcess(row);
                }
                break;

            case UiMessage.Kpi k:
                ApplyKpiSnapshot(k.Snapshot);
                break;

            case UiMessage.Error err:
                var parts = KpiErrorsText.Split('/');
                var pending = parts.Length > 1 ? parts[1].Trim() : "0";
                KpiErrorsText = $"{err.TotalErrors} / {pending}";
                break;

            case UiMessage.Paused:
                StatusText = "Pausado (hooks removidos; ETW continua).";
                RefreshCommandStates();
                break;

            case UiMessage.Resumed:
                StatusText = "Monitorando.";
                RefreshCommandStates();
                break;

            case UiMessage.Stopped stopped:
                _busy = false;
                if (!string.IsNullOrEmpty(stopped.Result.HtmlPath))
                {
                    _lastHtmlPath = stopped.Result.HtmlPath;
                }
                ApplyKpiSnapshot(new UiKpiSnapshot
                {
                    TotalWindows = stopped.Result.TotalWindows,
                    FastWindows = stopped.Result.FastWindows,
                    ShortProcesses = stopped.Result.ShortProcesses,
                    ShotsSaved = stopped.Result.ShotsSaved,
                    Errors = stopped.Result.ErrorsCount,
                    Pending = stopped.Result.Pending
                });
                var etw = stopped.Result.Etw;
                var extra = etw.Used ? $" | ETW: {etw.Starts} starts / {etw.Ends} ends" : string.Empty;
                var errTxt = !string.IsNullOrEmpty(stopped.Result.ExportError) ? $" | EXPORT FALHOU: {stopped.Result.ExportError}" : string.Empty;
                StatusText = $"Sessão encerrada: {stopped.Result.SessionDir}{extra}{errTxt}";
                RefreshCommandStates();
                if (_closing)
                {
                    _pollTimer.Stop();
                    RequestCloseWindow?.Invoke();
                }
                break;
        }
    }

    private void ApplyKpiSnapshot(UiKpiSnapshot k)
    {
        KpiTotalWindows = k.TotalWindows;
        KpiFastWindows = k.FastWindows;
        KpiShortProcesses = k.ShortProcesses;
        KpiShotsSaved = k.ShotsSaved;
        KpiErrorsText = $"{k.Errors} / {k.Pending}";
    }

    private void UpsertWindow(UiWindowRowData data)
    {
        bool isNew = false;
        if (!_allWindows.TryGetValue(data.Wid, out var vm))
        {
            vm = new WindowRowViewModel(data, Config.LimiteSeconds, Config.Metric);
            _allWindows[data.Wid] = vm;
            _windowOrder.Add(data.Wid);
            isNew = true;
        }
        else
        {
            vm.Update(data, Config.LimiteSeconds, Config.Metric);
        }

        bool passes = vm.PassesFilter(_hideNoise, _onlyFast, _onlyUntrusted, Config.LimiteSeconds, Config.Metric);
        int idx = Windows.IndexOf(vm);
        if (passes && idx < 0)
        {
            Windows.Add(vm);
            while (Windows.Count > Config.MaxTreeRows)
            {
                Windows.RemoveAt(0);
            }
        }
        else if (!passes && idx >= 0)
        {
            Windows.RemoveAt(idx);
        }

        if (ReferenceEquals(SelectedWindow, vm))
        {
            DetailText = vm.BuildDetailText();
            _ = LoadThumbnailAsync(vm);
        }

        if (isNew)
        {
            RecalculateKpisFromUiCache();
        }
    }

    private void UpsertProcess(ProcessExportRecord data)
    {
        if (!_allProcs.TryGetValue(data.InstanceKey, out var vm))
        {
            vm = new ProcessRowViewModel(data);
            _allProcs[data.InstanceKey] = vm;
            _procOrder.Add(data.InstanceKey);
        }
        else
        {
            vm.Update(data);
        }

        bool passes = vm.PassesFilter(_onlyUntrusted);
        int idx = Processes.IndexOf(vm);
        if (passes && idx < 0)
        {
            Processes.Add(vm);
            while (Processes.Count > Config.MaxTreeRows)
            {
                Processes.RemoveAt(0);
            }
        }
        else if (!passes && idx >= 0)
        {
            Processes.RemoveAt(idx);
        }

        if (ReferenceEquals(SelectedProcess, vm))
        {
            DetailText = vm.BuildDetailText();
        }
    }

    private void RebuildWindowsCollection()
    {
        Windows.Clear();
        var filtered = new List<WindowRowViewModel>();
        foreach (var wid in _windowOrder)
        {
            if (_allWindows.TryGetValue(wid, out var vm)
                && vm.PassesFilter(_hideNoise, _onlyFast, _onlyUntrusted, Config.LimiteSeconds, Config.Metric))
            {
                filtered.Add(vm);
            }
        }

        int skip = Math.Max(0, filtered.Count - Config.MaxTreeRows);
        for (int i = skip; i < filtered.Count; i++)
        {
            Windows.Add(filtered[i]);
        }
    }

    private void RebuildProcessesCollection()
    {
        Processes.Clear();
        var filtered = new List<ProcessRowViewModel>();
        foreach (var key in _procOrder)
        {
            if (_allProcs.TryGetValue(key, out var vm) && vm.PassesFilter(_onlyUntrusted))
            {
                filtered.Add(vm);
            }
        }

        int skip = Math.Max(0, filtered.Count - Config.MaxTreeRows);
        for (int i = skip; i < filtered.Count; i++)
        {
            Processes.Add(filtered[i]);
        }
    }

    private async Task LoadThumbnailAsync(WindowRowViewModel vm)
    {
        _thumbCts?.Cancel();
        _thumbCts?.Dispose();
        var cts = new CancellationTokenSource();
        _thumbCts = cts;
        var ct = cts.Token;

        var fullPath = vm.GetShotFullPath();
        if (string.IsNullOrEmpty(fullPath) || !File.Exists(fullPath))
        {
            ClearThumbnail($"(sem print: {vm.Data.Shot.Status})");
            return;
        }

        try
        {
            var bmp = await Task.Run(() =>
            {
                ct.ThrowIfCancellationRequested();
                using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var image = new BitmapImage();
                image.BeginInit();
                image.CacheOption = BitmapCacheOption.OnLoad;
                image.DecodePixelWidth = 420;
                image.StreamSource = fs;
                image.EndInit();
                image.Freeze();
                return image;
            }, ct);

            if (!ct.IsCancellationRequested)
            {
                _currentThumbPath = fullPath;
                ThumbnailImage = bmp;
                ThumbnailPlaceholder = string.Empty;
                OnPropertyChanged(nameof(HasThumbnail));
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            Engine.RecordError("gui.thumbnail", ex.Message);
            ClearThumbnail("(erro ao carregar print)");
        }
    }

    private void ClearThumbnail(string placeholder)
    {
        _currentThumbPath = null;
        ThumbnailImage = null;
        ThumbnailPlaceholder = placeholder;
        OnPropertyChanged(nameof(HasThumbnail));
    }

    private void OpenCurrentThumbnail()
    {
        if (!string.IsNullOrEmpty(_currentThumbPath) && File.Exists(_currentThumbPath))
        {
            ShellOpen(_currentThumbPath);
        }
    }

    private async Task ToggleStartAsync()
    {
        if (_busy) return;

        if (Engine.State == EngineState.Idle)
        {
            ApplyLimitFromText();
            _allWindows.Clear();
            _windowOrder.Clear();
            _allProcs.Clear();
            _procOrder.Clear();
            Windows.Clear();
            Processes.Clear();
            DetailText = string.Empty;
            ClearThumbnail("(sem print)");

            _busy = true;
            StatusText = "Iniciando…";
            RefreshCommandStates();

            try
            {
                await Engine.StartAsync(_lifecycleCts.Token);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _busy = false;
                StatusText = $"Falha ao iniciar: {ex.GetType().Name}: {ex.Message}";
                RefreshCommandStates();
            }
        }
        else if (Engine.State is EngineState.Running or EngineState.Paused)
        {
            _busy = true;
            StatusText = "Parando e decodificando ETW…";
            RefreshCommandStates();
            await Engine.StopAsync(export: true, _lifecycleCts.Token);
        }
    }

    private async Task TogglePauseAsync()
    {
        if (Engine.State == EngineState.Running)
        {
            await Engine.PauseAsync();
        }
        else if (Engine.State == EngineState.Paused)
        {
            await Engine.ResumeAsync();
        }
    }

    private async Task ExportAndOpenAsync()
    {
        if (string.IsNullOrEmpty(_sessionDir))
        {
            MessageBox.Show("Nenhuma sessão ainda.", "FlashWatch", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (Engine.State != EngineState.Idle)
        {
            MessageBox.Show(
                "O relatório final é gerado ao parar a sessão.\nClique em 'Parar e Decodificar ETW'.",
                "FlashWatch",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        try
        {
            var dir = _sessionDir;
            double lim = Config.LimiteSeconds;
            string met = Config.Metric;
            var res = await Task.Run(() => SessionExporter.ExportSession(dir, lim, met), _lifecycleCts.Token);
            _lastHtmlPath = res.HtmlPath;
            ShellOpen(res.HtmlPath);
            StatusText = $"Relatório exportado: {res.HtmlPath}";
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Engine.RecordError("gui.export", $"{ex.GetType().Name}: {ex.Message}");
            StatusText = $"Falha na exportação: {ex.Message}";
        }
    }

    private void ChangeOutputDirectory()
    {
        if (Engine.State != EngineState.Idle)
        {
            MessageBox.Show("Pare o monitoramento antes de alterar a pasta das sessões.", "FlashWatch", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var dlg = new OpenFolderDialog
        {
            Title = "Escolher pasta base das sessões",
            InitialDirectory = Directory.Exists(Config.OutputDir) ? Config.OutputDir : AppConfig.DefaultOutputDir()
        };

        if (dlg.ShowDialog() == true && !string.IsNullOrWhiteSpace(dlg.FolderName))
        {
            Config.OutputDir = dlg.FolderName;
            StatusText = $"Pasta base das sessões alterada para: {Config.OutputDir}";
        }
    }

    private void OpenSessionFolder()
    {
        var target = !string.IsNullOrEmpty(_sessionDir) ? _sessionDir : Config.OutputDir;
        Directory.CreateDirectory(target);
        ShellOpen(target);
    }

    private async Task RunAutotestAsync()
    {
        if (Engine.State != EngineState.Running)
        {
            MessageBox.Show("Inicie o monitoramento antes do Autoteste.", "FlashWatch", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        StatusText = "Autoteste S4: janelas de 10/50/200/1000 ms…";
        await Engine.RunAutotestS4Async(ct: _lifecycleCts.Token);
    }

    private void RelaunchAsAdmin()
    {
        var args = Environment.GetCommandLineArgs().Skip(1);
        if (Win32WindowHelper.RelaunchAsAdmin(args))
        {
            _closing = true;
            Engine.EmergencyCleanup("relaunch_admin");
            RequestCloseWindow?.Invoke();
        }
    }

    private async Task<bool> AskRestartEtwAsync(string output, CancellationToken ct)
    {
        return await _dispatcher.InvokeAsync(() =>
        {
            if (ct.IsCancellationRequested || _closing) return false;
            var trimmed = output.Trim();
            if (trimmed.Length > 300) trimmed = trimmed[..300];
            var res = MessageBox.Show(
                "A sessão 'NT Kernel Logger' já está ativa (ex.: Process Monitor, xperf).\n\n"
                + "Deseja encerrá-la (logman stop) e reiniciá-la para o FlashWatch?\n\n"
                + $"Detalhe: {trimmed}",
                "Sessão ETW em uso",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            return res == MessageBoxResult.Yes;
        });
    }

    /// <summary>Retorna true se a janela pode fechar imediatamente; false se precisa parar a sessão em background.</summary>
    public bool BeginClose()
    {
        if (_closing)
        {
            return Engine.State == EngineState.Idle;
        }

        if (Engine.State is EngineState.Running or EngineState.Paused)
        {
            var answer = MessageBox.Show(
                "O monitoramento está ativo. Parar, decodificar o ETW e sair?",
                "FlashWatch",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (answer != MessageBoxResult.Yes)
            {
                return false;
            }

            _closing = true;
            StatusText = "Encerrando sessão…";
            if (!_busy)
            {
                _busy = true;
                RefreshCommandStates();
                _ = Engine.StopAsync(export: true, CancellationToken.None);
            }
            return false;
        }

        if (Engine.State == EngineState.Stopping)
        {
            _closing = true;
            return false;
        }

        _closing = true;
        Engine.EmergencyCleanup("window_closing");
        return true;
    }

    private void RefreshCommandStates()
    {
        OnPropertyChanged(nameof(StartButtonText));
        OnPropertyChanged(nameof(PauseButtonText));
        ToggleStartCommand.RaiseCanExecuteChanged();
        TogglePauseCommand.RaiseCanExecuteChanged();
        ExportOpenCommand.RaiseCanExecuteChanged();
        AutotestCommand.RaiseCanExecuteChanged();
    }

    private static void ShellOpen(string target)
    {
        using var _ = Process.Start(new ProcessStartInfo
        {
            FileName = target,
            UseShellExecute = true
        });
    }

    public void Dispose()
    {
        _pollTimer.Stop();
        _thumbCts?.Cancel();
        _thumbCts?.Dispose();
        _lifecycleCts.Cancel();
        _lifecycleCts.Dispose();
        Engine.Dispose();
    }
}
