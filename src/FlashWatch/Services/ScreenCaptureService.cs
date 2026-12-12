using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using FlashWatch.Models;
using FlashWatch.Native;

namespace FlashWatch.Services;

/// <summary>Captura GDI em RAM com descarte automático acima do limite e gravação PNG assíncrona.</summary>
public sealed class ScreenCaptureService : IDisposable
{
    private sealed class ShotBuffer
    {
        public required string Wid { get; init; }
        public long Hwnd { get; init; }
        public byte[] Bgra { get; set; } = [];
        public int Width { get; set; }
        public int Height { get; set; }
        public long ShowTicks { get; init; }
        public double LatencyMs { get; init; }
        public string Method { get; init; } = string.Empty;
        public bool VisibleAfter { get; init; }
        public int[]? Rect { get; init; }
        public bool Refreshed { get; set; }
    }

    private sealed record GrabRequest(string Wid, long Hwnd, int[] Rect, long ShowTicks);

    private readonly string _shotsDir;
    private readonly string _mode;
    private readonly int _maxPxCallback;
    private readonly int _minSide;
    private readonly double _followupDelayMs;
    private readonly Action<string, string, int, string?>? _onError;
    private readonly Action<string, ShotInfo>? _onResult;

    private readonly object _lock = new();
    private readonly Dictionary<string, ShotBuffer> _buffers = new();
    private readonly HashSet<string> _queued = [];
    private readonly Dictionary<string, bool> _pendingDecision = new();
    private readonly HashSet<string> _finished = [];

    private readonly Channel<GrabRequest> _grabChannel = Channel.CreateUnbounded<GrabRequest>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
    private CancellationTokenSource? _cts;
    private Task? _grabWorkerTask;

    private int _capturedCount;
    private int _savedCount;
    private int _discardedCount;
    private int _errorsCount;
    private bool _disposed;

    public ScreenCaptureService(
        string shotsDir,
        string mode = AppConfig.CaptureCallback,
        int maxPxCallback = 1920 * 1080,
        int minSide = 4,
        Action<string, string, int, string?>? onError = null,
        Action<string, ShotInfo>? onResult = null,
        double followupDelayMs = 45.0)
    {
        _shotsDir = shotsDir;
        _mode = mode;
        _maxPxCallback = maxPxCallback;
        _minSide = minSide;
        _onError = onError;
        _onResult = onResult;
        _followupDelayMs = followupDelayMs;
    }

    public int CapturedCount => Volatile.Read(ref _capturedCount);
    public int SavedCount => Volatile.Read(ref _savedCount);
    public int DiscardedCount => Volatile.Read(ref _discardedCount);
    public int ErrorsCount => Volatile.Read(ref _errorsCount);

    public void Start()
    {
        if (_grabWorkerTask is not null && !_grabWorkerTask.IsCompleted)
        {
            return;
        }

        _cts?.Dispose();
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        _grabWorkerTask = Task.Run(() => GrabLoopAsync(ct), ct);
    }

    public async Task StopAsync()
    {
        _grabChannel.Writer.TryComplete();
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
        }

        if (_grabWorkerTask is not null)
        {
            try
            {
                await _grabWorkerTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (TimeoutException)
            {
            }
            _grabWorkerTask = null;
        }

        List<string> leftover;
        lock (_lock)
        {
            leftover = [.. _buffers.Keys];
            _buffers.Clear();
            _queued.Clear();
            _pendingDecision.Clear();
        }

        foreach (var wid in leftover)
        {
            _onResult?.Invoke(wid, new ShotInfo
            {
                Status = ShotStatuses.Discarded,
                Reason = "monitoramento_parado"
            });
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _grabChannel.Writer.TryComplete();
        _cts?.Cancel();
        _cts?.Dispose();
    }

    public ShotInfo OnShow(string wid, long hwnd, int[] rect, bool cloaked, long showTicks)
    {
        if (cloaked)
        {
            return new ShotInfo { Status = ShotStatuses.Cloaked };
        }

        int width = rect[2] - rect[0];
        int height = rect[3] - rect[1];
        if (width < _minSide || height < _minSide)
        {
            return new ShotInfo { Status = ShotStatuses.TooSmall };
        }

        if (_mode == AppConfig.CaptureCallback && (long)width * height <= _maxPxCallback)
        {
            var res = GrabNow(wid, hwnd, rect, showTicks, ShotMethods.GdiCallback);
            if (res.Status == ShotStatuses.InRam && hwnd != 0 && _followupDelayMs > 0)
            {
                ScheduleAsyncRefresh(wid, hwnd, rect);
            }
            return res;
        }

        lock (_lock)
        {
            _queued.Add(wid);
        }
        _grabChannel.Writer.TryWrite(new GrabRequest(wid, hwnd, rect, showTicks));
        return new ShotInfo
        {
            Status = ShotStatuses.Queued,
            Method = ShotMethods.GdiThread
        };
    }

    private ShotInfo GrabNow(string wid, long hwnd, int[] rect, long showTicks, string method)
    {
        byte[] bgra;
        int width;
        int height;
        try
        {
            (bgra, width, height) = CaptureScreenRegion(rect);
        }
        catch (Exception ex)
        {
            double errLatency = WindowState.TicksToMs(Stopwatch.GetTimestamp() - showTicks);
            ReportError("capture.grab", $"{ex.GetType().Name}: {ex.Message}", wid);
            return new ShotInfo
            {
                Status = ShotStatuses.Error,
                Method = method,
                LatencyMs = Math.Round(errLatency, 3),
                Message = ex.Message.Length > 300 ? ex.Message[..300] : ex.Message
            };
        }

        double latency = WindowState.TicksToMs(Stopwatch.GetTimestamp() - showTicks);
        bool visibleAfter = hwnd == 0 || Win32WindowHelper.IsWindowVisible(new IntPtr(hwnd));
        var buf = new ShotBuffer
        {
            Wid = wid,
            Hwnd = hwnd,
            Bgra = bgra,
            Width = width,
            Height = height,
            ShowTicks = showTicks,
            LatencyMs = Math.Round(latency, 3),
            Method = method,
            VisibleAfter = visibleAfter,
            Rect = rect
        };

        lock (_lock)
        {
            _buffers[wid] = buf;
        }
        Interlocked.Increment(ref _capturedCount);

        return new ShotInfo
        {
            Status = ShotStatuses.InRam,
            Method = method,
            LatencyMs = buf.LatencyMs,
            VisibleAfterGrab = visibleAfter
        };
    }

    public bool RefreshIfVisible(string wid)
    {
        long hwnd;
        int[] rect;
        lock (_lock)
        {
            if (!_buffers.TryGetValue(wid, out var buf) || _finished.Contains(wid))
            {
                return false;
            }
            hwnd = buf.Hwnd;
            rect = buf.Rect ?? [0, 0, buf.Width, buf.Height];
        }

        if (hwnd == 0)
        {
            return false;
        }

        var ct = _cts?.Token ?? CancellationToken.None;
        if (ct.IsCancellationRequested)
        {
            return false;
        }

        _ = Task.Run(() => RefreshBuffer(wid, hwnd, rect), ct);
        return true;
    }

    private void ScheduleAsyncRefresh(string wid, long hwnd, int[] fallbackRect)
    {
        var ct = _cts?.Token ?? CancellationToken.None;
        if (ct.IsCancellationRequested)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(Math.Min(150.0, _followupDelayMs)), ct).ConfigureAwait(false);
                if (!ct.IsCancellationRequested)
                {
                    RefreshBuffer(wid, hwnd, fallbackRect);
                }
            }
            catch (OperationCanceledException)
            {
            }
        }, ct);
    }

    private void RefreshBuffer(string wid, long hwnd, int[] fallbackRect)
    {
        lock (_lock)
        {
            if (!_buffers.ContainsKey(wid) || _finished.Contains(wid))
            {
                return;
            }
        }

        var ptr = new IntPtr(hwnd);
        if (!Win32WindowHelper.IsWindowVisible(ptr) || Win32WindowHelper.IsCloaked(ptr))
        {
            return;
        }

        var targetRect = fallbackRect;
        var (liveRect, _) = Win32WindowHelper.GetWindowRect(ptr);
        if (liveRect[2] - liveRect[0] >= _minSide && liveRect[3] - liveRect[1] >= _minSide)
        {
            targetRect = liveRect;
        }

        byte[] bgra;
        int width;
        int height;
        try
        {
            (bgra, width, height) = CaptureScreenRegion(targetRect);
        }
        catch (Exception ex)
        {
            ReportError("capture.refresh", $"{ex.GetType().Name}: {ex.Message}", wid);
            return;
        }

        if (!Win32WindowHelper.IsWindowVisible(ptr) || Win32WindowHelper.IsCloaked(ptr))
        {
            return;
        }

        lock (_lock)
        {
            if (_buffers.TryGetValue(wid, out var cur) && !_finished.Contains(wid))
            {
                cur.Bgra = bgra;
                cur.Width = width;
                cur.Height = height;
                cur.Refreshed = true;
            }
        }
    }

    private async Task GrabLoopAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var req in _grabChannel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                var shot = GrabNow(req.Wid, req.Hwnd, req.Rect, req.ShowTicks, ShotMethods.GdiThread);
                bool? decision = null;
                lock (_lock)
                {
                    _queued.Remove(req.Wid);
                    if (_pendingDecision.Remove(req.Wid, out var dec))
                    {
                        decision = dec;
                    }
                }

                if (shot.Status != ShotStatuses.InRam)
                {
                    lock (_lock)
                    {
                        _finished.Add(req.Wid);
                    }
                    _onResult?.Invoke(req.Wid, shot);
                    continue;
                }

                if (decision.HasValue)
                {
                    var final = Finalize(req.Wid, decision.Value);
                    if (final is not null)
                    {
                        _onResult?.Invoke(req.Wid, final);
                    }
                }
                else if (req.Hwnd != 0 && _followupDelayMs > 0)
                {
                    ScheduleAsyncRefresh(req.Wid, req.Hwnd, req.Rect);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    public ShotInfo? Finalize(string wid, bool isFast)
    {
        ShotBuffer? buf;
        lock (_lock)
        {
            if (!_buffers.Remove(wid, out buf))
            {
                if (_finished.Contains(wid))
                {
                    return null;
                }
                if (_queued.Contains(wid) || _pendingDecision.ContainsKey(wid))
                {
                    _pendingDecision[wid] = isFast;
                    return null;
                }
                return null;
            }
            _finished.Add(wid);
        }

        var result = new ShotInfo
        {
            Method = buf.Method,
            LatencyMs = buf.LatencyMs,
            VisibleAfterGrab = buf.VisibleAfter,
            Width = buf.Width,
            Height = buf.Height,
            Refreshed = buf.Refreshed
        };

        if (!isFast)
        {
            Interlocked.Increment(ref _discardedCount);
            result.Status = ShotStatuses.Discarded;
            return result;
        }

        var relPath = $"shots/{wid}.png";
        var fullPath = Path.Combine(_shotsDir, $"{wid}.png");
        try
        {
            EncodePng(buf.Bgra, buf.Width, buf.Height, fullPath);
        }
        catch (Exception ex)
        {
            ReportError("capture.encode_png", $"{ex.GetType().Name}: {ex.Message}", wid);
            result.Status = ShotStatuses.Error;
            result.Message = ex.Message.Length > 300 ? ex.Message[..300] : ex.Message;
            return result;
        }

        Interlocked.Increment(ref _savedCount);
        result.Status = ShotStatuses.Ok;
        result.Path = relPath;
        return result;
    }

    public List<(string Wid, ShotInfo Shot)> Sweep(long nowTicks, double limitMs)
    {
        var expired = new List<ShotBuffer>();
        lock (_lock)
        {
            foreach (var (wid, buf) in _buffers.ToList())
            {
                if (WindowState.TicksToMs(nowTicks - buf.ShowTicks) > limitMs)
                {
                    _buffers.Remove(wid);
                    _finished.Add(wid);
                    expired.Add(buf);
                }
            }
        }

        var output = new List<(string, ShotInfo)>(expired.Count);
        foreach (var buf in expired)
        {
            Interlocked.Increment(ref _discardedCount);
            output.Add((buf.Wid, new ShotInfo
            {
                Status = ShotStatuses.Discarded,
                Method = buf.Method,
                LatencyMs = buf.LatencyMs,
                VisibleAfterGrab = buf.VisibleAfter
            }));
        }
        return output;
    }

    public int BufferedCount
    {
        get
        {
            lock (_lock)
            {
                return _buffers.Count;
            }
        }
    }

    private void ReportError(string where, string message, string? wid)
    {
        Interlocked.Increment(ref _errorsCount);
        _onError?.Invoke(where, message, 0, wid);
    }

    private static (byte[] Bgra, int Width, int Height) CaptureScreenRegion(int[] rect)
    {
        int left = rect[0];
        int top = rect[1];
        int width = rect[2] - rect[0];
        int height = rect[3] - rect[1];
        if (width <= 0 || height <= 0)
        {
            throw new ArgumentException($"Dimensão de captura inválida: {width}x{height}");
        }

        IntPtr hdcScreen = IntPtr.Zero;
        IntPtr hdcMem = IntPtr.Zero;
        IntPtr hBitmap = IntPtr.Zero;
        IntPtr hOld = IntPtr.Zero;

        try
        {
            hdcScreen = NativeMethods.GetDC(IntPtr.Zero);
            if (hdcScreen == IntPtr.Zero)
            {
                throw new InvalidOperationException($"GetDC falhou (win32={Marshal.GetLastWin32Error()})");
            }

            hdcMem = NativeMethods.CreateCompatibleDC(hdcScreen);
            if (hdcMem == IntPtr.Zero)
            {
                throw new InvalidOperationException($"CreateCompatibleDC falhou (win32={Marshal.GetLastWin32Error()})");
            }

            hBitmap = NativeMethods.CreateCompatibleBitmap(hdcScreen, width, height);
            if (hBitmap == IntPtr.Zero)
            {
                throw new InvalidOperationException($"CreateCompatibleBitmap falhou (win32={Marshal.GetLastWin32Error()})");
            }

            hOld = NativeMethods.SelectObject(hdcMem, hBitmap);
            if (!NativeMethods.BitBlt(
                    hdcMem, 0, 0, width, height,
                    hdcScreen, left, top,
                    NativeMethods.Srccopy | NativeMethods.CaptureBlt))
            {
                throw new InvalidOperationException($"BitBlt falhou (win32={Marshal.GetLastWin32Error()})");
            }

            var bmi = new NativeMethods.BITMAPINFO
            {
                bmiHeader = new NativeMethods.BITMAPINFOHEADER
                {
                    biSize = (uint)Marshal.SizeOf<NativeMethods.BITMAPINFOHEADER>(),
                    biWidth = width,
                    biHeight = -height, // top-down
                    biPlanes = 1,
                    biBitCount = 32,
                    biCompression = NativeMethods.BiRgb
                }
            };

            var buffer = new byte[width * height * 4];
            int scanLines = NativeMethods.GetDIBits(
                hdcMem, hBitmap, 0, (uint)height, buffer, ref bmi, NativeMethods.DibRgbColors);
            if (scanLines == 0)
            {
                throw new InvalidOperationException($"GetDIBits falhou (win32={Marshal.GetLastWin32Error()})");
            }

            return (buffer, width, height);
        }
        finally
        {
            if (hOld != IntPtr.Zero && hdcMem != IntPtr.Zero)
            {
                NativeMethods.SelectObject(hdcMem, hOld);
            }
            if (hBitmap != IntPtr.Zero)
            {
                NativeMethods.DeleteObject(hBitmap);
            }
            if (hdcMem != IntPtr.Zero)
            {
                NativeMethods.DeleteDC(hdcMem);
            }
            if (hdcScreen != IntPtr.Zero)
            {
                NativeMethods.ReleaseDC(IntPtr.Zero, hdcScreen);
            }
        }
    }

    private static void EncodePng(byte[] bgra, int width, int height, string filePath)
    {
        var dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        // Bgr32 ignora o byte alpha (BitBlt frequentemente grava 0x00) garantindo PNG opaco
        var bitmap = BitmapSource.Create(width, height, 96, 96, PixelFormats.Bgr32, null, bgra, width * 4);
        bitmap.Freeze();

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));

        using var fs = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.Read);
        encoder.Save(fs);
    }
}
