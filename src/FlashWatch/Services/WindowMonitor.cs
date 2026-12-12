using System.Diagnostics;
using System.Runtime.InteropServices;
using FlashWatch.Models;
using FlashWatch.Native;

namespace FlashWatch.Services;

/// <summary>Thread dedicada com SetWinEventHook (CREATE..HIDE + NAMECHANGE) e loop GetMessageW.</summary>
public sealed class WindowMonitor : IDisposable
{
    private readonly Action<string, string, int, string?> _onError;
    private readonly ScreenCaptureService? _capture;
    private readonly HashSet<string> _noiseClasses;
    private readonly WindowTracker _tracker;
    private readonly ManualResetEventSlim _ready = new(false);

    private Thread? _thread;
    private uint _threadId;
    private NativeMethods.WinEventProc? _hookDelegate;
    private IntPtr _hook1;
    private IntPtr _hook2;
    private long _callbackCount;
    private long _callbackErrors;
    private bool _disposed;

    public WindowMonitor(
        Action<WindowEvent> emit,
        Action<string, string, int, string?> onError,
        ScreenCaptureService? capture = null,
        IEnumerable<string>? noiseClasses = null,
        string widPrefix = "w_",
        int startSeq = 0)
    {
        _onError = onError;
        _capture = capture;
        _noiseClasses = new HashSet<string>(noiseClasses ?? [], StringComparer.Ordinal);
        _tracker = new WindowTracker(emit, widPrefix, startSeq: startSeq);
    }

    public string FailedReason { get; private set; } = string.Empty;
    public int CurrentSequence => _tracker.CurrentSequence;
    public long CallbackCount => Interlocked.Read(ref _callbackCount);
    public long CallbackErrors => Interlocked.Read(ref _callbackErrors);
    public bool IsAlive => _thread?.IsAlive ?? false;

    public bool StartAndWait(TimeSpan? timeout = null)
    {
        if (_thread is not null)
        {
            throw new InvalidOperationException("WindowMonitor já iniciado.");
        }

        _thread = new Thread(RunLoop)
        {
            Name = "FlashWatch-WinEventHook",
            IsBackground = true
        };
        _thread.Start();
        _ready.Wait(timeout ?? TimeSpan.FromSeconds(5));
        return _thread.IsAlive && string.IsNullOrEmpty(FailedReason);
    }

    public void Stop(TimeSpan? timeout = null)
    {
        uint tid = Volatile.Read(ref _threadId);
        if (tid != 0 && (_thread?.IsAlive ?? false))
        {
            if (!NativeMethods.PostThreadMessageW(tid, NativeMethods.WmQuit, UIntPtr.Zero, IntPtr.Zero))
            {
                _onError("window_monitor.stop", "PostThreadMessageW(WM_QUIT) falhou", Marshal.GetLastWin32Error(), null);
            }
        }

        if (_thread is not null && _thread.IsAlive)
        {
            _thread.Join(timeout ?? TimeSpan.FromSeconds(5));
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop(TimeSpan.FromSeconds(2));
        _ready.Dispose();
    }

    private void RunLoop()
    {
        try
        {
            Volatile.Write(ref _threadId, NativeMethods.GetCurrentThreadId());

            // Força criação da message queue na thread antes de instalar hooks
            NativeMethods.PeekMessageW(out _, IntPtr.Zero, 0, 0, NativeMethods.PmNoRemove);

            _hookDelegate = WinEventCallback;
            uint flags = NativeMethods.WinEventOutOfContext | NativeMethods.WinEventSkipOwnProcess;

            _hook1 = NativeMethods.SetWinEventHook(
                NativeMethods.EventObjectCreate,
                NativeMethods.EventObjectHide,
                IntPtr.Zero,
                _hookDelegate,
                0,
                0,
                flags);
            if (_hook1 == IntPtr.Zero)
            {
                FailedReason = $"SetWinEventHook(CREATE..HIDE) falhou: win32={Marshal.GetLastWin32Error()}";
            }

            _hook2 = NativeMethods.SetWinEventHook(
                NativeMethods.EventObjectNameChange,
                NativeMethods.EventObjectNameChange,
                IntPtr.Zero,
                _hookDelegate,
                0,
                0,
                flags);
            if (_hook2 == IntPtr.Zero && string.IsNullOrEmpty(FailedReason))
            {
                FailedReason = $"SetWinEventHook(NAMECHANGE) falhou: win32={Marshal.GetLastWin32Error()}";
            }

            if (!string.IsNullOrEmpty(FailedReason))
            {
                _onError("window_monitor.hook", FailedReason, 0, null);
                return;
            }

            _ready.Set();

            while (true)
            {
                int r = NativeMethods.GetMessageW(out var msg, IntPtr.Zero, 0, 0);
                if (r == 0)
                {
                    break;
                }
                if (r == -1)
                {
                    _onError("window_monitor.getmessage", "GetMessageW retornou -1", Marshal.GetLastWin32Error(), null);
                    break;
                }
                NativeMethods.TranslateMessage(ref msg);
                NativeMethods.DispatchMessageW(ref msg);
            }
        }
        catch (Exception ex)
        {
            FailedReason = $"{ex.GetType().Name}: {ex.Message}";
            _onError("window_monitor.run", FailedReason, 0, null);
        }
        finally
        {
            if (_hook1 != IntPtr.Zero)
            {
                if (!NativeMethods.UnhookWinEvent(_hook1))
                {
                    _onError("window_monitor.unhook", "UnhookWinEvent(h1) falhou", Marshal.GetLastWin32Error(), null);
                }
                _hook1 = IntPtr.Zero;
            }
            if (_hook2 != IntPtr.Zero)
            {
                if (!NativeMethods.UnhookWinEvent(_hook2))
                {
                    _onError("window_monitor.unhook", "UnhookWinEvent(h2) falhou", Marshal.GetLastWin32Error(), null);
                }
                _hook2 = IntPtr.Zero;
            }
            _hookDelegate = null;

            try
            {
                _tracker.CloseAll(Stopwatch.GetTimestamp(), FileTimeHelper.NowFileTime());
            }
            catch (Exception ex)
            {
                _onError("window_monitor.close_all", $"{ex.GetType().Name}: {ex.Message}", 0, null);
            }

            _ready.Set();
        }
    }

    private void WinEventCallback(
        IntPtr hWinEventHook,
        uint eventType,
        IntPtr hwnd,
        int idObject,
        int idChild,
        uint idEventThread,
        uint dwmsEventTime)
    {
        long ticks = Stopwatch.GetTimestamp();
        try
        {
            if (hwnd == IntPtr.Zero || idObject != NativeMethods.ObjidWindow || idChild != NativeMethods.ChildidSelf)
            {
                return;
            }

            Interlocked.Increment(ref _callbackCount);
            long hwndVal = hwnd.ToInt64();
            long ft = FileTimeHelper.NowFileTime();

            switch (eventType)
            {
                case NativeMethods.EventObjectShow:
                    if (!_tracker.IsActive(hwndVal))
                    {
                        var (style, exstyle) = Win32WindowHelper.GetStyles(hwnd);
                        if (Win32WindowHelper.IsChildStyle(style))
                        {
                            return;
                        }

                        var meta = Win32WindowHelper.GetWindowMeta(hwnd, (style, exstyle), _noiseClasses);
                        var shot = new ShotInfo();
                        if (_capture is not null)
                        {
                            shot = _capture.OnShow(_tracker.PeekNextWid(), hwndVal, meta.Rect, meta.Cloaked, ticks);
                        }

                        meta.NativeProc = Win32WindowHelper.QueryProcess(meta.Pid, withCmdline: false);
                        meta.EventTickMs = dwmsEventTime;
                        _tracker.OnShow(hwndVal, ticks, ft, meta, shot);
                    }
                    else
                    {
                        var title = Win32WindowHelper.GetWindowText(hwnd);
                        _tracker.OnShow(hwndVal, ticks, ft, new WindowMetadata { Title = title });
                    }
                    break;

                case NativeMethods.EventObjectHide:
                    _tracker.OnHide(hwndVal, ticks, ft);
                    break;

                case NativeMethods.EventObjectDestroy:
                    _tracker.OnDestroy(hwndVal, ticks, ft);
                    break;

                case NativeMethods.EventObjectCreate:
                    _tracker.OnCreate(hwndVal, ticks);
                    break;

                case NativeMethods.EventObjectNameChange:
                    if (_tracker.IsActive(hwndVal))
                    {
                        _tracker.OnName(hwndVal, ticks, ft, Win32WindowHelper.GetWindowText(hwnd));
                    }
                    break;
            }
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _callbackErrors);
            _onError("window_monitor.callback", $"{ex.GetType().Name}: {ex.Message}", Marshal.GetLastWin32Error(), null);
        }
    }
}
