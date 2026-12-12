using System.IO;
using System.Runtime.InteropServices;
using FlashWatch.Models;
using FlashWatch.Native;

namespace FlashWatch.Services;

public sealed class LiveProcessEvent
{
    public required string Type { get; init; } // "process_start" | "process_stop"
    public int Pid { get; init; }
    public int? Ppid { get; init; }
    public long? StartFt { get; init; }
    public long? EndFt { get; init; }
    public long ObservedFt { get; init; }
    public string Image { get; init; } = string.Empty;
    public string Exe { get; init; } = string.Empty;
    public string? Cmdline { get; init; }
    public string UserSid { get; init; } = string.Empty;
    public int? ExitCode { get; init; }
    public string Source { get; init; } = "psutil_live";
    public string Error { get; init; } = string.Empty;
    public bool StartIsEstimate { get; init; }
    public bool EndIsEstimate { get; init; }
}

/// <summary>Snapshot inicial (Toolhelp32 + OpenProcess/NtQuery) e poller assíncrono de PIDs.</summary>
public static class ProcessSnapshotService
{
    public static List<(int Pid, int Ppid, string Image)> EnumerateToolhelpProcesses()
    {
        var list = new List<(int, int, string)>();
        if (!OperatingSystem.IsWindows())
        {
            return list;
        }

        IntPtr snap = NativeMethods.CreateToolhelp32Snapshot(NativeMethods.Th32csSnapProcess, 0);
        if (snap == NativeMethods.InvalidHandleValue || snap == IntPtr.Zero)
        {
            return list;
        }

        try
        {
            var entry = new NativeMethods.PROCESSENTRY32W
            {
                dwSize = (uint)Marshal.SizeOf<NativeMethods.PROCESSENTRY32W>(),
                szExeFile = string.Empty
            };

            if (!NativeMethods.Process32FirstW(snap, ref entry))
            {
                return list;
            }

            do
            {
                list.Add(((int)entry.th32ProcessID, (int)entry.th32ParentProcessID, entry.szExeFile ?? string.Empty));
            }
            while (NativeMethods.Process32NextW(snap, ref entry));
        }
        finally
        {
            NativeMethods.CloseHandle(snap);
        }

        return list;
    }

    public static List<ProcessSnapshotRecord> TakeSnapshot()
    {
        var entries = EnumerateToolhelpProcesses();
        var output = new List<ProcessSnapshotRecord>(entries.Count);
        foreach (var (pid, ppid, image) in entries)
        {
            if (pid <= 0) continue;
            var native = Win32WindowHelper.QueryProcess(pid, withCmdline: true, withExtended: true);
            output.Add(new ProcessSnapshotRecord
            {
                Pid = pid,
                Ppid = native.Ppid ?? ppid,
                StartFt = native.CreateFt > 0 ? native.CreateFt : null,
                Image = image,
                Exe = native.Exe,
                Cmdline = native.Cmdline ?? string.Empty,
                UserSid = native.UserSid,
                Source = "snapshot",
                Error = native.Error
            });
        }
        return output;
    }

    public static LiveProcessEvent EnrichPid(int pid, int? knownPpid = null, string? knownImage = null)
    {
        var native = Win32WindowHelper.QueryProcess(pid, withCmdline: true, withExtended: true);
        var image = !string.IsNullOrEmpty(knownImage)
            ? knownImage
            : (!string.IsNullOrEmpty(native.Exe) ? Path.GetFileName(native.Exe) : string.Empty);

        return new LiveProcessEvent
        {
            Type = "process_start",
            Pid = pid,
            Ppid = native.Ppid ?? knownPpid,
            StartFt = native.CreateFt > 0 ? native.CreateFt : null,
            Image = image,
            Exe = native.Exe,
            Cmdline = native.Cmdline,
            UserSid = native.UserSid,
            Source = !string.IsNullOrEmpty(native.Cmdline) ? "native" : "psutil_live",
            Error = native.Error
        };
    }
}

public sealed class LiveProcessPoller : IAsyncDisposable
{
    private readonly Action<LiveProcessEvent> _emit;
    private readonly Action<string, string, int> _onError;
    private readonly TimeSpan _interval;
    private readonly Dictionary<int, (int Ppid, string Image)> _known = new();
    private CancellationTokenSource? _cts;
    private Task? _task;

    public LiveProcessPoller(
        Action<LiveProcessEvent> emit,
        int intervalMs,
        Action<string, string, int> onError,
        IEnumerable<int> initialPids)
    {
        _emit = emit;
        _interval = TimeSpan.FromMilliseconds(Math.Max(10, intervalMs));
        _onError = onError;
        foreach (var pid in initialPids)
        {
            _known[pid] = (0, string.Empty);
        }
    }

    public void Start()
    {
        if (_task is not null && !_task.IsCompleted)
        {
            return;
        }

        _cts?.Dispose();
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        _task = Task.Run(() => LoopAsync(ct), ct);
    }

    public async Task StopAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
        }

        if (_task is not null)
        {
            try
            {
                await _task.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (TimeoutException)
            {
            }
            _task = null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _cts?.Dispose();
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(_interval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    var snapshot = ProcessSnapshotService.EnumerateToolhelpProcesses();
                    long nowFt = FileTimeHelper.NowFileTime();
                    var current = new Dictionary<int, (int Ppid, string Image)>(snapshot.Count);
                    foreach (var (pid, ppid, image) in snapshot)
                    {
                        if (pid <= 0) continue;
                        current[pid] = (ppid, image);
                        if (!_known.ContainsKey(pid))
                        {
                            var info = ProcessSnapshotService.EnrichPid(pid, ppid, image);
                            if (info.StartFt is null)
                            {
                                info = new LiveProcessEvent
                                {
                                    Type = "process_start",
                                    Pid = info.Pid,
                                    Ppid = info.Ppid,
                                    StartFt = nowFt,
                                    ObservedFt = nowFt,
                                    Image = info.Image,
                                    Exe = info.Exe,
                                    Cmdline = info.Cmdline,
                                    UserSid = info.UserSid,
                                    Source = info.Source,
                                    Error = info.Error,
                                    StartIsEstimate = true
                                };
                            }
                            _emit(info);
                        }
                    }

                    foreach (var oldPid in _known.Keys)
                    {
                        if (!current.ContainsKey(oldPid))
                        {
                            _emit(new LiveProcessEvent
                            {
                                Type = "process_stop",
                                Pid = oldPid,
                                EndFt = nowFt,
                                Source = "psutil_live",
                                EndIsEstimate = true
                            });
                        }
                    }

                    _known.Clear();
                    foreach (var kv in current)
                    {
                        _known[kv.Key] = kv.Value;
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _onError("proc_poller", $"{ex.GetType().Name}: {ex.Message}", 0);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
