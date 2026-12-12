using System.Diagnostics;
using FlashWatch.Models;

namespace FlashWatch.Services;

/// <summary>Máquina de estados pura do ciclo de vida das janelas detectadas.</summary>
public sealed class WindowTracker
{
    private readonly Action<WindowEvent> _emit;
    private readonly string _widPrefix;
    private readonly int _maxCreated;
    private readonly Dictionary<long, WindowState> _active = new();
    private readonly Dictionary<long, long> _created = new();
    private readonly LinkedList<long> _createdOrder = new();
    private readonly Dictionary<long, LinkedListNode<long>> _createdNodes = new();
    private int _seq;

    public WindowTracker(Action<WindowEvent> emit, string widPrefix = "w_", int maxCreated = 8192, int startSeq = 0)
    {
        _emit = emit;
        _widPrefix = widPrefix;
        _maxCreated = maxCreated;
        _seq = startSeq;
    }

    public int CurrentSequence => _seq;

    public bool IsActive(long hwnd) => _active.ContainsKey(hwnd);

    public string NextWid()
    {
        _seq++;
        return $"{_widPrefix}{_seq:D6}";
    }

    public string PeekNextWid() => $"{_widPrefix}{_seq + 1:D6}";

    private static long NowMonoNs(long ticks)
        => (long)(ticks * (1_000_000_000.0 / Stopwatch.Frequency));

    public void OnCreate(long hwnd, long ticks)
    {
        if (_active.ContainsKey(hwnd))
        {
            return;
        }

        _created[hwnd] = ticks;
        if (_createdNodes.TryGetValue(hwnd, out var existing))
        {
            _createdOrder.Remove(existing);
        }

        var node = _createdOrder.AddLast(hwnd);
        _createdNodes[hwnd] = node;

        while (_createdOrder.Count > _maxCreated && _createdOrder.First is { } oldest)
        {
            _createdOrder.RemoveFirst();
            _createdNodes.Remove(oldest.Value);
            _created.Remove(oldest.Value);
        }
    }

    public WindowState? OnShow(long hwnd, long ticks, long ft, WindowMetadata meta, ShotInfo? shot = null)
    {
        if (_active.TryGetValue(hwnd, out var st))
        {
            if (st.VisibleSinceTicks is null)
            {
                st.VisibleSinceTicks = ticks;
                st.Intervals.Add(new WindowInterval(ticks));
                var title = !string.IsNullOrEmpty(meta.Title) ? meta.Title : st.Title;
                _emit(new WindowEvent
                {
                    Type = "window_show",
                    Wid = st.Wid,
                    Hwnd = hwnd,
                    Pid = st.Pid,
                    TFt = ft,
                    TMonoNs = NowMonoNs(ticks),
                    Reshow = true,
                    Title = title
                });
            }
            return null;
        }

        var wid = NextWid();
        long? createTicks = null;
        if (_created.Remove(hwnd, out var ct))
        {
            createTicks = ct;
            if (_createdNodes.Remove(hwnd, out var node))
            {
                _createdOrder.Remove(node);
            }
        }

        st = new WindowState(wid, hwnd, meta.Pid, createTicks, ticks, ft, meta.Title);
        st.Intervals.Add(new WindowInterval(ticks));
        st.TitleHistory.Add(st.Title);
        _active[hwnd] = st;

        _emit(new WindowEvent
        {
            Type = "window_show",
            Wid = wid,
            Hwnd = hwnd,
            Pid = meta.Pid,
            TFt = ft,
            TMonoNs = NowMonoNs(ticks),
            Reshow = false,
            Title = meta.Title,
            Meta = meta,
            Shot = shot ?? new ShotInfo()
        });
        return st;
    }

    public void OnHide(long hwnd, long ticks, long ft)
    {
        if (!_active.TryGetValue(hwnd, out var st) || st.VisibleSinceTicks is null)
        {
            return;
        }

        var last = st.Intervals[^1];
        last.HideTicks = ticks;
        double intervalMs = WindowState.TicksToMs(ticks - st.VisibleSinceTicks.Value);
        st.VisibleSinceTicks = null;
        bool first = !st.FirstClosed;
        st.FirstClosed = true;

        _emit(new WindowEvent
        {
            Type = "window_hide",
            Wid = st.Wid,
            Hwnd = hwnd,
            Pid = st.Pid,
            TFt = ft,
            TMonoNs = NowMonoNs(ticks),
            VisibleIntervalMs = intervalMs,
            First = first,
            FirstVisibleMs = st.FirstVisibleMs()
        });
    }

    public void OnDestroy(long hwnd, long ticks, long ft, bool ended = true)
    {
        if (_created.Remove(hwnd) && _createdNodes.Remove(hwnd, out var node))
        {
            _createdOrder.Remove(node);
        }

        if (!_active.Remove(hwnd, out var st))
        {
            return;
        }

        bool first = !st.FirstClosed;
        if (st.VisibleSinceTicks is not null)
        {
            st.Intervals[^1].HideTicks = ticks;
            st.VisibleSinceTicks = null;
        }
        st.FirstClosed = true;

        _emit(new WindowEvent
        {
            Type = "window_destroy",
            Wid = st.Wid,
            Hwnd = hwnd,
            Pid = st.Pid,
            TFt = ft,
            TMonoNs = NowMonoNs(ticks),
            Ended = ended,
            FirstVisibleMs = st.FirstVisibleMs(ticks),
            VisibleTotalMs = st.VisibleTotalMs(ticks),
            LifetimeMs = st.LifetimeMs(ticks),
            IntervalsCount = st.Intervals.Count,
            FirstClose = first,
            TitleHistory = [.. st.TitleHistory]
        });
    }

    public void OnName(long hwnd, long ticks, long ft, string title)
    {
        if (!_active.TryGetValue(hwnd, out var st) || title == st.Title)
        {
            return;
        }

        st.Title = title;
        st.TitleHistory.Add(title);

        _emit(new WindowEvent
        {
            Type = "window_title",
            Wid = st.Wid,
            Hwnd = hwnd,
            Pid = st.Pid,
            TFt = ft,
            TMonoNs = NowMonoNs(ticks),
            NewTitle = title
        });
    }

    public void CloseAll(long ticks, long ft)
    {
        foreach (var hwnd in _active.Keys.ToList())
        {
            OnDestroy(hwnd, ticks, ft, ended: false);
        }
        _created.Clear();
        _createdOrder.Clear();
        _createdNodes.Clear();
    }
}
