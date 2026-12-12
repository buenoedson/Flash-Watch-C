using FlashWatch.Models;

namespace FlashWatch.Services;

/// <summary>Tabela thread-safe de instâncias de processo indexada por (pid, start_ft).</summary>
public sealed class ProcessRegistry
{
    public const long FtSecond = 10_000_000L;
    public const long StartTolerance = 2 * FtSecond;
    public const long EndTolerance = FtSecond / 2;
    public const long CreateFtTolerance = 2 * FtSecond;
    public const long MergeTolerance = FtSecond / 20;
    public const long SiblingWindow = 2 * FtSecond;

    public static readonly Dictionary<string, int> SourcePriority = new(StringComparer.Ordinal)
    {
        ["etw_kernel"] = 4,
        ["native"] = 3,
        ["psutil_live"] = 2,
        ["snapshot"] = 1
    };

    public static readonly Dictionary<string, string> MethodBySource = new(StringComparer.Ordinal)
    {
        ["etw_kernel"] = "etw",
        ["snapshot"] = "snapshot",
        ["psutil_live"] = "psutil_live",
        ["native"] = "native_only"
    };

    private readonly long? _sessionStartFt;
    private readonly Dictionary<int, List<ProcessInstance>> _byPid = new();
    private readonly Dictionary<string, ProcessInstance> _byKey = new(StringComparer.Ordinal);
    private readonly object _lock = new();

    public ProcessRegistry(long? sessionStartFt = null)
    {
        _sessionStartFt = sessionStartFt;
    }

    private ProcessInstance CreateNew(int pid, long? startFt, string source)
    {
        var baseKey = $"{pid}:{startFt ?? 0}";
        var key = baseKey;
        int n = 1;
        while (_byKey.ContainsKey(key))
        {
            key = $"{baseKey}#{n}";
            n++;
        }

        var inst = new ProcessInstance
        {
            Key = key,
            Pid = pid,
            StartFt = startFt,
            PrimarySource = source
        };
        if (!_byPid.TryGetValue(pid, out var list))
        {
            list = [];
            _byPid[pid] = list;
        }
        list.Add(inst);
        _byKey[key] = inst;
        return inst;
    }

    private ProcessInstance? MatchStart(int pid, long? startFt, string opcode)
    {
        if (!_byPid.TryGetValue(pid, out var cands))
        {
            return null;
        }

        if (opcode == "DCStart" || startFt is null)
        {
            return cands
                .Where(c => c.EndFt is null && (startFt is null || c.StartFt is null || c.StartFt <= startFt + MergeTolerance))
                .OrderByDescending(c => c.StartFt ?? 0)
                .FirstOrDefault();
        }

        ProcessInstance? best = null;
        long bestDiff = long.MaxValue;
        foreach (var c in cands)
        {
            if (c.StartFt is null) continue;
            long tol = (c.StartIsEstimate || c.StartIsRundown) ? 2 * FtSecond : MergeTolerance;
            long diff = Math.Abs(c.StartFt.Value - startFt.Value);
            bool ok = c.StartIsRundown
                ? c.StartFt.Value >= startFt.Value - MergeTolerance && c.EndFt is null
                : diff <= tol;

            if (ok && (best is null || diff < bestDiff))
            {
                best = c;
                bestDiff = diff;
            }
        }
        return best;
    }

    public (ProcessInstance Instance, bool Changed) UpsertStart(
        int pid,
        long? startFt,
        int? ppid = null,
        string image = "",
        string exe = "",
        string? cmdline = "",
        string userSid = "",
        string source = "snapshot",
        string opcode = "Start",
        bool startIsEstimate = false)
    {
        lock (_lock)
        {
            var inst = MatchStart(pid, startFt, opcode);
            bool changed = false;

            if (inst is null)
            {
                inst = CreateNew(pid, startFt, source);
                inst.StartIsRundown = opcode == "DCStart";
                inst.StartIsEstimate = startIsEstimate;
                inst.CreatedInSession =
                    opcode == "Start"
                    && source is "etw_kernel" or "psutil_live" or "native"
                    && (_sessionStartFt is null || (startFt ?? 0) >= _sessionStartFt.Value);
                changed = true;
            }

            int prioNew = SourcePriority.GetValueOrDefault(source, 0);
            int prioOld = SourcePriority.GetValueOrDefault(inst.PrimarySource, 0);
            bool stronger = prioNew > prioOld;

            if (inst.Sources.Add(source))
            {
                changed = true;
            }

            if (stronger)
            {
                inst.PrimarySource = source;
            }

            if (opcode == "Start" && startFt.HasValue && source == "etw_kernel")
            {
                if (inst.StartFt != startFt && (inst.StartIsEstimate || inst.StartIsRundown || stronger))
                {
                    inst.StartFt = startFt;
                    inst.StartIsEstimate = false;
                    inst.StartIsRundown = false;
                    changed = true;
                }
                if ((_sessionStartFt is null || startFt.Value >= _sessionStartFt.Value) && !inst.CreatedInSession)
                {
                    inst.CreatedInSession = true;
                    changed = true;
                }
            }

            if (ppid.HasValue && (inst.Ppid is null || (stronger && inst.Ppid != ppid)))
            {
                inst.Ppid = ppid;
                changed = true;
            }
            if (!string.IsNullOrEmpty(image) && (string.IsNullOrEmpty(inst.Image) || (stronger && inst.Image != image)))
            {
                inst.Image = image;
                changed = true;
            }
            if (!string.IsNullOrEmpty(exe) && (string.IsNullOrEmpty(inst.Exe) || (stronger && inst.Exe != exe)))
            {
                inst.Exe = exe;
                changed = true;
            }
            if (!string.IsNullOrEmpty(cmdline) && (string.IsNullOrEmpty(inst.Cmdline) || (stronger && inst.Cmdline != cmdline)))
            {
                inst.Cmdline = cmdline;
                changed = true;
            }
            if (!string.IsNullOrEmpty(userSid) && (string.IsNullOrEmpty(inst.UserSid) || (stronger && inst.UserSid != userSid)))
            {
                inst.UserSid = userSid;
                changed = true;
            }

            return (inst, changed);
        }
    }

    public ProcessInstance? MarkEnd(int pid, long endFt, int? exitCode = null, string source = "etw_kernel", bool isEstimate = false)
    {
        lock (_lock)
        {
            if (!_byPid.TryGetValue(pid, out var list))
            {
                return null;
            }

            var cands = list
                .Where(c => c.StartFt is null || c.StartFt.Value <= endFt + MergeTolerance)
                .ToList();
            if (cands.Count == 0)
            {
                return null;
            }

            var open = cands.Where(c => c.EndFt is null || c.EndIsEstimate).ToList();
            var pool = open.Count > 0 ? open : cands;
            var inst = pool.OrderByDescending(c => c.StartFt ?? 0).First();

            if (inst.EndFt is not null && !inst.EndIsEstimate && isEstimate)
            {
                return inst;
            }

            inst.EndFt = endFt;
            inst.EndIsEstimate = isEstimate;
            inst.EndSource = source;
            if (exitCode.HasValue)
            {
                inst.ExitCode = exitCode;
            }
            return inst;
        }
    }

    public List<ProcessInstance> ApplyEtwEvents(IEnumerable<EtwProcessEvent> events)
    {
        var touched = new Dictionary<string, ProcessInstance>(StringComparer.Ordinal);
        foreach (var ev in events.OrderBy(e => e.TFt))
        {
            if (ev.Pid is null) continue;
            if (ev.Kind == "start")
            {
                var (inst, _) = UpsertStart(
                    ev.Pid.Value,
                    ev.TFt,
                    ppid: ev.Ppid,
                    image: ev.Image,
                    cmdline: ev.Cmdline,
                    userSid: ev.UserSid,
                    source: "etw_kernel",
                    opcode: ev.Opcode);
                touched[inst.Key] = inst;
            }
            else if (ev.Opcode == "End")
            {
                var inst = MarkEnd(ev.Pid.Value, ev.TFt, ev.ExitCode, "etw_kernel", isEstimate: false);
                if (inst is not null)
                {
                    touched[inst.Key] = inst;
                }
            }
        }
        return [.. touched.Values];
    }

    public ProcessInstance? Get(string key)
    {
        lock (_lock)
        {
            return _byKey.GetValueOrDefault(key);
        }
    }

    public List<ProcessInstance> All()
    {
        lock (_lock)
        {
            return [.. _byKey.Values];
        }
    }

    public List<ProcessInstance> FindCandidates(int pid, long tFt)
    {
        lock (_lock)
        {
            if (!_byPid.TryGetValue(pid, out var list))
            {
                return [];
            }

            return list.Where(c =>
                (c.StartFt is null || c.StartFt.Value <= tFt + StartTolerance)
                && (c.EndFt is null || c.EndFt.Value >= tFt - EndTolerance)).ToList();
        }
    }

    public (ProcessInstance? Instance, bool Ambiguous) Resolve(int pid, long tFt, long? createFt = null)
    {
        var cands = FindCandidates(pid, tFt);
        if (cands.Count == 0)
        {
            return (null, false);
        }

        if (createFt is > 0)
        {
            var scored = cands
                .Where(c => c.StartFt.HasValue && !c.StartIsRundown)
                .Select(c => (Diff: Math.Abs(c.StartFt!.Value - createFt.Value), Inst: c))
                .Where(x => x.Diff <= CreateFtTolerance)
                .OrderBy(x => x.Diff)
                .ToList();

            if (scored.Count > 0)
            {
                return (scored[0].Inst, false);
            }

            var aliveRundown = cands.Where(c => c.StartIsRundown).ToList();
            if (aliveRundown.Count == 1)
            {
                return (aliveRundown[0], false);
            }
        }

        if (cands.Count == 1)
        {
            return (cands[0], false);
        }

        var best = cands.OrderByDescending(c => c.StartFt ?? 0).First();
        return (best, true);
    }

    public ProcessInstance? ParentOf(ProcessInstance inst)
    {
        if (inst.Ppid is null)
        {
            return null;
        }

        long at = inst.StartFt ?? 0;
        lock (_lock)
        {
            if (!_byPid.TryGetValue(inst.Ppid.Value, out var list))
            {
                return null;
            }

            return list
                .Where(c =>
                    (c.StartFt is null || c.StartFt.Value <= at + MergeTolerance)
                    && (c.EndFt is null || c.EndFt.Value >= at - MergeTolerance))
                .OrderByDescending(c => c.StartFt ?? 0)
                .FirstOrDefault();
        }
    }

    public List<ProcessInstance> ChildrenOf(ProcessInstance inst)
    {
        lock (_lock)
        {
            var outList = new List<ProcessInstance>();
            foreach (var c in _byKey.Values)
            {
                if (c.Ppid != inst.Pid || ReferenceEquals(c, inst))
                {
                    continue;
                }
                if (inst.StartFt.HasValue && c.StartFt.HasValue && c.StartFt.Value < inst.StartFt.Value - MergeTolerance)
                {
                    continue;
                }
                if (inst.EndFt.HasValue && c.StartFt.HasValue && c.StartFt.Value > inst.EndFt.Value + MergeTolerance)
                {
                    continue;
                }
                outList.Add(c);
            }
            outList.Sort((a, b) => (a.StartFt ?? 0).CompareTo(b.StartFt ?? 0));
            return outList;
        }
    }

    public List<ProcessInstance> StartedBetween(long t0, long t1)
    {
        lock (_lock)
        {
            return _byKey.Values
                .Where(c => c.StartFt.HasValue && !c.StartIsRundown && c.StartFt.Value >= t0 && c.StartFt.Value <= t1)
                .OrderBy(c => c.StartFt!.Value)
                .ToList();
        }
    }
}
