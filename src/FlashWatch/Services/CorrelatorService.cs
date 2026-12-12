using System.IO;
using FlashWatch.Models;

namespace FlashWatch.Services;

/// <summary>Correlação Janela &lt;-&gt; Processo e resolução de cadeia de console.</summary>
public static class CorrelatorService
{
    public const string PendingCmdline = "[Pendente ETW...]";

    private static readonly HashSet<string> ShellImages = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "python.exe", "pythonw.exe", "py.exe", "node.exe", "bash.exe",
        "wsl.exe", "rundll32.exe", "msiexec.exe", "schtasks.exe"
    };

    private static readonly string[] ScriptExts = [".bat", ".cmd", ".ps1", ".vbs", ".js", ".wsf", ".py", ".hta"];

    private static readonly HashSet<string> IgnoredParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe", "svchost.exe", "services.exe", "wininit.exe", "system",
        "smss.exe", "csrss.exe", "winlogon.exe", "sihost.exe", "runtimebroker.exe"
    };

    public static string BasenameLower(string? path)
        => string.IsNullOrWhiteSpace(path) ? string.Empty : Path.GetFileName(path).ToLowerInvariant();

    private static ConsoleChainEntry ChainEntry(string role, ProcessInstance inst) => new()
    {
        Role = role,
        Pid = inst.Pid,
        Image = !string.IsNullOrEmpty(inst.Image) ? inst.Image : BasenameLower(inst.Exe),
        Cmdline = inst.Cmdline,
        InstanceKey = inst.Key
    };

    private static bool IsScriptLike(ProcessInstance inst)
    {
        if (ShellImages.Contains(inst.ImageLower)) return true;
        var low = inst.Cmdline.ToLowerInvariant();
        return ScriptExts.Any(ext => low.Contains(ext, StringComparison.Ordinal));
    }

    private static bool IsIgnored(ProcessInstance inst)
        => IgnoredParents.Contains(inst.ImageLower) || AppConfig.ConsoleHosts.Contains(inst.ImageLower);

    public static CorrelationResult Correlate(WindowRecord window, ProcessRegistry registry, TrustEvaluator trustEvaluator)
    {
        int pid = window.Pid;
        long tFt = window.TFt;
        var native = window.NativeProc;
        long? createFt = native.CreateFt > 0 ? native.CreateFt : null;

        var (inst, ambiguous) = registry.Resolve(pid, tFt, createFt);
        var result = new CorrelationResult
        {
            Wid = window.Wid,
            Ambiguous = ambiguous,
            Exe = native.Exe
        };

        if (inst is not null)
        {
            result.InstanceKey = inst.Key;
            result.Method = ProcessRegistry.MethodBySource.GetValueOrDefault(inst.PrimarySource, "nenhum");
            result.Exe = !string.IsNullOrEmpty(inst.Exe) ? inst.Exe : (!string.IsNullOrEmpty(result.Exe) ? result.Exe : inst.Image);
            result.Cmdline = !string.IsNullOrEmpty(inst.Cmdline) ? inst.Cmdline : (native.Cmdline ?? string.Empty);
            result.ParentPid = inst.Ppid;

            var parent = registry.ParentOf(inst);
            if (parent is not null)
            {
                result.ParentImage = !string.IsNullOrEmpty(parent.Image) ? parent.Image : BasenameLower(parent.Exe);
                result.ParentCmdline = parent.Cmdline;
                var gp = registry.ParentOf(parent);
                if (gp is not null)
                {
                    result.GrandparentImage = !string.IsNullOrEmpty(gp.Image) ? gp.Image : BasenameLower(gp.Exe);
                    result.GrandparentCmdline = gp.Cmdline;
                }
            }
        }
        else if (!string.IsNullOrEmpty(native.Exe) || !string.IsNullOrEmpty(native.Cmdline))
        {
            result.Method = "native_only";
            result.Cmdline = native.Cmdline ?? string.Empty;
        }

        if (string.IsNullOrEmpty(result.Cmdline))
        {
            result.Cmdline = PendingCmdline;
            result.Pending = true;
            result.Error = !string.IsNullOrEmpty(native.Error)
                ? native.Error
                : (inst is null ? "PROCESS_EXITED_BEFORE_READ" : string.Empty);
        }

        var (chain, real) = ResolveConsoleChain(window, inst, registry);
        result.ConsoleChain = chain;
        result.RealCommand = !string.IsNullOrEmpty(real) ? real : (!result.Pending ? result.Cmdline : string.Empty);

        result.Trust = trustEvaluator.Evaluate(
            exePath: result.Exe,
            image: inst?.Image ?? BasenameLower(result.Exe),
            cmdline: result.Cmdline,
            realCommand: result.RealCommand);

        return result;
    }

    public static (List<ConsoleChainEntry> Chain, string RealCommand) ResolveConsoleChain(
        WindowRecord window,
        ProcessInstance? inst,
        ProcessRegistry registry)
    {
        if (inst is null)
        {
            return ([], string.Empty);
        }

        long tFt = window.TFt;
        var exeName = BasenameLower(window.NativeProc.Exe);
        if (string.IsNullOrEmpty(exeName)) exeName = inst.ImageLower;

        bool isHost = AppConfig.ConsoleHosts.Contains(exeName);
        bool isConsoleClass = AppConfig.ConsoleWindowClasses.Contains(window.ClassName);
        if (!isHost && !isConsoleClass)
        {
            return ([], string.Empty);
        }

        var chain = new List<ConsoleChainEntry>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        void Add(string role, ProcessInstance? p)
        {
            if (p is not null && seen.Add(p.Key))
            {
                chain.Add(ChainEntry(role, p));
            }
        }

        var parent = registry.ParentOf(inst);
        var children = registry.ChildrenOf(inst);
        var siblings = new List<ProcessInstance>();
        var recent = new List<ProcessInstance>();

        if (isHost && exeName is "conhost.exe" or "openconsole.exe")
        {
            Add("host", inst);
            Add("parent", parent);
            if (parent is not null)
            {
                Add("grandparent", registry.ParentOf(parent));
                siblings = registry.ChildrenOf(parent)
                    .Where(s => !ReferenceEquals(s, inst)
                        && s.StartFt.HasValue
                        && s.StartFt.Value >= tFt - ProcessRegistry.SiblingWindow
                        && s.StartFt.Value <= tFt
                        && !AppConfig.ConsoleHosts.Contains(s.ImageLower))
                    .ToList();
            }
        }
        else if (isHost)
        {
            Add("host", inst);
            Add("parent", parent);
            recent = registry.StartedBetween(tFt - ProcessRegistry.SiblingWindow, tFt)
                .Where(r => !ReferenceEquals(r, inst) && !AppConfig.ConsoleHosts.Contains(r.ImageLower) && IsScriptLike(r))
                .ToList();
        }
        else
        {
            Add("client", inst);
            Add("parent", parent);
            if (parent is not null)
            {
                Add("grandparent", registry.ParentOf(parent));
            }
        }

        foreach (var c in children) Add(AppConfig.ConsoleHosts.Contains(c.ImageLower) ? "host" : "child", c);
        foreach (var s in siblings) Add("sibling", s);
        foreach (var r in recent) Add("recent", r);

        var specific = Enumerable.Reverse(children)
            .Concat(Enumerable.Reverse(siblings))
            .Concat(Enumerable.Reverse(recent))
            .Where(p => !IsIgnored(p))
            .ToList();

        foreach (var p in specific)
        {
            if (IsScriptLike(p) && !string.IsNullOrEmpty(p.Cmdline))
            {
                return (chain, p.Cmdline);
            }
        }

        if (!isHost && !string.IsNullOrEmpty(inst.Cmdline) && !IsIgnored(inst))
        {
            return (chain, inst.Cmdline);
        }

        if (parent is not null && !IsIgnored(parent) && !string.IsNullOrEmpty(parent.Cmdline))
        {
            return (chain, parent.Cmdline);
        }

        foreach (var p in specific)
        {
            if (!string.IsNullOrEmpty(p.Cmdline))
            {
                return (chain, p.Cmdline);
            }
        }

        return (chain, string.Empty);
    }
}
