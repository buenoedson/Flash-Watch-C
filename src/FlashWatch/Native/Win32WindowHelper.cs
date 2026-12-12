using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using FlashWatch.Models;

namespace FlashWatch.Native;

/// <summary>Helpers Win32 de alto nível: metadados de janela, consulta de processo, DPI, UAC e normalização de caminhos.</summary>
public static class Win32WindowHelper
{
    private static readonly object DriveMapLock = new();
    private static List<(string DevicePrefix, string DriveRoot)>? _driveMap;

    public static int WindowsBuild => OperatingSystem.IsWindows() ? Environment.OSVersion.Version.Build : 0;

    public static string SetDpiAwareness()
    {
        if (!OperatingSystem.IsWindows())
        {
            return "not_windows";
        }

        try
        {
            if (NativeMethods.SetProcessDpiAwarenessContext(NativeMethods.DpiAwarenessContextPerMonitorAwareV2))
            {
                return "per_monitor_v2";
            }
        }
        catch (EntryPointNotFoundException)
        {
            // Fallback para versões antigas sem SetProcessDpiAwarenessContext
        }

        if (NativeMethods.SetProcessDPIAware())
        {
            return "system_aware";
        }

        return $"falhou(win32={Marshal.GetLastWin32Error()})";
    }

    public static bool IsAdmin()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static bool RelaunchAsAdmin(IEnumerable<string> args)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return false;
        }

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            WorkingDirectory = AppContext.BaseDirectory,
            UseShellExecute = true,
            Verb = "runas"
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        try
        {
            using var proc = Process.Start(psi);
            return proc is not null;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // Usuário cancelou o UAC (ERROR_CANCELLED = 1223) ou falha de elevação
            return false;
        }
    }

    public static (int Pid, int Tid) GetWindowPidTid(IntPtr hwnd)
    {
        uint tid = NativeMethods.GetWindowThreadProcessId(hwnd, out uint pid);
        return ((int)pid, (int)tid);
    }

    public static string GetClassName(IntPtr hwnd)
    {
        var buf = new char[256];
        int n = NativeMethods.GetClassNameW(hwnd, buf, buf.Length);
        return n > 0 ? new string(buf, 0, n) : string.Empty;
    }

    public static string GetWindowText(IntPtr hwnd, int maxLen = 1024)
    {
        var buf = new char[maxLen];
        int n = NativeMethods.GetWindowTextW(hwnd, buf, buf.Length);
        return n > 0 ? new string(buf, 0, n) : string.Empty;
    }

    public static (uint Style, uint ExStyle) GetStyles(IntPtr hwnd)
    {
        long style = NativeMethods.GetWindowLongPtrW(hwnd, NativeMethods.GwlStyle).ToInt64();
        long exstyle = NativeMethods.GetWindowLongPtrW(hwnd, NativeMethods.GwlExStyle).ToInt64();
        return (unchecked((uint)style), unchecked((uint)exstyle));
    }

    public static bool IsChildStyle(uint style) => (style & NativeMethods.WsChild) != 0;

    public static bool IsCloaked(IntPtr hwnd)
    {
        int hr = NativeMethods.DwmGetWindowAttribute(hwnd, NativeMethods.DwmwaCloaked, out uint val, sizeof(uint));
        return hr == 0 && val != 0;
    }

    public static (int[] Rect, string Source) GetWindowRect(IntPtr hwnd)
    {
        int hr = NativeMethods.DwmGetWindowAttribute(
            hwnd,
            NativeMethods.DwmwaExtendedFrameBounds,
            out NativeMethods.RECT dwmRect,
            (uint)Marshal.SizeOf<NativeMethods.RECT>());

        if (hr == 0)
        {
            return ([dwmRect.Left, dwmRect.Top, dwmRect.Right, dwmRect.Bottom], "dwm");
        }

        if (NativeMethods.GetWindowRect(hwnd, out var rect))
        {
            return ([rect.Left, rect.Top, rect.Right, rect.Bottom], "getwindowrect");
        }

        return ([0, 0, 0, 0], "erro");
    }

    public static bool IsWindowVisible(IntPtr hwnd) => NativeMethods.IsWindowVisible(hwnd);

    public static WindowFlags BuildFlags(uint exstyle, bool cloaked, string className, IReadOnlySet<string> noiseClasses)
        => new()
        {
            ToolWindow = (exstyle & NativeMethods.WsExToolWindow) != 0,
            NoActivate = (exstyle & NativeMethods.WsExNoActivate) != 0,
            Cloaked = cloaked,
            NoiseClass = noiseClasses.Contains(className)
        };

    public static WindowMetadata GetWindowMeta(IntPtr hwnd, (uint Style, uint ExStyle)? styles = null, IReadOnlySet<string>? noiseClasses = null)
    {
        var (pid, tid) = GetWindowPidTid(hwnd);
        var (style, exstyle) = styles ?? GetStyles(hwnd);
        var (rect, rectSource) = GetWindowRect(hwnd);
        var className = GetClassName(hwnd);
        var cloaked = IsCloaked(hwnd);
        return new WindowMetadata
        {
            Hwnd = hwnd.ToInt64(),
            Pid = pid,
            Tid = tid,
            ClassName = className,
            Title = GetWindowText(hwnd),
            Style = style,
            ExStyle = exstyle,
            Cloaked = cloaked,
            Rect = rect,
            RectSource = rectSource,
            Flags = noiseClasses is not null
                ? BuildFlags(exstyle, cloaked, className, noiseClasses)
                : new WindowFlags
                {
                    ToolWindow = (exstyle & NativeMethods.WsExToolWindow) != 0,
                    NoActivate = (exstyle & NativeMethods.WsExNoActivate) != 0,
                    Cloaked = cloaked
                }
        };
    }

    private static string ErrorName(int code) => code switch
    {
        NativeMethods.ErrorAccessDenied => "ACCESS_DENIED",
        NativeMethods.ErrorInvalidParameter => "PROCESS_EXITED_BEFORE_READ",
        _ => $"WIN32_{code}"
    };

    private static (string? Cmdline, string Error) ReadCommandLineFromHandle(IntPtr handle)
    {
        uint needed = 0;
        uint status = NativeMethods.NtQueryInformationProcess(
            handle,
            NativeMethods.ProcessCommandLineInformation,
            IntPtr.Zero,
            0,
            out needed);

        if (status != NativeMethods.StatusInfoLengthMismatch || needed == 0)
        {
            return (null, $"NTSTATUS_0x{status:X8}");
        }

        IntPtr buf = Marshal.AllocHGlobal((int)needed);
        try
        {
            status = NativeMethods.NtQueryInformationProcess(
                handle,
                NativeMethods.ProcessCommandLineInformation,
                buf,
                needed,
                out _);

            if (status != 0)
            {
                return (null, $"NTSTATUS_0x{status:X8}");
            }

            var us = Marshal.PtrToStructure<NativeMethods.UNICODE_STRING>(buf);
            if (us.Buffer == IntPtr.Zero || us.Length == 0)
            {
                return (string.Empty, string.Empty);
            }

            return (Marshal.PtrToStringUni(us.Buffer, us.Length / 2) ?? string.Empty, string.Empty);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static int? ReadParentPidFromHandle(IntPtr handle)
    {
        int size = Marshal.SizeOf<NativeMethods.PROCESS_BASIC_INFORMATION>();
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            uint status = NativeMethods.NtQueryInformationProcess(
                handle,
                NativeMethods.ProcessBasicInformation,
                buf,
                (uint)size,
                out _);

            if (status != 0)
            {
                return null;
            }

            var pbi = Marshal.PtrToStructure<NativeMethods.PROCESS_BASIC_INFORMATION>(buf);
            return unchecked((int)pbi.InheritedFromUniqueProcessId.ToUInt64());
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static string ReadUserSidFromHandle(IntPtr handle)
    {
        if (!NativeMethods.OpenProcessToken(handle, NativeMethods.TokenQuery, out IntPtr tokenHandle) || tokenHandle == IntPtr.Zero)
        {
            return string.Empty;
        }

        try
        {
            NativeMethods.GetTokenInformation(tokenHandle, NativeMethods.TokenUser, IntPtr.Zero, 0, out uint needed);
            if (needed == 0)
            {
                return string.Empty;
            }

            IntPtr buf = Marshal.AllocHGlobal((int)needed);
            try
            {
                if (!NativeMethods.GetTokenInformation(tokenHandle, NativeMethods.TokenUser, buf, needed, out _))
                {
                    return string.Empty;
                }

                var tu = Marshal.PtrToStructure<NativeMethods.TOKEN_USER>(buf);
                if (tu.Sid == IntPtr.Zero)
                {
                    return string.Empty;
                }

                var sid = new SecurityIdentifier(tu.Sid);
                try
                {
                    return sid.Translate(typeof(NTAccount)).Value;
                }
                catch
                {
                    return sid.Value;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        finally
        {
            NativeMethods.CloseHandle(tokenHandle);
        }
    }

    public static NativeProcessInfo QueryProcess(int pid, bool withCmdline = true, bool withExtended = false)
    {
        var result = new NativeProcessInfo();
        if (!OperatingSystem.IsWindows())
        {
            result.Error = "NOT_WINDOWS";
            return result;
        }

        if (pid <= 4)
        {
            result.Error = "SYSTEM_PROCESS";
            return result;
        }

        IntPtr handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, (uint)pid);
        if (handle == IntPtr.Zero)
        {
            int code = Marshal.GetLastWin32Error();
            result.Error = ErrorName(code);
            result.Win32Code = code;
            return result;
        }

        try
        {
            var exeBuf = new char[4096];
            uint size = (uint)exeBuf.Length;
            if (NativeMethods.QueryFullProcessImageNameW(handle, 0, exeBuf, ref size))
            {
                result.Exe = NormalizeNtPath(new string(exeBuf, 0, (int)size));
            }
            else
            {
                int code = Marshal.GetLastWin32Error();
                result.Error = ErrorName(code);
                result.Win32Code = code;
            }

            if (NativeMethods.GetProcessTimes(handle, out var c, out var e, out _, out _))
            {
                result.CreateFt = c.ToInt64();
                result.ExitFt = e.ToInt64();
            }
            else if (string.IsNullOrEmpty(result.Error))
            {
                int code = Marshal.GetLastWin32Error();
                result.Error = ErrorName(code);
                result.Win32Code = code;
            }

            if (NativeMethods.GetExitCodeProcess(handle, out uint exitCode) && exitCode != NativeMethods.StillActive)
            {
                result.ExitCode = unchecked((int)exitCode);
            }

            if (withExtended)
            {
                result.Ppid = ReadParentPidFromHandle(handle);
                result.UserSid = ReadUserSidFromHandle(handle);
            }

            if (withCmdline)
            {
                var (cmd, cmdErr) = ReadCommandLineFromHandle(handle);
                result.Cmdline = cmd;
                if (!string.IsNullOrEmpty(cmdErr) && string.IsNullOrEmpty(result.Error))
                {
                    result.CmdlineError = cmdErr;
                }
            }
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }

        return result;
    }

    public static string NormalizeNtPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        var cleaned = path.Trim().Trim('"');
        if (cleaned.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            cleaned = cleaned[4..];
        }

        if (cleaned.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            cleaned = cleaned[4..];
        }

        if (cleaned.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var (devicePrefix, driveRoot) in GetDeviceDriveMap())
            {
                if (cleaned.StartsWith(devicePrefix, StringComparison.OrdinalIgnoreCase)
                    && (cleaned.Length == devicePrefix.Length || cleaned[devicePrefix.Length] == '\\'))
                {
                    return driveRoot + cleaned[devicePrefix.Length..];
                }
            }
        }

        return cleaned;
    }

    private static List<(string DevicePrefix, string DriveRoot)> GetDeviceDriveMap()
    {
        lock (DriveMapLock)
        {
            if (_driveMap is not null)
            {
                return _driveMap;
            }

            var list = new List<(string, string)>();
            if (OperatingSystem.IsWindows())
            {
                var buf = new char[1024];
                for (char drive = 'A'; drive <= 'Z'; drive++)
                {
                    var dosName = $"{drive}:";
                    uint len = NativeMethods.QueryDosDeviceW(dosName, buf, (uint)buf.Length);
                    if (len == 0) continue;
                    var raw = new string(buf, 0, (int)len);
                    var first = raw.Split('\0', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                    if (!string.IsNullOrEmpty(first))
                    {
                        list.Add((first.TrimEnd('\\'), dosName));
                    }
                }
                list.Sort((a, b) => b.Item1.Length.CompareTo(a.Item1.Length));
            }
            _driveMap = list;
            return _driveMap;
        }
    }

    public static string DecodeOemBytes(byte[] bytes)
    {
        if (bytes.Length == 0)
        {
            return string.Empty;
        }

        if (!OperatingSystem.IsWindows())
        {
            return Encoding.UTF8.GetString(bytes);
        }

        int needed = NativeMethods.MultiByteToWideChar(NativeMethods.CpOemcp, 0, bytes, bytes.Length, null, 0);
        if (needed <= 0)
        {
            return Encoding.UTF8.GetString(bytes);
        }

        var chars = new char[needed];
        int written = NativeMethods.MultiByteToWideChar(NativeMethods.CpOemcp, 0, bytes, bytes.Length, chars, needed);
        return written > 0 ? new string(chars, 0, written) : Encoding.UTF8.GetString(bytes);
    }

    public static Dictionary<string, object?> ProbeForegroundWindow()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("API Win32 indisponível neste sistema operacional");
        }

        IntPtr hwnd = NativeMethods.GetForegroundWindow();
        if (hwnd == IntPtr.Zero)
        {
            return new Dictionary<string, object?>
            {
                ["error"] = "Nenhuma janela em primeiro plano",
                ["win32_code"] = Marshal.GetLastWin32Error()
            };
        }

        var meta = GetWindowMeta(hwnd);
        meta.NativeProc = QueryProcess(meta.Pid, withCmdline: true, withExtended: true);

        return new Dictionary<string, object?>
        {
            ["hwnd"] = meta.Hwnd,
            ["pid"] = meta.Pid,
            ["tid"] = meta.Tid,
            ["class_name"] = meta.ClassName,
            ["title"] = meta.Title,
            ["style"] = meta.Style,
            ["exstyle"] = meta.ExStyle,
            ["cloaked"] = meta.Cloaked,
            ["rect"] = meta.Rect,
            ["rect_source"] = meta.RectSource,
            ["is_child"] = IsChildStyle(meta.Style),
            ["native_proc"] = meta.NativeProc,
            ["now_ft"] = FileTimeHelper.NowFileTime()
        };
    }
}
