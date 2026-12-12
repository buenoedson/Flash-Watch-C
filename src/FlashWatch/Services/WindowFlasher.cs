using System.Diagnostics;
using System.Runtime.InteropServices;
using FlashWatch.Native;

namespace FlashWatch.Services;

/// <summary>Gerador de janelas efêmeras controladas para o Autoteste S4 e testes manuais.</summary>
public static class WindowFlasher
{
    public static (bool Ok, long Hwnd, double ShownMs, int Win32Code) FlashWindow(
        double ms,
        string title = "FLASHWATCH_FLASH",
        int width = 480,
        int height = 160,
        int x = 200,
        int y = 200,
        string? renameTo = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("flash_window requer Windows");
        }

        Win32WindowHelper.SetDpiAwareness();
        IntPtr hinst = NativeMethods.GetModuleHandleW(null);
        long t0 = Stopwatch.GetTimestamp();

        IntPtr hwnd = NativeMethods.CreateWindowExW(
            NativeMethods.WsExTopMost,
            "Static",
            title,
            NativeMethods.WsOverlappedWindow | NativeMethods.WsVisible,
            x, y, width, height,
            IntPtr.Zero,
            IntPtr.Zero,
            hinst,
            IntPtr.Zero);

        if (hwnd == IntPtr.Zero)
        {
            return (false, 0, 0, Marshal.GetLastWin32Error());
        }

        NativeMethods.UpdateWindow(hwnd);
        long durationTicks = (long)(ms * Stopwatch.Frequency / 1000.0);
        long deadline = t0 + durationTicks;
        long halfPoint = t0 + durationTicks / 2;
        bool renamed = false;

        while (true)
        {
            long now = Stopwatch.GetTimestamp();
            if (now >= deadline)
            {
                break;
            }

            if (!string.IsNullOrEmpty(renameTo) && !renamed && now >= halfPoint)
            {
                NativeMethods.SetWindowTextW(hwnd, renameTo);
                renamed = true;
            }

            while (NativeMethods.PeekMessageW(out var msg, IntPtr.Zero, 0, 0, NativeMethods.PmRemove))
            {
                NativeMethods.TranslateMessage(ref msg);
                NativeMethods.DispatchMessageW(ref msg);
            }

            double remainingMs = (deadline - Stopwatch.GetTimestamp()) * 1000.0 / Stopwatch.Frequency;
            if (remainingMs > 2.0)
            {
                Thread.Sleep(1);
            }
        }

        NativeMethods.DestroyWindow(hwnd);
        long t1 = Stopwatch.GetTimestamp();
        double shownMs = (t1 - t0) * 1000.0 / Stopwatch.Frequency;
        return (true, hwnd.ToInt64(), shownMs, 0);
    }
}
