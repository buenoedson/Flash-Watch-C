using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace FlashWatch.Native;

/// <summary>Utilitários de tempo FILETIME UTC (100 ns desde 1601-01-01) e formatação local.</summary>
public static partial class FileTimeHelper
{
    public const long EpochDiffSeconds = 11_644_473_600L;
    public const long TicksPerSecond = 10_000_000L;

    [GeneratedRegex(
        @"^\s*(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?\s*(Z|[+-]\d{2}:?\d{2})?\s*$",
        RegexOptions.CultureInvariant)]
    private static partial Regex IsoRegex();

    public static long NowFileTime()
    {
        if (!OperatingSystem.IsWindows())
        {
            return DateTimeOffset.UtcNow.ToFileTime();
        }

        NativeMethods.FILETIME ft = default;
        try
        {
            NativeMethods.GetSystemTimePreciseAsFileTime(out ft);
        }
        catch (EntryPointNotFoundException)
        {
            NativeMethods.GetSystemTimeAsFileTime(out ft);
        }

        return ft.ToInt64();
    }

    public static long UnixSecondsToFileTime(double unixSeconds)
        => (long)Math.Round((unixSeconds + EpochDiffSeconds) * TicksPerSecond, MidpointRounding.AwayFromZero);

    public static double FileTimeToUnixSeconds(long ft)
        => (double)ft / TicksPerSecond - EpochDiffSeconds;

    public static long IsoToFileTime(string? value)
    {
        var m = IsoRegex().Match(value ?? string.Empty);
        if (!m.Success)
        {
            throw new FormatException($"SystemTime ISO-8601 inválido: '{value}'");
        }

        int year = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
        int month = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
        int day = int.Parse(m.Groups[3].Value, CultureInfo.InvariantCulture);
        int hour = int.Parse(m.Groups[4].Value, CultureInfo.InvariantCulture);
        int minute = int.Parse(m.Groups[5].Value, CultureInfo.InvariantCulture);
        int second = int.Parse(m.Groups[6].Value, CultureInfo.InvariantCulture);

        var frac = m.Groups[7].Value;
        var padded = (frac + "0000000")[..7];
        long frac100Ns = long.Parse(padded, CultureInfo.InvariantCulture);

        var dt = new DateTimeOffset(year, month, day, hour, minute, second, TimeSpan.Zero);
        var tz = m.Groups[8].Value;
        if (!string.IsNullOrEmpty(tz) && tz != "Z")
        {
            int sign = tz[0] == '+' ? 1 : -1;
            var digits = tz[1..].Replace(":", string.Empty, StringComparison.Ordinal);
            int tzHours = int.Parse(digits[..2], CultureInfo.InvariantCulture);
            int tzMinutes = int.Parse(digits[2..4], CultureInfo.InvariantCulture);
            dt = dt.AddSeconds(-sign * (tzHours * 3600 + tzMinutes * 60));
        }

        return dt.ToFileTime() + frac100Ns;
    }

    public static DateTimeOffset FileTimeToDateTimeOffset(long ft)
        => DateTimeOffset.FromFileTime(ft).ToUniversalTime();

    public static string FileTimeToLocalString(long? ft, bool withMs = true)
    {
        if (ft is null || ft.Value <= 0)
        {
            return string.Empty;
        }

        try
        {
            var local = DateTimeOffset.FromFileTime(ft.Value).ToLocalTime();
            return local.ToString(withMs ? "HH:mm:ss.fff" : "HH:mm:ss", CultureInfo.InvariantCulture);
        }
        catch (ArgumentOutOfRangeException)
        {
            return string.Empty;
        }
    }

    public static double? MsBetween(long? startFt, long? endFt)
    {
        if (startFt is null || endFt is null)
        {
            return null;
        }
        return Math.Round((endFt.Value - startFt.Value) / 10_000.0, 3);
    }
}
