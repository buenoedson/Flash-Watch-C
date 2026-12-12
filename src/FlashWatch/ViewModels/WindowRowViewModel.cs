using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using FlashWatch.Models;
using FlashWatch.Services;

namespace FlashWatch.ViewModels;

public enum RowSeverity
{
    Normal,
    Fast,
    Suspicious,
    Noise
}

public sealed class WindowRowViewModel : ObservableObject
{
    private static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    public WindowRowViewModel(UiWindowRowData data, double limiteS, string metric)
    {
        Data = data;
        UpdateSeverity(limiteS, metric);
    }

    public UiWindowRowData Data { get; private set; }
    public string Wid => Data.Wid;
    public string Hora => Data.Hora;
    public string FirstVisibleDisplay => FormatMs(Data.FirstVisibleMs);
    public string LifetimeDisplay => FormatMs(Data.LifetimeMs);
    public string FimDisplay => Data.Ended is null ? "aberta" : (Data.Ended.Value ? "fechada" : "ao parar");
    public string ExeName => Path.GetFileName(Data.Exe);
    public int Pid => Data.Pid;
    public string TrustLabel => Data.Trust.Label;
    public string RealCommand => Data.RealCommand;
    public string Parent => Data.Parent;
    public string Title => Data.Title;

    public string ShotDisplay
    {
        get
        {
            var s = Data.Shot;
            if (s.LatencyMs.HasValue)
            {
                return $"{s.Status} ({s.LatencyMs.Value:0} ms)";
            }
            return s.Status;
        }
    }

    public RowSeverity Severity { get; private set; }

    public void Update(UiWindowRowData data, double limiteS, string metric)
    {
        Data = data;
        UpdateSeverity(limiteS, metric);
        OnPropertyChanged(string.Empty);
    }

    public void UpdateSeverity(double limiteS, string metric)
    {
        if (TrustVerdicts.IsHighAlert(Data.Trust.Verdict))
        {
            Severity = RowSeverity.Suspicious;
        }
        else if (SessionExporter.ClassifyFast(Data.FirstVisibleMs, Data.LifetimeMs, Data.Ended, limiteS, metric))
        {
            Severity = RowSeverity.Fast;
        }
        else if (Data.Noise)
        {
            Severity = RowSeverity.Noise;
        }
        else
        {
            Severity = RowSeverity.Normal;
        }
        OnPropertyChanged(nameof(Severity));
    }

    public bool PassesFilter(bool hideNoise, bool onlyFast, bool onlyUntrusted, double limiteS, string metric)
    {
        if (hideNoise && Data.Noise) return false;
        if (onlyFast && !SessionExporter.ClassifyFast(Data.FirstVisibleMs, Data.LifetimeMs, Data.Ended, limiteS, metric))
        {
            return false;
        }
        if (onlyUntrusted && TrustVerdicts.IsTrusted(Data.Trust.Verdict))
        {
            return false;
        }
        return true;
    }

    public string? GetShotFullPath()
    {
        if (Data.Shot.Status == ShotStatuses.Ok
            && !string.IsNullOrEmpty(Data.Shot.Path)
            && !string.IsNullOrEmpty(Data.SessionDir))
        {
            var rel = Data.Shot.Path.Replace('/', Path.DirectorySeparatorChar);
            return Path.Combine(Data.SessionDir, rel);
        }
        return null;
    }

    public string BuildDetailText()
    {
        var d = Data;
        var corr = d.Correlation;
        var nat = d.NativeProc;
        var shot = d.Shot;
        var trust = corr.Trust ?? d.Trust;
        var sb = new StringBuilder();
        sb.AppendLine($"wid: {d.Wid}   hwnd: {d.Hwnd}   pid: {d.Pid}   classe: {d.ClassName}");
        sb.AppendLine($"Caminho: {(!string.IsNullOrEmpty(corr.Exe) ? corr.Exe : nat.Exe)}");
        sb.AppendLine($"Linha de comando: {corr.Cmdline}");
        sb.AppendLine($"Comando real: {corr.RealCommand}");
        sb.AppendLine($"Confiabilidade: {trust.Label} | assinado={trust.Signed} (fonte={trust.SignatureSource}, signatário='{trust.Signer}', status={trust.StatusHex})");
        sb.AppendLine($"SHA-256: {trust.Sha256} | motivos: {string.Join("; ", trust.Reasons)}");
        sb.AppendLine($"Pai: {corr.ParentImage} (pid {corr.ParentPid})  {corr.ParentCmdline}");
        sb.AppendLine($"Avô: {corr.GrandparentImage}  {corr.GrandparentCmdline}");
        sb.AppendLine($"Correlação: método={corr.Method} ambíguo={corr.Ambiguous} pendente={corr.Pending} instância={corr.InstanceKey}");
        sb.AppendLine($"Métricas: visível={d.FirstVisibleMs} ms | visível total={d.VisibleTotalMs} ms | vida={d.LifetimeMs} ms | processo={d.ProcessLifetimeMs} ms | fim={d.Ended}");
        sb.AppendLine($"Flags Win32/DWM: {JsonSerializer.Serialize(d.Flags)}  rect={JsonSerializer.Serialize(d.Rect)}");
        sb.AppendLine($"Histórico de títulos: {string.Join(" -> ", d.TitleHistory.Where(t => !string.IsNullOrEmpty(t)))}");
        sb.AppendLine($"Print: status={shot.Status} método={shot.Method} latência={shot.LatencyMs} ms visível_após_grab={shot.VisibleAfterGrab} arquivo={shot.Path}");
        sb.AppendLine($"Erros: native={nat.Error} (win32={nat.Win32Code}) enrich={nat.EnrichError} correlação={corr.Error}");
        sb.AppendLine();
        sb.AppendLine("Cadeia de console:");
        foreach (var c in corr.ConsoleChain)
        {
            sb.AppendLine($"  [{c.Role}] {c.Image} (pid {c.Pid})  {c.Cmdline}");
        }
        return sb.ToString();
    }

    private static string FormatMs(double? v)
        => v.HasValue ? v.Value.ToString("#,##0.0", PtBr) : string.Empty;
}
