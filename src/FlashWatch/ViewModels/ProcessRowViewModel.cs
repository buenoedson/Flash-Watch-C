using System.Globalization;
using System.IO;
using System.Text;
using FlashWatch.Models;

namespace FlashWatch.ViewModels;

public sealed class ProcessRowViewModel : ObservableObject
{
    private static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    public ProcessRowViewModel(ProcessExportRecord data)
    {
        Data = data;
        UpdateSeverity();
    }

    public ProcessExportRecord Data { get; private set; }
    public string InstanceKey => Data.InstanceKey;
    public string Hora => Data.Hora;
    public string DurationDisplay => Data.LifetimeMs.HasValue ? Data.LifetimeMs.Value.ToString("#,##0.0", PtBr) : string.Empty;
    public int Pid => Data.Pid;
    public int? Ppid => Data.Ppid;
    public string ImageName => !string.IsNullOrEmpty(Data.Image) ? Data.Image : Path.GetFileName(Data.Exe);
    public string TrustLabel => Data.Trust.Label;
    public string Cmdline => Data.Cmdline;
    public string HadWindowDisplay => Data.HadWindow ? "sim" : "não";
    public RowSeverity Severity { get; private set; }

    public void Update(ProcessExportRecord data)
    {
        Data = data;
        UpdateSeverity();
        OnPropertyChanged(string.Empty);
    }

    private void UpdateSeverity()
    {
        Severity = TrustVerdicts.IsHighAlert(Data.Trust.Verdict)
            ? RowSeverity.Suspicious
            : RowSeverity.Normal;
    }

    public bool PassesFilter(bool onlyUntrusted)
        => !onlyUntrusted || !TrustVerdicts.IsTrusted(Data.Trust.Verdict);

    public string BuildDetailText()
    {
        var p = Data;
        var t = p.Trust;
        var sb = new StringBuilder();
        sb.AppendLine($"Instância: {p.InstanceKey}   PID: {p.Pid}   PPID: {p.Ppid}");
        sb.AppendLine($"Imagem: {p.Image}");
        sb.AppendLine($"Executável: {p.Exe}");
        sb.AppendLine($"Linha de comando: {p.Cmdline}");
        sb.AppendLine($"Usuário/SID: {p.UserSid}");
        sb.AppendLine($"Duração: {DurationDisplay} ms   Código de saída: {p.ExitCode}   Teve janela?: {HadWindowDisplay}");
        sb.AppendLine($"Criado na sessão: {p.CreatedInSession}   Fontes: {string.Join(", ", p.Sources)}");
        sb.AppendLine($"Confiabilidade: {t.Label} | assinado={t.Signed} (fonte={t.SignatureSource}, signatário='{t.Signer}', status={t.StatusHex})");
        sb.AppendLine($"SHA-256: {t.Sha256}");
        sb.AppendLine($"Motivos: {string.Join("; ", t.Reasons)}");
        return sb.ToString();
    }
}
