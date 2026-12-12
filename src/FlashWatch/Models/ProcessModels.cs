using System.IO;
using System.Text.Json.Serialization;

namespace FlashWatch.Models;

public static class TrustVerdicts
{
    public const string TrustedMs = "confiavel_microsoft";
    public const string TrustedSigned = "confiavel_assinado";
    public const string LolbinCaution = "atencao_lolbin";
    public const string Unsigned = "nao_assinado";
    public const string Suspicious = "suspeito";
    public const string Unknown = "desconhecido";

    public static string LabelOf(string verdict) => verdict switch
    {
        TrustedMs => "CONFIÁVEL (Microsoft)",
        TrustedSigned => "CONFIÁVEL (Assinado)",
        LolbinCaution => "ATENÇÃO (LOLBin/Script)",
        Unsigned => "NÃO ASSINADO",
        Suspicious => "SUSPEITO / ALTO RISCO",
        Unknown => "DESCONHECIDO",
        _ => verdict
    };

    public static bool IsTrusted(string? verdict)
        => verdict is TrustedMs or TrustedSigned;

    public static bool IsHighAlert(string? verdict)
        => verdict is Suspicious or Unsigned;
}

public sealed class TrustResult
{
    [JsonPropertyName("verdict")]
    public string Verdict { get; set; } = TrustVerdicts.Unknown;

    [JsonPropertyName("label")]
    public string Label { get; set; } = TrustVerdicts.LabelOf(TrustVerdicts.Unknown);

    [JsonPropertyName("signed")]
    public bool Signed { get; set; }

    [JsonPropertyName("signature_source")]
    public string SignatureSource { get; set; } = "none";

    [JsonPropertyName("signer")]
    public string Signer { get; set; } = string.Empty;

    [JsonPropertyName("status_hex")]
    public string StatusHex { get; set; } = string.Empty;

    [JsonPropertyName("sha256")]
    public string Sha256 { get; set; } = string.Empty;

    [JsonPropertyName("location")]
    public string Location { get; set; } = "unknown";

    [JsonPropertyName("reasons")]
    public List<string> Reasons { get; set; } = [];

    public bool ValueEquals(TrustResult? other)
    {
        if (other is null) return false;
        return Verdict == other.Verdict
            && Signed == other.Signed
            && SignatureSource == other.SignatureSource
            && Signer == other.Signer
            && StatusHex == other.StatusHex
            && Sha256 == other.Sha256
            && Location == other.Location
            && Reasons.SequenceEqual(other.Reasons);
    }
}

public sealed class ConsoleChainEntry
{
    [JsonPropertyName("role")]
    public string Role { get; set; } = string.Empty;

    [JsonPropertyName("pid")]
    public int Pid { get; set; }

    [JsonPropertyName("image")]
    public string Image { get; set; } = string.Empty;

    [JsonPropertyName("cmdline")]
    public string Cmdline { get; set; } = string.Empty;

    [JsonPropertyName("instance_key")]
    public string InstanceKey { get; set; } = string.Empty;

    public bool ValueEquals(ConsoleChainEntry other)
        => Role == other.Role
        && Pid == other.Pid
        && Image == other.Image
        && Cmdline == other.Cmdline
        && InstanceKey == other.InstanceKey;
}

public sealed class CorrelationResult
{
    [JsonPropertyName("wid")]
    public string Wid { get; set; } = string.Empty;

    [JsonPropertyName("instance_key")]
    public string? InstanceKey { get; set; }

    [JsonPropertyName("method")]
    public string Method { get; set; } = "nenhum";

    [JsonPropertyName("ambiguous")]
    public bool Ambiguous { get; set; }

    [JsonPropertyName("exe")]
    public string Exe { get; set; } = string.Empty;

    [JsonPropertyName("cmdline")]
    public string Cmdline { get; set; } = string.Empty;

    [JsonPropertyName("parent_pid")]
    public int? ParentPid { get; set; }

    [JsonPropertyName("parent_image")]
    public string ParentImage { get; set; } = string.Empty;

    [JsonPropertyName("parent_cmdline")]
    public string ParentCmdline { get; set; } = string.Empty;

    [JsonPropertyName("grandparent_image")]
    public string GrandparentImage { get; set; } = string.Empty;

    [JsonPropertyName("grandparent_cmdline")]
    public string GrandparentCmdline { get; set; } = string.Empty;

    [JsonPropertyName("real_command")]
    public string RealCommand { get; set; } = string.Empty;

    [JsonPropertyName("console_chain")]
    public List<ConsoleChainEntry> ConsoleChain { get; set; } = [];

    [JsonPropertyName("pending")]
    public bool Pending { get; set; }

    [JsonPropertyName("error")]
    public string Error { get; set; } = string.Empty;

    [JsonPropertyName("trust")]
    public TrustResult? Trust { get; set; }

    public bool EquivalentTo(CorrelationResult? other)
    {
        if (other is null) return false;
        if (InstanceKey != other.InstanceKey
            || Cmdline != other.Cmdline
            || RealCommand != other.RealCommand
            || ParentPid != other.ParentPid
            || ParentCmdline != other.ParentCmdline
            || Method != other.Method
            || Pending != other.Pending)
        {
            return false;
        }
        if (ConsoleChain.Count != other.ConsoleChain.Count) return false;
        for (var i = 0; i < ConsoleChain.Count; i++)
        {
            if (!ConsoleChain[i].ValueEquals(other.ConsoleChain[i])) return false;
        }
        if (Trust is null && other.Trust is null) return true;
        return Trust is not null && Trust.ValueEquals(other.Trust);
    }
}

public sealed class ProcessInstance
{
    [JsonPropertyName("instance_key")]
    public string Key { get; set; } = string.Empty;

    [JsonPropertyName("pid")]
    public int Pid { get; set; }

    [JsonPropertyName("ppid")]
    public int? Ppid { get; set; }

    [JsonPropertyName("start_ft")]
    public long? StartFt { get; set; }

    [JsonPropertyName("end_ft")]
    public long? EndFt { get; set; }

    [JsonPropertyName("image")]
    public string Image { get; set; } = string.Empty;

    [JsonPropertyName("exe")]
    public string Exe { get; set; } = string.Empty;

    [JsonPropertyName("cmdline")]
    public string Cmdline { get; set; } = string.Empty;

    [JsonPropertyName("user_sid")]
    public string UserSid { get; set; } = string.Empty;

    [JsonPropertyName("exit_code")]
    public int? ExitCode { get; set; }

    [JsonPropertyName("sources")]
    public HashSet<string> Sources { get; } = new(StringComparer.Ordinal);

    [JsonPropertyName("primary_source")]
    public string PrimarySource { get; set; } = string.Empty;

    [JsonPropertyName("start_is_rundown")]
    public bool StartIsRundown { get; set; }

    [JsonPropertyName("start_is_estimate")]
    public bool StartIsEstimate { get; set; }

    [JsonPropertyName("end_is_estimate")]
    public bool EndIsEstimate { get; set; }

    [JsonIgnore]
    public string EndSource { get; set; } = string.Empty;

    [JsonPropertyName("created_in_session")]
    public bool CreatedInSession { get; set; }

    [JsonIgnore]
    public string ImageLower =>
        (!string.IsNullOrEmpty(Image) ? Image : Path.GetFileName(Exe)).ToLowerInvariant();

    [JsonPropertyName("lifetime_ms")]
    public double? LifetimeMs
    {
        get
        {
            if (StartFt is null || EndFt is null || StartIsRundown) return null;
            return Math.Round((EndFt.Value - StartFt.Value) / 10_000.0, 3);
        }
    }
}

public sealed class EtwProcessEvent
{
    public required string Kind { get; init; } // "start" | "end"
    public required string Opcode { get; init; } // "Start" | "End" | "DCStart" | "DCEnd"
    public long TFt { get; init; }
    public int? Pid { get; init; }
    public int? Ppid { get; init; }
    public int? SessionId { get; init; }
    public int? ExitCode { get; init; }
    public string UserSid { get; init; } = string.Empty;
    public string Image { get; init; } = string.Empty;
    public string Cmdline { get; init; } = string.Empty;
    public string PackageFullName { get; init; } = string.Empty;
    public string ApplicationId { get; init; } = string.Empty;
    public string Source { get; init; } = "etw_kernel";
}

public sealed class ProcessSnapshotRecord
{
    public int Pid { get; init; }
    public int? Ppid { get; init; }
    public long? StartFt { get; init; }
    public string Image { get; init; } = string.Empty;
    public string Exe { get; init; } = string.Empty;
    public string Cmdline { get; init; } = string.Empty;
    public string UserSid { get; init; } = string.Empty;
    public string Source { get; init; } = "snapshot";
    public string Error { get; init; } = string.Empty;
    public bool StartIsEstimate { get; init; }
}

public sealed class ProcessExportRecord
{
    [JsonPropertyName("instance_key")]
    public string InstanceKey { get; set; } = string.Empty;

    [JsonPropertyName("pid")]
    public int Pid { get; set; }

    [JsonPropertyName("ppid")]
    public int? Ppid { get; set; }

    [JsonPropertyName("image")]
    public string Image { get; set; } = string.Empty;

    [JsonPropertyName("exe")]
    public string Exe { get; set; } = string.Empty;

    [JsonPropertyName("cmdline")]
    public string Cmdline { get; set; } = string.Empty;

    [JsonPropertyName("user_sid")]
    public string UserSid { get; set; } = string.Empty;

    [JsonPropertyName("start_ft")]
    public long? StartFt { get; set; }

    [JsonPropertyName("end_ft")]
    public long? EndFt { get; set; }

    [JsonPropertyName("exit_code")]
    public int? ExitCode { get; set; }

    [JsonPropertyName("lifetime_ms")]
    public double? LifetimeMs { get; set; }

    [JsonPropertyName("sources")]
    public List<string> Sources { get; set; } = [];

    [JsonPropertyName("created_in_session")]
    public bool CreatedInSession { get; set; }

    [JsonPropertyName("start_is_rundown")]
    public bool StartIsRundown { get; set; }

    [JsonPropertyName("end_is_estimate")]
    public bool EndIsEstimate { get; set; }

    [JsonPropertyName("hora")]
    public string Hora { get; set; } = string.Empty;

    [JsonPropertyName("had_window")]
    public bool HadWindow { get; set; }

    [JsonPropertyName("is_short")]
    public bool IsShort { get; set; }

    [JsonPropertyName("trust")]
    public TrustResult Trust { get; set; } = new();
}
