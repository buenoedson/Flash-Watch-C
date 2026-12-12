using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using FlashWatch.Models;
using FlashWatch.Native;

namespace FlashWatch.Services;

/// <summary>Avaliador de confiabilidade offline: Authenticode PE/Catálogo, reputação de pasta, LOLBins e SHA-256.</summary>
public sealed partial class TrustEvaluator
{
    public sealed record FileInspectionResult(
        string Path,
        bool Exists,
        bool Signed,
        bool SignatureValid,
        string SignatureSource,
        string Signer,
        string StatusHex,
        string Sha256,
        string Error);

    private static readonly HashSet<string> SystemCriticalNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe",
        "services.exe", "lsass.exe", "conhost.exe", "explorer.exe", "sihost.exe",
        "taskhostw.exe", "dwm.exe", "runtimebroker.exe", "dllhost.exe"
    };

    private static readonly HashSet<string> LolbinInterpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
        "msiexec.exe", "forfiles.exe", "pcalua.exe", "installutil.exe", "msbuild.exe"
    };

    private static readonly string[] TempPathFragments =
    [
        @"\appdata\local\temp\",
        @"\appdata\roaming\",
        @"\users\public\",
        @"\programdata\temp\",
        @"\windows\temp\",
        @"\downloads\"
    ];

    private static readonly string[] ScriptExts = [".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd", ".exe"];

    private static readonly Dictionary<uint, string> TrustErrorNames = new()
    {
        [TrustNativeMethods.TrustENoSignature] = "TRUST_E_NOSIGNATURE",
        [TrustNativeMethods.TrustEBadDigest] = "TRUST_E_BAD_DIGEST",
        [TrustNativeMethods.TrustEExplicitDistrust] = "TRUST_E_EXPLICIT_DISTRUST",
        [TrustNativeMethods.TrustESubjectNotTrusted] = "TRUST_E_SUBJECT_NOT_TRUSTED",
        [TrustNativeMethods.CertEExpired] = "CERT_E_EXPIRED",
        [TrustNativeMethods.CertEUntrustedRoot] = "CERT_E_UNTRUSTEDROOT",
        [TrustNativeMethods.CertERevoked] = "CERT_E_REVOKED"
    };

    [GeneratedRegex(@"(?:^|\s)-(?:e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxEncodedCmd();
    [GeneratedRegex(@"frombase64string\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxFromBase64();
    [GeneratedRegex(@"\b(?:iex|invoke-expression)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxIex();
    [GeneratedRegex(@"\b(?:downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|start-bitstransfer)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxDownload();
    [GeneratedRegex(@"\bcertutil(?:\.exe)?\b[^\n]*-urlcache", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxCertutil();
    [GeneratedRegex(@"\bbitsadmin(?:\.exe)?\b[^\n]*/transfer", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxBitsadmin();
    [GeneratedRegex(@"\bmshta(?:\.exe)?\b[^\n]*(?:http://|https://|javascript:|vbscript:)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxMshta();
    [GeneratedRegex(@"\bregsvr32(?:\.exe)?\b[^\n]*/i:https?:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxRegsvr32();

    [GeneratedRegex(@"(?:^|\s)-(?:w|windowstyle)\s+hidden\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxWindowHidden();
    [GeneratedRegex(@"(?:^|\s)-(?:ep|executionpolicy)\s+(?:bypass|unrestricted)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxExecPolicy();
    [GeneratedRegex(@"\.(?:bat|cmd|ps1|vbs|js|wsf|hta)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RxScriptFile();

    private static readonly (Regex Pattern, string Message)[] HighRiskCmdPatterns =
    [
        (RxEncodedCmd(), "PowerShell com comando codificado em Base64 (-EncodedCommand)"),
        (RxFromBase64(), "Decodificação dinâmica de payload Base64"),
        (RxIex(), "Execução dinâmica via Invoke-Expression (IEX)"),
        (RxDownload(), "Download de conteúdo remoto na linha de comando"),
        (RxCertutil(), "Uso de certutil para download remoto (-urlcache)"),
        (RxBitsadmin(), "Uso de bitsadmin para transferência de arquivo"),
        (RxMshta(), "Execução de script remoto/inline via mshta.exe"),
        (RxRegsvr32(), "Execução remota de scriptlet via regsvr32 (/i:http)")
    ];

    private static readonly (Regex Pattern, string Message)[] CautionCmdPatterns =
    [
        (RxWindowHidden(), "Janela oculta explicitamente (-WindowStyle Hidden)"),
        (RxExecPolicy(), "Bypass de política de execução do PowerShell (-ExecutionPolicy Bypass)"),
        (RxScriptFile(), "Execução de arquivo de script (.bat/.ps1/.vbs/.js/.hta)")
    ];

    private readonly ConcurrentDictionary<(string NormPath, long MtimeTicks, long Size), FileInspectionResult> _fileCache = new();
    private readonly Func<string?, FileInspectionResult>? _customInspector;

    public TrustEvaluator(Func<string?, FileInspectionResult>? customInspector = null)
    {
        _customInspector = customInspector;
    }

    public FileInspectionResult InspectExecutable(string? path)
    {
        if (_customInspector is not null)
        {
            return _customInspector(path);
        }

        var empty = new FileInspectionResult(path ?? string.Empty, false, false, false, "none", string.Empty, string.Empty, string.Empty, string.Empty);
        if (string.IsNullOrWhiteSpace(path))
        {
            return empty;
        }

        var cleaned = Win32WindowHelper.NormalizeNtPath(path);
        FileInfo fi;
        try
        {
            fi = new FileInfo(cleaned);
            if (!fi.Exists)
            {
                return empty with { Path = cleaned, Error = "FileNotFoundException" };
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return empty with { Path = cleaned, Error = $"stat: {ex.GetType().Name}: {ex.Message}" };
        }

        var norm = Path.GetFullPath(cleaned).ToLowerInvariant();
        var cacheKey = (norm, fi.LastWriteTimeUtc.Ticks, fi.Length);
        if (_fileCache.TryGetValue(cacheKey, out var cached))
        {
            return cached;
        }

        var (sha256, shaErr) = ComputeSha256(cleaned, fi.Length);
        bool signed = false;
        bool sigValid = false;
        string sigSource = "none";
        string signer = string.Empty;
        string statusHex = string.Empty;
        string err = shaErr;

        if (OperatingSystem.IsWindows())
        {
            uint status = VerifyEmbedded(cleaned);
            if (status == 0)
            {
                signed = true;
                sigValid = true;
                sigSource = "pe";
                signer = ExtractSignerFromFile(cleaned);
                if (string.IsNullOrEmpty(signer)) signer = "Assinado (PE)";
                statusHex = "0x00000000";
            }
            else if (status == TrustNativeMethods.TrustENoSignature)
            {
                var (catStatus, catSigner, catErr) = VerifyCatalog(cleaned);
                if (!string.IsNullOrEmpty(catErr) && string.IsNullOrEmpty(err))
                {
                    err = catErr;
                }
                if (catStatus == 0)
                {
                    signed = true;
                    sigValid = true;
                    sigSource = "catalog";
                    signer = string.IsNullOrEmpty(catSigner) ? "Microsoft Windows" : catSigner;
                    statusHex = "0x00000000";
                }
                else
                {
                    statusHex = $"0x{catStatus:X8}";
                }
            }
            else
            {
                signed = true;
                sigValid = false;
                sigSource = "pe";
                signer = ExtractSignerFromFile(cleaned);
                statusHex = $"0x{status:X8}";
                if (TrustErrorNames.TryGetValue(status, out var errName) && string.IsNullOrEmpty(err))
                {
                    err = errName;
                }
            }
        }

        var res = new FileInspectionResult(cleaned, true, signed, sigValid, sigSource, signer, statusHex, sha256, err);
        if (_fileCache.Count > 2048)
        {
            _fileCache.Clear();
        }
        _fileCache[cacheKey] = res;
        return res;
    }

    private static (string Hash, string Error) ComputeSha256(string path, long knownLength, long maxBytes = 64L * 1024 * 1024)
    {
        try
        {
            if (knownLength > maxBytes)
            {
                return (string.Empty, $"arquivo acima de {maxBytes / (1024 * 1024)} MB");
            }

            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var digest = SHA256.HashData(fs);
            return (Convert.ToHexString(digest).ToLowerInvariant(), string.Empty);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (string.Empty, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    private static uint VerifyEmbedded(string path)
    {
        var fileInfo = new TrustNativeMethods.WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<TrustNativeMethods.WINTRUST_FILE_INFO>(),
            pcwszFilePath = path,
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero
        };

        IntPtr fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<TrustNativeMethods.WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            var data = new TrustNativeMethods.WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<TrustNativeMethods.WINTRUST_DATA>(),
                dwUIChoice = TrustNativeMethods.WtdUiNone,
                fdwRevocationChecks = TrustNativeMethods.WtdRevokeNone,
                dwUnionChoice = TrustNativeMethods.WtdChoiceFile,
                pUnionData = fileInfoPtr,
                dwStateAction = TrustNativeMethods.WtdStateActionVerify,
                dwProvFlags = TrustNativeMethods.WtdCacheOnlyUrlRetrieval
            };

            var action = TrustNativeMethods.WinTrustActionGenericVerifyV2;
            uint status = unchecked((uint)TrustNativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data));
            data.dwStateAction = TrustNativeMethods.WtdStateActionClose;
            TrustNativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            return status;
        }
        finally
        {
            Marshal.DestroyStructure<TrustNativeMethods.WINTRUST_FILE_INFO>(fileInfoPtr);
            Marshal.FreeHGlobal(fileInfoPtr);
        }
    }

    private static (uint Status, string Signer, string Error) VerifyCatalog(string path)
    {
        IntPtr hFile = TrustNativeMethods.CreateFileW(
            path,
            TrustNativeMethods.GenericRead,
            TrustNativeMethods.FileShareRead | TrustNativeMethods.FileShareWrite | TrustNativeMethods.FileShareDelete,
            IntPtr.Zero,
            TrustNativeMethods.OpenExisting,
            0,
            IntPtr.Zero);

        if (hFile == IntPtr.Zero || hFile == NativeMethods.InvalidHandleValue)
        {
            int code = Marshal.GetLastWin32Error();
            return (TrustNativeMethods.TrustENoSignature, string.Empty, $"CreateFileW falhou (win32={code})");
        }

        try
        {
            var (status, signer) = VerifyCatalogWithAlg(hFile, path, "SHA256");
            if (status == TrustNativeMethods.TrustENoSignature)
            {
                (status, signer) = VerifyCatalogWithAlg(hFile, path, null);
            }
            return (status, signer, string.Empty);
        }
        finally
        {
            NativeMethods.CloseHandle(hFile);
        }
    }

    private static (uint Status, string Signer) VerifyCatalogWithAlg(IntPtr hFile, string path, string? hashAlg)
    {
        if (!TrustNativeMethods.CryptCATAdminAcquireContext2(out IntPtr hCatAdmin, IntPtr.Zero, hashAlg, IntPtr.Zero, 0))
        {
            return (TrustNativeMethods.TrustENoSignature, string.Empty);
        }

        try
        {
            uint hashLen = 0;
            TrustNativeMethods.CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, null, 0);
            if (hashLen == 0)
            {
                return (TrustNativeMethods.TrustENoSignature, string.Empty);
            }

            var hashBytes = new byte[hashLen];
            if (!TrustNativeMethods.CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, hashBytes, 0))
            {
                return (TrustNativeMethods.TrustENoSignature, string.Empty);
            }

            var memberTag = Convert.ToHexString(hashBytes.AsSpan(0, (int)hashLen));
            IntPtr hCatInfo = TrustNativeMethods.CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashLen, 0, IntPtr.Zero);
            if (hCatInfo == IntPtr.Zero)
            {
                return (TrustNativeMethods.TrustENoSignature, string.Empty);
            }

            try
            {
                var catInfo = new TrustNativeMethods.CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<TrustNativeMethods.CATALOG_INFO>(),
                    wszCatalogFile = string.Empty
                };
                if (!TrustNativeMethods.CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0))
                {
                    return (TrustNativeMethods.TrustENoSignature, string.Empty);
                }

                var catPath = catInfo.wszCatalogFile;
                IntPtr hashPinned = Marshal.AllocHGlobal((int)hashLen);
                IntPtr wciPtr = Marshal.AllocHGlobal(Marshal.SizeOf<TrustNativeMethods.WINTRUST_CATALOG_INFO>());
                bool wciPopulated = false;
                try
                {
                    Marshal.Copy(hashBytes, 0, hashPinned, (int)hashLen);
                    var wci = new TrustNativeMethods.WINTRUST_CATALOG_INFO
                    {
                        cbStruct = (uint)Marshal.SizeOf<TrustNativeMethods.WINTRUST_CATALOG_INFO>(),
                        pcwszCatalogFilePath = catPath,
                        pcwszMemberTag = memberTag,
                        pcwszMemberFilePath = path,
                        hMemberFile = hFile,
                        pbCalculatedFileHash = hashPinned,
                        cbCalculatedFileHash = hashLen,
                        hCatAdmin = hCatAdmin
                    };
                    Marshal.StructureToPtr(wci, wciPtr, false);
                    wciPopulated = true;

                    var data = new TrustNativeMethods.WINTRUST_DATA
                    {
                        cbStruct = (uint)Marshal.SizeOf<TrustNativeMethods.WINTRUST_DATA>(),
                        dwUIChoice = TrustNativeMethods.WtdUiNone,
                        fdwRevocationChecks = TrustNativeMethods.WtdRevokeNone,
                        dwUnionChoice = TrustNativeMethods.WtdChoiceCatalog,
                        pUnionData = wciPtr,
                        dwStateAction = TrustNativeMethods.WtdStateActionVerify,
                        dwProvFlags = TrustNativeMethods.WtdCacheOnlyUrlRetrieval
                    };

                    var action = TrustNativeMethods.WinTrustActionGenericVerifyV2;
                    uint status = unchecked((uint)TrustNativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data));
                    data.dwStateAction = TrustNativeMethods.WtdStateActionClose;
                    TrustNativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data);

                    string signer = status == 0 ? ExtractSignerFromFile(catPath) : string.Empty;
                    if (status == 0 && string.IsNullOrEmpty(signer))
                    {
                        signer = "Microsoft Windows";
                    }
                    return (status, signer);
                }
                finally
                {
                    if (wciPopulated)
                    {
                        Marshal.DestroyStructure<TrustNativeMethods.WINTRUST_CATALOG_INFO>(wciPtr);
                    }
                    Marshal.FreeHGlobal(wciPtr);
                    Marshal.FreeHGlobal(hashPinned);
                }
            }
            finally
            {
                TrustNativeMethods.CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
            }
        }
        finally
        {
            TrustNativeMethods.CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
    }

    private static string ExtractSignerFromFile(string path)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        if (!TrustNativeMethods.CryptQueryObject(
                TrustNativeMethods.CertQueryObjectFile,
                path,
                TrustNativeMethods.CertQueryContentFlagPkcs7Signed | TrustNativeMethods.CertQueryContentFlagPkcs7SignedEmbed,
                TrustNativeMethods.CertQueryFormatFlagBinary,
                0,
                IntPtr.Zero,
                IntPtr.Zero,
                IntPtr.Zero,
                out IntPtr hStore,
                out IntPtr hMsg,
                IntPtr.Zero))
        {
            return string.Empty;
        }

        string signer = string.Empty;
        try
        {
            IntPtr certCtx = IntPtr.Zero;
            if (hMsg != IntPtr.Zero)
            {
                uint sz = 0;
                TrustNativeMethods.CryptMsgGetParam(hMsg, TrustNativeMethods.CmsgSignerInfoParam, 0, IntPtr.Zero, ref sz);
                if (sz > 0)
                {
                    IntPtr buf = Marshal.AllocHGlobal((int)sz);
                    try
                    {
                        if (TrustNativeMethods.CryptMsgGetParam(hMsg, TrustNativeMethods.CmsgSignerInfoParam, 0, buf, ref sz))
                        {
                            var si = Marshal.PtrToStructure<TrustNativeMethods.CMSG_SIGNER_INFO>(buf);
                            var ci = new TrustNativeMethods.CERT_INFO
                            {
                                Issuer = si.Issuer,
                                SerialNumber = si.SerialNumber
                            };
                            certCtx = TrustNativeMethods.CertFindCertificateInStore(
                                hStore,
                                TrustNativeMethods.X509AndPkcs7Encoding,
                                0,
                                TrustNativeMethods.CertFindSubjectCert,
                                ref ci,
                                IntPtr.Zero);
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(buf);
                    }
                }
            }

            if (certCtx == IntPtr.Zero && hStore != IntPtr.Zero)
            {
                certCtx = TrustNativeMethods.CertEnumCertificatesInStore(hStore, IntPtr.Zero);
            }

            if (certCtx != IntPtr.Zero)
            {
                try
                {
                    var nameBuf = new char[256];
                    uint n = TrustNativeMethods.CertGetNameStringW(
                        certCtx,
                        TrustNativeMethods.CertNameSimpleDisplayType,
                        0,
                        IntPtr.Zero,
                        nameBuf,
                        (uint)nameBuf.Length);
                    if (n > 1)
                    {
                        signer = new string(nameBuf, 0, (int)n - 1);
                    }
                }
                finally
                {
                    TrustNativeMethods.CertFreeCertificateContext(certCtx);
                }
            }
        }
        finally
        {
            if (hMsg != IntPtr.Zero) TrustNativeMethods.CryptMsgClose(hMsg);
            if (hStore != IntPtr.Zero) TrustNativeMethods.CertCloseStore(hStore, 0);
        }

        return signer;
    }

    public static (string Category, List<string> Reasons) ClassifyPathLocation(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return ("unknown", []);
        }

        var norm = Win32WindowHelper.NormalizeNtPath(path).ToLowerInvariant().Replace('/', '\\');
        var baseName = Path.GetFileName(norm);
        var reasons = new List<string>();

        var windir = (Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows").ToLowerInvariant().TrimEnd('\\');
        var sys32 = $"{windir}\\system32\\";
        var syswow = $"{windir}\\syswow64\\";
        const string winapps = @"\program files\windowsapps\";

        bool isSysDir = norm.StartsWith(sys32, StringComparison.Ordinal)
            || norm.StartsWith(syswow, StringComparison.Ordinal)
            || norm == $"{windir}\\explorer.exe";

        if (SystemCriticalNames.Contains(baseName) && !isSysDir && !norm.Contains(winapps, StringComparison.Ordinal))
        {
            reasons.Add($"Possível masquerading: '{baseName}' executando fora de System32/SysWOW64 ({path})");
            return ("suspicious_masquerade", reasons);
        }

        if (TempPathFragments.Any(frag => norm.Contains(frag, StringComparison.Ordinal)))
        {
            reasons.Add($"Executável rodando em diretório temporário/gravável pelo usuário ({path})");
            return ("user_temp", reasons);
        }

        if (norm.StartsWith(@"\\", StringComparison.Ordinal))
        {
            reasons.Add($"Executável rodando a partir de compartilhamento de rede UNC ({path})");
            return ("network_share", reasons);
        }

        if (isSysDir || norm.StartsWith($"{windir}\\", StringComparison.Ordinal) || norm.Contains(winapps, StringComparison.Ordinal))
        {
            return ("system", reasons);
        }

        if (norm.Contains(@"\program files\", StringComparison.Ordinal) || norm.Contains(@"\program files (x86)\", StringComparison.Ordinal))
        {
            return ("program_files", reasons);
        }

        return ("user", reasons);
    }

    public static (string Level, List<string> Reasons) AnalyzeCommandLine(string? image, string? cmdline, string? realCommand = null)
    {
        var parts = new[] { cmdline, realCommand }
            .Where(x => !string.IsNullOrWhiteSpace(x) && x != CorrelatorService.PendingCmdline);
        var combined = string.Join(' ', parts).Trim();
        if (string.IsNullOrEmpty(combined))
        {
            return ("none", []);
        }

        var reasons = new List<string>();
        var level = "none";

        foreach (var (rx, msg) in HighRiskCmdPatterns)
        {
            if (rx.IsMatch(combined))
            {
                reasons.Add(msg);
                level = "high_risk";
            }
        }

        foreach (var (rx, msg) in CautionCmdPatterns)
        {
            if (rx.IsMatch(combined))
            {
                reasons.Add(msg);
                if (level == "none") level = "caution";
            }
        }

        var lowCmd = combined.ToLowerInvariant().Replace('/', '\\');
        if (TempPathFragments.Any(frag => lowCmd.Contains(frag, StringComparison.Ordinal)))
        {
            reasons.Add("Linha de comando referencia arquivo em pasta temporária/AppData/Downloads");
            if (level == "none") level = "caution";
            if (ScriptExts.Any(ext => lowCmd.Contains(ext, StringComparison.Ordinal)))
            {
                level = "high_risk";
            }
        }

        var imgBase = Path.GetFileName(image ?? string.Empty);
        if (LolbinInterpreters.Contains(imgBase) && level == "none")
        {
            var tokens = combined.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length > 1)
            {
                reasons.Add($"Interpretador/LOLBin ({imgBase}) executando comando com argumentos");
                level = "caution";
            }
        }

        return (level, reasons);
    }

    public TrustResult Evaluate(
        string? exePath,
        string? image = null,
        string? cmdline = null,
        string? realCommand = null)
    {
        var sig = InspectExecutable(exePath);
        var (locCat, locReasons) = ClassifyPathLocation(exePath);
        var effImage = !string.IsNullOrEmpty(image) ? image : Path.GetFileName(exePath ?? string.Empty);
        var (cmdLevel, cmdReasons) = AnalyzeCommandLine(effImage, cmdline, realCommand);

        var reasons = new List<string>(locReasons.Count + cmdReasons.Count + 2);
        reasons.AddRange(locReasons);
        reasons.AddRange(cmdReasons);

        var signerLow = sig.Signer.ToLowerInvariant();
        bool isMs = sig.SignatureValid
            && (signerLow.Contains("microsoft", StringComparison.Ordinal)
                || (sig.SignatureSource == "catalog" && string.IsNullOrEmpty(signerLow)));

        string verdict;
        if (locCat is "suspicious_masquerade" or "network_share")
        {
            verdict = TrustVerdicts.Suspicious;
        }
        else if (sig.Signed && !sig.SignatureValid)
        {
            string errLbl = sig.StatusHex;
            if (sig.StatusHex.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                && uint.TryParse(sig.StatusHex[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint code)
                && TrustErrorNames.TryGetValue(code, out var knownName))
            {
                errLbl = knownName;
            }
            reasons.Add($"Assinatura digital inválida ou revogada ({errLbl})");
            verdict = TrustVerdicts.Suspicious;
        }
        else if (cmdLevel == "high_risk")
        {
            verdict = TrustVerdicts.Suspicious;
        }
        else if (!sig.SignatureValid)
        {
            if (!sig.Exists)
            {
                verdict = TrustVerdicts.Unknown;
                if (!string.IsNullOrWhiteSpace(exePath))
                {
                    var detail = !string.IsNullOrEmpty(sig.Error) ? $" ({sig.Error})" : string.Empty;
                    reasons.Add($"Caminho do executável não pôde ser verificado em disco{detail}");
                }
            }
            else if (locCat == "user_temp")
            {
                reasons.Add("Executável não assinado em diretório temporário");
                verdict = TrustVerdicts.Suspicious;
            }
            else
            {
                reasons.Add("Executável sem assinatura Authenticode válida");
                verdict = TrustVerdicts.Unsigned;
            }
        }
        else if (cmdLevel == "caution")
        {
            verdict = TrustVerdicts.LolbinCaution;
        }
        else if (locCat == "user_temp")
        {
            reasons.Add("Binário assinado executando a partir de pasta temporária");
            verdict = TrustVerdicts.LolbinCaution;
        }
        else if (isMs)
        {
            verdict = TrustVerdicts.TrustedMs;
        }
        else
        {
            verdict = TrustVerdicts.TrustedSigned;
        }

        if (!string.IsNullOrEmpty(sig.Error) && sig.Exists)
        {
            reasons.Add($"Diagnóstico de leitura/catálogo: {sig.Error}");
        }

        if (reasons.Count == 0)
        {
            if (verdict == TrustVerdicts.TrustedMs)
            {
                reasons.Add($"Assinado pela Microsoft ({sig.SignatureSource}) em diretório padrão");
            }
            else if (verdict == TrustVerdicts.TrustedSigned)
            {
                reasons.Add($"Assinatura Authenticode válida ({sig.Signer})");
            }
        }

        return new TrustResult
        {
            Verdict = verdict,
            Label = TrustVerdicts.LabelOf(verdict),
            Signed = sig.SignatureValid,
            SignatureSource = sig.SignatureSource,
            Signer = sig.Signer,
            StatusHex = sig.StatusHex,
            Sha256 = sig.Sha256,
            Location = locCat,
            Reasons = reasons
        };
    }
}
