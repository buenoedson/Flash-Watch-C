using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using FlashWatch.Models;
using FlashWatch.Native;

namespace FlashWatch.Services;

/// <summary>Gravador JSONL append-only thread-safe em UTF-8 sem BOM com Flush imediato por linha.</summary>
public sealed class JsonlSessionWriter : IDisposable
{
    public const string FileName = "eventos.jsonl";

    private static readonly Encoding Utf8NoBom = new UTF8Encoding(false);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false
    };

    private readonly StreamWriter _writer;
    private readonly object _lock = new();
    private bool _closed;

    public JsonlSessionWriter(string path)
    {
        FilePath = path;
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);
        _writer = new StreamWriter(fs, Utf8NoBom) { NewLine = "\n" };
    }

    public string FilePath { get; }
    public int Count { get; private set; }
    public bool Closed
    {
        get
        {
            lock (_lock)
            {
                return _closed;
            }
        }
    }

    public void Write(Dictionary<string, object?> record)
    {
        var rec = new Dictionary<string, object?>(record, StringComparer.Ordinal)
        {
            ["schema_version"] = AppConfig.SchemaVersion
        };

        if (!rec.ContainsKey("t_ft") || rec["t_ft"] is null)
        {
            rec["t_ft"] = FileTimeHelper.NowFileTime();
        }
        if (!rec.ContainsKey("t_mono_ns") || rec["t_mono_ns"] is null)
        {
            rec["t_mono_ns"] = (long)(Stopwatch.GetTimestamp() * (1_000_000_000.0 / Stopwatch.Frequency));
        }

        var line = JsonSerializer.Serialize(rec, JsonOptions);

        lock (_lock)
        {
            if (_closed)
            {
                throw new ObjectDisposedException(nameof(JsonlSessionWriter));
            }
            _writer.WriteLine(line);
            _writer.Flush();
            Count++;
        }
    }

    public void Close()
    {
        lock (_lock)
        {
            if (!_closed)
            {
                _writer.Flush();
                _writer.Dispose();
                _closed = true;
            }
        }
    }

    public void Dispose() => Close();
}
