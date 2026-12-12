using System.Text;
using FlashWatch.Cli;
using FlashWatch.Native;

namespace FlashWatch;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (!CliRunner.TryParse(args, out var opts, out var parseError))
        {
            using var _ = AttachParentConsoleScope.Enter();
            Console.Error.WriteLine($"Erro de argumento: {parseError}");
            return 2;
        }

        if (opts.IsCliMode)
        {
            using var _ = AttachParentConsoleScope.Enter();
            return CliRunner.RunAsync(opts).GetAwaiter().GetResult();
        }

        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("FlashWatch requer Windows 10/11.");
            return 2;
        }

        Win32WindowHelper.SetDpiAwareness();
        var app = new App();
        app.InitializeComponent();
        app.RunGui(opts.ToConfig());
        return 0;
    }

    private sealed class AttachParentConsoleScope : IDisposable
    {
        private readonly bool _attached;

        private AttachParentConsoleScope(bool attached) => _attached = attached;

        public static AttachParentConsoleScope Enter()
        {
            if (OperatingSystem.IsWindows() && !Console.IsOutputRedirected && !Console.IsErrorRedirected)
            {
                bool attached = NativeMethods.AttachConsole(NativeMethods.AttachParentProcess);
                if (attached)
                {
                    Console.OutputEncoding = new UTF8Encoding(false);
                }
                return new AttachParentConsoleScope(attached);
            }
            if (!OperatingSystem.IsWindows() || Console.IsOutputRedirected)
            {
                try
                {
                    var utf8 = new System.Text.UTF8Encoding(false);
                    Console.SetOut(new System.IO.StreamWriter(Console.OpenStandardOutput(), utf8) { AutoFlush = true });
                    Console.SetError(new System.IO.StreamWriter(Console.OpenStandardError(), utf8) { AutoFlush = true });
                }
                catch { }
            }
            return new AttachParentConsoleScope(false);
        }

        public void Dispose()
        {
            try { Console.Out.Flush(); } catch { }
            try { Console.Error.Flush(); } catch { }
            if (_attached && OperatingSystem.IsWindows())
            {
                NativeMethods.FreeConsole();
            }
        }
    }
}
