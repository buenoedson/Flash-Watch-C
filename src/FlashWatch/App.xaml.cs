using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Threading;
using FlashWatch.Models;
using FlashWatch.ViewModels;
using FlashWatch.Views;

namespace FlashWatch;

public partial class App : Application
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(false);
    private MainViewModel? _mainViewModel;

    public App()
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
    }

    public void RunGui(AppConfig config)
    {
        _mainViewModel = new MainViewModel(config);
        var window = new MainWindow(_mainViewModel);
        MainWindow = window;
        window.Show();
        Run();
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        LogFatalError("ui.dispatcher", e.Exception);
        _mainViewModel?.Engine.EmergencyCleanup("dispatcher_unhandled_exception");

        MessageBox.Show(
            $"Erro inesperado na interface:\n{e.Exception.GetType().Name}: {e.Exception.Message}\n\nSessão ETW foi encerrada com segurança.",
            "FlashWatch — Erro Crítico",
            MessageBoxButton.OK,
            MessageBoxImage.Error);

        e.Handled = true;
        Shutdown(1);
    }

    private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception ex)
        {
            LogFatalError("app.domain", ex);
        }
        _mainViewModel?.Engine.EmergencyCleanup("domain_unhandled_exception");
    }

    private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        LogFatalError("task.unobserved", e.Exception);
        e.SetObserved();
    }

    private void LogFatalError(string where, Exception ex)
    {
        try
        {
            if (_mainViewModel?.Engine is { } engine)
            {
                engine.RecordError(where, $"{ex.GetType().Name}: {ex}");
            }
            else
            {
                var logDir = Path.Combine(AppContext.BaseDirectory, "logs");
                Directory.CreateDirectory(logDir);
                var logPath = Path.Combine(logDir, "crash.log");
                File.AppendAllText(logPath, $"[{DateTimeOffset.Now:O}] [{where}] {ex}\n", Utf8NoBom);
            }
        }
        catch
        {
        }
    }
}
