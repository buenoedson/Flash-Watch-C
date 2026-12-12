using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using FlashWatch.ViewModels;

namespace FlashWatch.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private bool _forceClose;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        _viewModel = viewModel;
        DataContext = _viewModel;
        _viewModel.RequestCloseWindow += () =>
        {
            _forceClose = true;
            Close();
        };
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (_forceClose)
        {
            base.OnClosing(e);
            return;
        }

        if (!_viewModel.BeginClose())
        {
            e.Cancel = true;
            return;
        }

        base.OnClosing(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        _viewModel.Dispose();
        base.OnClosed(e);
    }

    private void LimitTextBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            _viewModel.ApplyLimitFromText();
        }
    }

    private void Thumbnail_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        _viewModel.OpenThumbnailCommand.Execute(null);
    }
}
