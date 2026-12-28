using System;
using System.Windows;

namespace Yrl.Client;

// Local presentation, without native bridge, capture, input or network access.
public partial class LocalDesktopIllustrationWindow : Window
{
    private readonly LocalDesktopLayout _model = new();

    public LocalDesktopIllustrationWindow()
    {
        InitializeComponent();
        Refresh();
    }

    private void Refresh()
    {
        SampleDimensions size = _model.Dimensions;
        SampleSurface.Width = size.Width;
        SampleSurface.Height = size.Height;
        SampleLabel.Text = $"{LocalUiText.IllustrationSample} · {size.Width} × {size.Height}";
        SampleView.Visibility = _model.Running ? Visibility.Visible : Visibility.Collapsed;
        StoppedText.Visibility = _model.Running ? Visibility.Collapsed : Visibility.Visible;
        ToggleButton.Content = _model.Running ? LocalUiText.IllustrationStop : LocalUiText.IllustrationStart;
        StateText.Text = (_model.Running ? LocalUiText.IllustrationShown : LocalUiText.IllustrationStopped) + $" · {size.Label}";
    }

    private void Wide_Click(object sender, RoutedEventArgs e)
    {
        _model.Select(LocalDesktopAspect.Wide);
        Refresh();
    }

    private void Classic_Click(object sender, RoutedEventArgs e)
    {
        _model.Select(LocalDesktopAspect.Classic);
        Refresh();
    }

    private void Portrait_Click(object sender, RoutedEventArgs e)
    {
        _model.Select(LocalDesktopAspect.Portrait);
        Refresh();
    }

    private void Toggle_Click(object sender, RoutedEventArgs e)
    {
        if (_model.Running) _model.Stop();
        else _model.Start();
        Refresh();
    }

    private void Window_Deactivated(object? sender, EventArgs e)
    {
        _model.Stop();
        Refresh();
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
