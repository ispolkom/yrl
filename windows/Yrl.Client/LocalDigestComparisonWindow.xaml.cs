using System.Windows;

namespace Yrl.Client;

// No connection, NativeBridge, clipboard automation, disk access or logging.
public partial class LocalDigestComparisonWindow : Window
{
    public LocalDigestComparisonWindow()
    {
        InitializeComponent();
        FirstDigest.TextChanged += (_, _) => InvalidateResult();
        SecondDigest.TextChanged += (_, _) => InvalidateResult();
    }

    private void InvalidateResult() => ComparisonStatus.Text = LocalUiText.DigestIdle;

    private void Clear_Click(object sender, RoutedEventArgs e)
    {
        FirstDigest.Clear();
        SecondDigest.Clear();
        InvalidateResult();
    }

    private void Compare_Click(object sender, RoutedEventArgs e)
    {
        ComparisonStatus.Text = LocalDigestComparison.Compare(FirstDigest.Text, SecondDigest.Text) switch
        {
            DigestComparisonResult.Missing => LocalUiText.DigestMissing,
            DigestComparisonResult.InvalidFirst => LocalUiText.DigestInvalidFirst,
            DigestComparisonResult.InvalidSecond => LocalUiText.DigestInvalidSecond,
            DigestComparisonResult.Match => LocalUiText.DigestMatch,
            DigestComparisonResult.Mismatch => LocalUiText.DigestMismatch,
            _ => LocalUiText.DigestIdle,
        };
    }
}
