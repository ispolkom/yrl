using System.Windows;
using System.Security.Cryptography;
using System.IO;
using System.Text;

namespace Yrl.Client;

public partial class App : Application
{
    private ResourceDictionary? _nodeTheme;

    private void ApplyTheme()
    {
        if (SystemParameters.HighContrast)
        {
            if (_nodeTheme is not null) Resources.MergedDictionaries.Remove(_nodeTheme);
            _nodeTheme = null;
        }
        else if (_nodeTheme is null)
        {
            _nodeTheme = new ResourceDictionary { Source = new Uri("NodeTheme.xaml", UriKind.Relative) };
            Resources.MergedDictionaries.Add(_nodeTheme);
        }
    }

    private void OnSystemPreferenceChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SystemParameters.HighContrast))
            _ = Dispatcher.InvokeAsync(ApplyTheme);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SystemParameters.StaticPropertyChanged -= OnSystemPreferenceChanged;
        base.OnExit(e);
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.Length == 1 && (e.Args[0] == "--build-capabilities" || e.Args[0] == "build-capabilities"))
        {
            try
            {
                using var output = new StreamWriter(System.Console.OpenStandardOutput(), new UTF8Encoding(false));
                output.WriteLine(Native.BuildCapabilities());
                output.Flush();
                Shutdown(0);
            }
            catch { Shutdown(1); }
            return;
        }
        if (e.Args.Length == 1 && e.Args[0] == "--selftest-identity")
        {
            byte[]? first = null;
            byte[]? second = null;
            try
            {
                first = IdentityStore.LoadOrCreate();
                second = IdentityStore.LoadOrCreate();
                var publicKey = new byte[32];
                var good = first.Length == 32 && CryptographicOperations.FixedTimeEquals(first, second)
                    && Native.PublicIdentity(first, publicKey) == 0
                    && publicKey.Any(b => b != 0);
                Shutdown(good ? 0 : 1);
            }
            catch { Shutdown(1); }
            finally
            {
                if (first is not null) CryptographicOperations.ZeroMemory(first);
                if (second is not null) CryptographicOperations.ZeroMemory(second);
            }
            return;
        }
        ApplyTheme();
        SystemParameters.StaticPropertyChanged += OnSystemPreferenceChanged;
        var window = new MainWindow();
        window.Show();
        window.AttachNotificationIcon();
    }
}
