using System.Security;
using System.Security.Cryptography;
using System.Windows;

namespace Yrl.Client;

public partial class MainWindow : Window
{
    private long _session;
    private bool _busy;
    private bool _identityReady;
    private bool _starting = true;

    public MainWindow()
    {
        InitializeComponent();
        Busy(false);
        ContentRendered += InitializeDeviceAfterFirstRender;
    }

    private static string ReadDevicePublicKey()
    {
        Native.EnsureBridgeLoaded();
        var secret = IdentityStore.LoadOrCreate();
        try
        {
            var publicKey = new byte[32];
            if (Native.PublicIdentity(secret, publicKey) != 0) throw new InvalidOperationException();
            return Convert.ToHexString(publicKey).ToLowerInvariant();
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    private async void InitializeDeviceAfterFirstRender(object? sender, EventArgs e)
    {
        ContentRendered -= InitializeDeviceAfterFirstRender;
        try
        {
            DeviceKey.Text = await Task.Run(ReadDevicePublicKey);
            _identityReady = true;
        }
        catch (Native.BridgeLoadException e2)
        {
            Status.Text = e2.Win32Code switch
            {
                126 => "Не найден компонент YRL или его зависимость. Проверьте комплект и Visual C++ x64.",
                193 => "Компонент YRL не подходит этой сборке. Проверьте комплект Windows x64.",
                _ => "Не удалось загрузить компонент YRL. Подключение запрещено."
            };
        }
        catch
        {
            Status.Text = "Ключ устройства недоступен. Подключение запрещено.";
        }
        finally
        {
            _starting = false;
            StartupView.Visibility = Visibility.Collapsed;
            ClientView.Visibility = Visibility.Visible;
            Busy(false);
        }
    }

    private void About_Click(object sender, RoutedEventArgs e)
    {
        new AboutWindow { Owner = this }.ShowDialog();
    }

    private bool ReadRoute(out ushort tcp, out ushort udp, out ushort spa, out byte[] gate)
    {
        gate = Array.Empty<byte>();
        tcp = udp = spa = 0;
        if (string.IsNullOrWhiteSpace(Host.Text) || Host.Text.Length > 253 ||
            !ushort.TryParse(TcpPort.Text, out tcp) || tcp == 0 ||
            !ushort.TryParse(UdpPort.Text, out udp) ||
            !ushort.TryParse(SpaPort.Text, out spa))
        {
            Status.Text = "Проверьте адрес и порты.";
            return false;
        }
        try { gate = Convert.FromHexString(GatePin.Text.Trim()); }
        catch (FormatException) { }
        if (gate.Length == 32) return true;
        Status.Text = "Введите закреплённый ключ Gatekeeper: 64 шестнадцатеричных символа.";
        return false;
    }

    private void Busy(bool busy)
    {
        _busy = busy;
        bool connected = _session != 0;
        bool canEdit = _identityReady && !busy && !connected;
        // Keep the real route and pins visible/copyable, but do not let an edit
        // suggest that the already authenticated connection changed endpoints.
        Host.IsReadOnly = TcpPort.IsReadOnly = UdpPort.IsReadOnly = SpaPort.IsReadOnly =
            GatePin.IsReadOnly = ExecutorPin.IsReadOnly = Account.IsReadOnly = !canEdit;
        Password.IsEnabled = canEdit;
        ProbeButton.IsEnabled = ConnectButton.IsEnabled = canEdit;
        DisconnectButton.IsEnabled = OpenFilesButton.IsEnabled = !busy && connected;
        ConnectionHint.Visibility = connected ? Visibility.Visible : Visibility.Collapsed;
        SetTerminalControls();
    }

    private async void Probe_Click(object sender, RoutedEventArgs e)
    {
        if (!_identityReady || _busy || _session != 0 || !ReadRoute(out var tcp, out var udp, out var spa, out var gate)) return;
        var host = Host.Text.Trim();
        Busy(true);
        Status.Text = "Проверка Gatekeeper…";
        try
        {
            var result = await Task.Run(() =>
            {
                var secret = IdentityStore.LoadOrCreate();
                try { return Native.Probe(host, tcp, udp, spa, gate, secret, IdentityStore.ProfilePath); }
                finally { CryptographicOperations.ZeroMemory(secret); }
            });
            Status.Text = result == 0 ? "Gatekeeper подтвердил закреплённый ключ. Для проверки Executor войдите в учётную запись."
                : "Проверка шлюза не прошла. Проверьте маршрут, SPA, допуск устройства и ключ Gatekeeper.";
        }
        catch { Status.Text = "Проверка шлюза не выполнена."; }
        finally { Busy(false); }
    }

    private async void Connect_Click(object sender, RoutedEventArgs e)
    {
        if (!_identityReady || _busy || _session != 0 || !ReadRoute(out var tcp, out var udp, out var spa, out var gate)) return;
        byte[] executor;
        try { executor = Convert.FromHexString(ExecutorPin.Text.Trim()); }
        catch (FormatException) { executor = Array.Empty<byte>(); }
        if (executor.Length != 32 || string.IsNullOrWhiteSpace(Account.Text) || Account.Text.Length > 64)
        {
            Status.Text = "Введите закреплённый ключ Executor и учётную запись.";
            return;
        }
        var host = Host.Text.Trim();
        var account = Account.Text.Trim();
        using SecureString secure = Password.SecurePassword;
        // The worker has an owned copy. Clear the widget before any asynchronous
        // work so even native/keystore exceptions cannot leave the old input.
        Password.Clear();
        Busy(true);
        Status.Text = "Подключение и проверка ключей…";
        try
        {
            var result = await Task.Run(() =>
            {
                var secret = IdentityStore.LoadOrCreate();
                try { return Native.Connect(host, tcp, udp, spa, gate, executor, secret, account, secure, IdentityStore.ProfilePath); }
                finally { CryptographicOperations.ZeroMemory(secret); }
            });
            if (result > 0) { _session = result; Status.Text = "Подключено. Ключи Gatekeeper и Executor проверены, вход выполнен."; }
            else Status.Text = result == -3 ? "Сервер отклонил вход. Проверьте данные для входа. Если они верны, обратитесь к администратору сервера."
                : "Подключение отклонено. Проверьте сеть, SPA и закреплённые ключи.";
        }
        catch { Status.Text = "Подключение не выполнено."; }
        finally
        {
            Busy(false);
            if (_session == 0 && IsActive) Password.Focus();
        }
    }

    private void OpenFiles_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _session == 0) return;
        new FilesWindow(_session) { Owner = this }.ShowDialog();
    }

    private async void Disconnect_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _session == 0) return;
        var handle = _session;
        _session = 0;
        Busy(true);
        try { await EndClientSessionAsync(handle); Status.Text = "Отключено."; }
        catch { Status.Text = "Ошибка при завершении соединения."; }
        finally { Busy(false); }
    }

    private bool _closedAfterCleanup;
    private async void Window_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_starting)
        {
            e.Cancel = true;
            StartupStatus.Text = "Подготовка ключа ещё не завершена. Закройте окно после её завершения.";
            return;
        }
        if (_closedAfterCleanup) return;
        if (!_busy && _session == 0 && _terminal == 0) return;
        e.Cancel = true;
        if (_busy)
        {
            Status.Text = "Дождитесь завершения текущей операции, затем закройте окно.";
            return;
        }
        var handle = _session;
        _session = 0;
        Busy(true);
        try { await EndClientSessionAsync(handle); }
        catch { Status.Text = "Ошибка при завершении соединения."; }
        finally
        {
            _closedAfterCleanup = true;
            Close();
        }
    }
}
