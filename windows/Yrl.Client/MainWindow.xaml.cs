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
    private string? _appliedProfileId;
    private SavedRouteDraft? _appliedRoute;

    private readonly UiPreferenceSession _presentation;
    public MainWindow() : this((Application.Current as App)?.PresentationPreferences ?? new UiPreferenceSession(UiPreferenceStore.Default())) {}
    internal MainWindow(UiPreferenceSession presentation)
    {
        _presentation=presentation;
        InitializeComponent();
        foreach(var field in new[]{Host,TcpPort,UdpPort,SpaPort})field.TextChanged+=(_,_)=>{_appliedProfileId=null;_appliedRoute=null;ProfileDraftNotice.Visibility=Visibility.Collapsed;};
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
                126 => LocalUiText.T("Не найден компонент YRL или его зависимость. Проверьте комплект и Visual C++ x64.", "YRL component or dependency not found. Check the package and Visual C++ x64."),
                193 => LocalUiText.T("Компонент YRL не подходит этой сборке. Проверьте комплект Windows x64.", "YRL component is incompatible with this build. Check the Windows x64 package."),
                _ => LocalUiText.T("Не удалось загрузить компонент YRL. Подключение запрещено.", "Could not load the YRL component. Connection disabled.")
            };
        }
        catch
        {
            Status.Text = LocalUiText.T("Ключ устройства недоступен. Подключение запрещено.", "Device key unavailable. Connection disabled.");
        }
        finally
        {
            _starting = false;
            StartupView.Visibility = Visibility.Collapsed;
            ClientView.Visibility = Visibility.Visible;
            Busy(false);
        }
    }

    internal PreferencesWindow CreatePreferencesWindow()=>new(_presentation){Owner=this};
    private void Settings_Click(object sender,RoutedEventArgs e)=>CreatePreferencesWindow().ShowDialog();

    internal LocalProfileLabelsWindow CreateLocalProfileLabelsWindow(ProfileMetadataStore? store=null)
        =>new(store??ProfileMetadataStore.Default(),ApplySavedAddress){Owner=this};
    internal bool ApplySavedAddress(SavedRouteDraft route,string profileId)
    {
        // Explicit local form fill only; preserve the device identity, never
        // carry old trust pins/sign-in data to another address or connect.
        if(_starting||_busy||_session!=0)return false;
        GatePin.Clear();ExecutorPin.Clear();Account.Clear();Password.Clear();
        Host.Text=route.Host;TcpPort.Text=route.Tcp.ToString(System.Globalization.CultureInfo.InvariantCulture);
        UdpPort.Text=(route.Udp??0).ToString(System.Globalization.CultureInfo.InvariantCulture);SpaPort.Text=(route.Spa??0).ToString(System.Globalization.CultureInfo.InvariantCulture);
        AdvancedConnection.IsExpanded=true;
        ProfileDraftNotice.Text=LocalUiText.T("Сохранённый адрес загружен. Укажите проверенные ключи и данные входа заново. Подключение не выполнено.","Saved address loaded. Re-enter verified keys and sign-in details. Not connected.");
        ProfileDraftNotice.Visibility=Visibility.Visible;_appliedProfileId=profileId;_appliedRoute=route;return true;
    }
    private void ProfileLabels_Click(object sender,RoutedEventArgs e)
        =>CreateLocalProfileLabelsWindow().ShowDialog();

    internal LocalHistoryWindow CreateLocalHistoryWindow(ProfileMetadataStore? store=null)=>new(store??ProfileMetadataStore.Default()){Owner=this};
    private void History_Click(object sender,RoutedEventArgs e)=>CreateLocalHistoryWindow().ShowDialog();
    internal static bool RecordAcceptedHistory(ProfileMetadataStore store,string? profileId,SavedRouteDraft? route,long time)
    {
        try{var book=store.Load();store.Save(book.Record(profileId,route,time),book);return true;}
        catch(ProfileMetadataError){return false;}
    }

    private void About_Click(object sender, RoutedEventArgs e)
    {
        new AboutWindow { Owner = this }.ShowDialog();
    }

    private void LocalDesktopIllustration_Click(object sender, RoutedEventArgs e)
    {
        new LocalDesktopIllustrationWindow { Owner = this }.ShowDialog();
    }

    private void LocalFilesPreview_Click(object sender, RoutedEventArgs e)
    {
        new LocalFilesPreviewWindow { Owner = this }.ShowDialog();
    }

    private void LocalDigestComparison_Click(object sender, RoutedEventArgs e)
    {
        new LocalDigestComparisonWindow { Owner = this }.ShowDialog();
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
            Status.Text = LocalUiText.T("Проверьте адрес и порты.", "Check the address and ports.");
            return false;
        }
        try { gate = Convert.FromHexString(GatePin.Text.Trim()); }
        catch (FormatException) { }
        if (gate.Length == 32) return true;
        Status.Text = LocalUiText.T("Введите закреплённый ключ Gatekeeper: 64 шестнадцатеричных символа.", "Enter the pinned Gatekeeper key: 64 hex characters.");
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
        Status.Text = LocalUiText.T("Проверка Gatekeeper…", "Checking Gatekeeper…");
        try
        {
            var result = await Task.Run(() =>
            {
                var secret = IdentityStore.LoadOrCreate();
                try { return Native.Probe(host, tcp, udp, spa, gate, secret, IdentityStore.ProfilePath); }
                finally { CryptographicOperations.ZeroMemory(secret); }
            });
            Status.Text = result == 0 ? LocalUiText.T("Gatekeeper подтвердил закреплённый ключ. Для проверки Executor войдите в учётную запись.", "Gatekeeper confirmed the pinned key. Sign in to check Executor.")
                : LocalUiText.T("Проверка шлюза не прошла. Проверьте маршрут, SPA, допуск устройства и ключ Gatekeeper.", "Gateway check failed. Check the route, SPA, device authorization and Gatekeeper key.");
        }
        catch { Status.Text = LocalUiText.T("Проверка шлюза не выполнена.", "Gateway check not completed."); }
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
            Status.Text = LocalUiText.T("Введите закреплённый ключ Executor и учётную запись.", "Enter the pinned Executor key and account.");
            return;
        }
        var host = Host.Text.Trim();
        var account = Account.Text.Trim();
        var historyId=_appliedProfileId;var historyRoute=_appliedRoute;
        if(historyRoute is not null&&(historyRoute.Host!=host||historyRoute.Tcp!=tcp||(historyRoute.Udp??0)!=udp||(historyRoute.Spa??0)!=spa)){historyId=null;historyRoute=null;}
        using SecureString secure = Password.SecurePassword;
        // The worker has an owned copy. Clear the widget before any asynchronous
        // work so even native/keystore exceptions cannot leave the old input.
        Password.Clear();
        Busy(true);
        Status.Text = LocalUiText.T("Подключение и проверка ключей…", "Connecting and verifying keys…");
        try
        {
            var result = await Task.Run(() =>
            {
                var secret = IdentityStore.LoadOrCreate();
                try { return Native.Connect(host, tcp, udp, spa, gate, executor, secret, account, secure, IdentityStore.ProfilePath); }
                finally { CryptographicOperations.ZeroMemory(secret); }
            });
            if (result > 0) {
                _session = result; Status.Text = LocalUiText.T("Подключено. Ключи Gatekeeper и Executor проверены, вход выполнен.", "Connected. Gatekeeper and Executor keys verified, signed in.");
                // Optional local presentation metadata, not a server receipt.
                if(!RecordAcceptedHistory(ProfileMetadataStore.Default(),historyId,historyRoute,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()))
                    Status.Text+=" · "+LocalUiText.T("История не подтверждена.","History not confirmed.");
            }
            else Status.Text = result == -3 ? LocalUiText.T("Сервер отклонил вход. Проверьте данные для входа. Если они верны, обратитесь к администратору сервера.", "Server refused sign-in. Check credentials; if correct, contact the server administrator.")
                : LocalUiText.T("Подключение отклонено. Проверьте сеть, SPA и закреплённые ключи.", "Connection refused. Check the network, SPA and pinned keys.");
        }
        catch { Status.Text = LocalUiText.T("Подключение не выполнено.", "Connection not completed."); }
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
        try { await EndClientSessionAsync(handle); Status.Text = LocalUiText.T("Отключено.", "Disconnected."); }
        catch { Status.Text = LocalUiText.T("Ошибка при завершении соединения.", "Error ending the connection."); }
        finally { Busy(false); }
    }

    private bool _closedAfterCleanup;
    private async void Window_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_starting)
        {
            e.Cancel = true;
            StartupStatus.Text = LocalUiText.T("Подготовка ключа ещё не завершена. Закройте окно после её завершения.", "Key preparation has not finished. Close after it completes.");
            return;
        }
        if (_closedAfterCleanup) return;
        if (!_busy && _session == 0 && _terminal == 0) return;
        e.Cancel = true;
        if (_busy)
        {
            Status.Text = LocalUiText.T("Дождитесь завершения текущей операции, затем закройте окно.", "Wait for the current operation to finish, then close the window.");
            return;
        }
        var handle = _session;
        _session = 0;
        Busy(true);
        try { await EndClientSessionAsync(handle); }
        catch { Status.Text = LocalUiText.T("Ошибка при завершении соединения.", "Error ending the connection."); }
        finally
        {
            _closedAfterCleanup = true;
            Close();
        }
    }
}
