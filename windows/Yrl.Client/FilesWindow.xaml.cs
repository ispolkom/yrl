using System;
using System.Globalization;
using System.Diagnostics;
using System.ComponentModel;
using System.Text;
using Microsoft.Win32;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace Yrl.Client;

public partial class FilesWindow : Window
{
    private readonly long _session;
    private RemoteDirectorySnapshot? _current;
    private bool _reading;
    private bool _createOnly;
    private bool _transportReady = true;
    private readonly DispatcherTimer _transportTimer = new() { Interval = TimeSpan.FromMilliseconds(300) };
    private bool _closed;
    private bool _started;
    private long _download;
    private bool _cancelRequested;
    private bool _finishThenClose;
    private const ulong MaximumDownloadSize = 512UL * 1024 * 1024;

    private sealed record DisplayRow(RemoteDirectoryEntry Entry)
    {
        public string Name => Entry.DisplayName;
        public string Type => Entry.Kind switch
        {
            RemoteEntryKind.File => LocalUiText.T("Файл", "File"),
            RemoteEntryKind.Directory => LocalUiText.T("Папка", "Folder"),
            RemoteEntryKind.Symlink => LocalUiText.T("Ссылка", "Link"),
            _ => LocalUiText.T("Прочее", "Other"),
        };
        public string Bytes => Entry.Kind == RemoteEntryKind.File
            ? Entry.Size.ToString(CultureInfo.CurrentCulture)
            : "";
    }

    internal FilesWindow(long session)
    {
        _session = session;
        InitializeComponent();
        UploadButton.Content = LocalUiText.T("Отправить…", "Send…");
        _transportTimer.Tick += (_, _) => ReadTransport();
        UpdateControls();
    }

    private void UpdateControls()
    {
        bool available = !_reading && _download == 0 && _transportReady;
        UploadButton.IsEnabled = available && _createOnly && _current is not null;
        UploadButton.ToolTip = _createOnly ? null : LocalUiText.T(
            "Сервер не подтвердил сохранение без замены.", "The server did not confirm create-only saving.");
        HomeButton.IsEnabled = available;
        UpButton.IsEnabled = available && _current is not null &&
            !_current.RawPath.AsSpan().SequenceEqual("/"u8);
        RefreshButton.IsEnabled = available;
        // Keep the list readable and scrollable while actions are unavailable.
        // Transfer identity is the byte path captured on Start, not later selection.
        EnterButton.IsEnabled = available &&
            DirectoryRows.SelectedItem is DisplayRow { Entry.Kind: RemoteEntryKind.Directory };
        DownloadButton.IsEnabled = available &&
            DirectoryRows.SelectedItem is DisplayRow { Entry: { Kind: RemoteEntryKind.File, Size: <= MaximumDownloadSize } };
        DownloadButton.ToolTip = DirectoryRows.SelectedItem is DisplayRow
            { Entry: { Kind: RemoteEntryKind.File, Size: > MaximumDownloadSize } }
            ? LocalUiText.T("Этот файл больше предела предварительной версии (512 МиБ).", "This file exceeds the preview limit (512 MiB).") : null;
    }

    private async Task ReadAsync(byte[] path)
    {
        if (_closed || _reading || _download != 0 || !_transportReady) return;
        _reading = true;
        Result.Text = LocalUiText.T("Читаю каталог…", "Reading directory…");
        UpdateControls();
        try
        {
            var (code, snapshot) = await Task.Run(() =>
            {
                var outBytes = new byte[RemoteDirectorySnapshot.BufferSize];
                int n = Native.DirectoryRead(_session, path, (nuint)path.Length,
                    outBytes, (nuint)outBytes.Length);
                return (n, n > 0
                    ? RemoteDirectorySnapshot.Parse(outBytes.AsSpan(0, n))
                    : null);
            });

            if (_closed) return;
            if (snapshot is null)
            {
                Result.Text = code switch
                {
                    -2 => LocalUiText.T("Сеанс больше не активен.", "Session no longer active."),
                    -4 => LocalUiText.T("Каталог превышает предел предварительного просмотра. Список не обновлён.", "Directory exceeds preview limit. Listing not updated."),
                    -5 => LocalUiText.T("Другой запрос каталога ещё выполняется.", "Another directory request is still in progress."),
                    _ => LocalUiText.T("Сервер не открыл каталог. Проверьте права или попробуйте ещё раз.", "Server could not open directory. Check permissions or try again."),
                };
                return;
            }
            _current = snapshot;
            PathDisplay.Text = RemoteDirectorySnapshot.DisplayBytes(snapshot.RawPath);
            DirectoryRows.ItemsSource = snapshot.Entries.Select(row => new DisplayRow(row)).ToArray();
            UpdateSelectionPath();
            Result.Text = snapshot.Entries.Length == 0 ? LocalUiText.T("Папка пуста.", "Folder is empty.") : LocalUiText.T($"Элементов: {snapshot.Entries.Length}", $"Items: {snapshot.Entries.Length}");
        }
        catch (EntryPointNotFoundException)
        {
            if (!_closed) Result.Text = LocalUiText.T("Эта сборка сетевого компонента не поддерживает просмотр файлов.", "This network component build does not support listing files.");
        }
        catch (Exception)
        {
            if (!_closed) Result.Text = LocalUiText.T("Не удалось прочитать список. Предыдущий снимок не изменён.", "Could not read listing. The previous snapshot is unchanged.");
        }
        finally
        {
            _reading = false;
            if (!_closed) UpdateControls();
        }
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        if (_started) return;
        _started = true;
        ReadTransport();
        _transportTimer.Start();
        _ = DiscoverUploadAsync();
        await ReadAsync("."u8.ToArray());
    }

    private async Task DiscoverUploadAsync()
    {
        try { _createOnly = await Task.Run(() => Native.CreateSupport(_session)) == 1; }
        catch (EntryPointNotFoundException) { _createOnly = false; }
        if (!_closed) UpdateControls();
    }

    private void ReadTransport()
    {
        int state;
        try { state = Native.TransportState(_session); }
        catch (EntryPointNotFoundException) { _transportTimer.Stop(); return; }
        _transportReady = state == 2;
        TransportStatus.Text = state switch
        {
            2 => LocalUiText.T("Подключено", "Connected"),
            1 => LocalUiText.T("Связь прервана · переподключение…", "Connection interrupted · reconnecting…"),
            _ => LocalUiText.T("Сеанс завершён", "Session ended"),
        };
        UpdateControls();
    }

    private async void Home_Click(object sender, RoutedEventArgs e) => await ReadAsync("."u8.ToArray());
    private async void Up_Click(object sender, RoutedEventArgs e)
    {
        if (_current is not null) await ReadAsync(_current.ParentPath());
    }
    private async void Refresh_Click(object sender, RoutedEventArgs e) =>
        await ReadAsync(_current?.RawPath ?? "."u8.ToArray());

    private async Task EnterSelectedAsync()
    {
        if (_reading || _download != 0 || _current is null ||
            DirectoryRows.SelectedItem is not DisplayRow { Entry.Kind: RemoteEntryKind.Directory } row)
            return;
        try { await ReadAsync(_current.ChildPath(row.Entry)); }
        catch (InvalidDataException) { if (!_closed) Result.Text = LocalUiText.T("Эта папка недоступна для просмотра.", "This folder is unavailable."); }
    }

    private async void Enter_Click(object sender, RoutedEventArgs e) => await EnterSelectedAsync();
    private async void Rows_DoubleClick(object sender, MouseButtonEventArgs e) => await EnterSelectedAsync();
    private static string DownloadResult(int code) => code switch
    {
        0 => LocalUiText.T("Файл проверен и сохранён. Другие файлы не заменены.", "File verified and saved. No other files replaced."),
        -1 => LocalUiText.T("Выберите обычное имя файла и локальную папку.", "Select a regular filename and a local folder."),
        -2 => LocalUiText.T("Сеанс больше не активен. Проверьте, сохранился ли файл, прежде чем повторять.", "Session no longer active. Check whether the file was saved before retrying."),
        -3 => LocalUiText.T("Достигнут предел одновременных загрузок.", "Concurrent download limit reached."),
        -4 => LocalUiText.T("Скачивание отменено. Файл не сохранён.", "Download cancelled. File not saved."),
        -5 => LocalUiText.T("Выберите обычную папку на локальном диске NTFS с профилем Windows.", "Select an ordinary folder on the local NTFS drive with the Windows profile."),
        -6 => LocalUiText.T("Файл не получен или не прошёл проверку. Проверьте права, размер и связь.", "File not received or verification failed. Check permissions, size and connection."),
        -7 => LocalUiText.T("Файл с таким именем уже есть. Он не изменён. Выберите другое имя.", "A file with this name exists. It was not changed. Choose a different name."),
        -8 => LocalUiText.T("Файл не сохранён. Проверьте свободное место и права на локальную папку.", "File not saved. Check free space and local folder permissions."),
        -9 => LocalUiText.T("Время скачивания истекло. Файл не сохранён.", "Download timed out. File not saved."),
        _ => LocalUiText.T("Результат сохранения неизвестен. Проверьте выбранную папку.", "Save outcome unknown. Inspect selected folder."),
    };

    private static string DownloadDetails(ulong done, ulong total, TransferEstimate? estimate)
    {
        var progress = LocalUiText.T($"{done:N0} из {total:N0} байт ({TransferRate.PayloadPercent(done, total)} %)", $"{done:N0} of {total:N0} bytes ({TransferRate.PayloadPercent(done, total)} %)");
        if (estimate is not { } stats) return progress;
        const double kib = 1024;
        const double mib = kib * 1024;
        string speed = stats.BytesPerSecond >= mib ? LocalUiText.T($"{stats.BytesPerSecond / mib:N1} МиБ/с", $"{stats.BytesPerSecond / mib:N1} MiB/s")
                     : stats.BytesPerSecond >= kib ? LocalUiText.T($"{stats.BytesPerSecond / kib:N1} КиБ/с", $"{stats.BytesPerSecond / kib:N1} KiB/s")
                     : LocalUiText.T($"{stats.BytesPerSecond:N0} Б/с", $"{stats.BytesPerSecond:N0} B/s");
        string eta = stats.SecondsRemaining >= 360_000 ? LocalUiText.T("> 100 ч", "> 100 h")
                   : TimeSpan.FromSeconds(Math.Ceiling(stats.SecondsRemaining)).ToString(@"d\.hh\:mm\:ss");
        if (eta.StartsWith("0.", StringComparison.Ordinal)) eta = eta[2..];
        return LocalUiText.T($"{progress}  ·  {speed}  ·  осталось ≈ {eta}", $"{progress}  ·  {speed}  ·  remaining ≈ {eta}");
    }

    private async void Download_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _reading || _download != 0 || _current is null ||
            DirectoryRows.SelectedItem is not DisplayRow { Entry: { Kind: RemoteEntryKind.File, Size: <= MaximumDownloadSize } } row)
            return;
        try
        {
            var path = _current.ChildPath(row.Entry);
            var dialog = new SaveFileDialog {
                Title = LocalUiText.T("Скачать файл в выбранную папку", "Download file to selected folder"),
                FileName = "download", AddExtension = false, CheckPathExists = true,
                OverwritePrompt = false, ValidateNames = true,
            };
            if (dialog.ShowDialog(this) != true) return;
            DownloadFileName.Text = row.Name;
            SetTransferDirection(false);
            TransferCard.Visibility = Visibility.Visible;
            var target = new UTF8Encoding(false, true).GetBytes(dialog.FileName);
            long handle = Native.DownloadStart(_session, path, (nuint)path.Length, target, (nuint)target.Length);
            if (handle <= 0)
            {
                DownloadStatus.Text = DownloadResult((int)handle);
                return;
            }
            await TrackTransferAsync(handle, false);
        }
        catch (EntryPointNotFoundException)
        {
            DownloadFileName.Text = row.Name;
            TransferCard.Visibility = Visibility.Visible;
            DownloadStatus.Text = LocalUiText.T("Эта сборка сетевого компонента не поддерживает скачивание.", "This network component build does not support downloads.");
        }
        catch (Exception)
        {
            DownloadFileName.Text = row.Name;
            TransferCard.Visibility = Visibility.Visible;
            RequestCancel();
            DownloadStatus.Text = LocalUiText.T("Результат сохранения неизвестен. Проверьте выбранную папку.", "Save outcome unknown. Inspect selected folder.");
        }
        finally
        {
            _download = 0;
            if (!_closed)
            {
                DownloadBytes.Visibility = Visibility.Collapsed;
                DownloadProgress.Visibility = Visibility.Collapsed;
                CancelDownloadButton.Visibility = Visibility.Collapsed;
                UpdateControls();
            }
        }
    }

    private async Task<int> TrackTransferAsync(long handle, bool upload)
    {
        SetTransferDirection(upload);
        _download = handle;
        _cancelRequested = false;
        _finishThenClose = false;
        DownloadProgress.IsIndeterminate = true;
        DownloadBytes.Text = "";
        DownloadBytes.Visibility = Visibility.Visible;
        DownloadProgress.Visibility = Visibility.Visible;
        CancelDownloadButton.Visibility = Visibility.Visible;
        CancelDownloadButton.IsEnabled = true;
        DownloadStatus.Text = TransferPhase(upload, false);
        var timing = Stopwatch.StartNew();
        var rate = new TransferRate();
        UpdateControls();
        while (true)
        {
            int state = Native.DownloadPoll(_session, handle, out var done, out var total);
            if (state <= 0)
            {
                DownloadStatus.Text = upload ? UploadResult(state) : DownloadResult(state);
                if (_finishThenClose && (upload || state == -4))
                {
                    _download = 0;
                    Close();
                }
                return state;
            }
            if (state == 2)
            {
                CancelDownloadButton.IsEnabled = false;
                DownloadProgress.IsIndeterminate = true;
                SetDownloadStatus(LocalUiText.T("Завершаю сохранение…", "Completing save…"));
                DownloadBytes.Text = "";
            }
            else if (!_cancelRequested)
            {
                DownloadProgress.IsIndeterminate = total == 0 || done >= total;
                var estimate = rate.Observe(timing.Elapsed, done, total);
                if (total != 0)
                {
                    DownloadProgress.Value = Math.Min(100.0, done * 100.0 / total);
                    SetDownloadStatus(done >= total ? LocalUiText.T("Проверка и сохранение…", "Verifying and saving…") : TransferPhase(upload, true));
                    DownloadBytes.Text = done >= total ? "" : DownloadDetails(done, total, estimate);
                }
                else
                {
                    SetDownloadStatus(TransferPhase(upload, done != 0));
                    DownloadBytes.Text = done == 0 ? "" : LocalUiText.T($"{done:N0} байт", $"{done:N0} bytes");
                }
            }
            await Task.Delay(150);
        }
    }

    private void SetTransferDirection(bool upload)
    {
        TransferDirection.Text = upload
            ? LocalUiText.T("Устройство → Сервер", "Device → Server") : ShellUiText.ServerToDevice;
        CancelDownloadButton.Content = upload
            ? LocalUiText.T("Отменить отправку", "Cancel upload") : ShellUiText.CancelDownload;
        System.Windows.Automation.AutomationProperties.SetName(DownloadProgress, upload
            ? LocalUiText.T("Ход отправки", "Upload progress") : ShellUiText.DownloadProgress);
    }

    private static string TransferPhase(bool upload, bool started) => upload
        ? (started ? LocalUiText.T("Отправляю файл…", "Sending file…") : LocalUiText.T("Готовлю отправку…", "Preparing upload…"))
        : (started ? LocalUiText.T("Скачиваю файл…", "Downloading file…") : LocalUiText.T("Готовлю скачивание…", "Preparing download…"));

    private static string UploadResult(int code) => code switch
    {
        0 => LocalUiText.T("Файл сохранён на сервере.", "File saved on the server."),
        -7 => LocalUiText.T("Имя занято. Файл на сервере не заменён.", "Name already taken. The remote file was preserved."),
        -11 => LocalUiText.T("Сервер не подтвердил сохранение без замены.", "The server did not confirm create-only saving."),
        -3 => LocalUiText.T("Достигнут предел одновременных передач.", "Concurrent transfer limit reached."),
        -1 => LocalUiText.T("Локальный или удалённый путь недопустим.", "Local or remote path is invalid."),
        _ => LocalUiText.T("Итог отправки неизвестен. Проверьте каталог сервера перед повтором.", "Upload outcome unknown. Check the remote directory before retrying."),
    };

    private string? ChooseRemoteName()
    {
        var name = new TextBox { MaxLength = 255, Margin = new Thickness(12) };
        System.Windows.Automation.AutomationProperties.SetName(name,
            LocalUiText.T("Новое имя файла", "New file name"));
        var send = new Button { Content = LocalUiText.T("Отправить", "Send"), IsDefault = true, Margin = new Thickness(12, 0, 12, 12) };
        var body = new StackPanel();
        body.Children.Add(name);
        body.Children.Add(send);
        var dialog = new Window
        {
            Owner = this, Title = LocalUiText.T("Новое имя на сервере", "New name on the server"),
            Width = 370, SizeToContent = SizeToContent.Height, Content = body,
            ResizeMode = ResizeMode.NoResize, WindowStartupLocation = WindowStartupLocation.CenterOwner,
        };
        dialog.SetResourceReference(StyleProperty, "NodeWindowStyle");
        send.Click += (_, _) => dialog.DialogResult = true;
        name.Focus();
        return dialog.ShowDialog() == true ? name.Text : null;
    }

    private async void Upload_Click(object sender, RoutedEventArgs e)
    {
        if (!UploadButton.IsEnabled || _current is not { } catalog) return;
        var picker = new OpenFileDialog { CheckFileExists = true, DereferenceLinks = false,
            Title = LocalUiText.T("Файл для отправки", "Choose a file to send") };
        if (picker.ShowDialog(this) != true) return;
        if (ChooseRemoteName() is not { } name) return;
        await UploadAsync(catalog, picker.FileName, name);
    }

    private async Task UploadAsync(RemoteDirectorySnapshot catalog, string filename, string name)
    {
        if (_closed || _reading || _download != 0 || !_transportReady || !_createOnly ||
            !ReferenceEquals(_current, catalog)) return;
        TransferCard.Visibility = Visibility.Visible;
        SetTransferDirection(true);
        DownloadFileName.Text = name;
        DownloadStatus.Text = UploadResult(-1);
        if (name.Length == 0 || name is "." or ".." || name.Contains('/') || name.Contains('\0')) return;
        bool saved = false;
        try
        {
            var utf8 = new UTF8Encoding(false, true);
            var basename = utf8.GetBytes(name);
            if (basename.Length > 255) return;
            var remote = catalog.RawPath.Concat(catalog.RawPath[^1] == (byte)'/' ? Array.Empty<byte>() : "/"u8.ToArray())
                .Concat(basename).ToArray();
            var local = utf8.GetBytes(filename);
            long handle = Native.UploadStart(_session, remote, (nuint)remote.Length, local, (nuint)local.Length);
            if (handle <= 0) { DownloadStatus.Text = UploadResult((int)handle); return; }
            saved = await TrackTransferAsync(handle, true) == 0;
        }
        catch (EntryPointNotFoundException) { DownloadStatus.Text = UploadResult(-11); }
        catch (Exception) { RequestCancel(); DownloadStatus.Text = UploadResult(-10); }
        finally
        {
            _download = 0;
            if (!_closed)
            {
                DownloadBytes.Visibility = Visibility.Collapsed;
                DownloadProgress.Visibility = Visibility.Collapsed;
                CancelDownloadButton.Visibility = Visibility.Collapsed;
                UpdateControls();
            }
        }
        if (saved && !_closed) await ReadAsync(catalog.RawPath);
    }

    // Explicit, local-only selection. Do not read content, persist paths or
    // connect these entries to existing server operations.
    private void ChooseLocal_Click(object sender, RoutedEventArgs e)
    {
        if (_closed) return;
        try
        {
            var dialog = new OpenFileDialog {
                Title = LocalUiText.T("Выбрать локальные файлы для просмотра списка", "Choose local files to preview selection"),
                Multiselect = true, CheckFileExists = true, ValidateNames = true,
                DereferenceLinks = false,
            };
            if (dialog.ShowDialog(this) != true || _closed) return;
            var rows = LocalFileSelection.Describe(dialog.FileNames);
            LocalFiles.ItemsSource = rows;
            LocalFiles.SelectedIndex = rows.Length == 0 ? -1 : 0;
            ClearLocalButton.IsEnabled = rows.Length != 0;
            LocalSelectionStatus.Text = LocalFileSelection.Status(rows.Length,LocalUiText.IsEnglish(CultureInfo.CurrentUICulture));
        }
        catch (Exception)
        {
            if (!_closed) LocalSelectionStatus.Text = LocalUiText.T("Не удалось обновить локальный выбор.", "Could not update local selection.");
        }
    }

    private void ClearLocal_Click(object sender, RoutedEventArgs e)
    {
        LocalFiles.ItemsSource = null;
        ClearLocalButton.IsEnabled = false;
        LocalSelectionStatus.Text = LocalFileSelection.Status(0,LocalUiText.IsEnglish(CultureInfo.CurrentUICulture));
    }

    private void SetDownloadStatus(string text)
    {
        if (DownloadStatus.Text != text) DownloadStatus.Text = text;
    }

    private void RequestCancel()
    {
        if (_download == 0 || _cancelRequested) return;
        _cancelRequested = true;
        DownloadBytes.Text = "";
        CancelDownloadButton.IsEnabled = false;
        try
        {
            var state = Native.DownloadCancel(_session, _download);
            DownloadStatus.Text = state == 1 ? LocalUiText.T("Отменяю, дождитесь результата…", "Cancellation requested; wait for outcome…")
                : LocalUiText.T("Дожидаюсь результата сохранения…", "Waiting for save outcome…");
        }
        catch (EntryPointNotFoundException) { }
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (_download == 0) return;
        e.Cancel = true;
        _finishThenClose = true;
        RequestCancel();
    }

    private void CancelDownload_Click(object sender, RoutedEventArgs e) => RequestCancel();
    private void UpdateSelectionPath()
    {
        SelectionPath.Text = _current is not null && DirectoryRows.SelectedItem is DisplayRow row
            ? _current.DisplayChildPath(row.Entry) : "";
    }

    private void Rows_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        UpdateSelectionPath();
        UpdateControls();
    }
    private void Window_Closed(object? sender, EventArgs e)
    {
        _transportTimer.Stop();
        _closed = true;
    }
    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
