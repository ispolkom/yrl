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

namespace Yrl.Client;

public partial class FilesWindow : Window
{
    private readonly long _session;
    private RemoteDirectorySnapshot? _current;
    private bool _reading;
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
            RemoteEntryKind.File => "Файл",
            RemoteEntryKind.Directory => "Папка",
            RemoteEntryKind.Symlink => "Ссылка",
            _ => "Прочее",
        };
        public string Bytes => Entry.Kind == RemoteEntryKind.File
            ? Entry.Size.ToString(CultureInfo.CurrentCulture)
            : "";
    }

    internal FilesWindow(long session)
    {
        _session = session;
        InitializeComponent();
        UpdateControls();
    }

    private void UpdateControls()
    {
        bool available = !_reading && _download == 0;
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
            ? "Этот файл больше предела предварительной версии (512 МиБ)." : null;
    }

    private async Task ReadAsync(byte[] path)
    {
        if (_closed || _reading || _download != 0) return;
        _reading = true;
        Result.Text = "Читаю каталог…";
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
                    -2 => "Сеанс больше не активен.",
                    -4 => "Каталог превышает предел предварительного просмотра. Список не обновлён.",
                    -5 => "Другой запрос каталога ещё выполняется.",
                    _ => "Сервер не открыл каталог. Проверьте права или попробуйте ещё раз.",
                };
                return;
            }
            _current = snapshot;
            PathDisplay.Text = RemoteDirectorySnapshot.DisplayBytes(snapshot.RawPath);
            DirectoryRows.ItemsSource = snapshot.Entries.Select(row => new DisplayRow(row)).ToArray();
            UpdateSelectionPath();
            Result.Text = snapshot.Entries.Length == 0 ? "Папка пуста." : $"Элементов: {snapshot.Entries.Length}";
        }
        catch (EntryPointNotFoundException)
        {
            if (!_closed) Result.Text = "Эта сборка сетевого компонента не поддерживает просмотр файлов.";
        }
        catch (Exception)
        {
            if (!_closed) Result.Text = "Не удалось прочитать список. Предыдущий снимок не изменён.";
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
        await ReadAsync("."u8.ToArray());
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
        catch (InvalidDataException) { if (!_closed) Result.Text = "Эта папка недоступна для просмотра."; }
    }

    private async void Enter_Click(object sender, RoutedEventArgs e) => await EnterSelectedAsync();
    private async void Rows_DoubleClick(object sender, MouseButtonEventArgs e) => await EnterSelectedAsync();
    private static string DownloadResult(int code) => code switch
    {
        0 => "Файл проверен и сохранён. Другие файлы не заменены.",
        -1 => "Выберите обычное имя файла и локальную папку.",
        -2 => "Сеанс больше не активен. Проверьте, сохранился ли файл, прежде чем повторять.",
        -3 => "Достигнут предел одновременных загрузок.",
        -4 => "Скачивание отменено. Файл не сохранён.",
        -5 => "Выберите обычную папку на локальном диске NTFS с профилем Windows.",
        -6 => "Файл не получен или не прошёл проверку. Проверьте права, размер и связь.",
        -7 => "Файл с таким именем уже есть. Он не изменён. Выберите другое имя.",
        -8 => "Файл не сохранён. Проверьте свободное место и права на локальную папку.",
        -9 => "Время скачивания истекло. Файл не сохранён.",
        _ => "Результат сохранения неизвестен. Проверьте выбранную папку.",
    };

    private static string DownloadDetails(ulong done, ulong total, TransferEstimate? estimate)
    {
        var progress = $"{done:N0} из {total:N0} байт ({done * 100.0 / total:N0} %)";
        if (estimate is not { } stats) return progress;
        const double kib = 1024;
        const double mib = kib * 1024;
        string speed = stats.BytesPerSecond >= mib ? $"{stats.BytesPerSecond / mib:N1} МиБ/с"
                     : stats.BytesPerSecond >= kib ? $"{stats.BytesPerSecond / kib:N1} КиБ/с"
                     : $"{stats.BytesPerSecond:N0} Б/с";
        string eta = stats.SecondsRemaining >= 360_000 ? "> 100 ч"
                   : TimeSpan.FromSeconds(Math.Ceiling(stats.SecondsRemaining)).ToString(@"d\.hh\:mm\:ss");
        if (eta.StartsWith("0.", StringComparison.Ordinal)) eta = eta[2..];
        return $"{progress}  ·  {speed}  ·  осталось ≈ {eta}";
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
                Title = "Скачать файл в выбранную папку",
                FileName = "download", AddExtension = false, CheckPathExists = true,
                OverwritePrompt = false, ValidateNames = true,
            };
            if (dialog.ShowDialog(this) != true) return;
            DownloadFileName.Text = row.Name;
            TransferCard.Visibility = Visibility.Visible;
            var target = new UTF8Encoding(false, true).GetBytes(dialog.FileName);
            long handle = Native.DownloadStart(_session, path, (nuint)path.Length, target, (nuint)target.Length);
            if (handle <= 0)
            {
                DownloadStatus.Text = DownloadResult((int)handle);
                return;
            }
            _download = handle;
            _cancelRequested = false;
            _finishThenClose = false;
            DownloadProgress.IsIndeterminate = true;
            DownloadBytes.Text = "";
            DownloadBytes.Visibility = Visibility.Visible;
            DownloadProgress.Visibility = Visibility.Visible;
            CancelDownloadButton.Visibility = Visibility.Visible;
            CancelDownloadButton.IsEnabled = true;
            DownloadStatus.Text = "Готовлю скачивание…";
            var timing = Stopwatch.StartNew();
            var rate = new TransferRate();
            UpdateControls();
            while (true)
            {
                int state = Native.DownloadPoll(_session, handle, out var done, out var total);
                if (state <= 0)
                {
                    DownloadStatus.Text = DownloadResult(state);
                    if (state == -4 && _finishThenClose)
                    {
                        _download = 0;
                        Close();
                    }
                    break;
                }
                if (state == 2)
                {
                    CancelDownloadButton.IsEnabled = false;
                    DownloadProgress.IsIndeterminate = true;
                    SetDownloadStatus("Завершаю сохранение…");
                    DownloadBytes.Text = "";
                }
                else if (!_cancelRequested)
                {
                    DownloadProgress.IsIndeterminate = total == 0 || done >= total;
                    var estimate = rate.Observe(timing.Elapsed, done, total);
                    if (total != 0)
                    {
                        DownloadProgress.Value = Math.Min(100.0, done * 100.0 / total);
                        SetDownloadStatus(done >= total ? "Проверяю полученный файл…" : "Скачиваю файл…");
                        DownloadBytes.Text = done >= total ? "" : DownloadDetails(done, total, estimate);
                    }
                    else
                    {
                        SetDownloadStatus(done == 0 ? "Готовлю скачивание…" : "Скачиваю файл…");
                        DownloadBytes.Text = done == 0 ? "" : $"{done:N0} байт";
                    }
                }
                await Task.Delay(150);
            }
        }
        catch (EntryPointNotFoundException)
        {
            DownloadFileName.Text = row.Name;
            TransferCard.Visibility = Visibility.Visible;
            DownloadStatus.Text = "Эта сборка сетевого компонента не поддерживает скачивание.";
        }
        catch (Exception)
        {
            DownloadFileName.Text = row.Name;
            TransferCard.Visibility = Visibility.Visible;
            RequestCancel();
            DownloadStatus.Text = "Результат сохранения неизвестен. Проверьте выбранную папку.";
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
            DownloadStatus.Text = state == 1 ? "Отменяю, дождитесь результата…"
                : "Дожидаюсь результата сохранения…";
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
    private void Window_Closed(object? sender, EventArgs e) => _closed = true;
    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
