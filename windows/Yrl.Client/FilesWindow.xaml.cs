using System;
using System.Globalization;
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
        HomeButton.IsEnabled = !_reading;
        UpButton.IsEnabled = !_reading && _current is not null &&
            !_current.RawPath.AsSpan().SequenceEqual("/"u8);
        RefreshButton.IsEnabled = !_reading;
        DirectoryRows.IsEnabled = !_reading;
        EnterButton.IsEnabled = !_reading &&
            DirectoryRows.SelectedItem is DisplayRow { Entry.Kind: RemoteEntryKind.Directory };
    }

    private async Task ReadAsync(byte[] path)
    {
        if (_closed || _reading) return;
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
        if (_reading || _current is null ||
            DirectoryRows.SelectedItem is not DisplayRow { Entry.Kind: RemoteEntryKind.Directory } row)
            return;
        try { await ReadAsync(_current.ChildPath(row.Entry)); }
        catch (InvalidDataException) { if (!_closed) Result.Text = "Эта папка недоступна для просмотра."; }
    }

    private async void Enter_Click(object sender, RoutedEventArgs e) => await EnterSelectedAsync();
    private async void Rows_DoubleClick(object sender, MouseButtonEventArgs e) => await EnterSelectedAsync();
    private void Rows_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateControls();
    private void Window_Closed(object? sender, EventArgs e) => _closed = true;
    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
