using System.Text;
using System.Windows;
using System.Windows.Input;

namespace Yrl.Client;

public partial class MainWindow
{
    private const int MaxTranscript = 128 * 1024;
    private long _terminal;
    private CancellationTokenSource? _terminalCancel;
    private Task? _terminalPump;
    private bool _terminalEnded;
    private bool _terminalWriting;
    private bool _terminalResizing;

    private void SetTerminalControls()
    {
        bool hasTerminal = _terminal != 0;
        OpenTerminalButton.IsEnabled = !_busy && _session != 0 && !hasTerminal;
        CloseTerminalButton.IsEnabled = !_busy && hasTerminal;
        TerminalInput.IsEnabled = !_busy && hasTerminal && !_terminalEnded && !_terminalWriting;
        InterruptTerminalButton.IsEnabled = TerminalInput.IsEnabled;
        ResizeTerminalButton.IsEnabled = !_busy && hasTerminal && !_terminalEnded && !_terminalResizing;
    }

    private async void OpenTerminal_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _session == 0 || _terminal != 0) return;
        long session = _session;
        Busy(true);
        try
        {
            var handle = await Task.Run(() => Native.TerminalOpen(session, 24, 80));
            if (handle <= 0) { Status.Text = "Терминал не открылся."; return; }
            _terminal = handle;
            _terminalEnded = false;
            TerminalOutput.Clear();
            TerminalInput.Clear();
            TerminalRows.Text = "24";
            TerminalColumns.Text = "80";
            TerminalPanel.Visibility = Visibility.Visible;
            var stop = new CancellationTokenSource();
            _terminalCancel = stop;
            _terminalPump = Task.Run(() => ReadTerminalAsync(handle, stop.Token));
            Status.Text = "Канал терминала открыт. Ожидание вывода.";
        }
        catch { Status.Text = "Терминал недоступен для этой версии клиента."; }
        finally { Busy(false); }
    }

    private async Task ReadTerminalAsync(long handle, CancellationToken stop)
    {
        var bytes = new byte[Native.TerminalReadCapacity];
        var chars = new char[Encoding.UTF8.GetMaxCharCount(bytes.Length)];
        var decoder = Encoding.UTF8.GetDecoder();
        try
        {
            while (!stop.IsCancellationRequested)
            {
                int n = Native.TerminalRead(handle, bytes, (nuint)bytes.Length);
                if (n < 0 || n > bytes.Length) break;
                if (n == 0) continue;
                int length = decoder.GetChars(bytes, 0, n, chars, 0, false);
                if (length == 0) continue;
                // Plain transcript only: never execute control sequences received from the peer.
                var text = new string(chars, 0, length);
                await Dispatcher.InvokeAsync(() =>
                {
                    if (stop.IsCancellationRequested || _terminal != handle) return;
                    TerminalOutput.AppendText(text);
                    var value = TerminalOutput.Text;
                    if (value.Length > MaxTranscript)
                    {
                        int first = value.Length - MaxTranscript;
                        if (char.IsLowSurrogate(value[first])) first++;
                        TerminalOutput.Text = value[first..];
                    }
                    TerminalOutput.ScrollToEnd();
                });
            }
        }
        catch (Exception) when (stop.IsCancellationRequested) { }
        catch { /* Expose a generic error; do not log the received stream. */ }
        await Dispatcher.InvokeAsync(() =>
        {
            if (stop.IsCancellationRequested || _terminal != handle) return;
            _terminalEnded = true;
            Status.Text = "Вывод терминала завершён. Закройте терминал перед повторным открытием.";
            SetTerminalControls();
        });
    }

    private async Task EndClientSessionAsync(long session)
    {
        try { await EndTerminalAsync(); }
        finally { if (session != 0) await Task.Run(() => Native.Disconnect(session)); }
    }

    private async Task EndTerminalAsync()
    {
        long handle = _terminal;
        _terminal = 0;
        _terminalEnded = false;
        var stop = _terminalCancel;
        var pump = _terminalPump;
        _terminalCancel = null;
        _terminalPump = null;
        stop?.Cancel();
        try
        {
            if (pump is not null) await pump;
        }
        finally
        {
            stop?.Dispose();
            try { if (handle != 0) await Task.Run(() => Native.TerminalClose(handle)); }
            finally
            {
                TerminalInput.Clear();
                TerminalOutput.Clear();
                TerminalPanel.Visibility = Visibility.Collapsed;
            }
        }
    }

    private async void ResizeTerminal_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _terminal == 0 || _terminalEnded || _terminalResizing) return;
        if (!TryPtyDimension(TerminalRows.Text, out var rows) ||
            !TryPtyDimension(TerminalColumns.Text, out var columns))
        {
            Status.Text = "Строки и столбцы должны быть целыми числами от 1 до 500.";
            return;
        }
        var handle = _terminal;
        _terminalResizing = true;
        SetTerminalControls();
        try
        {
            int result = await Task.Run(() => Native.TerminalResize(handle, rows, columns));
            if (_terminal == handle && !_terminalEnded)
                Status.Text = result == 0
                    ? $"Запрошен размер PTY: {rows} × {columns}."
                    : "Не удалось отправить новый размер PTY.";
        }
        catch
        {
            if (_terminal == handle && !_terminalEnded) Status.Text = "Изменение размера PTY недоступно.";
        }
        finally
        {
            _terminalResizing = false;
            SetTerminalControls();
        }
    }

    private static bool TryPtyDimension(string text, out ushort value) =>
        ushort.TryParse(text, System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out value)
            && value is >= 1 and <= 500;

    private async void CloseTerminal_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _terminal == 0) return;
        Busy(true);
        try { await EndTerminalAsync(); Status.Text = "Терминал закрыт."; }
        catch { Status.Text = "Не удалось штатно закрыть терминал."; }
        finally { Busy(false); }
    }

    private async void TerminalInput_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || !TerminalInput.IsEnabled) return;
        e.Handled = true;
        var input = Encoding.UTF8.GetBytes(TerminalInput.Text + "\n");
        TerminalInput.Clear();
        await WriteTerminalAsync(input);
        if (TerminalInput.IsEnabled) TerminalInput.Focus();
    }

    private async void InterruptTerminal_Click(object sender, RoutedEventArgs e) =>
        await WriteTerminalAsync(new byte[] { 3 });

    private async Task WriteTerminalAsync(byte[] input)
    {
        if (_busy || _terminal == 0 || _terminalEnded || _terminalWriting) return;
        var handle = _terminal;
        _terminalWriting = true;
        SetTerminalControls();
        try
        {
            int result = await Task.Run(() => Native.TerminalWrite(handle, input, (nuint)input.Length));
            if (result != 0 && _terminal == handle) Status.Text = "Терминал не принял ввод.";
        }
        catch { if (_terminal == handle) Status.Text = "Ввод в терминал недоступен."; }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(input);
            _terminalWriting = false;
            SetTerminalControls();
        }
    }
}
