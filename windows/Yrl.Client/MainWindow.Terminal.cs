using System.Text;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;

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
        long opened = 0;
        Busy(true);
        try
        {
            var handle = await Task.Run(() => Native.TerminalOpen(session, 24, 80));
            if (handle <= 0) { Status.Text = LocalUiText.T("Терминал не открылся.", "Terminal did not open."); return; }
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
            Status.Text = LocalUiText.T("Канал терминала открыт. Ожидание вывода.", "Terminal channel open. Waiting for output.");
            opened = handle;
        }
        catch { Status.Text = LocalUiText.T("Терминал недоступен для этой версии клиента.", "Terminal unavailable in this client version."); }
        finally { Busy(false); }

        if (opened != 0)
        {
            // Wait for the newly visible panel to be laid out. Do not steal
            // focus after disconnect, an early terminal end or a window switch.
            _ = Dispatcher.InvokeAsync(() =>
            {
                if (_session != session || _terminal != opened || !IsActive || !TerminalInput.IsEnabled)
                    return;
                TerminalInput.BringIntoView();
                TerminalInput.Focus();
            }, DispatcherPriority.Loaded);
        }
    }

    private async Task ReadTerminalAsync(long handle, CancellationToken stop)
    {
        var bytes = new byte[Native.TerminalReadCapacity];
        var transcript = new TerminalTranscript(bytes.Length);
        try
        {
            while (!stop.IsCancellationRequested)
            {
                int n = Native.TerminalRead(handle, bytes, (nuint)bytes.Length);
                if (n == -1)
                {
                    // Output ended; replace a trailing incomplete UTF-8 scalar once.
                    await AppendTerminalOutputAsync(handle, stop, transcript.Complete());
                    break;
                }
                if (n < 0 || n > bytes.Length) break;
                if (n != 0)
                    await AppendTerminalOutputAsync(handle, stop, transcript.Append(bytes.AsSpan(0, n)));
            }
        }
        catch (Exception) when (stop.IsCancellationRequested) { }
        catch { /* Expose a generic error; do not log the received stream. */ }
        await Dispatcher.InvokeAsync(() =>
        {
            if (stop.IsCancellationRequested || _terminal != handle) return;
            _terminalEnded = true;
            Status.Text = LocalUiText.T("Вывод терминала завершён. Закройте терминал перед повторным открытием.", "Terminal output ended. Close the terminal before reopening.");
            SetTerminalControls();
        });
    }

    private async Task AppendTerminalOutputAsync(long handle, CancellationToken stop, string text)
    {
        if (text.Length == 0 || stop.IsCancellationRequested) return;
        // Plain transcript only: never execute control sequences received from the peer.
        await Dispatcher.InvokeAsync(() =>
        {
            if (stop.IsCancellationRequested || _terminal != handle) return;
            TerminalOutput.AppendText(text);
            var value = TerminalOutput.Text;
            var trimmed = TerminalTranscript.Trim(value, MaxTranscript);
            if (trimmed.Length != value.Length) TerminalOutput.Text = trimmed;
            TerminalOutput.ScrollToEnd();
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
            Status.Text = LocalUiText.T("Строки и столбцы должны быть целыми числами от 1 до 500.", "Rows and columns must be integers from 1 to 500.");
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
                    ? LocalUiText.T($"Запрошен размер PTY: {rows} × {columns}.", $"PTY size requested: {rows} × {columns}.")
                    : LocalUiText.T("Не удалось отправить новый размер PTY.", "Could not send PTY size request.");
        }
        catch
        {
            if (_terminal == handle && !_terminalEnded) Status.Text = LocalUiText.T("Изменение размера PTY недоступно.", "PTY resize unavailable.");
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
        try { await EndTerminalAsync(); Status.Text = LocalUiText.T("Терминал закрыт.", "Terminal closed."); }
        catch { Status.Text = LocalUiText.T("Не удалось штатно закрыть терминал.", "Could not close the terminal normally."); }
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
            if (result != 0 && _terminal == handle) Status.Text = LocalUiText.T("Терминал не принял ввод.", "Terminal did not accept input.");
        }
        catch { if (_terminal == handle) Status.Text = LocalUiText.T("Ввод в терминал недоступен.", "Terminal input unavailable."); }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(input);
            _terminalWriting = false;
            SetTerminalControls();
        }
    }
}
