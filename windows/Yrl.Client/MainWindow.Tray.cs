using System.Diagnostics;
using System.Windows;
using Forms = System.Windows.Forms;

namespace Yrl.Client;

public partial class MainWindow
{
    private Forms.NotifyIcon? _notificationIcon;
    private Forms.ContextMenuStrip? _notificationMenu;
    private System.Drawing.Icon? _notificationImage;

    internal void AttachNotificationIcon()
    {
        if (_notificationIcon is not null) return;
        try
        {
            var resource = Application.GetResourceStream(
                new Uri("/Yrl.Client;component/Assets/Yrl.ico", UriKind.Relative));
            if (resource is null) return;
            using (var stream = resource.Stream)
            using (var loaded = new System.Drawing.Icon(stream))
                _notificationImage = (System.Drawing.Icon)loaded.Clone();

            _notificationMenu = new Forms.ContextMenuStrip();
            _notificationMenu.Items.Add(LocalUiText.T("Открыть YRL", "Open YRL"), null, (_, _) => PostTrayAction(exit: false));
            _notificationMenu.Items.Add(LocalUiText.T("Выход", "Exit"), null, (_, _) => PostTrayAction(exit: true));
            _notificationIcon = new Forms.NotifyIcon
            {
                Icon = _notificationImage,
                Text = "YANDI Remote Link (YRL)",
                ContextMenuStrip = _notificationMenu,
            };
            _notificationIcon.MouseDoubleClick += (_, args) =>
            {
                if (args.Button == Forms.MouseButtons.Left) PostTrayAction(exit: false);
            };
            _notificationIcon.Visible = true;
        }
        catch (Exception ex) when (ex is System.IO.IOException or ArgumentException or
                                   InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // The desktop window remains usable without the optional shell icon.
            DisposeNotificationIcon();
            Trace.TraceWarning("YRL notification-area icon unavailable.");
        }
    }

    private void PostTrayAction(bool exit)
    {
        // Leave the native menu callback before opening/closing any WPF window.
        _ = Dispatcher.InvokeAsync(() =>
        {
            if (_notificationIcon is null) return;
            var dialog = OwnedWindows.OfType<Window>().FirstOrDefault(w => w.IsVisible);
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            if (dialog is not null)
            {
                dialog.Activate();
                return;
            }

            Activate();
            if (exit) Close(); // Invokes Window_Closing, never Application.Shutdown().
        });
    }

    private void DisposeNotificationIcon()
    {
        var icon = _notificationIcon;
        _notificationIcon = null;
        icon?.Dispose(); // Also removes the shell icon before freeing its backing image.
        _notificationMenu?.Dispose();
        _notificationMenu = null;
        _notificationImage?.Dispose();
        _notificationImage = null;
    }

    protected override void OnClosed(EventArgs e)
    {
        DisposeNotificationIcon();
        base.OnClosed(e);
    }
}
