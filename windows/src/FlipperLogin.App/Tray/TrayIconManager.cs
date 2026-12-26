using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using FlipperLogin.Core.Models;

namespace FlipperLogin.App.Tray;

/// <summary>
/// Windows System Tray companion mirroring the GNOME Shell Extension:
/// live Green / Orange / Gray indicator icon, quick actions menu, and status notifications.
/// </summary>
public sealed class TrayIconManager : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly ToolStripMenuItem _statusItem;
    private readonly ToolStripMenuItem _unplugLockItem;

    private readonly Icon _greenIcon;
    private readonly Icon _orangeIcon;
    private readonly Icon _grayIcon;

    private DeviceMode _lastMode = DeviceMode.Disconnected;
    private bool _hasInitializedStatus;
    private bool _disposed;

    public event Action? OpenRequested;
    public event Action? TestLoginRequested;
    public event Action? LockNowRequested;
    public event Action<bool>? LockOnUnplugToggled;
    public event Action? ExitRequested;

    public TrayIconManager()
    {
        _greenIcon = CreateStatusIcon(Color.FromArgb(46, 194, 126));  // U2F Ready
        _orangeIcon = CreateStatusIcon(Color.FromArgb(255, 130, 0));  // Normal USB (Open U2F)
        _grayIcon = CreateStatusIcon(Color.FromArgb(135, 135, 135));  // Disconnected

        _statusItem = new ToolStripMenuItem("Flipper Zero: Disconnected") { Enabled = false };
        _unplugLockItem = new ToolStripMenuItem("Lock Screen on Unplug") { CheckOnClick = true };
        _unplugLockItem.Click += (_, _) => LockOnUnplugToggled?.Invoke(_unplugLockItem.Checked);

        var menu = new ContextMenuStrip();
        menu.Items.Add(_statusItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Open Flipper Login", null, (_, _) => OpenRequested?.Invoke());
        menu.Items.Add("Test Login", null, (_, _) => TestLoginRequested?.Invoke());
        menu.Items.Add("Lock Screen Now", null, (_, _) => LockNowRequested?.Invoke());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_unplugLockItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => ExitRequested?.Invoke());

        _notifyIcon = new NotifyIcon
        {
            Icon = _grayIcon,
            Text = "Flipper Login — Disconnected",
            ContextMenuStrip = menu,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => OpenRequested?.Invoke();
    }

    public void SetUnplugLockChecked(bool enabled)
    {
        _unplugLockItem.Checked = enabled;
    }

    public void UpdateStatus(FlipperStatus status, bool notifyOnChange)
    {
        if (_disposed) return;

        switch (status.Mode)
        {
            case DeviceMode.U2fReady:
            case DeviceMode.OtherFidoReady:
                _notifyIcon.Icon = _greenIcon;
                _statusItem.Text = $"{status.DisplayName} — U2F Ready";
                _notifyIcon.Text = TruncateTooltip($"Flipper Login — {status.DisplayName} (U2F Ready)");
                break;

            case DeviceMode.NormalUsb:
            case DeviceMode.Dfu:
                _notifyIcon.Icon = _orangeIcon;
                _statusItem.Text = $"{status.DisplayName} — Open U2F App";
                _notifyIcon.Text = TruncateTooltip($"Flipper Login — {status.DisplayName} (Open Apps → USB → U2F)");
                break;

            default:
                _notifyIcon.Icon = _grayIcon;
                _statusItem.Text = "Flipper Zero — Disconnected";
                _notifyIcon.Text = "Flipper Login — Disconnected";
                break;
        }

        if (_hasInitializedStatus && notifyOnChange && status.Mode != _lastMode)
        {
            if (status.IsU2fReady)
            {
                _notifyIcon.ShowBalloonTip(
                    2500,
                    "Flipper Login",
                    $"{status.DisplayName} is ready in U2F mode.",
                    ToolTipIcon.Info);
            }
            else if (status.Mode == DeviceMode.NormalUsb)
            {
                _notifyIcon.ShowBalloonTip(
                    2500,
                    "Flipper Login",
                    $"{status.DisplayName} connected. Open Apps → USB → U2F to authenticate.",
                    ToolTipIcon.Info);
            }
        }

        _lastMode = status.Mode;
        _hasInitializedStatus = true;
    }

    public void ShowUnplugWarning(string deviceName, double graceSeconds)
    {
        if (_disposed) return;
        _notifyIcon.ShowBalloonTip(
            2000,
            "Flipper Unplugged",
            $"{deviceName} disconnected — locking Windows in {graceSeconds:0.0}s.",
            ToolTipIcon.Warning);
    }

    private static string TruncateTooltip(string text) =>
        text.Length <= 63 ? text : text[..60] + "...";

    private static Icon CreateStatusIcon(Color statusDot)
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.Clear(Color.Transparent);

            bool drewAppIcon = false;
            try
            {
                var uri = new Uri("pack://application:,,,/Assets/icon.png", UriKind.Absolute);
                var info = System.Windows.Application.GetResourceStream(uri);
                if (info?.Stream is not null)
                {
                    using var appImg = Image.FromStream(info.Stream);
                    g.DrawImage(appImg, 0, 0, 32, 32);
                    drewAppIcon = true;
                }
            }
            catch
            {
                // Fallback to vector icon
            }

            if (!drewAppIcon)
            {
                using var bgBrush = new SolidBrush(Color.FromArgb(255, 130, 0));
                using var path = RoundedRect(new Rectangle(2, 2, 28, 28), 8);
                g.FillPath(bgBrush, path);
            }

            // Crisp live status dot in bottom-right corner (Green=U2F Ready, Orange=Open U2F, Gray=Offline)
            using var ringBrush = new SolidBrush(Color.FromArgb(230, 20, 20, 20));
            g.FillEllipse(ringBrush, 18, 18, 13, 13);
            using var dotBrush = new SolidBrush(statusDot);
            g.FillEllipse(dotBrush, 20, 20, 9, 9);
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var temp = Icon.FromHandle(hIcon);
            return (Icon)temp.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    private static GraphicsPath RoundedRect(Rectangle bounds, int radius)
    {
        int d = radius * 2;
        var path = new GraphicsPath();
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _greenIcon.Dispose();
        _orangeIcon.Dispose();
        _grayIcon.Dispose();
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);
}
