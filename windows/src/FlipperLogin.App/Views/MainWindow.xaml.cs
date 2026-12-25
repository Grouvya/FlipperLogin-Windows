using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using FlipperLogin.App.Tray;
using FlipperLogin.Core.Models;
using FlipperLogin.Core.Security;
using FlipperLogin.Core.Services;
using FlipperLogin.Core.Usb;
using Microsoft.Win32;
using WpfApplication = System.Windows.Application;

namespace FlipperLogin.App.Views;

public partial class MainWindow : Window
{
    private readonly FlipperLoginBackend _backend;
    private readonly TrayIconManager _tray;
    private readonly UnplugLockMonitor _unplugMonitor;
    private readonly DispatcherTimer _pollTimer;

    private SystemSnapshot? _snapshot;
    private bool _suppressUiEvents;
    private bool _isDirty;
    private bool _reallyExiting;
    private bool _pollInFlight;
    private bool _lockOnUnplugEnabled;
    private bool _isSessionLocked;

    public MainWindow(FlipperLoginBackend backend, bool startInTray)
    {
        InitializeComponent();
        _backend = backend;
        _unplugMonitor = new UnplugLockMonitor();
        _tray = new TrayIconManager();

        _tray.OpenRequested += () => Dispatcher.Invoke(ShowAndActivate);
        _tray.TestLoginRequested += () => Dispatcher.Invoke(() => { ShowAndActivate(); OpenTestLogin(); });
        _tray.LockNowRequested += () => UnplugLockMonitor.TriggerLockScreenNow();
        _tray.LockOnUnplugToggled += enabled => Dispatcher.Invoke(() => ApplyUnplugLockPreference(enabled));
        _tray.ExitRequested += () => Dispatcher.Invoke(QuitApplication);

        SourceInitialized += (_, _) => App.ApplyWindowTitleBarTheme(this, App.IsCurrentlyDark);
        SystemEvents.SessionSwitch += OnSessionSwitch;

        RefreshAll();

        _pollTimer = new DispatcherTimer(DispatcherPriority.Normal)
        {
            Interval = TimeSpan.FromMilliseconds(1000)
        };
        _pollTimer.Tick += (_, _) => PollUsbAndMonitor();
        _pollTimer.Start();

        if (startInTray)
        {
            Hide();
        }
    }

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (e.Reason == SessionSwitchReason.SessionLock)
            {
                _isSessionLocked = true;
                _unplugMonitor.NotifySessionLocked();
            }
            else if (e.Reason == SessionSwitchReason.SessionUnlock)
            {
                _isSessionLocked = false;
                _unplugMonitor.Enabled = _lockOnUnplugEnabled;
                _unplugMonitor.Update(FlipperUsbDetector.DetectFlipper());
            }
        });
    }

    private void ShowAndActivate()
    {
        Show();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        Activate();
    }

    private void QuitApplication()
    {
        _reallyExiting = true;
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        _pollTimer.Stop();
        _tray.Dispose();
        WpfApplication.Current.Shutdown();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_reallyExiting && (_snapshot?.Settings.MinimizeToTray ?? true))
        {
            e.Cancel = true;
            Hide();
            return;
        }
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        _pollTimer.Stop();
        _tray.Dispose();
        base.OnClosing(e);
    }

    private async void PollUsbAndMonitor()
    {
        if (_pollInFlight) return;
        _pollInFlight = true;
        try
        {
            var flipper = await Task.Run(() => FlipperUsbDetector.DetectFlipper());
            if (!_isSessionLocked)
            {
                _unplugMonitor.Enabled = _lockOnUnplugEnabled;
                _unplugMonitor.Update(flipper);
            }

            var snap = await Task.Run(() => _backend.GetSnapshot(flipper));
            var prevFlipper = _snapshot?.Flipper;
            _snapshot = snap;

            _tray.UpdateStatus(snap.Flipper, snap.Settings.NotifyOnChange);

            if (prevFlipper is null || prevFlipper != snap.Flipper)
            {
                UpdateHeroCard(snap);
            }
        }
        catch
        {
            // Transient USB enumeration errors shouldn't disrupt polling
        }
        finally
        {
            _pollInFlight = false;
        }
    }

    private void RefreshAll()
    {
        _suppressUiEvents = true;
        try
        {
            var snap = _backend.GetSnapshot();
            _snapshot = snap;

            AdminBadge.Visibility = snap.IsElevated ? Visibility.Visible : Visibility.Collapsed;
            ElevateHeaderBtn.Visibility = snap.IsElevated ? Visibility.Collapsed : Visibility.Visible;
            AdminNoticeBanner.Visibility = snap.IsElevated ? Visibility.Collapsed : Visibility.Visible;

            UpdateThemeMenuChecks(snap.Settings.Theme);
            UpdateHeroCard(snap);
            RenderKeysList(snap);

            // Sync AuthMode combo
            string modeStr = snap.AuthConfig.Mode.ToLowerInvariant();
            AuthModeCombo.SelectedIndex = modeStr switch
            {
                "standalone" => 1,
                "two_factor" => 2,
                _ => 0
            };
            UpdateAuthModeSubtitle(snap.AuthConfig.ParsedMode, snap.PrimaryDeviceName);

            string secretKindLabel = snap.StoredCredentialKind == CredentialSecretKind.Pin ? "Windows Hello PIN" : "Windows Password";
            if (snap.HasStoredPassword)
            {
                VaultStatusSubtitle.Text = $"Linked {secretKindLabel} for {snap.Domain}\\{snap.Username} (encrypted with DPAPI LocalMachine).";
                LinkAccountBtn.Content = snap.StoredCredentialKind == CredentialSecretKind.Pin ? "Update PIN" : "Update Password";
            }
            else if (snap.HasWindowsHelloPin)
            {
                VaultStatusSubtitle.Text = "Windows Hello PIN detected — link your PIN for Passwordless & Standalone modes.";
                LinkAccountBtn.Content = "Link PIN";
            }
            else
            {
                VaultStatusSubtitle.Text = "Not linked yet — required for Passwordless & Standalone modes.";
                LinkAccountBtn.Content = "Link Password";
            }

            _lockOnUnplugEnabled = snap.Settings.LockOnUnplug;
            LockOnUnplugToggle.IsChecked = _lockOnUnplugEnabled;
            _unplugMonitor.Enabled = _lockOnUnplugEnabled;
            _unplugMonitor.Update(snap.Flipper);
            _tray.SetUnplugLockChecked(_lockOnUnplugEnabled);

            bool providerActive = snap.ProviderRegistered;
            EnableLogonToggle.IsChecked = providerActive && snap.AuthConfig.EnableLogon;
            EnableUnlockToggle.IsChecked = providerActive && snap.AuthConfig.EnableUnlock;
            EnableUacToggle.IsChecked = providerActive && snap.AuthConfig.EnableUac;
            StartWithWindowsToggle.IsChecked = snap.Settings.StartWithWindows;

            _tray.UpdateStatus(snap.Flipper, notifyOnChange: false);
            SetDirty(false);
        }
        finally
        {
            _suppressUiEvents = false;
        }
    }

    private void UpdateHeroCard(SystemSnapshot snap)
    {
        var f = snap.Flipper;
        HeroTitle.Text = f.Mode == DeviceMode.Disconnected ? "Flipper Zero" : f.DisplayName;
        UsbGuidancePanel.Visibility = Visibility.Collapsed;

        switch (f.Mode)
        {
            case DeviceMode.U2fReady:
            case DeviceMode.OtherFidoReady:
                HeroCard.SetResourceReference(BorderBrushProperty, "ReadyGreenBorderBrush");
                StatusPill.SetResourceReference(BackgroundProperty, "ReadyGreenSoftBrush");
                StatusPillText.SetResourceReference(ForegroundProperty, "ReadyGreenBrush");
                StatusPillText.Text = "U2F Ready";
                HeroSubtitle.Text = $"Connected in U2F Security Key mode · USB {f.VendorId}:{f.ProductId}" +
                                    (f.HidAccessible ? "" : " · Run as Admin to register/test");
                break;

            case DeviceMode.NormalUsb:
                HeroCard.SetResourceReference(BorderBrushProperty, "FlipperOrangeBorderBrush");
                StatusPill.SetResourceReference(BackgroundProperty, "FlipperOrangeSoftBrush");
                StatusPillText.SetResourceReference(ForegroundProperty, "FlipperOrangeBrush");
                StatusPillText.Text = "Open U2F App";
                HeroSubtitle.Text = "Flipper Zero is connected over USB. Switch it into U2F mode to register or log in:";
                UsbGuidancePanel.Visibility = Visibility.Visible;
                break;

            case DeviceMode.Dfu:
                HeroCard.SetResourceReference(BorderBrushProperty, "FlipperOrangeBorderBrush");
                StatusPill.SetResourceReference(BackgroundProperty, "FlipperOrangeSoftBrush");
                StatusPillText.SetResourceReference(ForegroundProperty, "FlipperOrangeBrush");
                StatusPillText.Text = "DFU Mode";
                HeroSubtitle.Text = "Flipper Zero is in firmware update (DFU) mode. Reboot it and open Apps → USB → U2F.";
                break;

            default:
                HeroCard.SetResourceReference(BorderBrushProperty, "CardBorderBrush");
                StatusPill.SetResourceReference(BackgroundProperty, "OfflineSoftBrush");
                StatusPillText.SetResourceReference(ForegroundProperty, "TextSecondaryBrush");
                StatusPillText.Text = "Disconnected";
                HeroSubtitle.Text = "Plug in your Flipper Zero via USB-C and open Apps → USB → U2F.";
                break;
        }

        RegisterBtn.IsEnabled = f.IsU2fReady;
        TestLoginBtn.IsEnabled = f.IsU2fReady && snap.Keys.Count > 0;
    }

    private void RenderKeysList(SystemSnapshot snap)
    {
        KeysListPanel.Children.Clear();

        if (snap.Keys.Count == 0)
        {
            var empty = new TextBlock
            {
                Text = "No Flipper Zero keys registered yet. Plug in your Flipper Zero, open Apps → USB → U2F, and click Register Flipper.",
                Margin = new Thickness(16, 16, 16, 16),
                FontSize = 12.5,
                TextWrapping = TextWrapping.Wrap
            };
            empty.SetResourceReference(ForegroundProperty, "TextSecondaryBrush");
            KeysListPanel.Children.Add(empty);
            return;
        }

        for (int i = 0; i < snap.Keys.Count; i++)
        {
            var key = snap.Keys[i];
            if (i > 0)
            {
                var sep = new Separator { Margin = new Thickness(0) };
                sep.SetResourceReference(BackgroundProperty, "DividerBrush");
                KeysListPanel.Children.Add(sep);
            }

            var grid = new Grid { Margin = new Thickness(16, 12, 16, 12) };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var icon = new TextBlock
            {
                Text = "🔑",
                FontSize = 16,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 12, 0)
            };
            Grid.SetColumn(icon, 0);
            grid.Children.Add(icon);

            var info = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            info.Children.Add(new TextBlock { Text = key.Label, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            var sub = new TextBlock
            {
                Text = $"Account: {key.Username} · ID: {key.Id} · Added {key.AddedAt}",
                FontSize = 12,
                Margin = new Thickness(0, 2, 0, 0)
            };
            sub.SetResourceReference(ForegroundProperty, "TextSecondaryBrush");
            info.Children.Add(sub);
            Grid.SetColumn(info, 1);
            grid.Children.Add(info);

            var removeBtn = new System.Windows.Controls.Button
            {
                Content = "🗑",
                FontSize = 14,
                ToolTip = "Remove this Flipper key",
                Tag = key
            };
            removeBtn.SetResourceReference(StyleProperty, "DangerIconButton");
            removeBtn.Click += RemoveKeyBtn_Click;
            Grid.SetColumn(removeBtn, 2);
            grid.Children.Add(removeBtn);

            KeysListPanel.Children.Add(grid);
        }
    }

    private void SetDirty(bool dirty)
    {
        _isDirty = dirty;
        ApplyBar.Visibility = dirty ? Visibility.Visible : Visibility.Collapsed;
    }

    private AuthMode SelectedAuthMode => AuthModeCombo.SelectedIndex switch
    {
        1 => AuthMode.Standalone,
        2 => AuthMode.TwoFactor,
        _ => AuthMode.Passwordless
    };

    private void UpdateAuthModeSubtitle(AuthMode mode, string deviceName)
    {
        AuthModeSubtitle.Text = mode switch
        {
            AuthMode.Standalone =>
                $"Flipper-only: hides Windows Password & PIN tiles (Safe Mode always bypasses filter for recovery).",
            AuthMode.TwoFactor =>
                $"Two-Factor (2FA): enter your Windows password AND press OK on {deviceName}. No stored password needed.",
            _ =>
                $"Passwordless: press OK on {deviceName} to unlock Windows; standard Windows Password/PIN remains available."
        };
    }

    private bool EnsureElevatedOrPrompt(string actionName)
    {
        if (CredentialProviderRegistrar.IsElevated())
            return true;

        var res = System.Windows.MessageBox.Show(
            $"Administrator privileges are required to {actionName}.\n\nRestart Flipper Login as Administrator now?",
            "Administrator Required",
            MessageBoxButton.YesNo,
            MessageBoxImage.Information);

        if (res == MessageBoxResult.Yes && FlipperLoginBackend.RestartAsAdministrator())
        {
            QuitApplication();
        }
        return false;
    }

    private void RefreshBtn_Click(object sender, RoutedEventArgs e) => RefreshAll();

    private void ElevateBtn_Click(object sender, RoutedEventArgs e)
    {
        if (FlipperLoginBackend.RestartAsAdministrator())
            QuitApplication();
    }

    private void MenuBtn_Click(object sender, RoutedEventArgs e)
    {
        if (MenuBtn.ContextMenu is not null)
        {
            MenuBtn.ContextMenu.PlacementTarget = MenuBtn;
            MenuBtn.ContextMenu.IsOpen = true;
        }
    }

    private void Theme_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.MenuItem item || item.Tag is not string theme) return;
        var settings = ConfigStore.LoadUserSettings();
        settings.Theme = theme;
        ConfigStore.SaveUserSettings(settings);
        App.ApplyTheme(theme);
        UpdateThemeMenuChecks(theme);
    }

    private void UpdateThemeMenuChecks(string theme)
    {
        ThemeSystemItem.IsChecked = theme == "system";
        ThemeDarkItem.IsChecked = theme == "dark";
        ThemeLightItem.IsChecked = theme == "light";
    }

    private void LockNow_Click(object sender, RoutedEventArgs e) => UnplugLockMonitor.TriggerLockScreenNow();

    private void Diagnostics_Click(object sender, RoutedEventArgs e)
    {
        var snap = _backend.GetSnapshot();
        var dlg = new DiagnosticsDialog(snap) { Owner = this };
        dlg.ShowDialog();
    }

    private void RestoreDefault_Click(object sender, RoutedEventArgs e)
    {
        if (!EnsureElevatedOrPrompt("restore default Windows login")) return;

        var res = System.Windows.MessageBox.Show(
            "This will unregister the Flipper Login Windows Credential Provider and restore standard Windows Password/PIN login.\n\nProceed?",
            "Restore Default Windows Login",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (res != MessageBoxResult.Yes) return;

        try
        {
            _backend.RestoreDefaultWindowsLogin(wipeStoredCredentials: false);
            RefreshAll();
            System.Windows.MessageBox.Show(
                "Default Windows login has been restored.",
                "Flipper Login",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void QuitMenu_Click(object sender, RoutedEventArgs e) => QuitApplication();

    private void RegisterBtn_Click(object sender, RoutedEventArgs e)
    {
        if (!EnsureElevatedOrPrompt("register a Flipper Zero U2F key")) return;

        string suggested = _snapshot?.Flipper.DisplayName ?? "Flipper Zero";
        var dlg = new RegisterDialog(_backend, suggested) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            RefreshAll();
        }
    }

    private void TestLoginBtn_Click(object sender, RoutedEventArgs e) => OpenTestLogin();

    private void OpenTestLogin()
    {
        if (!EnsureElevatedOrPrompt("run a live cryptographic U2F test")) return;

        var dlg = new TestAuthDialog(_backend) { Owner = this };
        dlg.ShowDialog();
    }

    private void RemoveKeyBtn_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not KeyRecord key) return;
        if (!EnsureElevatedOrPrompt("remove a registered key")) return;

        var confirm = System.Windows.MessageBox.Show(
            $"Remove registered key '{key.Label}' (ID: {key.Id})?",
            "Remove Flipper Key",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes) return;

        try
        {
            _backend.RemoveKey(key.Id);
            RefreshAll();
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void LinkAccountBtn_Click(object sender, RoutedEventArgs e)
    {
        if (!EnsureElevatedOrPrompt("link your Windows account password")) return;

        var dlg = new CredentialSetupDialog(_backend) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            RefreshAll();
        }
    }

    private void AuthModeCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressUiEvents) return;
        UpdateAuthModeSubtitle(SelectedAuthMode, _snapshot?.PrimaryDeviceName ?? "Flipper Zero");
        SetDirty(true);
    }

    private void AuthToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents) return;
        SetDirty(true);
    }

    private void SettingsToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents) return;
        ApplyUnplugLockPreference(LockOnUnplugToggle.IsChecked == true);
    }

    private void ApplyUnplugLockPreference(bool enabled)
    {
        _lockOnUnplugEnabled = enabled;
        _unplugMonitor.Enabled = enabled;
        _tray.SetUnplugLockChecked(enabled);

        var settings = ConfigStore.LoadUserSettings();
        settings.LockOnUnplug = enabled;
        ConfigStore.SaveUserSettings(settings);

        if (!_suppressUiEvents)
        {
            _suppressUiEvents = true;
            LockOnUnplugToggle.IsChecked = enabled;
            _suppressUiEvents = false;
        }
    }

    private void StartWithWindowsToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents) return;
        bool enabled = StartWithWindowsToggle.IsChecked == true;
        string exe = Environment.ProcessPath ?? string.Empty;
        if (!string.IsNullOrEmpty(exe))
        {
            CredentialProviderRegistrar.SetStartWithWindows(enabled, exe);
        }
        var settings = ConfigStore.LoadUserSettings();
        settings.StartWithWindows = enabled;
        ConfigStore.SaveUserSettings(settings);
    }

    private void DiscardBtn_Click(object sender, RoutedEventArgs e) => RefreshAll();

    private void ApplyBtn_Click(object sender, RoutedEventArgs e)
    {
        if (!EnsureElevatedOrPrompt("apply Windows Login integration settings")) return;

        try
        {
            _backend.ApplyWindowsLoginSettings(
                mode: SelectedAuthMode,
                enableLogon: EnableLogonToggle.IsChecked == true,
                enableUnlock: EnableUnlockToggle.IsChecked == true,
                enableUac: EnableUacToggle.IsChecked == true,
                lockOnUnplug: LockOnUnplugToggle.IsChecked == true,
                primaryDeviceName: _snapshot?.PrimaryDeviceName ?? "Flipper Zero");

            RefreshAll();
            System.Windows.MessageBox.Show(
                "Windows Login integration updated successfully!",
                "Flipper Login",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(ex.Message, "Cannot Apply Settings", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
