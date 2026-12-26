using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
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
    private readonly BluetoothLeProximity _bleProximity;
    private readonly DispatcherTimer _pollTimer;

    private SystemSnapshot? _snapshot;
    private bool _suppressUiEvents;
    private bool _isDirty;
    private bool _reallyExiting;
    private bool _pollInFlight;
    private bool _lockOnUnplugEnabled;
    private bool _isSessionLocked;
    private bool _notifiedDisconnectCountdown;
    private IntPtr _usbNotifyHandle;
    private IntPtr _hidNotifyHandle;
    private HwndSource? _hwndSource;

    public MainWindow(FlipperLoginBackend backend, bool startInTray)
    {
        InitializeComponent();
        _backend = backend;
        _unplugMonitor = new UnplugLockMonitor();
        _bleProximity = new BluetoothLeProximity();
        _tray = new TrayIconManager();

        _tray.OpenRequested += () => Dispatcher.Invoke(ShowAndActivate);
        _tray.TestLoginRequested += () => Dispatcher.Invoke(() => { ShowAndActivate(); OpenTestLogin(); });
        _tray.LockNowRequested += () => UnplugLockMonitor.TriggerLockScreenNow();
        _tray.LockOnUnplugToggled += enabled => Dispatcher.Invoke(() => ApplyUnplugLockPreference(enabled));
        _tray.ExitRequested += () => Dispatcher.Invoke(QuitApplication);

        SourceInitialized += (_, _) =>
        {
            App.ApplyWindowTitleBarTheme(this, App.IsCurrentlyDark);
            RegisterUsbNotifications();
        };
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
        UnregisterUsbNotifications();
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        _pollTimer.Stop();
        _bleProximity.Dispose();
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
        UnregisterUsbNotifications();
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        _pollTimer.Stop();
        _bleProximity.Dispose();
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
                bool bleNearby = _bleProximity.IsFlipperNearby;
                _unplugMonitor.Update(flipper, bleNearby);

                if (_unplugMonitor.IsCountingDown)
                {
                    if (!_notifiedDisconnectCountdown && (_snapshot?.Settings.NotifyOnChange ?? true))
                    {
                        _notifiedDisconnectCountdown = true;
                        _tray.ShowUnplugWarning(
                            _snapshot?.PrimaryDeviceName ?? "Flipper Zero",
                            _unplugMonitor.Debounce.TotalSeconds);
                    }
                }
                else
                {
                    _notifiedDisconnectCountdown = false;
                }
            }

            var snap = await Task.Run(() => _backend.GetSnapshot(flipper));
            var prevFlipper = _snapshot?.Flipper;
            _snapshot = snap;

            _tray.UpdateStatus(snap.Flipper, snap.Settings.NotifyOnChange);

            if (prevFlipper is null || prevFlipper != snap.Flipper)
            {
                UpdateHeroCard(snap);
            }
            UpdateReadinessChecklist(snap);
            UpdateBleStatusUi(snap.Settings);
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
            _unplugMonitor.Debounce = TimeSpan.FromMilliseconds(snap.Settings.UnplugDebounceMs);
            _unplugMonitor.PauseInPresentation = snap.Settings.PauseLockInPresentation;
            _unplugMonitor.Enabled = _lockOnUnplugEnabled;
            _unplugMonitor.Update(snap.Flipper, _bleProximity.IsFlipperNearby);
            _tray.SetUnplugLockChecked(_lockOnUnplugEnabled);
            SelectDebounceCombo(snap.Settings.UnplugDebounceMs);

            PauseInPresentationToggle.IsChecked = snap.Settings.PauseLockInPresentation;
            QuickLockHotkeyToggle.IsChecked = snap.Settings.QuickLockHotkeyEnabled;
            UpdateQuickLockHotkey(snap.Settings.QuickLockHotkeyEnabled);
            BleProximityToggle.IsChecked = snap.Settings.EnableBleProximity;
            _bleProximity.RssiThreshold = (short)snap.Settings.BleRssiThreshold;
            _bleProximity.TargetBluetoothAddress = snap.Settings.BleDeviceAddress;
            SelectBleRssiCombo(snap.Settings.BleRssiThreshold);
            if (snap.Settings.EnableBleProximity)
                _bleProximity.Start();
            else
                _bleProximity.Stop();
            UpdateBleStatusUi(snap.Settings);

            bool providerActive = snap.ProviderRegistered;
            EnableLogonToggle.IsChecked = providerActive && snap.AuthConfig.EnableLogon;
            EnableUnlockToggle.IsChecked = providerActive && snap.AuthConfig.EnableUnlock;
            EnableUacToggle.IsChecked = providerActive && snap.AuthConfig.EnableUac;
            AutoPromptU2fToggle.IsChecked = snap.AuthConfig.AutoPromptU2f;
            StartWithWindowsToggle.IsChecked = snap.Settings.StartWithWindows;

            _tray.UpdateStatus(snap.Flipper, notifyOnChange: false);
            UpdateReadinessChecklist(snap);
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

    private void UpdateReadinessChecklist(SystemSnapshot snap)
    {
        bool s1 = snap.Flipper.IsU2fReady;
        bool s2 = snap.Keys.Count > 0;
        bool s3 = snap.HasStoredPassword || snap.AuthConfig.ParsedMode == AuthMode.TwoFactor;
        bool s4 = snap.ProviderRegistered && (snap.AuthConfig.EnableLogon || snap.AuthConfig.EnableUnlock);

        if (s1 && s2 && s3 && s4)
        {
            ReadinessCard.Visibility = Visibility.Collapsed;
            return;
        }

        ReadinessCard.Visibility = Visibility.Visible;
        SetStepState(StepU2fText, s1, "Open Apps → USB → U2F");
        SetStepState(StepKeyText, s2, "Register Flipper Key");
        SetStepState(StepCredText, s3, snap.AuthConfig.ParsedMode == AuthMode.TwoFactor ? "2FA Mode (No Vault Needed)" : "Link Password / PIN");
        SetStepState(StepEnableText, s4, "Enable & Apply Windows Login");
    }

    private static void SetStepState(TextBlock tb, bool done, string label)
    {
        tb.Text = (done ? "✓ " : "○ ") + label;
        tb.SetResourceReference(ForegroundProperty, done ? "ReadyGreenBrush" : "TextSecondaryBrush");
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
            string lastUsed = string.IsNullOrWhiteSpace(key.LastUsedAt) ? "Never" : key.LastUsedAt;
            var sub = new TextBlock
            {
                Text = $"Account: {key.Username} · Uses: {key.Counter} · Last used: {lastUsed}",
                FontSize = 12,
                Margin = new Thickness(0, 2, 0, 0)
            };
            sub.SetResourceReference(ForegroundProperty, "TextSecondaryBrush");
            info.Children.Add(sub);
            Grid.SetColumn(info, 1);
            grid.Children.Add(info);

            var actions = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            var renameBtn = new System.Windows.Controls.Button
            {
                Content = "✎",
                FontSize = 14,
                ToolTip = "Rename this Flipper key",
                Margin = new Thickness(0, 0, 6, 0),
                Tag = key
            };
            renameBtn.SetResourceReference(StyleProperty, "SecondaryButton");
            renameBtn.Padding = new Thickness(8, 5, 8, 5);
            renameBtn.Click += RenameKeyBtn_Click;
            actions.Children.Add(renameBtn);

            var removeBtn = new System.Windows.Controls.Button
            {
                Content = "🗑",
                FontSize = 14,
                ToolTip = "Remove this Flipper key",
                Tag = key
            };
            removeBtn.SetResourceReference(StyleProperty, "DangerIconButton");
            removeBtn.Click += RemoveKeyBtn_Click;
            actions.Children.Add(removeBtn);

            Grid.SetColumn(actions, 2);
            grid.Children.Add(actions);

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
                primaryDeviceName: _snapshot?.PrimaryDeviceName ?? "Flipper Zero",
                autoPromptU2f: AutoPromptU2fToggle.IsChecked == true);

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

    private void OpenU2fCliBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_backend.TryLaunchU2fViaCli(out string msg))
        {
            PollUsbAndMonitor();
        }
        else
        {
            System.Windows.MessageBox.Show(msg, "Flipper Login", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void RenameKeyBtn_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not KeyRecord key) return;
        if (!EnsureElevatedOrPrompt("rename a registered key")) return;

        string? newLabel = PromptForText("Rename Flipper Key", "Enter a new label for this key:", key.Label);
        if (string.IsNullOrWhiteSpace(newLabel) || string.Equals(newLabel.Trim(), key.Label, StringComparison.Ordinal))
            return;

        try
        {
            _backend.RenameKey(key.Id, newLabel);
            RefreshAll();
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void UnplugDebounceCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressUiEvents) return;
        if (UnplugDebounceCombo.SelectedItem is ComboBoxItem item &&
            item.Tag is string msStr &&
            int.TryParse(msStr, out int ms))
        {
            var settings = ConfigStore.LoadUserSettings();
            settings.UnplugDebounceMs = ms;
            settings = ConfigStore.SaveUserSettings(settings);
            _unplugMonitor.Debounce = TimeSpan.FromMilliseconds(settings.UnplugDebounceMs);
        }
    }

    private void PresentationToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents) return;
        bool pause = PauseInPresentationToggle.IsChecked == true;
        _unplugMonitor.PauseInPresentation = pause;
        var settings = ConfigStore.LoadUserSettings();
        settings.PauseLockInPresentation = pause;
        ConfigStore.SaveUserSettings(settings);
    }

    private void BleProximityToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents) return;
        bool enable = BleProximityToggle.IsChecked == true;
        if (enable)
            _bleProximity.Start();
        else
            _bleProximity.Stop();

        var settings = ConfigStore.LoadUserSettings();
        settings.EnableBleProximity = enable;
        ConfigStore.SaveUserSettings(settings);
    }

    private void QuickLockHotkeyToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents) return;
        bool enabled = QuickLockHotkeyToggle.IsChecked == true;
        UpdateQuickLockHotkey(enabled);
        var settings = ConfigStore.LoadUserSettings();
        settings.QuickLockHotkeyEnabled = enabled;
        ConfigStore.SaveUserSettings(settings);
    }

    private void BleRssiCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressUiEvents) return;
        if (BleRssiCombo.SelectedItem is ComboBoxItem item &&
            item.Tag is string rssiStr &&
            int.TryParse(rssiStr, out int rssi))
        {
            var settings = ConfigStore.LoadUserSettings();
            settings.BleRssiThreshold = rssi;
            settings = ConfigStore.SaveUserSettings(settings);
            _bleProximity.RssiThreshold = (short)settings.BleRssiThreshold;
        }
    }

    private void SelectBleRssiCombo(int rssi)
    {
        int bestIndex = 1; // -78 Medium
        int bestDiff = int.MaxValue;
        for (int i = 0; i < BleRssiCombo.Items.Count; i++)
        {
            if (BleRssiCombo.Items[i] is ComboBoxItem item &&
                item.Tag is string tag &&
                int.TryParse(tag, out int val))
            {
                int diff = Math.Abs(val - rssi);
                if (diff < bestDiff)
                {
                    bestDiff = diff;
                    bestIndex = i;
                }
            }
        }
        BleRssiCombo.SelectedIndex = bestIndex;
    }

    private void ExportBackup_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export Flipper Login Backup",
            Filter = "Flipper Backup (*.json)|*.json",
            FileName = $"flipper-login-backup-{DateTime.Now:yyyyMMdd}.json"
        };
        if (dlg.ShowDialog(this) != true) return;

        try
        {
            ConfigStore.ExportBackupBundle(dlg.FileName, _backend.Username);
            System.Windows.MessageBox.Show(
                "Backup exported (public keys and preferences; Windows DPAPI vault credentials are never exported).",
                "Flipper Login",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(ex.Message, "Export Failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ImportBackup_Click(object sender, RoutedEventArgs e)
    {
        if (!EnsureElevatedOrPrompt("import registered keys and settings")) return;

        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Import Flipper Login Backup",
            Filter = "Flipper Backup (*.json)|*.json"
        };
        if (dlg.ShowDialog(this) != true) return;

        try
        {
            int count = ConfigStore.ImportBackupBundle(dlg.FileName, _backend.Username);
            RefreshAll();
            System.Windows.MessageBox.Show(
                $"Imported settings and {count} key(s) successfully.",
                "Flipper Login",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(ex.Message, "Import Failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void UpdateBleStatusUi(UserSettings settings)
    {
        bool bound = settings.BleDeviceAddress != 0;
        BleBindBtn.Content = bound ? "Unbind" : "Bind";

        if (!settings.EnableBleProximity)
        {
            BleStatusText.Text = bound
                ? $"Bound to BLE {settings.BleDeviceAddress:X12} (currently disabled)."
                : "Keep Windows unlocked while your Flipper Zero is nearby over Bluetooth LE (requires Flipper BLE on).";
            return;
        }

        if (_bleProximity.IsFlipperNearby)
        {
            string name = string.IsNullOrWhiteSpace(_bleProximity.LastDeviceName) ? "Flipper Zero" : _bleProximity.LastDeviceName;
            BleStatusText.Text = $"{name} nearby ({_bleProximity.LastRssi} dBm)" + (bound ? " · Bound" : " · Click Bind to lock to this Flipper");
        }
        else
        {
            BleStatusText.Text = bound
                ? $"Listening for bound Flipper ({settings.BleDeviceAddress:X12})..."
                : "Listening for Flipper Zero BLE advertisements...";
        }
    }

    private void BleBindBtn_Click(object sender, RoutedEventArgs e)
    {
        var settings = ConfigStore.LoadUserSettings();
        if (settings.BleDeviceAddress != 0)
        {
            settings.BleDeviceAddress = 0;
            _bleProximity.TargetBluetoothAddress = 0;
            ConfigStore.SaveUserSettings(settings);
            UpdateBleStatusUi(settings);
            return;
        }

        if (_bleProximity.LastAddress == 0)
        {
            System.Windows.MessageBox.Show(
                "Enable Bluetooth LE Proximity and make sure your Flipper Zero's Bluetooth is on and nearby first.",
                "Flipper Login",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        settings.BleDeviceAddress = _bleProximity.LastAddress;
        _bleProximity.TargetBluetoothAddress = settings.BleDeviceAddress;
        ConfigStore.SaveUserSettings(settings);
        UpdateBleStatusUi(settings);
    }

    private async void CheckUpdates_Click(object sender, RoutedEventArgs e)
    {
        if (CredentialProviderRegistrar.IsRunningAsMsix())
        {
            System.Windows.MessageBox.Show(
                "Updates for the Microsoft Store version are delivered automatically through the Microsoft Store.",
                "Flipper Login",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd($"FlipperLogin-Windows/{AppConstants.AppVersion}");
            string json = await http.GetStringAsync("https://api.github.com/repos/Grouvya/FlipperLogin-Windows/releases/latest");
            using var doc = JsonDocument.Parse(json);
            string tag = doc.RootElement.TryGetProperty("tag_name", out var t) ? (t.GetString() ?? "") : "";
            string htmlUrl = doc.RootElement.TryGetProperty("html_url", out var u) ? (u.GetString() ?? "https://github.com/Grouvya/FlipperLogin-Windows/releases") : "https://github.com/Grouvya/FlipperLogin-Windows/releases";

            string latest = tag.TrimStart('v', 'V');
            if (Version.TryParse(latest, out var latestVer) &&
                Version.TryParse(AppConstants.AppVersion, out var currentVer) &&
                latestVer > currentVer)
            {
                string? exeUrl = null;
                string? exeName = null;
                string? sumsUrl = null;
                if (doc.RootElement.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
                {
                    foreach (var asset in assets.EnumerateArray())
                    {
                        string name = asset.TryGetProperty("name", out var n) ? (n.GetString() ?? "") : "";
                        string dl = asset.TryGetProperty("browser_download_url", out var d) ? (d.GetString() ?? "") : "";
                        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(dl))
                        {
                            exeUrl = dl;
                            exeName = name;
                        }
                        else if (name.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(dl))
                        {
                            sumsUrl = dl;
                        }
                    }
                }

                string prompt = exeUrl is not null
                    ? $"A newer version ({tag}) is available! You are running v{AppConstants.AppVersion}.\n\nDownload, verify SHA-256, and launch the installer now?"
                    : $"A newer version ({tag}) is available! You are running v{AppConstants.AppVersion}.\n\nOpen the GitHub Releases page?";

                var res = System.Windows.MessageBox.Show(
                    prompt,
                    "Update Available",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Information);
                if (res != MessageBoxResult.Yes) return;

                if (exeUrl is null || exeName is null)
                {
                    Process.Start(new ProcessStartInfo(htmlUrl) { UseShellExecute = true });
                    return;
                }

                string destPath = Path.Combine(Path.GetTempPath(), exeName);
                byte[] installerBytes = await http.GetByteArrayAsync(exeUrl);
                if (sumsUrl is not null)
                {
                    string sumsText = await http.GetStringAsync(sumsUrl);
                    string actualHash = Convert.ToHexString(SHA256.HashData(installerBytes)).ToLowerInvariant();
                    string? expectedHash = sumsText
                        .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                        .Select(line => line.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries))
                        .FirstOrDefault(parts => parts.Length >= 2 && parts[^1].Equals(exeName, StringComparison.OrdinalIgnoreCase))
                        ?[0].ToLowerInvariant();

                    if (!string.IsNullOrEmpty(expectedHash) && !string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException($"SHA-256 verification failed for {exeName}. Expected {expectedHash}, got {actualHash}.");
                    }
                }

                await File.WriteAllBytesAsync(destPath, installerBytes);
                Process.Start(new ProcessStartInfo(destPath) { UseShellExecute = true });
                QuitApplication();
            }
            else
            {
                System.Windows.MessageBox.Show(
                    $"You are running the latest version (v{AppConstants.AppVersion}).",
                    "Flipper Login",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show($"Could not check for updates: {ex.Message}", "Update Check Failed", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void SelectDebounceCombo(int ms)
    {
        int bestIndex = 1; // 2.5s default
        int bestDiff = int.MaxValue;
        for (int i = 0; i < UnplugDebounceCombo.Items.Count; i++)
        {
            if (UnplugDebounceCombo.Items[i] is ComboBoxItem item &&
                item.Tag is string tag &&
                int.TryParse(tag, out int val))
            {
                int diff = Math.Abs(val - ms);
                if (diff < bestDiff)
                {
                    bestDiff = diff;
                    bestIndex = i;
                }
            }
        }
        UnplugDebounceCombo.SelectedIndex = bestIndex;
    }

    private string? PromptForText(string title, string prompt, string initialValue)
    {
        var dlg = new Window
        {
            Title = title,
            Width = 380,
            Height = 175,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ResizeMode = ResizeMode.NoResize,
            Owner = this
        };
        dlg.SetResourceReference(BackgroundProperty, "WindowBgBrush");
        dlg.SetResourceReference(ForegroundProperty, "TextPrimaryBrush");
        dlg.SourceInitialized += (_, _) => App.ApplyWindowTitleBarTheme(dlg, App.IsCurrentlyDark);

        var root = new StackPanel { Margin = new Thickness(18) };
        root.Children.Add(new TextBlock { Text = prompt, Margin = new Thickness(0, 0, 0, 8), FontSize = 13 });
        var tb = new System.Windows.Controls.TextBox { Text = initialValue, Padding = new Thickness(8, 6, 8, 6), FontSize = 13 };
        tb.SelectAll();
        root.Children.Add(tb);

        var btns = new StackPanel
        {
            Orientation = System.Windows.Controls.Orientation.Horizontal,
            HorizontalAlignment = System.Windows.HorizontalAlignment.Right,
            Margin = new Thickness(0, 14, 0, 0)
        };
        var cancel = new System.Windows.Controls.Button { Content = "Cancel", IsCancel = true, Margin = new Thickness(0, 0, 8, 0) };
        cancel.SetResourceReference(StyleProperty, "SecondaryButton");
        var ok = new System.Windows.Controls.Button { Content = "Save", IsDefault = true };
        ok.SetResourceReference(StyleProperty, "FlipperAccentButton");
        ok.Click += (_, _) => dlg.DialogResult = true;
        btns.Children.Add(cancel);
        btns.Children.Add(ok);
        root.Children.Add(btns);
        dlg.Content = root;
        tb.Focus();

        return dlg.ShowDialog() == true ? tb.Text : null;
    }

    private const int WM_DEVICECHANGE = 0x0219;
    private const int WM_HOTKEY = 0x0312;
    private const int HOTKEY_LOCK_ID = 0x464C; // "FL"
    private const uint MOD_ALT = 0x0001;
    private const uint MOD_CONTROL = 0x0002;
    private const uint MOD_SHIFT = 0x0004;
    private const uint MOD_NOREPEAT = 0x4000;
    private const uint VK_L = 0x4C;
    private bool _hotkeyRegistered;
    private const int DBT_DEVICEARRIVAL = 0x8000;
    private const int DBT_DEVICEREMOVECOMPLETE = 0x8004;
    private const int DBT_DEVNODES_CHANGED = 0x0007;
    private const int DBT_DEVTYP_DEVICEINTERFACE = 0x00000005;

    private static readonly Guid GUID_DEVINTERFACE_USB_DEVICE = new("A5DCBF10-6530-11D2-901F-00C04FB951ED");
    private static readonly Guid GUID_DEVINTERFACE_HID = new("4D1E55B2-F16F-11CF-88CB-001111000030");

    private void RegisterUsbNotifications()
    {
        var helper = new WindowInteropHelper(this);
        if (helper.Handle == IntPtr.Zero) return;

        _hwndSource = HwndSource.FromHwnd(helper.Handle);
        _hwndSource?.AddHook(WndProc);

        _usbNotifyHandle = RegisterInterfaceNotification(helper.Handle, GUID_DEVINTERFACE_USB_DEVICE);
        _hidNotifyHandle = RegisterInterfaceNotification(helper.Handle, GUID_DEVINTERFACE_HID);
        UpdateQuickLockHotkey(_snapshot?.Settings.QuickLockHotkeyEnabled ?? false);
    }

    private void UnregisterUsbNotifications()
    {
        UpdateQuickLockHotkey(false);
        _hwndSource?.RemoveHook(WndProc);
        _hwndSource = null;

        if (_usbNotifyHandle != IntPtr.Zero)
        {
            UnregisterDeviceNotification(_usbNotifyHandle);
            _usbNotifyHandle = IntPtr.Zero;
        }
        if (_hidNotifyHandle != IntPtr.Zero)
        {
            UnregisterDeviceNotification(_hidNotifyHandle);
            _hidNotifyHandle = IntPtr.Zero;
        }
    }

    private static IntPtr RegisterInterfaceNotification(IntPtr hwnd, Guid interfaceGuid)
    {
        var dbi = new DEV_BROADCAST_DEVICEINTERFACE
        {
            dbcc_size = Marshal.SizeOf<DEV_BROADCAST_DEVICEINTERFACE>(),
            dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE,
            dbcc_classguid = interfaceGuid
        };
        IntPtr buffer = Marshal.AllocHGlobal(dbi.dbcc_size);
        try
        {
            Marshal.StructureToPtr(dbi, buffer, false);
            return RegisterDeviceNotification(hwnd, buffer, 0);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private void UpdateQuickLockHotkey(bool enabled)
    {
        var helper = new WindowInteropHelper(this);
        if (helper.Handle == IntPtr.Zero) return;

        if (_hotkeyRegistered)
        {
            UnregisterHotKey(helper.Handle, HOTKEY_LOCK_ID);
            _hotkeyRegistered = false;
        }

        if (enabled)
        {
            _hotkeyRegistered = RegisterHotKey(
                helper.Handle,
                HOTKEY_LOCK_ID,
                MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT,
                VK_L);
        }
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WM_HOTKEY && wParam.ToInt32() == HOTKEY_LOCK_ID)
        {
            UnplugLockMonitor.TriggerLockScreenNow();
            handled = true;
            return IntPtr.Zero;
        }
        if (msg == WM_DEVICECHANGE)
        {
            int evt = wParam.ToInt32();
            if (evt is DBT_DEVICEARRIVAL or DBT_DEVICEREMOVECOMPLETE or DBT_DEVNODES_CHANGED)
            {
                Dispatcher.BeginInvoke(DispatcherPriority.Normal, PollUsbAndMonitor);
            }
        }
        return IntPtr.Zero;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DEV_BROADCAST_DEVICEINTERFACE
    {
        public int dbcc_size;
        public int dbcc_devicetype;
        public int dbcc_reserved;
        public Guid dbcc_classguid;
        public short dbcc_name;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr RegisterDeviceNotification(IntPtr hRecipient, IntPtr notificationFilter, uint flags);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool UnregisterDeviceNotification(IntPtr handle);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool UnregisterHotKey(IntPtr hWnd, int id);
}
