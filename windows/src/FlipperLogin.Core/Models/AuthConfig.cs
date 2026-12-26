using System.Text.Json.Serialization;

namespace FlipperLogin.Core.Models;

public static class AppConstants
{
    public const string AppVersion = "1.2.4";
    public const string AppName = "Flipper Login";
    public const string U2fAppId = "windows://flipper-login";

    // Fixed COM CLSIDs for the native Windows Credential Provider & Filter
    public const string CredentialProviderClsid = "{8E4C7A91-5F2B-4D83-9C1E-7A4F2B8D6E10}";
    public const string CredentialProviderFilterClsid = "{8E4C7A92-5F2B-4D83-9C1E-7A4F2B8D6E10}";

    // Standard Flipper Zero USB IDs
    public const ushort FlipperVid = 0x0483;
    public const ushort FlipperCdcPid = 0x5740; // Normal USB (Virtual COM / CLI)
    public const ushort FlipperU2fPid = 0x5741; // Built-in U2F app (FIDO HID)
    public const ushort FlipperDfuPid = 0xDF11; // Firmware update (DFU)
    public const ushort FidoUsagePage = 0xF1D0;

    public static string ProgramDataDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FlipperLogin");

    public static string KeysFilePath => Path.Combine(ProgramDataDir, "keys.json");
    public static string SystemConfigPath => Path.Combine(ProgramDataDir, "config.json");
    public static string VaultDir => Path.Combine(ProgramDataDir, "vault");
    public static string BackupDir => Path.Combine(ProgramDataDir, "backups");

    public static string UserConfigDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FlipperLogin");

    public static string UserSettingsPath => Path.Combine(UserConfigDir, "settings.json");
}

public enum AuthMode
{
    /// <summary>Press OK on Flipper Zero to sign in; standard Windows Password/PIN remains available.</summary>
    Passwordless,

    /// <summary>Flipper Zero only: hides standard password/PIN tiles on the Lock Screen (Safe Mode exempt).</summary>
    Standalone,

    /// <summary>Two-factor: requires Windows password AND pressing OK on Flipper Zero (no stored password).</summary>
    TwoFactor
}

public sealed class SystemAuthConfig
{
    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "passwordless";

    [JsonPropertyName("enable_logon")]
    public bool EnableLogon { get; set; } = true;

    [JsonPropertyName("enable_unlock")]
    public bool EnableUnlock { get; set; } = true;

    [JsonPropertyName("enable_uac")]
    public bool EnableUac { get; set; } = false;

    [JsonPropertyName("lock_on_unplug")]
    public bool LockOnUnplug { get; set; } = false;

    [JsonPropertyName("auto_prompt_u2f")]
    public bool AutoPromptU2f { get; set; } = false;

    [JsonPropertyName("primary_device_name")]
    public string PrimaryDeviceName { get; set; } = "Flipper Zero";

    [JsonPropertyName("target_username")]
    public string TargetUsername { get; set; } = string.Empty;

    [JsonPropertyName("target_domain")]
    public string TargetDomain { get; set; } = ".";

    [JsonPropertyName("credential_type")]
    public string CredentialType { get; set; } = "password"; // "pin" or "password"

    [JsonPropertyName("vault_linked")]
    public bool VaultLinked { get; set; } = false;

    [JsonIgnore]
    public AuthMode ParsedMode => Mode.ToLowerInvariant() switch
    {
        "standalone" => AuthMode.Standalone,
        "two_factor" or "twofactor" or "2fa" => AuthMode.TwoFactor,
        _ => AuthMode.Passwordless
    };

    public static string ModeToString(AuthMode mode) => mode switch
    {
        AuthMode.Standalone => "standalone",
        AuthMode.TwoFactor => "two_factor",
        _ => "passwordless"
    };
}

public sealed class UserSettings
{
    [JsonPropertyName("theme")]
    public string Theme { get; set; } = "system";

    [JsonPropertyName("minimize_to_tray")]
    public bool MinimizeToTray { get; set; } = true;

    [JsonPropertyName("start_with_windows")]
    public bool StartWithWindows { get; set; } = false;

    [JsonPropertyName("notify_on_change")]
    public bool NotifyOnChange { get; set; } = true;

    [JsonPropertyName("lock_on_unplug")]
    public bool LockOnUnplug { get; set; } = false;

    [JsonPropertyName("unplug_debounce_ms")]
    public int UnplugDebounceMs { get; set; } = 2500;

    [JsonPropertyName("pause_lock_in_presentation")]
    public bool PauseLockInPresentation { get; set; } = false;

    [JsonPropertyName("enable_ble_proximity")]
    public bool EnableBleProximity { get; set; } = false;

    [JsonPropertyName("ble_device_address")]
    public ulong BleDeviceAddress { get; set; } = 0;

    [JsonPropertyName("ble_rssi_threshold")]
    public int BleRssiThreshold { get; set; } = -78;

    [JsonPropertyName("quick_lock_hotkey_enabled")]
    public bool QuickLockHotkeyEnabled { get; set; } = false;

    [JsonPropertyName("poll_interval")]
    public int PollInterval { get; set; } = 2;

    public UserSettings Normalized() => new()
    {
        Theme = Theme is "system" or "light" or "dark" ? Theme : "system",
        MinimizeToTray = MinimizeToTray,
        StartWithWindows = StartWithWindows,
        NotifyOnChange = NotifyOnChange,
        LockOnUnplug = LockOnUnplug,
        UnplugDebounceMs = Math.Clamp(UnplugDebounceMs, 1000, 10000),
        PauseLockInPresentation = PauseLockInPresentation,
        EnableBleProximity = EnableBleProximity,
        BleDeviceAddress = BleDeviceAddress,
        BleRssiThreshold = Math.Clamp(BleRssiThreshold, -95, -40),
        QuickLockHotkeyEnabled = QuickLockHotkeyEnabled,
        PollInterval = Math.Clamp(PollInterval, 1, 10)
    };
}
