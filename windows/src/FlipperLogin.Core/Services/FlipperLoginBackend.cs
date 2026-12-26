using System.Diagnostics;
using System.Text.Json;
using FlipperLogin.Core.Fido;
using FlipperLogin.Core.Models;
using FlipperLogin.Core.Security;
using FlipperLogin.Core.Usb;

namespace FlipperLogin.Core.Services;

public sealed record SystemSnapshot(
    string Username,
    string Domain,
    bool IsElevated,
    bool ProviderDllPresent,
    bool ProviderRegistered,
    bool StandaloneFilterRegistered,
    bool HasStoredPassword,
    bool HasWindowsHelloPin,
    CredentialSecretKind StoredCredentialKind,
    FlipperStatus Flipper,
    List<KeyRecord> Keys,
    SystemAuthConfig AuthConfig,
    UserSettings Settings,
    string PrimaryDeviceName)
{
    public bool PrerequisitesReady => ProviderDllPresent;
}

/// <summary>
/// High-level backend orchestrating USB detection, FIDO U2F registration/verification,
/// DPAPI vault, Credential Provider registration, and UAC elevation for privileged actions.
/// </summary>
public sealed class FlipperLoginBackend
{
    public string Username { get; }
    public string Domain { get; }

    public FlipperLoginBackend(string? username = null, string? domain = null)
    {
        Username = username ?? Environment.UserName;
        Domain = domain ?? Environment.UserDomainName;
    }

    public SystemSnapshot GetSnapshot(FlipperStatus? predetectedFlipper = null)
    {
        var flipper = predetectedFlipper ?? FlipperUsbDetector.DetectFlipper();
        var keys = ConfigStore.LoadUserKeys(Username);
        var authConfig = ConfigStore.LoadSystemConfig();
        var userSettings = ConfigStore.LoadUserSettings();
        userSettings.StartWithWindows = CredentialProviderRegistrar.GetStartWithWindows();

        string primaryName = keys.Count > 0
            ? keys[0].Label
            : (flipper.IsFlipperConnected ? flipper.DisplayName : authConfig.PrimaryDeviceName);

        bool hasVault = DpapiVault.HasStoredCredential(Username) || authConfig.VaultLinked;
        bool hasPin = DpapiVault.HasWindowsHelloPin();
        var storedKind = string.Equals(authConfig.CredentialType, "pin", StringComparison.OrdinalIgnoreCase)
            ? CredentialSecretKind.Pin
            : CredentialSecretKind.Password;

        return new SystemSnapshot(
            Username: Username,
            Domain: Domain,
            IsElevated: CredentialProviderRegistrar.IsElevated(),
            ProviderDllPresent: CredentialProviderRegistrar.IsProviderDllInstalled(),
            ProviderRegistered: CredentialProviderRegistrar.IsCredentialProviderRegistered(),
            StandaloneFilterRegistered: CredentialProviderRegistrar.IsCredentialProviderFilterRegistered(),
            HasStoredPassword: hasVault,
            HasWindowsHelloPin: hasPin,
            StoredCredentialKind: storedKind,
            Flipper: flipper,
            Keys: keys,
            AuthConfig: authConfig,
            Settings: userSettings,
            PrimaryDeviceName: string.IsNullOrWhiteSpace(primaryName) ? "Flipper Zero" : primaryName);
    }

    public async Task<KeyRecord> RegisterFlipperKeyAsync(
        string label,
        Action<string>? onPrompt = null,
        CancellationToken ct = default)
    {
        var flipper = FlipperUsbDetector.DetectFlipper();
        if (!flipper.IsU2fReady || string.IsNullOrEmpty(flipper.DevicePath))
        {
            throw new InvalidOperationException(
                "Flipper Zero is not in U2F mode. Open Apps → USB → U2F on your Flipper Zero first.");
        }

        if (!flipper.HidAccessible && !CredentialProviderRegistrar.IsElevated())
        {
            throw new UnauthorizedAccessException(
                "Administrator privileges are required on Windows 10/11 to register a FIDO U2F key directly over HID. " +
                "Click 'Restart as Administrator' or accept the UAC prompt.");
        }

        var reg = await U2fProtocol.RegisterAsync(
            flipper.DevicePath,
            AppConstants.U2fAppId,
            onPrompt,
            TimeSpan.FromSeconds(45),
            ct).ConfigureAwait(false);

        return ConfigStore.AddKey(Username, label, reg.KeyHandle, reg.PublicKey, reg.KeyId);
    }

    public async Task<U2fAuthenticationResult> TestAuthenticationAsync(
        Action<string>? onPrompt = null,
        CancellationToken ct = default)
    {
        var flipper = FlipperUsbDetector.DetectFlipper();
        if (!flipper.IsU2fReady || string.IsNullOrEmpty(flipper.DevicePath))
        {
            return new U2fAuthenticationResult(
                false,
                null,
                0,
                "Flipper Zero is not in U2F mode. Open Apps → USB → U2F on your Flipper Zero first.");
        }

        var keys = ConfigStore.LoadUserKeys(Username);
        if (keys.Count == 0)
            return new U2fAuthenticationResult(false, null, 0, "Register a Flipper Zero key first.");

        var result = await U2fProtocol.AuthenticateAsync(
            flipper.DevicePath,
            keys,
            AppConstants.U2fAppId,
            onPrompt,
            TimeSpan.FromSeconds(45),
            ct).ConfigureAwait(false);

        if (result.Success && result.MatchedKey is not null)
        {
            if (result.MatchedKey.Counter > 0 && result.NewCounter <= result.MatchedKey.Counter)
            {
                return new U2fAuthenticationResult(
                    false,
                    result.MatchedKey,
                    result.NewCounter,
                    $"Security warning: U2F counter rollback detected (received {result.NewCounter}, expected > {result.MatchedKey.Counter}).");
            }

            try
            {
                ConfigStore.UpdateKeyCounter(Username, result.MatchedKey.Id, result.NewCounter);
            }
            catch
            {
                // Best-effort counter update
            }
        }

        return result;
    }

    public void RemoveKey(string keyId)
    {
        if (!CredentialProviderRegistrar.IsElevated())
            throw new UnauthorizedAccessException("Administrator privileges are required to modify registered keys.");

        ConfigStore.RemoveKey(Username, keyId);
    }

    public bool RenameKey(string keyId, string newLabel)
    {
        if (!CredentialProviderRegistrar.IsElevated())
            throw new UnauthorizedAccessException("Administrator privileges are required to modify registered keys.");

        return ConfigStore.RenameKey(Username, keyId, newLabel);
    }

    public bool TryLaunchU2fViaCli(out string message) => FlipperUsbDetector.TryOpenU2fViaSerialCli(out message);

    public void SaveWindowsCredential(string secret, CredentialSecretKind kind)
    {
        if (!CredentialProviderRegistrar.IsElevated())
            throw new UnauthorizedAccessException("Administrator privileges are required to save Windows logon credentials.");

        if (kind == CredentialSecretKind.Pin)
        {
            if (secret.Length < 4)
                throw new InvalidOperationException("Windows Hello PIN must be at least 4 characters.");
            DpapiVault.SaveCredential(".", Username, secret, CredentialSecretKind.Pin);
        }
        else
        {
            if (!DpapiVault.VerifyWindowsPassword(Domain, Username, secret, out string err))
            {
                if (!DpapiVault.VerifyWindowsPassword(".", Username, secret, out _))
                    throw new InvalidOperationException($"Windows password verification failed: {err}");
            }
            DpapiVault.SaveCredential(".", Username, secret, CredentialSecretKind.Password);
        }

        var cfg = ConfigStore.LoadSystemConfig();
        cfg.CredentialType = kind == CredentialSecretKind.Pin ? "pin" : "password";
        cfg.VaultLinked = true;
        cfg.TargetUsername = Username;
        ConfigStore.SaveSystemConfig(cfg);
    }

    public void ApplyWindowsLoginSettings(
        AuthMode mode,
        bool enableLogon,
        bool enableUnlock,
        bool enableUac,
        bool lockOnUnplug,
        string primaryDeviceName,
        bool autoPromptU2f = false)
    {
        if (!CredentialProviderRegistrar.IsElevated())
            throw new UnauthorizedAccessException("Administrator privileges are required to configure Windows Login.");

        var keys = ConfigStore.LoadUserKeys(Username);
        bool anyProviderEnabled = enableLogon || enableUnlock || enableUac;

        if (anyProviderEnabled && keys.Count == 0)
            throw new InvalidOperationException("Register at least one Flipper Zero key before enabling Windows Login.");

        if (anyProviderEnabled && mode != AuthMode.TwoFactor && !DpapiVault.HasStoredCredential(Username))
        {
            throw new InvalidOperationException(
                "Passwordless and Standalone modes require linking your Windows PIN or password first (encrypted with DPAPI). " +
                "Or switch to Two-Factor (2FA) mode which requires no stored credential.");
        }

        var existing = ConfigStore.LoadSystemConfig();
        var config = new SystemAuthConfig
        {
            Mode = SystemAuthConfig.ModeToString(mode),
            EnableLogon = enableLogon,
            EnableUnlock = enableUnlock,
            EnableUac = enableUac,
            LockOnUnplug = lockOnUnplug,
            AutoPromptU2f = autoPromptU2f,
            PrimaryDeviceName = string.IsNullOrWhiteSpace(primaryDeviceName) ? "Flipper Zero" : primaryDeviceName,
            TargetUsername = Username,
            TargetDomain = ".",
            CredentialType = existing.CredentialType,
            VaultLinked = DpapiVault.HasStoredCredential(Username) || existing.VaultLinked
        };
        ConfigStore.SaveSystemConfig(config);

        if (anyProviderEnabled)
        {
            CredentialProviderRegistrar.InstallAndRegister(enableStandaloneFilter: mode == AuthMode.Standalone);
        }
        else
        {
            CredentialProviderRegistrar.RestoreDefaultWindowsLogin(wipeStoredCredentials: false);
        }
    }

    public void RestoreDefaultWindowsLogin(bool wipeStoredCredentials = false)
    {
        CredentialProviderRegistrar.RestoreDefaultWindowsLogin(wipeStoredCredentials);
        var config = ConfigStore.LoadSystemConfig();
        config.EnableLogon = false;
        config.EnableUnlock = false;
        config.EnableUac = false;
        config.Mode = "passwordless";
        ConfigStore.SaveSystemConfig(config);
    }

    public static bool RestartAsAdministrator(string? extraArgs = null)
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exePath))
            return false;

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = extraArgs ?? string.Empty,
                UseShellExecute = true,
                Verb = "runas"
            });
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string EmergencyRestoreCommand =>
        "powershell -ExecutionPolicy Bypass -File \"C:\\Program Files\\Flipper Login\\scripts\\emergency_restore.ps1\"";
}
