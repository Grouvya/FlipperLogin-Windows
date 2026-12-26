using System.Runtime.InteropServices;
using System.Security.Principal;
using FlipperLogin.Core.Models;
using Microsoft.Win32;
using Windows.ApplicationModel;

namespace FlipperLogin.Core.Security;

/// <summary>
/// Manages Windows Registry registration of the native FlipperCredentialProvider.dll COM server,
/// Credential Provider, optional Credential Provider Filter (Standalone mode), and User Startup entry.
/// </summary>
public static class CredentialProviderRegistrar
{
    private const string ProviderRegRoot =
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers";

    private const string FilterRegRoot =
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters";

    private const string RunRegKey =
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

    private const string RunValueName = "FlipperLogin";
    private const string StartupTaskId = "FlipperLoginTrayTask";

    public static bool IsRunningAsMsix()
    {
        try
        {
            uint len = 0;
            int rc = GetCurrentPackageFullName(ref len, null);
            return rc != 15700; // APPMODEL_ERROR_NO_PACKAGE
        }
        catch
        {
            return false;
        }
    }

    public static string SystemDllPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "FlipperCredentialProvider.dll");

    public static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static bool IsCredentialProviderRegistered()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"{ProviderRegRoot}\{AppConstants.CredentialProviderClsid}");
            return key is not null;
        }
        catch
        {
            return false;
        }
    }

    public static bool IsCredentialProviderFilterRegistered()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"{FilterRegRoot}\{AppConstants.CredentialProviderFilterClsid}");
            return key is not null;
        }
        catch
        {
            return false;
        }
    }

    public static bool IsProviderDllInstalled() =>
        File.Exists(SystemDllPath) || File.Exists(FindBundledProviderDll() ?? string.Empty);

    public static string? FindBundledProviderDll()
    {
        string baseDir = AppContext.BaseDirectory;
        string[] candidates =
        {
            Path.Combine(baseDir, "FlipperCredentialProvider.dll"),
            Path.Combine(baseDir, "native", "FlipperCredentialProvider.dll"),
            SystemDllPath
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    /// <summary>
    /// Installs FlipperCredentialProvider.dll into System32 and registers its COM CLSID + Credential Provider entry.
    /// </summary>
    public static void InstallAndRegister(bool enableStandaloneFilter)
    {
        if (!IsElevated())
            throw new UnauthorizedAccessException("Administrator privileges are required to register the Windows Credential Provider.");

        string? sourceDll = FindBundledProviderDll();
        if (string.IsNullOrEmpty(sourceDll))
        {
            throw new FileNotFoundException(
                "FlipperCredentialProvider.dll was not found alongside FlipperLogin. Build the native provider DLL first.");
        }

        // Copy into System32 if not already pointing at System32
        if (!string.Equals(Path.GetFullPath(sourceDll), Path.GetFullPath(SystemDllPath), StringComparison.OrdinalIgnoreCase))
        {
            File.Copy(sourceDll, SystemDllPath, overwrite: true);
        }

        // Register COM InprocServer32 for Credential Provider
        RegisterComClass(AppConstants.CredentialProviderClsid, "Flipper Login Credential Provider", SystemDllPath);
        using (var cpKey = Registry.LocalMachine.CreateSubKey($@"{ProviderRegRoot}\{AppConstants.CredentialProviderClsid}"))
        {
            cpKey.SetValue(null, "Flipper Login Credential Provider");
        }

        // Register or unregister Credential Provider Filter (used only in Standalone / Flipper-Only mode)
        if (enableStandaloneFilter)
        {
            RegisterComClass(AppConstants.CredentialProviderFilterClsid, "Flipper Login Credential Provider Filter", SystemDllPath);
            using var filterKey = Registry.LocalMachine.CreateSubKey($@"{FilterRegRoot}\{AppConstants.CredentialProviderFilterClsid}");
            filterKey.SetValue(null, "Flipper Login Credential Provider Filter");
        }
        else
        {
            UnregisterFilterOnly();
        }

        if (!File.Exists(SystemDllPath) || !IsCredentialProviderRegistered())
        {
            throw new InvalidOperationException(
                "Credential Provider registration could not be verified in System32/HKLM.");
        }
    }

    public static void UnregisterFilterOnly()
    {
        Registry.LocalMachine.DeleteSubKeyTree($@"{FilterRegRoot}\{AppConstants.CredentialProviderFilterClsid}", throwOnMissingSubKey: false);
        Registry.ClassesRoot.DeleteSubKeyTree($@"CLSID\{AppConstants.CredentialProviderFilterClsid}", throwOnMissingSubKey: false);
    }

    /// <summary>
    /// Completely restores default Windows login by unregistering both the Credential Provider and Filter.
    /// </summary>
    public static void RestoreDefaultWindowsLogin(bool wipeStoredCredentials = false)
    {
        if (!IsElevated())
            throw new UnauthorizedAccessException("Administrator privileges are required to restore Windows login settings.");

        Registry.LocalMachine.DeleteSubKeyTree($@"{ProviderRegRoot}\{AppConstants.CredentialProviderClsid}", throwOnMissingSubKey: false);
        Registry.LocalMachine.DeleteSubKeyTree($@"{FilterRegRoot}\{AppConstants.CredentialProviderFilterClsid}", throwOnMissingSubKey: false);
        Registry.ClassesRoot.DeleteSubKeyTree($@"CLSID\{AppConstants.CredentialProviderClsid}", throwOnMissingSubKey: false);
        Registry.ClassesRoot.DeleteSubKeyTree($@"CLSID\{AppConstants.CredentialProviderFilterClsid}", throwOnMissingSubKey: false);

        if (wipeStoredCredentials)
            DpapiVault.DeleteAllCredentials();
    }

    public static bool GetStartWithWindows()
    {
        if (IsRunningAsMsix())
        {
            try
            {
                var task = StartupTask.GetAsync(StartupTaskId).AsTask().GetAwaiter().GetResult();
                return task.State is StartupTaskState.Enabled or StartupTaskState.EnabledByPolicy;
            }
            catch
            {
                return false;
            }
        }

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunRegKey);
            return key?.GetValue(RunValueName) is string val && !string.IsNullOrWhiteSpace(val);
        }
        catch
        {
            return false;
        }
    }

    public static void SetStartWithWindows(bool enabled, string exePath)
    {
        if (IsRunningAsMsix())
        {
            try
            {
                var task = StartupTask.GetAsync(StartupTaskId).AsTask().GetAwaiter().GetResult();
                if (enabled)
                    task.RequestEnableAsync().AsTask().GetAwaiter().GetResult();
                else
                    task.Disable();
                return;
            }
            catch
            {
                // Fall through to registry fallback if StartupTask is unavailable
            }
        }

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunRegKey, writable: true);
            if (key is null)
                return;

            if (enabled)
                key.SetValue(RunValueName, $"\"{exePath}\" --tray");
            else
                key.DeleteValue(RunValueName, throwOnMissingValue: false);
        }
        catch
        {
            // Ignore when registry write is restricted
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetCurrentPackageFullName(ref uint packageFullNameLength, char[]? packageFullName);

    private static void RegisterComClass(string clsid, string description, string dllPath)
    {
        using var clsidKey = Registry.ClassesRoot.CreateSubKey($@"CLSID\{clsid}");
        clsidKey.SetValue(null, description);

        using var inproc = clsidKey.CreateSubKey("InprocServer32");
        inproc.SetValue(null, dllPath);
        inproc.SetValue("ThreadingModel", "Apartment");
    }
}
