using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using FlipperLogin.Core.Models;
using Microsoft.Win32;

namespace FlipperLogin.Core.Security;

public enum CredentialSecretKind
{
    Password,
    Pin
}

/// <summary>
/// DPAPI-backed credential vault storing the Windows logon password encrypted for LocalMachine
/// under strict SYSTEM + Administrators NTFS permissions so LogonUI (SYSTEM) can unlock Windows
/// strictly AFTER cryptographic FIDO U2F ECDSA verification succeeds.
/// </summary>
public static class DpapiVault
{
    private const uint CRYPTPROTECT_UI_FORBIDDEN = 0x01;
    private const uint CRYPTPROTECT_LOCAL_MACHINE = 0x04;
    private const int LOGON32_LOGON_NETWORK = 3;
    private const int LOGON32_LOGON_INTERACTIVE = 2;
    private const int LOGON32_PROVIDER_DEFAULT = 0;

    // Shared entropy also compiled into FlipperCredentialProvider.dll
    private static readonly byte[] VaultEntropy =
        Encoding.UTF8.GetBytes("FlipperLogin.Windows.CredentialVault.v1");

    public static string GetVaultFilePath(string username)
    {
        string safeUser = SanitizeUsername(username);
        return Path.Combine(AppConstants.VaultDir, $"{safeUser}.cred");
    }

    public static bool HasStoredCredential(string username) =>
        File.Exists(GetVaultFilePath(username));

    /// <summary>
    /// Detects whether the current Windows user has a Windows Hello PIN (NGC) configured.
    /// </summary>
    public static bool HasWindowsHelloPin()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            string? sid = identity.User?.Value;
            if (string.IsNullOrEmpty(sid))
                return false;

            // Primary check: LogonUI NGC PIN credential cache for this SID
            using (var key = Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\NgcPin\Credentials\{sid}"))
            {
                if (key is not null)
                    return true;
            }

            // Secondary check: PassportForWork / Windows Hello key container for this SID
            using (var ngcKey = Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{{D6886603-9D2F-4EB2-B667-1971041FA96B}}\{sid}"))
            {
                if (ngcKey is not null)
                    return true;
            }

            using (var pfwKey = Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Policies\PassportForWork\{sid}"))
            {
                if (pfwKey is not null)
                    return true;
            }

            // Fallback: check WinBio / NGC container marker in HKCU
            using (var ngcUser = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\WinBio\Credential Provider"))
            {
                if (ngcUser is not null)
                    return true;
            }
        }
        catch
        {
            // Ignore registry access errors
        }

        return false;
    }

    /// <summary>
    /// Verifies that the supplied Windows password is valid for the user before saving it.
    /// </summary>
    public static bool VerifyWindowsPassword(string domain, string username, string password, out string error)
    {
        error = string.Empty;
        string effectiveDomain = string.IsNullOrWhiteSpace(domain) ? "." : domain;

        if (LogonUser(username, effectiveDomain, password, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, out var token))
        {
            CloseHandle(token);
            return true;
        }

        int err = Marshal.GetLastWin32Error();
        if (LogonUser(username, effectiveDomain, password, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, out token))
        {
            CloseHandle(token);
            return true;
        }

        error = new Win32Exception(err).Message;
        return false;
    }

    public static void SaveCredential(
        string domain,
        string username,
        string secret,
        CredentialSecretKind kind = CredentialSecretKind.Password)
    {
        EnsureSecureVaultDirectory();

        // Format: "PIN\0DOMAIN\0USERNAME\0SECRET" or "PASSWORD\0DOMAIN\0USERNAME\0SECRET" in UTF-16LE
        string kindTag = kind == CredentialSecretKind.Pin ? "PIN" : "PASSWORD";
        string payload = $"{kindTag}\0{(string.IsNullOrWhiteSpace(domain) ? "." : domain)}\0{username}\0{secret}";
        byte[] plainBytes = Encoding.Unicode.GetBytes(payload);
        try
        {
            byte[] encrypted = ProtectBytes(plainBytes);
            string path = GetVaultFilePath(username);
            string tmp = path + ".tmp";
            File.WriteAllBytes(tmp, encrypted);
            ApplyAdminSystemOnlyAcl(tmp);
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            Array.Clear(plainBytes, 0, plainBytes.Length);
        }
    }

    public static bool TryReadCredential(
        string username,
        out string domain,
        out string storedUser,
        out string secret,
        out CredentialSecretKind kind)
    {
        domain = ".";
        storedUser = username;
        secret = string.Empty;
        kind = CredentialSecretKind.Password;

        string path = GetVaultFilePath(username);
        if (!File.Exists(path))
            return false;

        byte[] encrypted = File.ReadAllBytes(path);
        byte[] plainBytes = UnprotectBytes(encrypted);
        try
        {
            string decoded = Encoding.Unicode.GetString(plainBytes);
            string[] parts = decoded.Split('\0');
            if (parts.Length >= 4 && (parts[0] is "PIN" or "PASSWORD"))
            {
                kind = parts[0] == "PIN" ? CredentialSecretKind.Pin : CredentialSecretKind.Password;
                domain = parts[1];
                storedUser = parts[2];
                secret = parts[3];
                return true;
            }
            if (parts.Length >= 3)
            {
                // Backwards-compatible 3-part format: DOMAIN\0USERNAME\0PASSWORD
                kind = CredentialSecretKind.Password;
                domain = parts[0];
                storedUser = parts[1];
                secret = parts[2];
                return true;
            }
            return false;
        }
        finally
        {
            Array.Clear(plainBytes, 0, plainBytes.Length);
        }
    }

    public static void DeleteCredential(string username)
    {
        string path = GetVaultFilePath(username);
        if (File.Exists(path))
            File.Delete(path);
    }

    public static void DeleteAllCredentials()
    {
        if (Directory.Exists(AppConstants.VaultDir))
        {
            foreach (var file in Directory.GetFiles(AppConstants.VaultDir, "*.cred"))
            {
                try { File.Delete(file); } catch { /* best-effort */ }
            }
        }
    }

    internal static byte[] ProtectBytes(byte[] plaintext)
    {
        var inBlob = CreateBlob(plaintext);
        var entropyBlob = CreateBlob(VaultEntropy);
        var outBlob = default(DATA_BLOB);

        try
        {
            if (!CryptProtectData(
                ref inBlob,
                "FlipperLogin",
                ref entropyBlob,
                IntPtr.Zero,
                IntPtr.Zero,
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                out outBlob))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI CryptProtectData failed.");
            }

            byte[] result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
            return result;
        }
        finally
        {
            FreeBlob(ref inBlob);
            FreeBlob(ref entropyBlob);
            if (outBlob.pbData != IntPtr.Zero)
                LocalFree(outBlob.pbData);
        }
    }

    internal static byte[] UnprotectBytes(byte[] ciphertext)
    {
        var inBlob = CreateBlob(ciphertext);
        var entropyBlob = CreateBlob(VaultEntropy);
        var outBlob = default(DATA_BLOB);

        try
        {
            if (!CryptUnprotectData(
                ref inBlob,
                IntPtr.Zero,
                ref entropyBlob,
                IntPtr.Zero,
                IntPtr.Zero,
                CRYPTPROTECT_UI_FORBIDDEN,
                out outBlob))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI CryptUnprotectData failed.");
            }

            byte[] result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
            return result;
        }
        finally
        {
            FreeBlob(ref inBlob);
            FreeBlob(ref entropyBlob);
            if (outBlob.pbData != IntPtr.Zero)
                LocalFree(outBlob.pbData);
        }
    }

    private static void EnsureSecureVaultDirectory()
    {
        Directory.CreateDirectory(AppConstants.VaultDir);
        try
        {
            var dirInfo = new DirectoryInfo(AppConstants.VaultDir);
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(security);
        }
        catch
        {
            // Non-admin callers won't have write permission to ProgramData\Vault anyway
        }
    }

    private static void ApplyAdminSystemOnlyAcl(string filePath)
    {
        try
        {
            var fileInfo = new FileInfo(filePath);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
        }
        catch
        {
            // Inherited from vault dir
        }
    }

    internal static string SanitizeUsername(string username)
    {
        var sb = new StringBuilder(username.Length);
        foreach (char c in username.ToLowerInvariant())
        {
            sb.Append(char.IsLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '_');
        }
        return sb.Length == 0 ? "user" : sb.ToString();
    }

    private static DATA_BLOB CreateBlob(byte[] data)
    {
        IntPtr ptr = Marshal.AllocHGlobal(data.Length);
        Marshal.Copy(data, 0, ptr, data.Length);
        return new DATA_BLOB { cbData = data.Length, pbData = ptr };
    }

    private static void FreeBlob(ref DATA_BLOB blob)
    {
        if (blob.pbData != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(blob.pbData);
            blob.pbData = IntPtr.Zero;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string szDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LogonUser(
        string lpszUsername,
        string lpszDomain,
        string lpszPassword,
        int dwLogonType,
        int dwLogonProvider,
        out IntPtr phToken);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
