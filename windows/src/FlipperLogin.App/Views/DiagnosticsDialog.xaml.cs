using System.Text;
using System.Windows;
using FlipperLogin.Core.Models;
using FlipperLogin.Core.Security;
using FlipperLogin.Core.Services;

namespace FlipperLogin.App.Views;

public partial class DiagnosticsDialog : Window
{
    private readonly SystemSnapshot _snap;

    public DiagnosticsDialog(SystemSnapshot snap)
    {
        InitializeComponent();
        _snap = snap;
        SourceInitialized += (_, _) => App.ApplyWindowTitleBarTheme(this, App.IsCurrentlyDark);
        RenderDiagnostics();
    }

    private void RenderDiagnostics()
    {
        var snap = _snap;
        var sb = new StringBuilder();
        sb.AppendLine($"Flipper Login for Windows v{AppConstants.AppVersion}");
        sb.AppendLine($"Account:               {snap.Domain}\\{snap.Username}");
        sb.AppendLine($"Administrator Mode:    {(snap.IsElevated ? "Yes (Elevated)" : "No (Standard User)")}");
        sb.AppendLine($"Package Type:          {(CredentialProviderRegistrar.IsRunningAsMsix() ? "MSIX (Microsoft Store)" : "Desktop / Unpackaged")}");
        sb.AppendLine($"Provider DLL Present:  {(snap.ProviderDllPresent ? "Yes" : "Missing")}");
        sb.AppendLine($"System32 DLL Path:     {CredentialProviderRegistrar.SystemDllPath}");
        sb.AppendLine($"Provider Registered:   {(snap.ProviderRegistered ? "Yes" : "No")}");
        sb.AppendLine($"Standalone Filter:     {(snap.StandaloneFilterRegistered ? "Active (Safe Mode exempt)" : "Inactive")}");
        sb.AppendLine($"Windows Hello PIN:     {(snap.HasWindowsHelloPin ? "Detected" : "Not detected")}");
        sb.AppendLine($"DPAPI Vault Linked:    {(snap.HasStoredPassword ? $"Yes ({snap.StoredCredentialKind})" : "No")}");
        sb.AppendLine($"Registered U2F Keys:   {snap.Keys.Count}");
        sb.AppendLine($"U2F App ID:            {AppConstants.U2fAppId}");
        sb.AppendLine($"Provider CLSID:        {AppConstants.CredentialProviderClsid}");
        sb.AppendLine($"Filter CLSID:          {AppConstants.CredentialProviderFilterClsid}");
        sb.AppendLine($"Config Directory:      {AppConstants.ProgramDataDir}");
        sb.AppendLine();
        sb.AppendLine("USB / HID Device:");
        sb.AppendLine($"  Mode:                {snap.Flipper.Mode}");
        sb.AppendLine($"  Display Name:        {snap.Flipper.DisplayName}");
        sb.AppendLine($"  VID:PID:             {snap.Flipper.VendorId}:{snap.Flipper.ProductId}");
        sb.AppendLine($"  HID RW Accessible:   {snap.Flipper.HidAccessible}");
        sb.AppendLine();
        sb.AppendLine("Emergency Recovery Command:");
        sb.AppendLine($"  {FlipperLoginBackend.EmergencyRestoreCommand}");

        string providerLog = System.IO.Path.Combine(AppConstants.ProgramDataDir, "provider.log");
        if (System.IO.File.Exists(providerLog))
        {
            try
            {
                var lines = System.IO.File.ReadAllLines(providerLog);
                sb.AppendLine();
                sb.AppendLine("Recent Credential Provider Audit Log (provider.log):");
                foreach (var line in lines.TakeLast(25))
                    sb.AppendLine("  " + line);
            }
            catch { /* ignore */ }
        }

        DiagnosticsBox.Text = sb.ToString();
    }

    private void CopyRecovery_Click(object sender, RoutedEventArgs e)
    {
        System.Windows.Clipboard.SetText(FlipperLoginBackend.EmergencyRestoreCommand);
        System.Windows.MessageBox.Show(
            "Emergency recovery command copied to clipboard.",
            "Flipper Login",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e)
    {
        string providerLog = System.IO.Path.Combine(AppConstants.ProgramDataDir, "provider.log");
        string oldLog = System.IO.Path.Combine(AppConstants.ProgramDataDir, "provider.log.old");
        try
        {
            if (System.IO.File.Exists(providerLog)) System.IO.File.Delete(providerLog);
            if (System.IO.File.Exists(oldLog)) System.IO.File.Delete(oldLog);
            RenderDiagnostics();
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(
                $"Could not clear log (try running as Administrator): {ex.Message}",
                "Flipper Login",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
