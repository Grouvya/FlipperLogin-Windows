using System.Windows;
using FlipperLogin.Core.Security;
using FlipperLogin.Core.Services;

namespace FlipperLogin.App.Views;

public partial class CredentialSetupDialog : Window
{
    private readonly FlipperLoginBackend _backend;
    private readonly bool _hasPin;

    public CredentialSetupDialog(FlipperLoginBackend backend)
    {
        InitializeComponent();
        _backend = backend;
        _hasPin = DpapiVault.HasWindowsHelloPin();

        if (_hasPin)
        {
            PinRadio.Content = "Windows Hello PIN (Detected)";
            PinRadio.IsChecked = true;
        }
        else
        {
            PasswordRadio.IsChecked = true;
        }

        UpdateFieldLabels();
        SourceInitialized += (_, _) => App.ApplyWindowTitleBarTheme(this, App.IsCurrentlyDark);
        Loaded += (_, _) => SecretInput.Focus();
    }

    private bool IsPinSelected => PinRadio.IsChecked == true;

    private void CredKind_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        UpdateFieldLabels();
    }

    private void UpdateFieldLabels()
    {
        if (IsPinSelected)
        {
            AccountLabel.Text = $"Windows Hello PIN for {_backend.Domain}\\{_backend.Username}";
            ConfirmPinPanel.Visibility = Visibility.Visible;
            SaveBtn.Content = "Save PIN";
        }
        else
        {
            AccountLabel.Text = $"Windows Password for {_backend.Domain}\\{_backend.Username}";
            ConfirmPinPanel.Visibility = Visibility.Collapsed;
            SaveBtn.Content = "Verify & Save";
        }
        ErrorText.Visibility = Visibility.Collapsed;
    }

    private void SaveBtn_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Visibility = Visibility.Collapsed;
        string secret = SecretInput.Password;

        if (string.IsNullOrEmpty(secret))
        {
            ErrorText.Text = IsPinSelected ? "Enter your Windows Hello PIN." : "Enter your Windows account password.";
            ErrorText.Visibility = Visibility.Visible;
            return;
        }

        if (IsPinSelected && secret != ConfirmPinInput.Password)
        {
            ErrorText.Text = "PIN entries do not match. Please re-enter your Windows Hello PIN.";
            ErrorText.Visibility = Visibility.Visible;
            return;
        }

        try
        {
            _backend.SaveWindowsCredential(
                secret,
                IsPinSelected ? CredentialSecretKind.Pin : CredentialSecretKind.Password);
            DialogResult = true;
            Close();
        }
        catch (Exception ex)
        {
            ErrorText.Text = ex.Message;
            ErrorText.Visibility = Visibility.Visible;
        }
    }

    private void CancelBtn_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
