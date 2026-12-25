using System.Windows;
using FlipperLogin.Core.Models;
using FlipperLogin.Core.Services;

namespace FlipperLogin.App.Views;

public partial class RegisterDialog : Window
{
    private readonly FlipperLoginBackend _backend;
    private CancellationTokenSource? _cts;

    public KeyRecord? RegisteredKey { get; private set; }

    public RegisterDialog(FlipperLoginBackend backend, string suggestedLabel)
    {
        InitializeComponent();
        _backend = backend;
        LabelInput.Text = string.IsNullOrWhiteSpace(suggestedLabel) ? "Flipper Zero" : suggestedLabel;
        SourceInitialized += (_, _) => App.ApplyWindowTitleBarTheme(this, App.IsCurrentlyDark);
    }

    private async void RegisterBtn_Click(object sender, RoutedEventArgs e)
    {
        string label = string.IsNullOrWhiteSpace(LabelInput.Text) ? "Flipper Zero" : LabelInput.Text.Trim();
        RegisterBtn.IsEnabled = false;
        LabelInput.IsEnabled = false;
        StatusTitle.Text = "Waiting for Flipper Zero...";
        StatusMessage.Text = "Press the OK button on your Flipper Zero now to confirm registration.";

        _cts = new CancellationTokenSource();
        try
        {
            var key = await _backend.RegisterFlipperKeyAsync(
                label,
                prompt => Dispatcher.Invoke(() => StatusMessage.Text = prompt),
                _cts.Token);

            RegisteredKey = key;
            DialogResult = true;
            Close();
        }
        catch (OperationCanceledException)
        {
            StatusTitle.Text = "Cancelled";
            StatusMessage.Text = "Registration was cancelled.";
        }
        catch (Exception ex)
        {
            StatusTitle.Text = "Registration Failed";
            StatusMessage.Text = ex.Message;
        }
        finally
        {
            RegisterBtn.IsEnabled = true;
            LabelInput.IsEnabled = true;
            _cts?.Dispose();
            _cts = null;
        }
    }

    private void CancelBtn_Click(object sender, RoutedEventArgs e)
    {
        _cts?.Cancel();
        DialogResult = false;
        Close();
    }

    protected override void OnClosed(EventArgs e)
    {
        _cts?.Cancel();
        base.OnClosed(e);
    }
}
