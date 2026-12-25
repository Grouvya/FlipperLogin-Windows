using System.Windows;
using System.Windows.Media;
using FlipperLogin.Core.Services;

namespace FlipperLogin.App.Views;

public partial class TestAuthDialog : Window
{
    private readonly FlipperLoginBackend _backend;
    private CancellationTokenSource? _cts;

    public TestAuthDialog(FlipperLoginBackend backend)
    {
        InitializeComponent();
        _backend = backend;
        SourceInitialized += (_, _) => App.ApplyWindowTitleBarTheme(this, App.IsCurrentlyDark);
        Loaded += async (_, _) => await RunTestAsync();
    }

    private async Task RunTestAsync()
    {
        RetryBtn.Visibility = Visibility.Collapsed;
        ResultTitle.Text = "Authenticating...";
        ResultTitle.SetResourceReference(ForegroundProperty, "FlipperOrangeBrush");
        ResultDetail.Text = "Sending challenge to Flipper Zero. Press OK on your Flipper Zero...";

        _cts = new CancellationTokenSource();
        try
        {
            var result = await _backend.TestAuthenticationAsync(
                prompt => Dispatcher.Invoke(() => ResultDetail.Text = prompt),
                _cts.Token);

            if (result.Success)
            {
                ResultTitle.Text = "✓ Verification Succeeded";
                ResultTitle.SetResourceReference(ForegroundProperty, "ReadyGreenBrush");
                ResultCard.SetResourceReference(BorderBrushProperty, "ReadyGreenBorderBrush");
                ResultDetail.Text = result.Message;
            }
            else
            {
                ResultTitle.Text = "✗ Verification Failed";
                ResultTitle.SetResourceReference(ForegroundProperty, "DangerRedBrush");
                ResultDetail.Text = result.Message;
            }
        }
        catch (OperationCanceledException)
        {
            ResultTitle.Text = "Cancelled";
            ResultDetail.Text = "Authentication test cancelled.";
        }
        catch (Exception ex)
        {
            ResultTitle.Text = "✗ Error";
            ResultTitle.SetResourceReference(ForegroundProperty, "DangerRedBrush");
            ResultDetail.Text = ex.Message;
        }
        finally
        {
            RetryBtn.Visibility = Visibility.Visible;
            _cts?.Dispose();
            _cts = null;
        }
    }

    private async void RetryBtn_Click(object sender, RoutedEventArgs e) => await RunTestAsync();

    private void CloseBtn_Click(object sender, RoutedEventArgs e)
    {
        _cts?.Cancel();
        Close();
    }

    protected override void OnClosed(EventArgs e)
    {
        _cts?.Cancel();
        base.OnClosed(e);
    }
}
