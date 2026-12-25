using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using FlipperLogin.App.Views;
using FlipperLogin.Core.Security;
using FlipperLogin.Core.Services;
using Microsoft.Win32;
using WpfApplication = System.Windows.Application;

namespace FlipperLogin.App;

public partial class App : WpfApplication
{
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    private Mutex? _singleInstanceMutex;

    public static bool IsCurrentlyDark { get; private set; } = true;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += (_, args) =>
        {
            LogCrash(args.Exception);
            System.Windows.MessageBox.Show(
                $"Unexpected error: {args.Exception.Message}",
                "Flipper Login Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            args.Handled = true;
        };

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception ex)
                LogCrash(ex);
        };

        bool startInTray = e.Args.Any(a => string.Equals(a, "--tray", StringComparison.OrdinalIgnoreCase));

        _singleInstanceMutex = new Mutex(true, @"Local\FlipperLoginWindowsSingleInstance", out bool createdNew);
        if (!createdNew)
        {
            if (!startInTray)
            {
                System.Windows.MessageBox.Show(
                    "Flipper Login is already running (check your Windows System Tray).",
                    "Flipper Login",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
            Shutdown();
            return;
        }

        var settings = ConfigStore.LoadUserSettings();
        ApplyTheme(settings.Theme);

        var backend = new FlipperLoginBackend();
        var mainWindow = new MainWindow(backend, startInTray);
        MainWindow = mainWindow;

        if (!startInTray)
        {
            mainWindow.Show();
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _singleInstanceMutex?.Dispose();
        base.OnExit(e);
    }

    public static void ApplyTheme(string theme)
    {
        bool useDark = theme switch
        {
            "dark" => true,
            "light" => false,
            _ => IsWindowsDarkThemeEnabled()
        };

        IsCurrentlyDark = useDark;
        string uri = useDark ? "Themes/DarkTheme.xaml" : "Themes/LightTheme.xaml";

        var merged = Current.Resources.MergedDictionaries;
        if (merged.Count > 0)
        {
            merged[0] = new ResourceDictionary { Source = new Uri(uri, UriKind.Relative) };
        }

        foreach (Window win in Current.Windows)
        {
            ApplyWindowTitleBarTheme(win, useDark);
        }
    }

    public static void ApplyWindowTitleBarTheme(Window window, bool dark)
    {
        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == IntPtr.Zero) return;
            int value = dark ? 1 : 0;
            DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref value, sizeof(int));
        }
        catch
        {
            // Ignore on older Windows builds
        }
    }

    private static bool IsWindowsDarkThemeEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            if (key?.GetValue("AppsUseLightTheme") is int val)
                return val == 0;
        }
        catch
        {
            // Default to dark
        }
        return true;
    }

    private static void LogCrash(Exception ex)
    {
        try
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "FlipperLogin");
            Directory.CreateDirectory(dir);
            File.AppendAllText(
                Path.Combine(dir, "crash.log"),
                $"[{DateTime.UtcNow:O}] {ex}{Environment.NewLine}{Environment.NewLine}");
        }
        catch
        {
            // Ignore logging failures
        }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
