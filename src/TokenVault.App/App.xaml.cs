using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using Microsoft.Win32;
using TokenVault.Vault;

namespace TokenVault.App;

public partial class App : Application
{
    private Mutex? single;
    public const string AfterUpdate = "--after-update";

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args is [PreviewJoin, var kind, var look]) { ShowJoinPreview(kind, look); return; }
        // One vault per Windows session: the local ports and the sandbox profile are shared.
        single = new Mutex(initiallyOwned: true, @"Local\TokenVault.App", out bool first);
        // Restarted by the updater: the previous copy is still closing, so wait for it instead of refusing to start.
        if (!first && e.Args.Contains(AfterUpdate))
        {
            try { first = single.WaitOne(TimeSpan.FromSeconds(20)); }
            catch (AbandonedMutexException) { first = true; }
        }
        if (!first)
        {
            MessageBox.Show("Token Vault is already open.", "Token Vault", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown(1);
            return;
        }
        // Anything unexpected is written to a crash log (no account data: only the exception type and code locations)
        // and explained to the player, instead of the window just vanishing.
        DispatcherUnhandledException += (_, args) =>
        {
            ReportCrash(args.Exception);
            args.Handled = true;
            Shutdown(2);
        };
        // Dark unless the player chose otherwise. Read before the first window so even the first launch never flashes light.
        string theme = "dark";
        try { theme = TokenVault.Core.Configuration.LoadOrDefault(TokenVault.Core.AppPaths.Config).Theme; }
        catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException or System.IO.InvalidDataException or System.Text.Json.JsonException) { }
        ApplyTheme(theme);
        new MainWindow().Show();
    }

    // Only shows the join question with made-up servers, for the screenshots and the smoke test in CI. There is no game, no
    // account and no connection behind it. The exit code says what was pressed.
    private const string PreviewJoin = "--preview-join";
    private async void ShowJoinPreview(string kind, string theme)
    {
        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        ApplyTheme(theme);
        var (address, place, isNew) = kind switch
        {
            "known" => ("play.example.net", ServerPlace.Internet, false),
            "home" => ("192.168.1.20", ServerPlace.HomeNetwork, true),
            "long" => ("survival.eu-west.friends-of-the-valley.play.minecraft-hosting.example.com:25611", ServerPlace.Internet, true),
            _ => ("smp.example.com", ServerPlace.Internet, true)
        };
        var request = new JoinRequest(TokenVault.Core.ServerEntry.Parse(address), place, isNew, TimeSpan.FromSeconds(25));
        Shutdown(10 + (int)await JoinPrompt.AskAsync(request, "Steve", null, null, CancellationToken.None));
    }

    protected override void OnExit(ExitEventArgs e)
    {
        single?.Dispose();
        base.OnExit(e);
    }

    private static void ReportCrash(Exception ex)
    {
        try
        {
            string path = System.IO.Path.Combine(TokenVault.Core.AppPaths.Data, "crash.log");
            System.IO.Directory.CreateDirectory(TokenVault.Core.AppPaths.Data);
            var lines = new List<string> { $"{DateTimeOffset.UtcNow:O} Token Vault {TokenVault.Vault.BuildInfo.Version}" };
            for (var e = ex; e is not null; e = e.InnerException)
                lines.Add(e.GetType().FullName + (e is System.Windows.Markup.XamlParseException ? ": " + e.Message : "") + Environment.NewLine + e.StackTrace);
            System.IO.File.AppendAllLines(path, lines);
        }
        catch (Exception) { }
        MessageBox.Show("Token Vault ran into an unexpected problem and has to close. Details were saved to crash.log in its data folder.",
            "Token Vault", MessageBoxButton.OK, MessageBoxImage.Error);
    }

    public static bool IsDark { get; private set; } = true;

    public static bool WindowsUsesDarkMode()
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        return key?.GetValue("AppsUseLightTheme") is not int light || light == 0;
    }

    // Theme colours live in Themes/Dark.xaml and Themes/Light.xaml; styles reference them dynamically, so switching
    // takes effect at once in every open window.
    public static void ApplyTheme(string theme)
    {
        bool dark = theme switch { "light" => false, "system" => WindowsUsesDarkMode(), _ => true };
        if (Current is not { } app) return;
        if (dark != IsDark)
            app.Resources.MergedDictionaries[0] = new ResourceDictionary { Source = new Uri(dark ? "Themes/Dark.xaml" : "Themes/Light.xaml", UriKind.Relative) };
        IsDark = dark;
        foreach (Window window in app.Windows) MatchTitleBar(window);
    }

    // Title bar colours to match (Windows 10 2004+ / 11). Purely cosmetic.
    public static void MatchTitleBar(Window window)
    {
        int dark = IsDark ? 1 : 0;
        _ = DwmSetWindowAttribute(new WindowInteropHelper(window).EnsureHandle(), 20, ref dark, sizeof(int));
    }

    // Windows 11: round the window's corners like other modern apps (ignored on Windows 10).
    public static void RoundCorners(Window window)
    {
        int round = 2; // DWMWCP_ROUND
        _ = DwmSetWindowAttribute(new WindowInteropHelper(window).EnsureHandle(), 33, ref round, sizeof(int));
    }

    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
}
