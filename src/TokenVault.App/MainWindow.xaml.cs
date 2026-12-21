using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Identity.Client;
using Microsoft.Win32;
using TokenVault.Core;
using TokenVault.Launcher;
using TokenVault.Packs;
using TokenVault.Vault;

namespace TokenVault.App;

public partial class MainWindow : Window
{
    private Configuration settings = new();
    private List<Instance> instances = [];
    private MinecraftIdentity? identity;
    private GameSandbox? sandbox;
    private CancellationTokenSource? running;
    private CancellationTokenSource? signIn;
    private bool busy, closeConfirmed;
    private TaskCompletionSource<bool>? dialog;
    private Uri? codePage;
    private int modsVersion;
    private int unseenBlocks;
    private readonly List<ActivityItem> activity = [];
    private VaultSession? liveSession;
    private Telemetry telemetry = new(new System.Net.Http.HttpClient(), () => false, "", "", "");
    private UpdateInfo? update;
    private bool updateInstalled;
    private bool launching;
    private bool toastFading;
    private readonly System.Windows.Threading.DispatcherTimer toastTimer = new() { Interval = TimeSpan.FromSeconds(4) };
    private readonly System.Windows.Threading.DispatcherTimer searchTimer = new() { Interval = TimeSpan.FromMilliseconds(400) };
    private System.Net.Http.HttpClient? modrinthHttp;
    private CancellationTokenSource? search;
    private List<ModRow> installedMods = [];
    private System.Windows.Media.Animation.Storyboard? pulse;

    public MainWindow()
    {
        InitializeComponent();
        ConnectHome();
        Sharing.BusyChanged += SetBusy;
        Sharing.SaveLibrary += () => InstanceStore.Save(instances);
        Sharing.Instances = () => instances;
        Sharing.AddInstance = AddSharedInstanceAsync;
        Sharing.LookUpOnline = () => settings.ScanWithModrinth;
        Sharing.Status += text => Status(text);
        Sharing.LiveChanged += live => ShareDot.Visibility = live ? Visibility.Visible : Visibility.Collapsed;
        Sharing.ModsRequested += () => OpenTab(TabMods);
        Sharing.PlayRequested += () => { OpenTab(TabMods); _ = StartGameAsync(null); };
        Closed += (_, _) => Sharing.Shutdown();
        ActivityTab.Checked += (_, _) => { unseenBlocks = 0; RefreshSecurity(); };
        // Never open larger than the screen (small laptops, 1024x768): the title bar and window buttons must stay reachable.
        var area = SystemParameters.WorkArea;
        MinWidth = Math.Min(MinWidth, area.Width);
        MinHeight = Math.Min(MinHeight, area.Height);
        Width = Math.Min(Width, area.Width);
        Height = Math.Min(Height, area.Height);
        SourceInitialized += (_, _) => { App.MatchTitleBar(this); App.RoundCorners(this); };
        StateChanged += (_, _) => FitMaximized();
        toastTimer.Tick += (_, _) => { toastTimer.Stop(); if (ProgressArea.Visibility != Visibility.Visible) HideToast(fade: true); };
        Loaded += (_, _) => Initialize();
        Closing += OnClosing;
        PreviewKeyDown += HandleShortcut;
        ConnectModActions();
        ConnectScanner();
        SizeChanged += (_, _) => Hero.Height = ActualHeight < 660 ? 152 : 188;
        searchTimer.Tick += (_, _) => { searchTimer.Stop(); _ = SearchModrinthAsync(); };
        PreviewDragEnter += ShowDropTarget;
        PreviewDragOver += ShowDropTarget;
        PreviewDragLeave += (_, _) => DropTarget.Visibility = Visibility.Collapsed;
        PreviewDrop += async (_, e) =>
        {
            DropTarget.Visibility = Visibility.Collapsed;
            if (e.Data.GetData(DataFormats.FileDrop) is not string[] files) return;
            e.Handled = true;
            if (!home && TabScan.IsChecked == true) { if (Workspace.IsEnabled) await Scanner.ScanPathsAsync(files); }
            else if (!busy && Workspace.IsEnabled) await ImportAsync(files);
        };
        ServersView.CountChanged += count => ServerCount.Text = count == 0 ? "" : "  " + count;
        ServersView.QuickPlay += server => _ = StartGameAsync(server);
        ServersView.Status += text => Status(text);
        RestoreWindowSize();
        Closed += (_, _) => RememberWindowSize();
        LimitsList.ItemsSource = new[]
        {
            new Limit("Actions inside the game", "While you're on a server, a bad mod controls that connection: it can chat, trade, give items away or hand the connection to someone else until you disconnect. Use Disconnect at the top of Token Vault if anything looks wrong. It can't sign in as you afterwards."),
            new Limit("Signed chat", "With signed chat on, a mod can copy the chat-signing key and sign chat as you for about two days. Turn it off above if your servers don't need it."),
            new Limit("Servers you add", "A server on your list can quietly pass your sign-in on to a different server. Only add servers you trust."),
            new Limit("Malware outside the sandbox", "Programs already running on your PC as you (or as administrator) can read anything you can."),
            new Limit("Other launchers", "Playing these mods in another launcher removes this protection. Use Token Vault for modded play."),
            new Limit("Fake login screens", "A mod can draw a fake login screen. Token Vault never asks for your password inside the game.")
        };
    }

    private Instance? Selected => (Library.SelectedItem as LibraryRow)?.Instance;

    private void Initialize()
    {
        try
        {
            PrivateDirectory.Ensure(AppPaths.Data);
            try { settings = Configuration.LoadOrDefault(AppPaths.Config); }
            catch (Exception ex) when (ex is InvalidDataException or System.Text.Json.JsonException) { Log("Settings were unreadable; using defaults."); }
            instances = InstanceStore.Load();
            InstanceStore.Save(instances);
            if (settings.InstallId.Length == 0) { settings.InstallId = Guid.NewGuid().ToString("N"); TrySaveSettings(); }
            telemetry = Telemetry.Create(() => settings.ShareUsageStatistics == true, settings.InstallId);
            if (Environment.ProcessPath is { } exe)
            {
                try { Updater.CleanUp(exe); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                InstalledCopy.SyncVersion(exe, BuildInfo.Version);
            }
            try { JavaLauncher.CleanStaleRuns(); } catch (IOException) { }
            try { sandbox = GameSandbox.Open(); } catch (Exception ex) { Log("Sandbox: " + Describe(ex)); }
            PrepareFolders();
        }
        catch (Exception ex) { Error(ex); }
        LoadScannerSettings();
        RefreshLibrary(settings.SelectedInstance);
        ServersView.Initialize(settings);
        RefreshSecurity();
        RefreshAccount();
        SetBusy(false);
        _ = LoadActivityAsync();
        if (!settings.OnboardingCompleted) ShowOnboarding();
        _ = AfterStartAsync();
    }

    private async Task AfterStartAsync()
    {
        if (settings.OnboardingCompleted && settings.ShareUsageStatistics is null && telemetry.Configured)
        {
            bool share = await AskAsync("Help improve Token Vault?",
                "Token Vault can send anonymous usage statistics: which features are used, which Minecraft versions and loaders, and whether launches and joins work.\n\n" +
                "It never sends your account, servers, mods, files or anything from the game. You can change this in Settings.", "Share statistics");
            settings.ShareUsageStatistics = share;
            TrySaveSettings();
            if (share) telemetry.Track("consent_given");
        }
        telemetry.Track("app_started", new Dictionary<string, string>
        {
            ["protection"] = File.Exists(AppPaths.RefreshCache) ? (RefreshCache.Protection(AppPaths.RefreshCache).StartsWith("TPM") ? "tpm" : "dpapi") : "none",
            ["confirm_joins"] = settings.ConfirmJoins ? "on" : "off", ["chat_signing"] = settings.AllowChatSigning ? "on" : "off",
            ["clipboard"] = settings.AllowClipboard ? "on" : "off"
        });
        // Then look for updates now and every six hours while Token Vault is open.
        while (true)
        {
            try { if (settings.CheckForUpdates && !updateInstalled) await CheckForUpdateAsync(); }
            catch (Exception ex) { Log("Update check failed (" + ex.GetType().Name + ")."); }
            await Task.Delay(TimeSpan.FromHours(6));
        }
    }

    // ===================== Tabs =====================

    private void Tab_Checked(object sender, RoutedEventArgs e)
    {
        if (!IsInitialized) return;
        home = false;
        UpdateViews();
    }

    private void SharePack_Click(object sender, RoutedEventArgs e)
    {
        OpenTab(TabPacks);
        Sharing.ShowSend();
    }

    private void FriendCode_Click(object sender, RoutedEventArgs e) => EnterFriendCode();

    private void EnterFriendCode(string? code = null)
    {
        OpenTab(TabPacks);
        Sharing.ShowReceive(code);
    }

    // A pack from a friend. An update replaces the version the player had in the list, which stays as a backup.
    private async Task AddSharedInstanceAsync(Instance added, Instance? before)
    {
        var (name, pinned) = (before?.Name, before?.Pinned == true);
        if (before is not null)
        {
            string old = $" (old v{before.PackRevision})";
            before.Name = before.Name[..Math.Min(before.Name.Length, 60 - old.Length)] + old;
            (added.Pinned, before.Pinned) = (pinned, false);
        }
        instances.Add(added);
        try { InstanceStore.Save(instances); }
        catch
        {
            instances.Remove(added);
            if (before is not null) (before.Name, before.Pinned) = (name!, pinned);
            InstanceStore.DeleteFolder(added);
            throw;
        }
        RefreshLibrary(added.Id);
        await CheckImportedAsync(added);
        telemetry.Track("pack_imported", new Dictionary<string, string> { ["source"] = added.Source, ["loader"] = added.Loader });
        Log($"Installed {added.Name} from a friend's code: Minecraft {added.MinecraftVersion}, {GameInstaller.LoaderName(added.Loader)} {added.LoaderVersion}.");
    }

    private void FindMods_Click(object sender, RoutedEventArgs e)
    {
        if (sender == EmptyFindButton && ModFilter.Text.Trim().Length > 0)
            ModSearch.Text = ModFilter.Text.Trim();
        OpenTab(TabFind);
        ModSearch.Focus();
    }

    // ===================== Play =====================

    private async void Play_Click(object sender, RoutedEventArgs e)
    {
        if (running is not null) { running.Cancel(); return; }
        await StartGameAsync(null);
    }

    // From a menu: never doubles as Stop.
    private async void PlaySelected_Click(object sender, RoutedEventArgs e)
    {
        if (running is null) await StartGameAsync(null);
    }

    // join: a saved server to connect to as soon as the game starts (Servers > Join). null: the main menu.
    private async Task StartGameAsync(ServerEntry? join)
    {
        if (running is not null || Selected is not { } instance || busy) return;
        if (sandbox is null) { Error("The Windows sandbox is unavailable, so Token Vault won't start the game."); return; }
        using var cts = new CancellationTokenSource();
        running = cts;
        playing = instance;
        LeaveHome(); // the launch steps show on the instance
        SetBusy(true);
        SetPlayButton(stop: true);
        HideBanner();
        launching = true;
        LaunchStep(0, "Getting ready", "Checking that everything is in place.", null);
        try
        {
            await Task.Run(PrepareFolders);
            if (sandbox.IsSetUp() == false && !await ApproveSetupAsync()) { ShowToast("Playing needs the one-time sandbox setup."); return; }
            if (!await CheckModsBeforePlayAsync(instance, cts.Token)) return;

            // Everything slow runs off the UI thread so the window stays responsive.
            var progress = new Progress<InstallProgress>(p =>
            {
                string[] part = p.Stage.Split(" — ", 2);
                LaunchStep(0, part[0].TrimEnd('…'), part.Length > 1 ? part[1] : "This only happens the first time, or after an update.", p.Fraction is > 0 and < 1 ? p.Fraction : null);
            });
            LaunchStep(0, "Checking game files", $"Minecraft {instance.MinecraftVersion}, {GameInstaller.LoaderName(instance.Loader)}", null);
            using var http = GameInstaller.CreateHttp();
            var target = instance.Apply(settings);
            var box = sandbox;
            var installed = await Task.Run(() => new GameInstaller(http).EnsureAsync(target, instance.LoaderVersion, box, progress, cts.Token));
            if (instance.LoaderVersion is null && installed.LoaderVersion is not null)
            {
                instance.LoaderVersion = installed.LoaderVersion; // pin the loader build this instance was set up with
                InstanceStore.Save(instances);
            }

            LaunchStep(1, "Signing in", "Using your saved Microsoft sign-in.", null);
            var account = await EnsureSignedInAsync(cts.Token);
            LaunchStep(2, "Starting Minecraft", join is null ? $"Starting the game in the sandbox as {account.Profile.Name}."
                : $"Starting the game in the sandbox as {account.Profile.Name}, then joining {join.Name}.", null);
            InstanceStore.CreateFolder(instance);
            instance.LastPlayed = DateTimeOffset.UtcNow;
            try { InstanceStore.Save(instances); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            var launch = instance.Apply(settings, installed);
            string clientJar = Path.Combine(launch.MinecraftDirectory, "versions", launch.MinecraftVersion, launch.MinecraftVersion + ".jar");
            launch.Protocol = await Task.Run(() => InstalledVersion.Protocol(clientJar, launch.MinecraftVersion));
            // Only the game's own processes may use the local server connections (not other programs or Windows users).
            var origin = new ConnectionOrigin();
            await using var session = await Task.Run(() => VaultSession.StartAsync(launch, account, AppPaths.AuditLog, cts.Token, Observe, ApproveJoinAsync, origin));
            liveSession = session;
            RefreshSecurity();
            var game = sandbox;
            var started = DateTime.UtcNow;
            telemetry.Track("game_launched", new Dictionary<string, string> { ["minecraft_version"] = instance.MinecraftVersion, ["loader"] = instance.Loader });
            if (join is not null) Log($"Joining {join.Name} as soon as Minecraft starts.");
            // The sandbox may not confine the mouse itself, so Token Vault holds it in the game window while it's captured.
            CursorLock? cursorLock = null;
            int code;
            try
            {
                code = await Task.Run(() => JavaLauncher.LaunchAsync(launch, session.Descriptor, game, line =>
                {
                    Log(line);
                    if (line.StartsWith("Starting Minecraft", StringComparison.Ordinal))
                        Dispatcher.BeginInvoke(() => LaunchPlaying(instance.Name, account.Profile.Name));
                }, cts.Token, process =>
                {
                    origin.Allow((client, server) => LoopbackPeers.OwnerOf(client, server) is int pid && process.Contains(pid));
                    cursorLock = CursorLock.Start(process);
                }, join));
            }
            finally { cursorLock?.Dispose(); }
            telemetry.Track("game_exited", new Dictionary<string, string>
            {
                ["result"] = code == 0 ? "ok" : "error", ["minutes"] = ((int)(DateTime.UtcNow - started).TotalMinutes).ToString(System.Globalization.CultureInfo.InvariantCulture)
            });
            if (code != 0) Error($"Minecraft closed unexpectedly (exit code {code}). Its log is in the instance folder under logs\\latest.log.");
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested) { ShowToast("Game stopped"); }
        catch (Exception ex) { Error(ex); }
        finally
        {
            launching = false;
            HideLaunch();
            running = null;
            playing = null;
            liveSession = null;
            ConnectionBar.Visibility = Visibility.Collapsed;
            if (updateInstalled) ShowUpdate();
            CloseDialog(false);
            SetPlayButton(stop: false);
            SetBusy(false);
            RefreshAccount();
            RefreshLibrary(instance.Id);
        }
    }

    // ----- Launch progress card -----

    // step: 0 game files, 1 sign-in, 2 start. fraction: null shows a pulsing bar (working, length unknown).
    private void LaunchStep(int step, string title, string detail, double? fraction)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(() => LaunchStep(step, title, detail, fraction)); return; }
        if (!launching) return;
        LaunchPanel.Visibility = Visibility.Visible;
        var dots = new[] { (Step0Dot, Step0Glyph, Step0Label), (Step1Dot, Step1Glyph, Step1Label), (Step2Dot, Step2Glyph, Step2Label) };
        for (int i = 0; i < dots.Length; i++)
        {
            var (dot, glyph, label) = dots[i];
            bool done = i < step, current = i == step;
            dot.Background = done ? Brush("Accent") : Brushes.Transparent;
            dot.BorderBrush = done || current ? Brush("Accent") : Brush("LineStrong");
            glyph.Text = done ? "\uE73E" : (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
            glyph.FontFamily = done ? (FontFamily)FindResource("IconFont") : (FontFamily)FindResource("UiFont");
            glyph.Foreground = done ? Brush("OnAccent") : current ? Brush("Accent") : Brush("Tertiary");
            label.Foreground = done || current ? Brush("Text") : Brush("Tertiary");
            label.FontWeight = current ? FontWeights.SemiBold : FontWeights.Normal;
        }
        LaunchTitle.Text = title;
        LaunchDetail.Text = detail;
        LaunchProgress.Visibility = Visibility.Visible;
        if (fraction is double f) { StopPulse(); LaunchProgress.Value = Math.Clamp(f, 0, 1); }
        else StartPulse();
    }

    private void LaunchPlaying(string instanceName, string player)
    {
        if (!launching) return;
        LaunchStep(3, "Playing " + instanceName, $"Minecraft is running in the sandbox as {player}. Close the game or press Stop to end it.", 1);
        LaunchProgress.Visibility = Visibility.Collapsed;
    }

    private void HideLaunch()
    {
        StopPulse();
        LaunchPanel.Visibility = Visibility.Collapsed;
    }

    private void StartPulse()
    {
        LaunchProgress.Value = 1;
        if (pulse is not null || !SystemParameters.ClientAreaAnimation) return;
        var fade = new System.Windows.Media.Animation.DoubleAnimation(1, 0.25, TimeSpan.FromMilliseconds(900)) { AutoReverse = true, RepeatBehavior = System.Windows.Media.Animation.RepeatBehavior.Forever };
        System.Windows.Media.Animation.Storyboard.SetTarget(fade, LaunchProgress);
        System.Windows.Media.Animation.Storyboard.SetTargetProperty(fade, new PropertyPath(OpacityProperty));
        pulse = new System.Windows.Media.Animation.Storyboard();
        pulse.Children.Add(fade);
        pulse.Begin(this, true);
    }

    private void StopPulse()
    {
        pulse?.Stop(this);
        pulse = null;
        LaunchProgress.Opacity = 1;
    }

    private void SetPlayButton(bool stop)
    {
        InstanceInfo.Visibility = stop ? Visibility.Collapsed : Visibility.Visible;
        LaunchPanel.Visibility = stop ? Visibility.Visible : Visibility.Collapsed;
    }

    private async Task<bool> ApproveSetupAsync()
    {
        if (sandbox is null) return false;
        if (!await AskAsync("One-time sandbox setup",
                "Windows will ask for administrator approval once, for small changes that only affect Token Vault's sandbox:\n\n" +
                "•  let it connect to Token Vault on this PC,\n" +
                $"•  let it see the folder names at the top of {Path.GetPathRoot(AppPaths.GameRoot)} (names only, not files), which Java needs, and\n" +
                $"•  mark {AppPaths.GameRoot} as a sandbox folder so the game can save there.\n\n" +
                "No account is created and nothing else changes.", "Continue"))
            return false;
        Status("Windows is setting up the sandbox. This happens once and can take a minute or two.");
        await Task.Run(PrepareFolders);
        bool ok = await sandbox.RequestSetupAsync();
        Log(ok ? "Sandbox setup approved." : "Sandbox setup was not approved.");
        RefreshSecurity();
        return ok;
    }

    // ===================== Window =====================

    private void Minimize_Click(object sender, RoutedEventArgs e) => SystemCommands.MinimizeWindow(this);
    private void Maximize_Click(object sender, RoutedEventArgs e)
    {
        if (WindowState == WindowState.Maximized) SystemCommands.RestoreWindow(this);
        else SystemCommands.MaximizeWindow(this);
    }
    private void Close_Click(object sender, RoutedEventArgs e) => SystemCommands.CloseWindow(this);

    // A maximised window without a system frame reaches past the screen edges by the resize border; pad it back in.
    private void FitMaximized()
    {
        bool max = WindowState == WindowState.Maximized;
        var frame = SystemParameters.WindowResizeBorderThickness;
        Root.Margin = max ? new Thickness(frame.Left + 4, frame.Top + 4, frame.Right + 4, frame.Bottom + 4) : new Thickness(0);
        MaximizeButton.Content = max ? "\uE923" : "\uE922";
        MaximizeButton.ToolTip = max ? "Restore" : "Maximize";
    }

    // ===================== First run =====================

    private void ShowOnboarding()
    {
        Onboarding.Visibility = Visibility.Visible;
        NavBack.Visibility = Visibility.Hidden;
        SettingsButton.Visibility = Visibility.Collapsed;
        UpdateLayers();
        StatisticsCard.Visibility = telemetry.Configured ? Visibility.Visible : Visibility.Collapsed;
        OnboardingStatistics.IsChecked = settings.ShareUsageStatistics == true;
        if (sandbox?.IsSetUp() == true) MarkSandboxDone();
        if (identity is { } signedIn) MarkSignedIn(signedIn.Profile.Name);
        else if (File.Exists(AppPaths.RefreshCache))
        {
            MarkStep(SignInBadge, SignInGlyph);
            ShowSignInResult("Sign-in saved on this PC.", good: true);
            OnboardingSignInButton.Visibility = OnboardingCode.Visibility = Visibility.Collapsed;
        }
    }

    private void MarkSandboxDone()
    {
        MarkStep(SandboxBadge, SandboxGlyph);
        ShowSandboxResult("Sandbox ready.", good: true);
        OnboardingSandboxButton.Visibility = Visibility.Collapsed;
    }

    private void MarkSignedIn(string name)
    {
        MarkStep(SignInBadge, SignInGlyph);
        ShowSignInResult($"Signed in as {name}.", good: true);
        OnboardingSignInButton.Visibility = OnboardingCode.Visibility = Visibility.Collapsed;
    }

    private async void OnboardingSandbox_Click(object sender, RoutedEventArgs e)
    {
        if (sandbox is null) { ShowSandboxResult("Windows couldn't create the sandbox on this PC, so the game can't start. You can still look around.", good: false); return; }
        bool ok;
        OnboardingSandboxButton.IsEnabled = false;
        try { await Task.Run(PrepareFolders); ok = await sandbox.RequestSetupAsync(); }
        catch (Exception ex) { ShowSandboxResult(Describe(ex), good: false); return; }
        finally { OnboardingSandboxButton.IsEnabled = true; }
        Log(ok ? "Sandbox setup approved." : "Sandbox setup was not approved.");
        if (!ok) { ShowSandboxResult("Approval canceled. Try again here or in Settings.", good: false); return; }
        MarkSandboxDone();
        RefreshSecurity();
    }

    private void ShowSandboxResult(string text, bool good)
    {
        SandboxResult.Text = text;
        SandboxResult.Foreground = Brush(good ? "Good" : "Bad");
        SandboxResult.Visibility = Visibility.Visible;
    }

    private void ShowSignInResult(string text, bool good)
    {
        SignInResult.Text = text;
        SignInResult.Foreground = Brush(good ? "Good" : "Bad");
        SignInResult.Visibility = Visibility.Visible;
    }

    private void OnboardingCode_Click(object sender, RoutedEventArgs e)
    {
        settings.UseDeviceCode = true;
        TrySaveSettings();
        OnboardingSignIn_Click(sender, e);
    }

    private async void OnboardingSignIn_Click(object sender, RoutedEventArgs e)
    {
        if (busy) return;
        SetBusy(true);
        OnboardingSignInButton.IsEnabled = false;
        ShowSignInResult(settings.UseDeviceCode ? "Getting a sign-in code from Microsoft…" : "Finish signing in in your browser…", good: true);
        try { MarkSignedIn((await EnsureSignedInAsync(CancellationToken.None)).Profile.Name); }
        catch (OperationCanceledException) { ShowSignInResult("Sign-in was canceled.", good: false); }
        catch (Exception ex) { ShowSignInResult(Describe(ex), good: false); }
        finally { OnboardingSignInButton.IsEnabled = true; SetBusy(false); RefreshAccount(); }
    }

    // Came here with a friend's code: skip straight to entering it.
    private void OnboardingFriend_Click(object sender, RoutedEventArgs e)
    {
        OnboardingFinish_Click(sender, e);
        EnterFriendCode();
    }

    private void OnboardingFinish_Click(object sender, RoutedEventArgs e)
    {
        if (telemetry.Configured)
        {
            bool share = OnboardingStatistics.IsChecked == true;
            if (share && settings.ShareUsageStatistics != true) { settings.ShareUsageStatistics = true; telemetry.Track("consent_given"); }
            else settings.ShareUsageStatistics = share;
        }
        settings.OnboardingCompleted = true;
        TrySaveSettings();
        Onboarding.Visibility = Visibility.Collapsed;
        NavBack.Visibility = Visibility.Visible;
        SettingsButton.Visibility = Visibility.Visible;
        UpdateLayers();
        RefreshSecurity();
        RefreshAccount();
        HomeButton.Focus();
        Status(sandbox?.IsSetUp() == true && (identity is not null || File.Exists(AppPaths.RefreshCache))
            ? "You're all set. Press Play to download Minecraft and start."
            : "Press Play when you're ready. Token Vault walks you through anything that's left.");
    }

    // ===================== Settings drawer =====================


    private void Drawer_Open(object sender, RoutedEventArgs e) => OpenSettings(ProtectionTab);

    private void OpenSettings(RadioButton page)
    {
        if (Drawer.IsVisible) return;
        LoadSettingsPage();
        DrawerStatus.Visibility = Visibility.Collapsed;
        page.IsChecked = true;
        if (ActivityTab.IsChecked == true) unseenBlocks = 0;
        RefreshSecurity();
        Drawer.Visibility = Visibility.Visible;
        ProtectionScroll.ScrollToTop();
        ActivityScroll.ScrollToTop();
        LauncherScroll.ScrollToTop();
        UpdateLayers();
        CloseSettings.Focus();
        if (!SystemParameters.ClientAreaAnimation) return;
        DrawerSlide.BeginAnimation(TranslateTransform.XProperty, new System.Windows.Media.Animation.DoubleAnimation(DrawerPanel.Width, 0, TimeSpan.FromMilliseconds(180))
            { EasingFunction = new System.Windows.Media.Animation.CubicEase { EasingMode = System.Windows.Media.Animation.EasingMode.EaseOut } });
    }

    private void Drawer_Close(object sender, RoutedEventArgs e) => CloseDrawer();
    private void Drawer_Scrim(object sender, MouseButtonEventArgs e) => CloseDrawer();
    private void CloseDrawer()
    {
        Drawer.Visibility = Visibility.Collapsed;
        UpdateLayers();
        SettingsButton.Focus();
    }
    // ===================== Account =====================

    private async Task<MinecraftIdentity> EnsureSignedInAsync(CancellationToken ct)
    {
        // Reused only if it outlasts a whole game session, so the session isn't cut short by an old sign-in.
        if (identity is { } current && current.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(Math.Min(settings.SessionMinutes, 12 * 60) + 5)) return current;
        identity?.Dispose();
        identity = null;
        var cache = new RefreshCache(AppPaths.RefreshCache);
        if (!settings.RememberSignIn && cache.Exists) cache.Delete();
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cancel.CancelAfter(TimeSpan.FromMinutes(15));
        signIn = cancel;
        // Sign-in only happens while no game runs, so no mod is alive during the browser flow.
        var options = new SignInOptions
        {
            UseDeviceCode = settings.UseDeviceCode,
            Progress = new Progress<string>(message => Status(message, tone: "Accent")),
            ShowDeviceCode = (code, page) => Dispatcher.InvokeAsync(() => ShowCode(code, page)).Task
        };
        try { identity = await OAuthLogin.LoginAsync(settings, settings.RememberSignIn ? cache.Attach : null, cancel.Token, options); }
        finally { signIn = null; await Dispatcher.InvokeAsync(() => CloseDialog(false)); }
        Log($"Signed in as {identity.Profile.Name}.");
        RefreshAccount();
        return identity;
    }

    private void ShowCode(string code, Uri page)
    {
        codePage = page;
        _ = OpenDialogAsync("Sign in with this code",
            $"Open {page.Host}{page.AbsolutePath.TrimEnd('/')}, enter the code below and choose your Microsoft account. This window continues on its own.",
            "Copy code and open Microsoft", "Cancel", code: code);
    }

    private async void SignIn_Click(object sender, RoutedEventArgs e)
    {
        if (busy) return;
        SetBusy(true);
        HideBanner();
        try { await EnsureSignedInAsync(CancellationToken.None); Status("Signed in"); }
        catch (OperationCanceledException) { Status("Sign-in canceled"); }
        catch (Exception ex) { Error(ex); }
        finally { SetBusy(false); RefreshAccount(); }
    }

    private async void SignOut_Click(object sender, RoutedEventArgs e)
    {
        if (busy || !await AskAsync("Sign out?", "Token Vault forgets your saved sign-in on this PC. You'll sign in with Microsoft again next time you play.", "Sign out"))
            return;
        identity?.Dispose();
        identity = null;
        try { new RefreshCache(AppPaths.RefreshCache).Delete(); } catch (Exception ex) { Error(ex); }
        Status("Signed out");
        Log("Signed out. To revoke access at Microsoft too, visit account.live.com/consent/Manage.");
        RefreshAccount();
        RefreshSecurity();
    }

    private void RefreshAccount()
    {
        bool saved = File.Exists(AppPaths.RefreshCache);
        string? name = identity?.Profile.Name;
        AccountName.Text = name ?? (saved ? "Saved account" : "Not signed in");
        AccountName.ToolTip = name ?? (saved ? "Signs in when you press Play" : "You can sign in when you press Play");
        AccountTile.Background = name is null ? Brush("Selected") : Tiles.For(name);
        AccountInitial.Text = name is null ? "\uE77B" : name[..1].ToUpperInvariant();
        AccountInitial.FontFamily = name is null ? (FontFamily)FindResource("IconFont") : (FontFamily)FindResource("UiFont");
        AccountInitial.Foreground = name is null ? Brush("Secondary") : Brushes.White;
        SignInButton.Visibility = name is null ? Visibility.Visible : Visibility.Collapsed;
        SignOutButton.Visibility = name is not null || saved ? Visibility.Visible : Visibility.Collapsed;
        SignOutButton.Margin = new Thickness(SignInButton.Visibility == Visibility.Visible ? 8 : 0, 0, 0, 0);
        if (IsLoaded) RefreshSecurity();
        Home.ShowGreeting(name);
    }

    // ===================== Library & import =====================

    private void RefreshLibrary(string? select = null)
    {
        string? id = select ?? Selected?.Id;
        int version = modsVersion;
        var rows = LibraryRows();
        Library.ItemsSource = rows;
        Library.SelectedItem = rows.FirstOrDefault(r => r.Instance.Id == id) ?? rows.FirstOrDefault();
        if (Library.SelectedItem is { } row) Library.ScrollIntoView(row);
        watcher.Track(instances);
        if (version == modsVersion) RefreshInstance(); // same selection, but its files may have changed
        RefreshHome();
    }

    private void Library_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Selected is { } instance && settings.SelectedInstance != instance.Id)
        {
            settings.SelectedInstance = instance.Id;
            TrySaveSettings();
            // Results were for the other instance's version and loader.
            search?.Cancel();
            search = null;
            installedMods = [];
            ModFilter.Text = "";
            ModSearch.Text = "";
            ModrinthList.ItemsSource = null;
            ShowInstalledMods();
            if (FindView.Visibility == Visibility.Visible) _ = SearchModrinthAsync();
            // Catch changes made while Token Vault was closed.
            if (settings.ScanBeforePlay && running is null) _ = watcher.CheckAsync(instance.Id);
        }
        RefreshInstance();
    }

    private async void RefreshInstance()
    {
        if (Selected is not { } instance) return;
        Sharing.Select(instance);
        InstanceTitle.Text = instance.Name;
        ShowLandscape(instance.Id);
        MissingPanel.Visibility = !home && instance.Missing.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        MissingTitle.Text = instance.Missing.Count == 1 ? "1 file needs downloading by hand" : $"{instance.Missing.Count} files need downloading by hand";
        MissingList.ItemsSource = instance.Missing;

        int version = ++modsVersion;
        IReadOnlyList<ModInfo> mods;
        try { mods = await Task.Run(() => ModInfo.List(instance.ModsDirectory)); }
        catch (Exception ex) when (ex is UserVisibleException or IOException or UnauthorizedAccessException)
        {
            if (version != modsVersion) return;
            Error(ex);
            mods = [];
        }
        if (version != modsVersion) return; // a newer selection won
        installedMods = mods.Select(m => new ModRow(m, Path.Combine(instance.ModsDirectory, m.File))).ToList();
        ModCount.Text = mods.Count == 0 ? "" : "  " + mods.Count;
        InstanceFacts.Text = $"Minecraft {instance.MinecraftVersion}   ·   " +
            (instance.Loader == "vanilla" ? "Vanilla" : GameInstaller.LoaderName(instance.Loader) + " " + (instance.LoaderVersion ?? "(latest)"));
        if (instance.LastPlayed is { } played) InstanceFacts.Text += "   ·   Played " + Ago(played);
        InstanceFacts.ToolTip = InstanceFacts.Text + "   ·   " + ModSummary(mods);
        ShowInstalledMods();
        if (ModrinthList.ItemsSource is IEnumerable<ModrinthRow> rows)
        {
            foreach (var row in rows) if (row.State != ModrinthRow.Busy) row.State = IsInstalled(instance, row.Hit) ? ModrinthRow.Installed : ModrinthRow.Idle;
        }
    }

    // Installed mods, narrowed to the search text when there is one.
    private void ShowInstalledMods()
    {
        string query = ModFilter.Text.Trim();
        var shown = query.Length == 0 ? installedMods
            : installedMods.Where(m => m.Name.Contains(query, StringComparison.OrdinalIgnoreCase) || m.Mod.File.Contains(query, StringComparison.OrdinalIgnoreCase)).ToList();
        ModList.ItemsSource = ModSort.SelectedIndex switch
        {
            1 => shown.AsEnumerable().Reverse().ToList(),
            2 => shown.OrderByDescending(m => m.Mod.Size).ToList(),
            3 => shown.OrderBy(m => m.Mod.Size).ToList(),
            _ => shown
        };
        UpdateModActions();
        bool vanilla = Selected?.Loader == "vanilla";
        bool filtered = query.Length > 0;
        ModToolbar.Visibility = installedMods.Count > 0 || filtered ? Visibility.Visible : Visibility.Collapsed;
        ModsEmpty.Visibility = shown.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        EmptyAddButton.Visibility = filtered ? Visibility.Collapsed : Visibility.Visible;
        EmptyClearButton.Visibility = filtered ? Visibility.Visible : Visibility.Collapsed;
        EmptyNewButton.Visibility = vanilla ? Visibility.Visible : Visibility.Collapsed;
        EmptyFindButton.Visibility = vanilla ? Visibility.Collapsed : Visibility.Visible;
        ModsEmptyTitle.Text = filtered ? "No matching mods" : vanilla ? "Vanilla instance" : "No mods yet";
        ModsEmptyDetail.Text = vanilla ? "Choose a mod loader in a new instance to use mods."
            : filtered ? "Try a different name or search Modrinth." : "Drop .jar files here or browse Modrinth.";
    }

    // ===================== Modrinth =====================

    private System.Net.Http.HttpClient ModrinthHttp() =>
        modrinthHttp ??= ModrinthClient.CreateHttp($"TokenVault/{BuildInfo.Version} (+https://github.com/{BuildInfo.UpdateRepository})");

    private void ModFilter_TextChanged(object sender, TextChangedEventArgs e)
    {
        ClearFilter.Visibility = ModFilter.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        ModFilterHint.Visibility = ModFilter.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        ShowInstalledMods();
    }

    private void ModSearch_TextChanged(object sender, TextChangedEventArgs e)
    {
        ClearSearch.Visibility = ModSearch.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        ModSearchHint.Visibility = ModSearch.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        searchTimer.Stop();
        if (IsLoaded && FindView.Visibility == Visibility.Visible) searchTimer.Start(); // empty text: back to the popular list
    }

    private void ModSearch_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) { searchTimer.Stop(); _ = SearchModrinthAsync(); e.Handled = true; }
        else if (e.Key == Key.Escape && ModSearch.Text.Length > 0) { ModSearch.Text = ""; e.Handled = true; }
    }

    private async Task SearchModrinthAsync()
    {
        string query = ModSearch.Text.Trim();
        if (Selected is not { } instance) return;
        searchTimer.Stop();
        search?.Cancel();
        search = null;
        FindScroll.ScrollToTop();
        ModrinthHeading.Text = query.Length == 0 ? "Popular on Modrinth" : $"\"{query}\" on Modrinth";
        ModrinthFor.Text = $"{GameInstaller.LoaderName(instance.Loader)}  ·  {instance.MinecraftVersion}";
        if (instance.Loader == "vanilla")
        {
            ModrinthList.ItemsSource = null;
            ModrinthStatus.Text = "Choose an instance with a mod loader to browse Modrinth.";
            ModrinthStatus.Visibility = Visibility.Visible;
            return;
        }
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        search = cts;
        ModrinthStatus.Text = "Searching…";
        ModrinthStatus.Visibility = Visibility.Visible;
        try
        {
            var client = new ModrinthClient(ModrinthHttp());
            var hits = await client.SearchAsync(query, instance.MinecraftVersion, instance.Loader, cts.Token);
            if (search != cts) return; // a newer search started
            var rows = hits.Select(h => new ModrinthRow(h) { State = IsInstalled(instance, h) ? ModrinthRow.Installed : ModrinthRow.Idle }).ToList();
            ModrinthList.ItemsSource = rows;
            ModrinthStatus.Text = query.Length == 0 ? "No compatible mods found." : "No matches. Try a different search.";
            ModrinthStatus.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            using var gate = new SemaphoreSlim(6);
            await Task.WhenAll(rows.Where(r => r.Hit.Icon is not null).Select(async row =>
            {
                await gate.WaitAsync(cts.Token);
                try { if (await client.IconAsync(row.Hit.Icon!, cts.Token) is { } bytes) row.Icon = DecodeIcon(bytes); }
                catch (Exception ex) when (ex is System.Net.Http.HttpRequestException or TaskCanceledException or OperationCanceledException) { }
                finally { gate.Release(); }
            }));
        }
        catch (OperationCanceledException) when (search != cts) { }
        catch (Exception ex) when (search == cts)
        {
            ModrinthList.ItemsSource = null;
            ModrinthStatus.Text = ex is OperationCanceledException ? "Modrinth is taking its time. Press Enter to try again." : Describe(ex);
            ModrinthStatus.Visibility = Visibility.Visible;
        }
        finally { if (search == cts) search = null; }
    }

    private HashSet<string> InstalledModIds() => installedMods.Select(m => m.Mod.Id).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);

    // Installed from Modrinth, or already in the folder under the id Modrinth's slug names (e.g. from a modpack).
    private bool IsInstalled(Instance instance, ModrinthHit hit) =>
        instance.ModrinthProjects().Contains(hit.ProjectId) || (hit.Slug.Length > 0 && InstalledModIds().Contains(hit.Slug));

    // Small, bounded, decoded off the network stack; anything odd just leaves the letter tile showing.
    private static ImageSource? DecodeIcon(byte[] bytes)
    {
        try
        {
            var image = new System.Windows.Media.Imaging.BitmapImage();
            image.BeginInit();
            image.CacheOption = System.Windows.Media.Imaging.BitmapCacheOption.OnLoad;
            image.CreateOptions = System.Windows.Media.Imaging.BitmapCreateOptions.IgnoreColorProfile;
            image.DecodePixelWidth = 80;
            image.StreamSource = new MemoryStream(bytes);
            image.EndInit();
            image.Freeze();
            return image;
        }
        catch (Exception ex) when (ex is NotSupportedException or FileFormatException or IOException or ArgumentException or InvalidOperationException) { return null; }
    }

    private async void InstallMod_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ModrinthRow row } || Selected is not { } instance || row.State != ModrinthRow.Idle) return;
        if (running is not null) { Status("Close the game first. Mods can't be swapped mid-flight.", tone: "Warn"); return; }
        if (busy) return;
        SetBusy(true);
        HideBanner();
        row.State = ModrinthRow.Busy;
        try
        {
            var client = new ModrinthClient(ModrinthHttp());
            var files = await client.ResolveAsync(row.Hit.ProjectId, instance.MinecraftVersion, instance.Loader, instance.ModrinthProjects(), InstalledModIds(), CancellationToken.None);
            var importer = new PackImporter(ModrinthHttp());
            using (watcher.Pause(instance))
            {
                for (int i = 0; i < files.Count; i++)
                {
                    Status($"Downloading {files[i].Title}…", (double)i / files.Count);
                    await Task.Run(() => importer.InstallModAsync(instance, files[i], CancellationToken.None));
                }
                await RecordModsAsync(instance, files.Select(f => f.FileName));
            }
            InstanceStore.Save(instances);
            row.State = ModrinthRow.Installed;
            Log($"Installed from Modrinth into {instance.Name}: {string.Join(", ", files.Select(f => f.FileName))}.");
            Status(files.Count switch
            {
                0 => $"{row.Hit.Title} was already here",
                1 => $"Installed {row.Hit.Title}",
                2 => $"Installed {row.Hit.Title}, plus 1 mod it needs",
                _ => $"Installed {row.Hit.Title}, plus {files.Count - 1} mods it needs"
            });
        }
        catch (Exception ex) { row.State = ModrinthRow.Idle; InstanceStore.Save(instances); Error(ex); }
        finally { SetBusy(false); RefreshLibrary(instance.Id); }
    }

    private List<string>? releases;

    private async void NewInstance_Click(object sender, RoutedEventArgs e)
    {
        if (busy) return;
        NewName.Text = "";
        NewLoader.ItemsSource = GameInstaller.Loaders.Select(l => new LoaderItem(l)).ToList();
        NewLoader.SelectedIndex = Array.IndexOf(GameInstaller.Loaders, "fabric");
        NewVersion.ItemsSource = releases ?? [Configuration.DefaultVersion];
        NewVersion.SelectedItem = Configuration.DefaultVersion;
        NewHint.Text = "The newest stable loader build is chosen automatically.";
        DialogCard.Visibility = Visibility.Collapsed;
        NewInstanceCard.Visibility = Visibility.Visible;
        Overlay.Visibility = Visibility.Visible;
        UpdateLayers();
        NewName.Focus();
        if (releases is not null) return;
        try
        {
            using var http = GameInstaller.CreateHttp();
            releases = await Task.Run(() => new GameInstaller(http).ReleasesAsync(CancellationToken.None));
            string? keep = NewVersion.SelectedItem as string;
            NewVersion.ItemsSource = releases;
            NewVersion.SelectedItem = keep is not null && releases.Contains(keep) ? keep : releases.FirstOrDefault();
        }
        catch (Exception ex) { NewHint.Text = "Couldn't load the version list: " + Describe(ex); }
    }

    private void NewInstanceCreate_Click(object sender, RoutedEventArgs e)
    {
        if (NewVersion.SelectedItem is not string version || NewLoader.SelectedItem is not LoaderItem loader) return;
        string name = NewName.Text.Trim();
        if (name.Length == 0) name = loader.Id == "vanilla" ? "Minecraft " + version : $"{loader} {version}";
        if (name.Length > 60 || name.Any(char.IsControl)) { NewHint.Text = "Choose a shorter name."; return; }
        var instance = new Instance { Name = name, MinecraftVersion = version, Loader = loader.Id };
        instances.Add(instance);
        InstanceStore.Save(instances);
        CloseDialog(false);
        RefreshLibrary(instance.Id);
        OpenTab(TabMods);
        Status($"Created {name}. Press Play to install it.");
    }

    private void NewInstanceCancel_Click(object sender, RoutedEventArgs e) => CloseDialog(false);

    private async void Import_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Import a modpack or mods", Filter = PackImporter.Filter, Multiselect = true };
        if (dialog.ShowDialog(this) == true) await ImportAsync(dialog.FileNames);
    }

    private async void AddMods_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Add mods to " + Selected?.Name, Filter = "Minecraft mods (*.jar)|*.jar", Multiselect = true };
        if (dialog.ShowDialog(this) == true) await ImportAsync(dialog.FileNames);
    }

    // .jar files go into the selected instance; anything else becomes a new instance.
    private async Task ImportAsync(string[] paths)
    {
        if (busy) { Status("Close the game before importing"); return; }
        SetBusy(true);
        HideBanner();
        OpenTab(TabMods);
        try
        {
            var jars = paths.Where(p => File.Exists(p) && PackImporter.IsModFile(p)).ToList();
            var accepted = jars.Count > 0 && Selected is not null ? await CheckBeforeAddingAsync(jars) : jars;
            if (accepted.Count > 0 && Selected is { } target)
            {
                using (watcher.Pause(target))
                {
                    await Task.Run(() => { InstanceStore.CreateFolder(target); PackImporter.AddMods(target, accepted); });
                    await RecordModsAsync(target, accepted.Select(Path.GetFileName).OfType<string>());
                }
                InstanceStore.Save(instances);
                Status(accepted.Count == 1 ? $"Added {Path.GetFileName(accepted[0])}" : $"Added {accepted.Count} mods to {target.Name}");
            }
            using var http = PackImporter.CreateHttp();
            var importer = new PackImporter(http);
            foreach (string path in paths.Except(jars))
            {
                var progress = new Progress<InstallProgress>(p => Status(p.Stage, p.Fraction));
                var instance = await Task.Run(() => importer.ImportAsync(path, progress, CancellationToken.None));
                instances.Add(instance);
                InstanceStore.Save(instances);
                RefreshLibrary(instance.Id);
                Status($"Checking {instance.Name}'s mods…", 1);
                await CheckImportedAsync(instance);
                telemetry.Track("pack_imported", new Dictionary<string, string> { ["source"] = instance.Source.Split(' ')[0], ["loader"] = instance.Loader });
                Log($"{instance.Name}: Minecraft {instance.MinecraftVersion}, {GameInstaller.LoaderName(instance.Loader)} {instance.LoaderVersion ?? "(newest)"}.");
                Status(instance.Missing.Count == 0 ? $"Imported {instance.Name}" : $"Imported {instance.Name}; some files need downloading by hand");
            }
        }
        catch (Exception ex) { Error(ex); }
        finally { SetBusy(false); RefreshLibrary(); }
    }

    private async void Remove_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } instance || busy) return;
        if (!await AskAsync($"Delete {instance.Name}?", "This permanently deletes this instance’s worlds, mods and settings from this PC.", "Delete", danger: true))
            return;
        try { InstanceStore.DeleteFolder(instance); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Error("Some files are in use. Close the game and try again."); return; }
        instances.Remove(instance);
        if (instances.Count == 0) instances.Add(new Instance { Name = "Fabric " + Configuration.DefaultVersion });
        InstanceStore.Save(instances);
        RefreshLibrary();
        Status($"Removed {instance.Name}");
    }

    private async void RemoveMod_Click(object sender, RoutedEventArgs e)
    {
        if (busy || Selected is not { } instance || sender is not Button { Tag: string path } ||
            !SandboxPolicy.IsWithin(path, instance.ModsDirectory)) return;
        if (!await AskAsync($"Remove {Path.GetFileName(path)}?", "The mod file is deleted from this instance.", "Remove", danger: true)) return;
        try
        {
            using (watcher.Pause(instance))
            {
                ModInfo.Delete(instance, Path.GetFileName(path));
                await RecordModsAsync(instance, [Path.GetFileName(path)]);
            }
            InstanceStore.Save(instances);
            Status("Removed " + Path.GetFileName(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Error("That file is in use. Close the game and try again."); }
        RefreshInstance();
    }

    private void OpenFolder_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } instance) return;
        InstanceStore.CreateFolder(instance);
        Open(instance.Directory);
    }

    private void MissingDone_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } instance) return;
        instance.Missing.Clear();
        InstanceStore.Save(instances);
        RefreshInstance();
    }

    private void MissingLink_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string page } && Uri.TryCreate(page, UriKind.Absolute, out var uri) &&
            uri.Scheme == "https" && uri.Host == "www.curseforge.com")
            Open(uri.AbsoluteUri);
    }

    // ===================== Security =====================

    private void RefreshSecurity()
    {
        bool? network = sandbox?.IsSetUp();
        bool saved = File.Exists(AppPaths.RefreshCache);
        ConfirmJoinsSwitch.IsChecked = settings.ConfirmJoins;
        ClipboardSwitch.IsChecked = settings.AllowClipboard;
        ChatSigningSwitch.IsChecked = settings.AllowChatSigning;
        RememberSwitch.IsChecked = settings.RememberSignIn;
        NetworkOk.Visibility = network == true ? Visibility.Visible : Visibility.Collapsed;
        NetworkButton.Visibility = network == true || sandbox is null ? Visibility.Collapsed : Visibility.Visible;
        NetworkDetail.Text = sandbox is null ? "Windows couldn't create the sandbox, so Token Vault won't start the game."
            : network == true ? "Windows has granted sandbox access."
            : "Requires one-time administrator approval.";
        SavedDetail.Text = identity is not null ? $"Signed in as {identity.Profile.Name}. Sign out to remove it from this PC."
            : saved ? $"A sign-in is saved on this PC, encrypted with {RefreshCache.Protection(AppPaths.RefreshCache)}. Sign out to remove it." : "Nothing saved on this PC.";
        ForgetButton.IsEnabled = !busy && (identity is not null || saved);

        var issues = new List<string>();
        if (sandbox is null) issues.Add("the sandbox is unavailable");
        if (!settings.ConfirmJoins) issues.Add("joins aren't confirmed");
        if (settings.AllowClipboard) issues.Add("the game can read your clipboard");
        bool failed = sandbox is null;
        SecurityTitle.Text = failed ? "Sandbox unavailable" : issues.Count > 0 ? "Review protection"
            : network == false ? "Finish the sandbox setup" : "Your login is protected";
        SecuritySummary.Text = failed ? "Minecraft needs the Windows sandbox to start."
            : issues.Count > 0 ? "Protection changed. " + char.ToUpperInvariant(issues[0][0]) + issues[0][1..] + "."
            : network == false ? "Approve the sandbox once before playing." : "Mods only get a stand-in login. The real one stays in Token Vault.";
        SecurityShield.Stroke = Brush(failed ? "Bad" : issues.Count > 0 || network == false ? "Warn" : "Good");
        RefreshVaultStatus(network);
        ActivityList.ItemsSource = activity.ToList();
        ActivityEmpty.Visibility = activity.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ClearActivityButton.Visibility = activity.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ConfirmJoins_Click(object sender, RoutedEventArgs e)
    {
        settings.ConfirmJoins = ConfirmJoinsSwitch.IsChecked == true;
        TrySaveSettings();
        RefreshSecurity();
        Status(running is not null ? "Applies the next time you press Play" : settings.ConfirmJoins ? "Token Vault will ask before every join" : "Joins no longer need approval");
    }

    private void Clipboard_Click(object sender, RoutedEventArgs e)
    {
        settings.AllowClipboard = ClipboardSwitch.IsChecked == true;
        TrySaveSettings();
        RefreshSecurity();
        Status(running is not null ? "Applies the next time you press Play" : settings.AllowClipboard ? "Copy and paste allowed in the game" : "Clipboard is private");
    }

    private void ChatSigning_Click(object sender, RoutedEventArgs e)
    {
        settings.AllowChatSigning = ChatSigningSwitch.IsChecked == true;
        TrySaveSettings();
        RefreshSecurity();
        Status(running is not null ? "Applies the next time you press Play" : settings.AllowChatSigning ? "Signed chat on" : "Signed chat off: the game won't get a chat-signing key");
    }

    // Ends the live server connection. The game shows "connection lost"; the player can join again (with approval).
    private void Disconnect_Click(object sender, RoutedEventArgs e)
    {
        if (liveSession?.DisconnectActive() == true) Status("Disconnected from the server");
        ConnectionBar.Visibility = Visibility.Collapsed;
    }

    private void Remember_Click(object sender, RoutedEventArgs e)
    {
        settings.RememberSignIn = RememberSwitch.IsChecked == true;
        TrySaveSettings();
        if (!settings.RememberSignIn) try { new RefreshCache(AppPaths.RefreshCache).Delete(); } catch (IOException) { }
        RefreshSecurity();
        RefreshAccount();
        Status(settings.RememberSignIn ? "You'll stay signed in on this PC" : "Your sign-in won't be saved on this PC");
    }

    private async void Network_Click(object sender, RoutedEventArgs e)
    {
        if (busy) return;
        try { if (await ApproveSetupAsync()) Status("Sandbox ready. You can play now."); }
        catch (Exception ex) { Error(ex); }
    }

    private void ClearActivity_Click(object sender, RoutedEventArgs e)
    {
        activity.Clear();
        settings.ActivityCleared = DateTimeOffset.UtcNow;
        TrySaveSettings();
        RefreshSecurity();
        RefreshHome();
    }

    // Join approval runs in Token Vault's own window, where the sandboxed game can't click.
    private Task<bool> ApproveJoinAsync(ServerEntry server, CancellationToken ct) =>
        Dispatcher.InvokeAsync(() => JoinPrompt.AskAsync(server, identity?.Profile.Name ?? "you", ct)).Task.Unwrap();

    // Turns the vault's sanitized audit events, live or from its log, into plain-language activity.
    private ActivityItem? Interpret(string message, DateTimeOffset when)
    {
        string[] part = message.Split(':', 3);
        string Server(string host) => settings.Servers.FirstOrDefault(s => s.Host == host)?.Name ?? host;
        // Three levels. Alert (red, counted on the shelf): something the game or another program did that the vault had
        // to stop. Notice (amber): a join that didn't work, or something to fix in how you join. Info: routine events.
        // Requests vanilla Minecraft makes on its own (blocklist, telemetry) are refused without a word.
        ActivityItem? item = (part[0], part.ElementAtOrDefault(1), part.ElementAtOrDefault(2)) switch
        {
            ("broker", "authenticated", var host) => new("", Brush("Good"), $"Signed in to {Server(host!)}", "Token Vault made the connection. The game never saw your token."),
            ("broker", "approved", var host) => new("", Brush("Good"), $"You approved joining {Server(host!)}", "Approved in Token Vault's window."),
            ("broker", "blocked", var host) => new("", Brush("Warn"), $"Didn't join {Server(host!)}", "The join wasn't approved, so nothing was signed in. If you didn't start it, that's the vault doing its job."),
            ("broker", "failed", var rest) => new("", Brush("Warn"), $"Couldn't join {Server(rest!.Split(':')[0])}", "The server or the connection had a problem. The game's disconnect screen says why."),
            ("broker", "expired", var host) => new("", Brush("Warn"), $"Couldn't join {Server(host!)}", "This game session's sign-in ran out. Close Minecraft and press Play again."),
            ("broker", "ratelimited", var host) => new("", Brush("Warn"), $"Slow down on {Server(host!)}", "Lots of reconnects in a row. Wait a few seconds, then join again."),
            ("http", _, "join-always-denied") => new("", Brush("Warn"), "Kept a sign-in inside the vault", "The game tried to sign in by itself. That's usually a server added inside Minecraft (add it on the Servers tab instead) or a mod's online feature, which won't work. Nothing was signed in."),
            ("broker", "foreign", var host) => new("", Brush("Bad"), $"Turned away another program at {Server(host!)}", "Something that isn't Minecraft tried to use your sign-in.", Alert: true),
            ("broker", "busy", var host) => new("", Brush("Bad"), $"Turned away a second connection to {Server(host!)}", "One connection at a time. If you didn't just double-join, a mod tried to open another.", Alert: true),
            ("http", _, _) when VaultHistory.IsBlocked(message) =>
                new("", Brush("Bad"), "Turned away an account change", "The game asked to change something on your account, like your name or skin. The vault doesn't allow that.", Alert: true),
            ("session", "started", _) => new("", Brush("Secondary"), "Game session started", "Your stand-in token was created for this session."),
            ("session", "closed", _) => new("", Brush("Secondary"), "Game session ended", "The stand-in token and local connections were closed."),
            _ => null
        };
        return item is null ? null : item with { When = when };
    }

    private void Observe(string message)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(() => Observe(message)); return; }
        string[] part = message.Split(':', 3);
        string Server(string host) => settings.Servers.FirstOrDefault(s => s.Host == host)?.Name ?? host;
        var item = Interpret(message, DateTimeOffset.UtcNow);
        if ((part[0], part.ElementAtOrDefault(1)) is ("broker", "connected") && part.ElementAtOrDefault(2) is { } live)
        {
            ConnectionText.Text = $"Signed in to {Server(live)} as {identity?.Profile.Name ?? "you"}. Didn't join this yourself, or something looks wrong? Disconnect.";
            ConnectionBar.Visibility = Visibility.Visible;
        }
        if ((part[0], part.ElementAtOrDefault(1)) is ("broker", "disconnected")) ConnectionBar.Visibility = Visibility.Collapsed;
        string? statistic = (part[0], part.ElementAtOrDefault(1)) switch
        {
            ("broker", "approved") => "join_approved", ("broker", "blocked") => "join_blocked", ("broker", "failed") => "join_failed",
            ("broker", "foreign") => "join_refused_foreign", _ => null
        };
        if (statistic is not null) telemetry.Track(statistic);
        if (item is null) return;
        activity.Insert(0, item);
        if (activity.Count > 200) activity.RemoveAt(activity.Count - 1);
        if (item.Alert && !ActivityScroll.IsVisible) unseenBlocks++;
        if (item.Alert || item.Brush == Brush("Warn")) Log(item.Title);
        RefreshSecurity();
    }

    // ===================== Settings =====================

    private void LoadSettingsPage()
    {
        MemoryBox.Text = settings.MemoryMb.ToString(System.Globalization.CultureInfo.InvariantCulture);
        LoadMemoryPresets();
        loadingTheme = true;
        (settings.Theme switch { "light" => ThemeLight, "system" => ThemeSystem, _ => ThemeDark }).IsChecked = true;
        loadingTheme = false;
        JavaBox.Text = settings.JavaPath;
        DeviceCodeBox.IsChecked = settings.UseDeviceCode;
        ClientIdBox.Text = settings.ClientId;
        ClientIdHint.Text = $"Empty uses the built-in public ID ({AuthenticationDefaults.BuiltInClientName}'s).";
        UpdatesBox.IsChecked = settings.CheckForUpdates;
        UpdatesHint.Text = BuildInfo.UpdatePublicKey.Length > 0
            ? $"Checks GitHub for new releases and installs one only if its signature matches Token Vault's release key. This is version {BuildInfo.Version}."
            : $"Checks GitHub for new releases and tells you about them. This build can't verify updates itself, so it doesn't install them. This is version {BuildInfo.Version}.";
        StatisticsBox.IsChecked = settings.ShareUsageStatistics == true;
        StatisticsBox.IsEnabled = telemetry.Configured;
        StatisticsHint.Text = telemetry.Configured
            ? "Which features are used and whether launches and joins work. Never your account, servers, mods, files or anything from the game."
            : "This build doesn't send statistics.";
    }

    private void SettingsSave_Click(object sender, RoutedEventArgs e)
    {
        var next = settings.Clone();
        next.JavaPath = JavaBox.Text.Trim();
        next.UseDeviceCode = DeviceCodeBox.IsChecked == true;
        next.ClientId = ClientIdBox.Text.Trim();
        next.CheckForUpdates = UpdatesBox.IsChecked == true;
        if (telemetry.Configured) next.ShareUsageStatistics = StatisticsBox.IsChecked == true;
        bool consented = next.ShareUsageStatistics == true && settings.ShareUsageStatistics != true;
        if (!int.TryParse(MemoryBox.Text, out int memory) || memory is < 512 or > 65536) { Error("Memory must be between 512 and 65536 MB."); return; }
        next.MemoryMb = memory;
        try { next.Save(AppPaths.Config); }
        catch (InvalidDataException ex) { Error(ex.Message); return; }
        if (next.ClientId != settings.ClientId) { identity?.Dispose(); identity = null; } // a different app means signing in again
        settings = next;
        ServersView.Initialize(settings);
        if (consented) telemetry.Track("consent_given");
        if (settings.CheckForUpdates && update is null) _ = CheckForUpdateAsync();
        HideBanner();
        Status("Settings saved");
        RefreshSecurity();
        RefreshAccount();
    }

    private void SettingsRevert_Click(object sender, RoutedEventArgs e)
    {
        LoadSettingsPage();
        DrawerStatus.Visibility = Visibility.Collapsed;
    }

    private void BrowseJava_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Choose java.exe (Java 25)", Filter = "java.exe|java.exe" };
        if (dialog.ShowDialog(this) == true) JavaBox.Text = dialog.FileName;
    }

    private void OpenInstall_Click(object sender, RoutedEventArgs e) => Open(Directory.CreateDirectory(Configuration.Expand(settings.MinecraftDirectory)).FullName);
    private void OpenData_Click(object sender, RoutedEventArgs e) => Open(AppPaths.Data);

    private void TrySaveSettings()
    {
        try { settings.Save(AppPaths.Config); } catch (Exception ex) { Error(ex); }
    }

    // ===================== Updates =====================

    // Finds a newer release; when this build can verify it, downloads it, checks its signature and puts it in place
    // (it runs from the next start). Otherwise only offers the download page.
    // Returns true when a newer release exists, false when this is the latest, null when the check failed.
    private async Task<bool?> CheckForUpdateAsync()
    {
        try
        {
            using var http = Updater.CreateHttp();
            var updater = new Updater(http, BuildInfo.UpdateRepository, BuildInfo.UpdatePublicKey, BuildInfo.Version);
            var found = await Task.Run(() => updater.CheckAsync(CancellationToken.None));
            if (found is null) return false;
            if (updateInstalled) return true;
            update = found;
            telemetry.Track("update_available", new Dictionary<string, string> { ["from_version"] = BuildInfo.Version.ToString(), ["to_version"] = found.Version.ToString() });
            string? exe = Environment.ProcessPath;
            if (updater.CanInstall && found.Installable && exe is not null && Path.GetFileName(exe).Equals("TokenVault.exe", StringComparison.OrdinalIgnoreCase))
            {
                Log($"Downloading Token Vault {found.Version}…");
                string staging = Path.Combine(AppPaths.Root, "Updates");
                PrivateDirectory.Ensure(staging);
                var staged = await Task.Run(() => updater.DownloadAsync(found, staging, CancellationToken.None));
                Updater.Install(staged, exe);
                updateInstalled = true;
                Log($"Token Vault {found.Version} is installed; it starts next time.");
                telemetry.Track("update_installed", new Dictionary<string, string> { ["from_version"] = BuildInfo.Version.ToString(), ["to_version"] = found.Version.ToString() });
            }
            ShowUpdate();
            return true;
        }
        catch (Exception ex) when (ex is UpdateException or System.Net.Http.HttpRequestException or IOException or UnauthorizedAccessException or
                                       System.Text.Json.JsonException or TaskCanceledException or KeyNotFoundException or InvalidOperationException)
        {
            Log("Update: " + (ex is UpdateException or System.Net.Http.HttpRequestException ? ex.Message : ex.GetType().Name));
            if (ex is UpdateException) telemetry.Track("update_failed");
            if (update is not null) ShowUpdate();
            return update is not null ? true : null;
        }
    }

    private void ShowUpdate()
    {
        if (update is null) return;
        if (updateInstalled)
        {
            UpdateText.Text = running is null
                ? $"Token Vault {update.Version} is installed. Restart to start using it."
                : $"Token Vault {update.Version} is installed. It starts the next time you open Token Vault.";
            UpdateButton.Content = "Restart now";
            UpdateButton.Visibility = running is null ? Visibility.Visible : Visibility.Collapsed;
        }
        else
        {
            UpdateText.Text = $"Token Vault {update.Version} is available.";
            UpdateButton.Content = "Download";
            UpdateButton.Visibility = Visibility.Visible;
        }
        UpdateBar.Visibility = Visibility.Visible;
    }

    private void Update_Click(object sender, RoutedEventArgs e)
    {
        if (update is null) return;
        if (!updateInstalled)
        {
            if (update.Page.Scheme == "https" && update.Page.Host == "github.com") Open(update.Page.AbsoluteUri);
            return;
        }
        if (running is not null || Environment.ProcessPath is not { } exe) return;
        try { Process.Start(new ProcessStartInfo(exe) { UseShellExecute = false, ArgumentList = { App.AfterUpdate } })?.Dispose(); }
        catch (System.ComponentModel.Win32Exception) { Error("Couldn't restart Token Vault. Close it and open it again to finish updating."); return; }
        closeConfirmed = true;
        Application.Current.Shutdown();
    }

    private void UpdateClose_Click(object sender, RoutedEventArgs e) => UpdateBar.Visibility = Visibility.Collapsed;

    // ===================== Dialog overlay =====================

    private Task<bool> AskAsync(string title, string body, string primary, bool danger = false) =>
        OpenDialogAsync(title, body, primary, "Cancel", danger: danger);

    private Task<bool> OpenDialogAsync(string title, string body, string primary, string? secondary, bool danger = false, string? code = null)
    {
        dialog?.TrySetResult(false);
        NewInstanceCard.Visibility = Visibility.Collapsed;
        DialogCard.Visibility = Visibility.Visible;
        DialogTitle.Text = title;
        DialogBody.Text = body;
        DialogPrimary.Content = primary;
        DialogPrimary.Style = (Style)FindResource(danger ? "Danger" : "Primary");
        DialogSecondary.Content = secondary ?? "";
        DialogSecondary.Visibility = secondary is null ? Visibility.Collapsed : Visibility.Visible;
        DialogCode.Text = code ?? "";
        DialogCode.Visibility = code is null ? Visibility.Collapsed : Visibility.Visible;
        Overlay.Visibility = Visibility.Visible;
        UpdateLayers();
        if (danger) DialogSecondary.Focus();
        else DialogPrimary.Focus();
        dialog = new TaskCompletionSource<bool>();
        return dialog.Task;
    }

    private void CloseDialog(bool result)
    {
        Overlay.Visibility = Visibility.Collapsed;
        UpdateLayers();
        NewInstanceCard.Visibility = Visibility.Collapsed;
        DialogCode.Visibility = Visibility.Collapsed;
        var pending = dialog;
        dialog = null;
        pending?.TrySetResult(result);
    }

    private void DialogPrimary_Click(object sender, RoutedEventArgs e)
    {
        if (DialogCode.Visibility == Visibility.Visible) // sign-in code: copy and open, keep showing the code
        {
            try { Clipboard.SetText(DialogCode.Text); } catch (System.Runtime.InteropServices.COMException) { }
            if (codePage is not null) Open(codePage.AbsoluteUri);
            return;
        }
        CloseDialog(true);
    }

    private void DialogSecondary_Click(object sender, RoutedEventArgs e)
    {
        if (DialogCode.Visibility == Visibility.Visible) signIn?.Cancel();
        CloseDialog(false);
    }

    // ===================== Shell =====================

    private async void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (closeConfirmed || (running is null && !Sharing.IsSending)) return;
        e.Cancel = true;
        if (!await AskAsync("Quit Token Vault?", running is not null ? "Minecraft is still running. Quitting Token Vault closes the game too."
                : "Your friend is still downloading your mods. They'll have to start again if you quit now.", "Quit", danger: true)) return;
        closeConfirmed = true;
        running?.Cancel(); // the job object also ends the game when this process exits
        Close();
    }

    private void SetBusy(bool value)
    {
        busy = value;
        bool idle = !value;
        PlayButton.IsEnabled = running is not null || (idle && sandbox is not null);
        Sharing.SetIdle(idle);
        ServersView.IsEnabled = idle; // also pauses status checks while a game runs
        ImportButton.IsEnabled = idle;
        NewInstanceButton.IsEnabled = idle;
        AddModsButton.IsEnabled = idle;
        MoreButton.IsEnabled = RenameButton.IsEnabled = idle;
        EmptyAddButton.IsEnabled = EmptyNewButton.IsEnabled = BulkMods.IsEnabled = idle;
        Library.IsEnabled = idle;
        Home.SetState(idle, playing, sandbox is not null);
        ModList.IsEnabled = idle;
        SignInButton.IsEnabled = idle;
        SignOutButton.IsEnabled = idle;
        ForgetButton.IsEnabled = idle;
        if (idle && ProgressArea.Visibility == Visibility.Visible) { ProgressArea.Visibility = Visibility.Collapsed; HideToast(fade: true); }
    }

    // Short confirmations appear as a toast in the corner and fade on their own; while the game is starting, sign-in
    // messages go to the launch card instead.
    private void Status(string text, double? fraction = null, string? tone = null)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(() => Status(text, fraction, tone)); return; }
        Log(text);
        if (launching && fraction is null) { LaunchDetail.Text = text; return; }
        if (Drawer.IsVisible && fraction is null)
        {
            SettingsFeedback(text, tone ?? "Good");
            return;
        }
        StatusText.Text = text;
        StatusDot.Fill = Brush(tone ?? "Good");
        ProgressArea.Visibility = fraction is null ? Visibility.Collapsed : Visibility.Visible;
        if (fraction is double f)
        {
            Progress.Value = Math.Clamp(f, 0, 1);
            ProgressText.Text = $"{Math.Clamp(f, 0, 1):P0}";
        }
        ShowToastPanel();
        toastTimer.Stop();
        toastTimer.Start();
    }

    private void ShowToast(string text) => Status(text);

    private void ShowToastPanel()
    {
        var fadeIn = new System.Windows.Media.Animation.DoubleAnimation { To = 1, Duration = TimeSpan.FromMilliseconds(160) };
        if (Toast.Visibility != Visibility.Visible) fadeIn.From = 0;
        toastFading = false;
        Toast.Visibility = Visibility.Visible;
        Toast.BeginAnimation(OpacityProperty, fadeIn);
    }

    private void HideToast(bool fade)
    {
        if (Toast.Visibility != Visibility.Visible) return;
        if (!fade) { toastFading = false; Toast.BeginAnimation(OpacityProperty, null); Toast.Visibility = Visibility.Collapsed; return; }
        toastFading = true;
        var fadeOut = new System.Windows.Media.Animation.DoubleAnimation { To = 0, Duration = TimeSpan.FromMilliseconds(400) };
        fadeOut.Completed += (_, _) => { if (toastFading) { toastFading = false; Toast.Visibility = Visibility.Collapsed; } };
        Toast.BeginAnimation(OpacityProperty, fadeOut);
    }

    private void Log(string text)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(() => Log(text)); return; }
        LogPlaceholder.Visibility = Visibility.Collapsed;
        if (ActivityLog.LineCount > 2000) ActivityLog.Clear();
        ActivityLog.AppendText($"{DateTime.Now:HH:mm:ss}  {text}{Environment.NewLine}");
        ActivityLog.ScrollToEnd();
    }

    private void Error(Exception ex)
    {
        Error(Describe(ex));
        // Where it failed (code locations only, no data) goes to the activity log to help with bug reports.
        if (ex is not (UserVisibleException or OperationCanceledException) && ex.StackTrace is { } trace)
            Log($"Details: {ex.GetType().Name} at " + string.Join(" < ", trace.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(l => l.StartsWith("at ", StringComparison.Ordinal) ? l[3..].Split(" in ")[0] : l)
                .Where((l, i) => i == 0 || l.StartsWith("TokenVault", StringComparison.Ordinal)).Take(5))); // what failed, and which of our code asked for it
    }

    private void Error(string message)
    {
        if (Drawer.IsVisible) SettingsFeedback(message, "Bad");
        ResetBanner();
        BannerText.Text = message;
        Banner.Visibility = Visibility.Visible;
        HideToast(fade: false);
        Log("Error: " + message);
    }

    private void HideBanner() => Banner.Visibility = Visibility.Collapsed;
    private void Banner_Close(object sender, RoutedEventArgs e) => HideBanner();

    // Never shows arbitrary exception text: library messages can contain account details or request data.
    private static string Describe(Exception ex) => ex switch
    {
        UserVisibleException or InvalidDataException or FileNotFoundException or DirectoryNotFoundException => ex.Message,
        OperationCanceledException => "Canceled.",
        MsalException { ErrorCode: "authentication_canceled" or "access_denied" or "authorization_declined" } => "Sign-in was canceled.",
        MsalException { ErrorCode: "code_expired" or "expired_token" } => "The sign-in code expired. Press Play to get a new one.",
        MsalException { ErrorCode: "invalid_client" or "unauthorized_client" } =>
            "Microsoft rejected the application ID. Clear it in Settings to use the built-in one, or check your registration.",
        MsalException msal => $"Microsoft sign-in didn't finish ({msal.ErrorCode}). Try again, or turn on \"Sign in with a code\" in Settings.",
        System.Net.Sockets.SocketException { SocketErrorCode: System.Net.Sockets.SocketError.AddressAlreadyInUse } or
            IOException { InnerException: Microsoft.AspNetCore.Connections.AddressInUseException } =>
            "Another program is using Token Vault's local ports (25597 or 25599). Close it and try again.",
        System.Net.Http.HttpRequestException => "Couldn't reach the internet. Check your connection and try again.",
        UnauthorizedAccessException => "Windows denied access to a file Token Vault needs.",
        // Windows' own error text describes the failure, not the request, so it is safe to show.
        System.ComponentModel.Win32Exception win32 => $"Windows reported an error: {win32.Message} (error {win32.NativeErrorCode}).",
        _ => $"Something unexpected went wrong ({ex.GetType().Name}). Try again."
    };

    private Brush Brush(string key) => (Brush)FindResource(key);

    private static void Open(string target)
    {
        try { Process.Start(new ProcessStartInfo(target) { UseShellExecute = true })?.Dispose(); }
        catch (System.ComponentModel.Win32Exception) { }
    }
}

// Flat monogram colours, stable per name.
internal static class Tiles
{
    private static readonly Brush[] Palette = new[] { "#2A7F6F", "#3D63B8", "#5A55B0", "#8550A8", "#A84866", "#B5653A", "#4F5D73", "#2B7C9C" }
        .Select(c => { var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(c)); b.Freeze(); return (Brush)b; }).ToArray();

    public static Brush For(string name)
    {
        uint hash = 2166136261;
        foreach (char c in name.ToLowerInvariant()) hash = (hash ^ c) * 16777619;
        return Palette[hash % (uint)Palette.Length];
    }

    public static string Initial(string name) =>
        name.FirstOrDefault(char.IsLetterOrDigit) is var c && c != default ? char.ToUpperInvariant(c).ToString() : "?";
}

public sealed partial record LibraryRow(Instance Instance)
{
    public string Name => Instance.Name;
    public string Initial => Tiles.Initial(Instance.Name);
    public Brush Tile => Tiles.For(Instance.Name);
    public string Summary
    {
        get
        {
            int mods = Instance.CountMods();
            string count = mods == 1 ? "1 mod" : $"{mods} mods";
            return $"{GameInstaller.LoaderName(Instance.Loader)} {Instance.MinecraftVersion} · {count}";
        }
    }
}

public sealed partial record ModRow(ModInfo Mod, string Path)
{
    public string Name => Mod.Name;
    public string Initial => Tiles.Initial(Mod.Name);
    public Brush Tile => Tiles.For(Mod.Name);
    public string Detail => Mod.Version is null ? Mod.File : $"{Mod.Version}  ·  {Mod.File}";
    public string Size => Mod.Size switch
    {
        >= 1024 * 1024 => $"{Mod.Size / 1048576.0:0.0} MB",
        >= 1024 => $"{Mod.Size / 1024} KB",
        _ => $"{Mod.Size} B"
    };
}

public sealed record ActivityItem(string Glyph, Brush Brush, string Title, string Detail, bool Alert = false)
{
    public DateTimeOffset When { get; init; } = DateTimeOffset.Now;
    public string Time => When.ToLocalTime() is var t && t.Date == DateTime.Now.Date ? t.ToString("HH:mm")
        : t.ToString("d MMM", System.Globalization.CultureInfo.CurrentCulture);
}

public sealed record Limit(string Title, string Detail);

public sealed record LoaderItem(string Id)
{
    public override string ToString() => GameInstaller.LoaderName(Id);
}

// A Modrinth search result. State drives the button: Install, Installing…, Installed.
public sealed class ModrinthRow(ModrinthHit hit) : System.ComponentModel.INotifyPropertyChanged
{
    public const int Idle = 0, Busy = 1, Installed = 2;
    private int state;
    private ImageSource? icon;

    public ModrinthHit Hit { get; } = hit;
    public string Title => Hit.Title;
    public string Byline => (Hit.Author.Length > 0 ? "   by " + Hit.Author : "") + "   " + Downloads(Hit.Downloads);
    public string Description => Hit.Description;
    public string Initial => Tiles.Initial(Hit.Title);
    public Brush Tile => Tiles.For(Hit.Title);
    public ImageSource? Icon { get => icon; set { icon = value; Changed(nameof(Icon)); } }
    public int State { get => state; set { state = value; Changed(nameof(Action)); Changed(nameof(CanInstall)); } }
    public string Action => state switch { Busy => "Installing…", Installed => "Installed", _ => "Install" };
    public bool CanInstall => state == Idle;

    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;
    private void Changed(string name) => PropertyChanged?.Invoke(this, new(name));

    private static string Downloads(long n) => n switch
    {
        >= 1_000_000 => $"{n / 1_000_000.0:0.#}M downloads",
        >= 1_000 => $"{n / 1_000.0:0.#}k downloads",
        1 => "1 download",
        _ => $"{n} downloads"
    };
}
