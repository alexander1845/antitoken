using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using TokenVault.Core;
using TokenVault.Launcher;
using TokenVault.Packs;
using TokenVault.Vault;

namespace TokenVault.App;

// The home page, moving between it and an instance, and what the vault status says.
public partial class MainWindow
{
    private bool home = true;
    private bool foldersReady;
    private int homeVersion;
    private Instance? playing;
    private HomeLink vaultLink = HomeLink.Protection;

    private void ConnectHome()
    {
        Home.OpenRequested += instance => { if (playing == instance || SelectInstance(instance)) LeaveHome(); };
        Home.PlayRequested += instance => { if (!busy && SelectInstance(instance)) _ = StartGameAsync(null); };
        Home.NewRequested += () => NewInstance_Click(this, new RoutedEventArgs());
        Home.ImportRequested += () => { if (!busy) Import_Click(this, new RoutedEventArgs()); };
        Home.LinkRequested += FollowLink;
        Home.MenuRequested += (action, instance) =>
        {
            if (busy || !SelectInstance(instance)) return;
            var e = new RoutedEventArgs();
            switch (action)
            {
                case "play": PlaySelected_Click(this, e); break;
                case "edit": EditInstance_Click(this, e); break;
                case "duplicate": DuplicateInstance_Click(this, e); break;
                case "folder": OpenFolder_Click(this, e); break;
                case "share": SharePack_Click(this, e); break;
                case "delete": Remove_Click(this, e); break;
            }
        };
        ShowHome();
    }

    // ---------- Moving around

    private void Home_Click(object sender, RoutedEventArgs e) => ShowHome();

    private void ShowHome()
    {
        home = true;
        UpdateViews();
        if (IsLoaded) { RefreshHome(); RefreshSecurity(); }
    }

    private void LeaveHome()
    {
        if (!home) return;
        home = false;
        UpdateViews();
    }

    private void OpenTab(RadioButton tab)
    {
        tab.IsChecked = true; // leaves the home page too, unless this tab was already the chosen one
        LeaveHome();
    }

    private void UpdateViews()
    {
        Visibility On(bool shown) => shown ? Visibility.Visible : Visibility.Collapsed;
        Home.Visibility = On(home);
        Hero.Visibility = TabStrip.Visibility = On(!home);
        ModsView.Visibility = On(!home && TabMods.IsChecked == true);
        FindView.Visibility = On(!home && TabFind.IsChecked == true);
        ServersView.Visibility = On(!home && TabServers.IsChecked == true);
        Sharing.Visibility = On(!home && TabPacks.IsChecked == true);
        Scanner.Visibility = On(!home && TabScan.IsChecked == true);
        MissingPanel.Visibility = On(!home && Selected?.Missing.Count > 0);
        HomeButton.Tag = Library.Tag = home ? "home" : null; // the sidebar highlights the page that is showing
        if (Scanner.Visibility == Visibility.Visible)
        {
            ScanDot.Visibility = Visibility.Collapsed;
            Scanner.Refresh();
        }
        if (FindView.Visibility == Visibility.Visible && ModrinthList.ItemsSource is null && search is null) _ = SearchModrinthAsync();
    }

    // False when the list can't show it, so nothing ever acts on a different instance than the one clicked.
    private bool SelectInstance(Instance instance)
    {
        LibraryRow? Row() => (Library.ItemsSource as IEnumerable<LibraryRow>)?.FirstOrDefault(r => r.Instance == instance);
        if (Row() is null) LibraryFilter.Clear(); // the sidebar filter hides it
        if (Row() is not { } row) return false;
        Library.SelectedItem = row;
        return Selected == instance;
    }

    // The highlighted instance is already selected, so clicking it raises no selection change.
    private void Library_MouseUp(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left && IsOnInstance(e.OriginalSource)) LeaveHome();
    }

    private void Library_KeyDown(object sender, KeyEventArgs e)
    {
        if (!home || e.Key is not (Key.Enter or Key.Space)) return;
        e.Handled = true;
        LeaveHome();
    }

    // ---------- What it shows

    private void RefreshHome()
    {
        if (!home) return; // brought up to date when it opens
        Home.ShowGreeting(identity?.Profile.Name);
        Home.ShowInstances(instances.Select(i => new LibraryRow(i) { Icon = i.IconPng is { Length: > 0 and <= 65536 } ? DecodeIcon(i.IconPng) : null }).ToList());
        _ = RefreshHomeCountsAsync();
    }

    private async Task RefreshHomeCountsAsync()
    {
        int version = ++homeVersion;
        var list = instances.ToList();
        var since = HistoryStart();
        var (checks, history) = await Task.Run(() => (ModBaseline.Summarize(list), VaultHistory.Read(AppPaths.AuditLog, since)));
        if (version != homeVersion) return;
        warnedInstance = checks.WarnedInstance;
        if (history.Blocked > 0)
            Home.ShowBlocked(history.Blocked == 1 ? "1 request blocked" : $"{history.Blocked} requests blocked", "See what the vault turned away.", "Warn");
        else if (history.Sessions > 0)
            Home.ShowBlocked("Nothing suspicious", history.Sessions == 1 ? "No blocked requests in your last session." : $"No blocked requests in your last {history.Sessions} sessions.", "Good");
        else Home.ShowBlocked("On guard when you play", "Stops mods that go after your account.", "Good");

        if (!settings.ScanBeforePlay) Home.ShowMods("Mod checks are off", "Turn them back on to catch bad mods.", "Warn");
        else if (checks.Warnings > 0) Home.ShowMods(checks.Warnings == 1 ? "1 mod has a warning" : $"{checks.Warnings} mods have warnings", checks.Warnings == 1 ? "You kept it anyway. Take another look." : "You kept them anyway. Take another look.", "Warn");
        else if (checks.Mods == 0) Home.ShowMods("No mods yet", "New ones are checked before they run.", "Quiet");
        else if (checks.Waiting > 0) Home.ShowMods(checks.Waiting == 1 ? "1 mod not checked yet" : $"{checks.Waiting} mods not checked yet", "Happens by itself when you press Play.", "Quiet");
        else Home.ShowMods(checks.Mods == 1 ? "Your mod is checked" : $"All {checks.Mods} mods checked", "No warnings.", "Good");
    }

    private string? warnedInstance;

    // The last 30 days, or since the player cleared the activity list.
    private DateTimeOffset HistoryStart()
    {
        var month = DateTimeOffset.UtcNow.AddDays(-30);
        return settings.ActivityCleared is { } cleared && cleared > month ? cleared : month;
    }

    // Bring back what happened in earlier sessions, so "requests blocked" can always be looked into.
    private async Task LoadActivityAsync()
    {
        var since = HistoryStart();
        var started = DateTimeOffset.UtcNow;
        var history = await Task.Run(() => VaultHistory.Read(AppPaths.AuditLog, since));
        activity.AddRange(history.Recent.Where(e => e.When < started).Select(e => Interpret(e.Message, e.When)).OfType<ActivityItem>());
        RefreshSecurity();
    }

    // The status in the sidebar: the most useful true thing right now, and a click that deals with it.
    private void RefreshVaultStatus(bool? ready)
    {
        bool saved = identity is not null || System.IO.File.Exists(AppPaths.RefreshCache);
        var (title, hint, tone, link) = true switch
        {
            _ when sandbox is null => ("Can't play safely", "No Windows sandbox", "Bad", HomeLink.Protection),
            _ when unseenBlocks > 0 => (unseenBlocks == 1 ? "1 alert" : $"{unseenBlocks} alerts", "See what happened", "Bad", HomeLink.Activity),
            _ when ready == false => ("Finish setup", "Needed before you play", "Warn", HomeLink.Setup),
            _ when liveSession is not null => ("Guarding your login", "While you play", "Good", HomeLink.Activity),
            _ when settings.AllowClipboard => ("Clipboard is shared", "Mods can read it", "Warn", HomeLink.Protection),
            _ when !settings.ConfirmJoins => ("Joins aren't confirmed", "You won't be asked", "Warn", HomeLink.Protection),
            _ when !saved => ("Not signed in", "Sign in to play", "Quiet", HomeLink.SignIn),
            _ => ("Login protected", "Hidden from every mod", "Good", HomeLink.Protection)
        };
        vaultLink = link;
        VaultIcon.Foreground = Brush(tone == "Quiet" ? "Secondary" : tone);
        VaultIcon.Text = tone is "Good" or "Quiet" ? "\uE72E" : "\uE7BA";
        VaultText.Text = title;
        VaultHint.Text = hint;
        System.Windows.Automation.AutomationProperties.SetName(VaultChip, $"Vault: {title}. {hint}");

        if (sandbox is null) Home.ShowSetup("This PC can't run the sandbox", "Token Vault won't start Minecraft without it. The launcher log says why.", canFix: false);
        else if (ready == false) Home.ShowSetup("One step left before you play", "Windows asks an administrator once, so mods stay locked in the sandbox.", canFix: true);
        else Home.ShowSetup(null, null, false);
        if (settings.AllowClipboard) Home.ShowLogin("Clipboard is shared", "Mods can read anything you copy.", "Warn", HomeLink.Protection);
        else if (!settings.ConfirmJoins) Home.ShowLogin("Joins aren't confirmed", "A mod could join a server as you.", "Warn", HomeLink.Protection);
        else if (saved) Home.ShowLogin("Your login is hidden", "Mods only get a stand-in, never the real one.", "Good", HomeLink.Protection);
        else Home.ShowLogin("Sign in with Microsoft", "Mods never get to see your login.", "Quiet", HomeLink.SignIn);
    }

    private void Vault_Click(object sender, RoutedEventArgs e) => FollowLink(vaultLink);

    private void FollowLink(HomeLink link)
    {
        switch (link)
        {
            case HomeLink.Setup: Network_Click(this, new RoutedEventArgs()); break;
            case HomeLink.SignIn: SignIn_Click(this, new RoutedEventArgs()); break;
            case HomeLink.Activity: OpenSettings(ActivityTab); break;
            case HomeLink.Scan:
                if (!busy && instances.FirstOrDefault(i => i.Id == warnedInstance) is { } warned) SelectInstance(warned);
                OpenTab(TabScan);
                break;
            default: OpenSettings(ProtectionTab); break;
        }
    }

    // ---------- Game folders

    // C:\TokenVault, private to this Windows account. Tried again before Play if it didn't work at startup.
    private void PrepareFolders()
    {
        if (foldersReady) return;
        GameFolders.Ensure(sandbox?.Sid, Log); // also moves instances from older builds
        foldersReady = true;
    }
}
