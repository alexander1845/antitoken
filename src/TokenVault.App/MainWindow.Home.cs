using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using TokenVault.Core;
using TokenVault.Launcher;
using TokenVault.Packs;
using TokenVault.Vault;

namespace TokenVault.App;

// The three pages (home, an instance, settings), moving between them, and what the vault status says.
public partial class MainWindow
{
    private enum Page { Home, Instance, Settings }
    private Page page = Page.Home;
    private Page beforeSettings = Page.Home;
    private bool OnInstance => page == Page.Instance;
    private bool foldersReady;
    private Instance? playing;
    private HomeLink vaultLink = HomeLink.Protection;

    private void ConnectHome()
    {
        Home.OpenRequested += instance => { if (playing == instance || SelectInstance(instance)) ShowInstance(); };
        Home.PlayRequested += instance => { if (!busy && SelectInstance(instance)) _ = StartGameAsync(null); };
        Home.NewRequested += () => NewInstance_Click(this, new RoutedEventArgs());
        Home.ImportRequested += () => { if (!busy) Import_Click(this, new RoutedEventArgs()); };
        Home.LinkRequested += FollowLink;
        Home.FriendRequested += () => EnterFriendCode();
        Home.JoinRequested += (server, instance) => { if (!busy && SelectInstance(instance)) _ = StartGameAsync(server); };
        Home.ServersRequested += () => OpenTab(TabServers);
        Home.ConnectServers(ServersView.Watch);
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

    private void ShowHome() => Show(Page.Home);
    private void ShowInstance() => Show(Page.Instance);

    private void Show(Page next)
    {
        if (page == Page.Settings && next != Page.Settings) SaveSettingText();
        page = next;
        UpdateViews();
        if (page == Page.Home && IsLoaded) { RefreshHome(); RefreshSecurity(); }
    }

    private void OpenTab(RadioButton tab)
    {
        tab.IsChecked = true; // shows the instance too, unless this tab was already the chosen one
        ShowInstance();
    }

    private void Settings_Click(object sender, RoutedEventArgs e) => OpenSettings(GeneralTab);

    private void OpenSettings(RadioButton section)
    {
        if (page != Page.Settings)
        {
            beforeSettings = page;
            LoadSettingsPage();
            foreach (var scroll in new[] { GeneralScroll, ProtectionScroll, ActivityScroll, AdvancedScroll }) scroll.ScrollToTop();
        }
        section.IsChecked = true;
        if (ActivityTab.IsChecked == true) unseenBlocks = 0;
        Show(Page.Settings);
        RefreshSecurity();
    }

    private void Add_Click(object sender, RoutedEventArgs e) => OpenMenu(AddButton, System.Windows.Controls.Primitives.PlacementMode.Right);

    private void Account_Click(object sender, RoutedEventArgs e)
    {
        if (identity is null && !System.IO.File.Exists(AppPaths.RefreshCache)) SignIn_Click(sender, e);
        else OpenMenu(AccountButton, System.Windows.Controls.Primitives.PlacementMode.Bottom);
    }

    private void AccountSettings_Click(object sender, RoutedEventArgs e) => OpenSettings(ProtectionTab);

    private static void OpenMenu(Button button, System.Windows.Controls.Primitives.PlacementMode placement)
    {
        if (button.ContextMenu is not { } menu) return;
        menu.PlacementTarget = button;
        menu.Placement = placement;
        menu.IsOpen = true;
    }

    private void UpdateViews()
    {
        Visibility On(bool shown) => shown ? Visibility.Visible : Visibility.Collapsed;
        Home.Visibility = On(page == Page.Home);
        SettingsPage.Visibility = On(page == Page.Settings);
        Hero.Visibility = TabStrip.Visibility = On(OnInstance);
        ModsView.Visibility = On(OnInstance && TabMods.IsChecked == true);
        FindView.Visibility = On(OnInstance && TabFind.IsChecked == true);
        ServersView.Visibility = On(OnInstance && TabServers.IsChecked == true);
        Sharing.Visibility = On(OnInstance && TabPacks.IsChecked == true);
        Scanner.Visibility = On(OnInstance && TabScan.IsChecked == true);
        MissingPanel.Visibility = On(OnInstance && Selected?.Missing.Count > 0);
        // The icon strip highlights the page that is showing.
        HomeButton.Tag = page == Page.Home ? "on" : null;
        SettingsButton.Tag = page == Page.Settings ? "on" : null;
        Library.Tag = OnInstance ? null : "away";
        if (Scanner.Visibility == Visibility.Visible)
        {
            ScanDot.Visibility = Visibility.Collapsed;
            Scanner.Refresh();
        }
        if (FindView.Visibility == Visibility.Visible && ModrinthList.ItemsSource is null && search is null) _ = SearchModrinthAsync();
    }

    private bool SelectInstance(Instance instance)
    {
        if ((Library.ItemsSource as IEnumerable<LibraryRow>)?.FirstOrDefault(r => r.Instance == instance) is not { } row) return false;
        Library.SelectedItem = row;
        return Selected == instance; // so nothing ever acts on a different instance than the one clicked
    }

    // The highlighted instance is already selected, so clicking it raises no selection change.
    private void Library_MouseUp(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left && IsOnInstance(e.OriginalSource)) ShowInstance();
    }

    private void Library_KeyDown(object sender, KeyEventArgs e)
    {
        if (OnInstance || e.Key is not (Key.Enter or Key.Space)) return;
        e.Handled = true;
        ShowInstance();
    }

    // ---------- What it shows

    private void RefreshHome()
    {
        if (page != Page.Home) return; // brought up to date when it opens
        Home.ShowGreeting(identity?.Profile.Name);
        Home.ShowInstances(instances.Select(i => new LibraryRow(i) { Icon = i.IconPng is { Length: > 0 and <= 65536 } ? DecodeIcon(i.IconPng) : null }).ToList());
    }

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

    // The status in the title bar: the most useful true thing right now, and a click that deals with it.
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
            _ when !settings.ScanBeforePlay => ("Mod checks are off", "Bad mods won't be caught", "Warn", HomeLink.Scan),
            _ when !saved => ("Not signed in", "Sign in to play", "Quiet", HomeLink.SignIn),
            _ => ("Login protected", "Hidden from every mod", "Good", HomeLink.Protection)
        };
        vaultLink = link;
        VaultIcon.Foreground = Brush(tone == "Quiet" ? "Secondary" : tone);
        VaultIcon.Text = tone is "Good" or "Quiet" ? "\uE72E" : "\uE7BA";
        VaultText.Text = title;
        VaultChip.ToolTip = hint;
        VaultChip.Visibility = link == HomeLink.SignIn ? Visibility.Collapsed : Visibility.Visible; // the account button says it
        System.Windows.Automation.AutomationProperties.SetName(VaultChip, $"Vault: {title}. {hint}");

        if (sandbox is null) Home.ShowSetup("This PC can't run the sandbox", "Token Vault won't start Minecraft without it. The log in Settings says why.", canFix: false);
        else if (ready == false) Home.ShowSetup("One step left before you play", "Windows asks an administrator once, so mods stay locked in the sandbox.", canFix: true);
        else Home.ShowSetup(null, null, false);
    }

    private void Vault_Click(object sender, RoutedEventArgs e) => FollowLink(vaultLink);

    private void FollowLink(HomeLink link)
    {
        switch (link)
        {
            case HomeLink.Setup: Network_Click(this, new RoutedEventArgs()); break;
            case HomeLink.SignIn: SignIn_Click(this, new RoutedEventArgs()); break;
            case HomeLink.Activity: OpenSettings(ActivityTab); break;
            case HomeLink.Scan: OpenTab(TabScan); break;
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
