using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using TokenVault.Core;
using TokenVault.Launcher;
using TokenVault.Packs;

namespace TokenVault.App;

public enum HomeLink { Setup, SignIn, Protection, Activity, Scan }

// The first screen: back into the last world, who's on your servers, and every instance. It only shows what MainWindow
// tells it and passes clicks back.
public partial class HomeView : UserControl
{
    public static readonly DependencyProperty ColumnsProperty =
        DependencyProperty.Register(nameof(Columns), typeof(int), typeof(HomeView), new PropertyMetadata(3));
    public int Columns { get => (int)GetValue(ColumnsProperty); private set => SetValue(ColumnsProperty, value); }

    public static readonly DependencyProperty ServerColumnsProperty =
        DependencyProperty.Register(nameof(ServerColumns), typeof(int), typeof(HomeView), new PropertyMetadata(3));
    public int ServerColumns { get => (int)GetValue(ServerColumnsProperty); private set => SetValue(ServerColumnsProperty, value); }

    public event Action<Instance>? OpenRequested;
    public event Action<Instance>? PlayRequested;
    public event Action<string, Instance>? MenuRequested;
    public event Action<HomeLink>? LinkRequested;
    public event Action? NewRequested;
    public event Action? ImportRequested;
    public event Action? FriendRequested;
    public event Action? ServersRequested;
    public event Action<ServerEntry, Instance>? JoinRequested;

    private Instance? hero;
    private Instance? playing;
    private string? artId;
    private bool idle = true;
    private bool canPlay = true;
    private IReadOnlyList<LibraryRow> rows = [];
    private ServerWatch? servers;

    public HomeView()
    {
        InitializeComponent();
        SizeChanged += (_, e) =>
        {
            Columns = Math.Clamp((int)(e.NewSize.Width / 244), 1, 5);
            ServerColumns = Math.Clamp((int)(e.NewSize.Width / 290), 1, 4);
            ShowServers();
            ShowNew();
        };
        IsVisibleChanged += (_, _) => WatchServers();
        Loaded += (_, _) => WatchServers();
    }

    public void ShowGreeting(string? player)
    {
        string hello = DateTime.Now.Hour switch { >= 5 and < 12 => "Good morning", >= 12 and < 18 => "Good afternoon", _ => "Good evening" };
        Greeting.Text = player is null ? hello : $"{hello}, {player}";
    }

    public void ShowInstances(IReadOnlyList<LibraryRow> library)
    {
        rows = library;
        hero = playing ?? rows.MaxBy(r => r.Instance.LastPlayed ?? DateTimeOffset.MinValue)?.Instance;
        long minutes = rows.Sum(r => r.Instance.PlayedMinutes);
        Totals.Text = minutes > 0 ? MainWindow.Playtime(minutes) + " played" : "";
        FilterBox.Visibility = rows.Count >= 7 || Filter.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        ShowNew();
        ShowCards();
        ShowHero();
        ShowServers();
    }

    // The card for a new instance comes last, so once it's below the first row there is a link at the top too.
    private void ShowNew() => NewButton.Visibility = rows.Count >= Columns ? Visibility.Visible : Visibility.Collapsed;

    private void ShowCards()
    {
        string query = Filter.Text.Trim();
        bool Matches(Instance i) => new[] { i.Name, i.MinecraftVersion, i.Folder, GameInstaller.LoaderName(i.Loader) }
            .Any(text => text.Contains(query, StringComparison.OrdinalIgnoreCase));
        var shown = rows.Where(r => query.Length == 0 || Matches(r.Instance)).ToList();
        // One list, most recent first. Folders, for those who use them, become headings.
        bool folders = shown.Any(r => r.Instance.Folder.Length > 0);
        var groups = shown.OrderByDescending(r => r.Instance.Pinned).ThenByDescending(r => r.Instance.LastPlayed ?? DateTimeOffset.MinValue)
            .GroupBy(r => !folders ? "" : r.Instance.Pinned ? "Pinned" : r.Instance.Folder.Length > 0 ? r.Instance.Folder : "Everything else")
            .Select(g => new HomeGroup(g.Key, g.Select(object (r) => new HomeCard(r)).ToList())).ToList();
        if (query.Length == 0)
        {
            if (groups.Count == 0) groups.Add(new HomeGroup("", []));
            groups[^1].Cards.Add(new NewCard());
        }
        Groups.ItemsSource = groups;
        FilterEmpty.Visibility = groups.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        FilterHint.Visibility = Filter.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    public bool IsFiltering => Filter.IsKeyboardFocused;
    public void ClearFilter() => Filter.Clear();
    private void Filter_TextChanged(object sender, TextChangedEventArgs e) { if (IsInitialized) ShowCards(); }

    // ---------- Servers

    internal void ConnectServers(ServerWatch watch)
    {
        servers = watch;
        watch.Changed += ShowServers;
        WatchServers();
    }

    // Not while a game runs: nothing here can be joined then.
    private void WatchServers() => servers?.Show(this, IsVisible && IsLoaded && idle);

    private void ShowServers()
    {
        int count = servers?.Servers.Count ?? 0;
        ServersSection.Visibility = count == 0 ? Visibility.Collapsed : Visibility.Visible;
        ServerCards.ItemsSource = servers?.Servers.Take(ServerColumns).ToList();
        AllServers.Content = count > ServerColumns ? $"All {count} servers" : "Manage";
        ServerHint.Text = hero is { } instance ? "Join opens " + instance.Name : "";
    }

    private void Join_Click(object sender, RoutedEventArgs e)
    {
        if (canPlay && idle && hero is { } instance && sender is Button { Tag: ServerEntry server }) JoinRequested?.Invoke(server, instance);
    }

    // playing: the instance whose game is running. canPlay: false when Windows has no sandbox to run it in.
    public void SetState(bool idle, Instance? playing, bool canPlay)
    {
        (this.idle, this.playing, this.canPlay) = (idle, playing, canPlay);
        if (playing is not null) hero = playing;
        Groups.IsEnabled = ServersSection.IsEnabled = FriendButton.IsEnabled = NewButton.IsEnabled = SetupButton.IsEnabled = idle;
        WatchServers();
        ShowHero();
    }

    private async void ShowHero()
    {
        if (hero is not { } instance) return;
        bool live = playing == instance;
        HeroKicker.Text = live ? "Playing now" : instance.LastPlayed is { } when ? "Last played " + MainWindow.Ago(when) : "Ready for its first launch";
        HeroName.Text = instance.Name;
        HeroFacts.Text = $"Minecraft {instance.MinecraftVersion}   ·   {(instance.Loader == "vanilla" ? "Vanilla" : GameInstaller.LoaderName(instance.Loader))}";
        if (instance.CountMods() is > 0 and var mods) HeroFacts.Text += mods == 1 ? "   ·   1 mod" : $"   ·   {mods} mods";
        if (instance.PlayedMinutes > 0) HeroFacts.Text += $"   ·   {MainWindow.Playtime(instance.PlayedMinutes)} played";
        HeroPlayText.Text = live ? "Show game status" : "Play";
        HeroPlayIcon.Visibility = live ? Visibility.Collapsed : Visibility.Visible;
        HeroPlay.IsEnabled = live || (idle && canPlay);
        HeroOpen.IsEnabled = idle;
        HeroOpen.Visibility = live ? Visibility.Collapsed : Visibility.Visible;
        if (artId == instance.Id) return;
        artId = instance.Id;
        var art = await Task.Run(() => InstanceArt.Create(instance.Id));
        if (artId == instance.Id) HeroArt.ImageSource = art;
    }

    // setup: null when the sandbox is ready, otherwise what is missing.
    public void ShowSetup(string? title, string? detail, bool canFix)
    {
        SetupCard.Visibility = title is null ? Visibility.Collapsed : Visibility.Visible;
        SetupTitle.Text = title ?? "";
        SetupDetail.Text = detail ?? "";
        SetupButton.Visibility = canFix ? Visibility.Visible : Visibility.Collapsed;
    }

    // ---------- Clicks

    private void Open_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: HomeCard card }) OpenRequested?.Invoke(card.Instance);
    }

    private void Play_Click(object sender, RoutedEventArgs e)
    {
        if (canPlay && sender is Button { Tag: HomeCard card }) PlayRequested?.Invoke(card.Instance);
    }

    private void HeroPlay_Click(object sender, RoutedEventArgs e)
    {
        if (hero is not { } instance) return;
        if (playing == instance) OpenRequested?.Invoke(instance);
        else PlayRequested?.Invoke(instance);
    }

    private void HeroOpen_Click(object sender, RoutedEventArgs e) { if (hero is { } instance) OpenRequested?.Invoke(instance); }

    private void Menu_Click(object sender, RoutedEventArgs e)
    {
        if (sender is MenuItem { Tag: string action, Parent: ContextMenu { PlacementTarget: FrameworkElement { DataContext: HomeCard card } } })
            MenuRequested?.Invoke(action, card.Instance);
    }

    private void New_Click(object sender, RoutedEventArgs e) => NewRequested?.Invoke();
    private void Import_Click(object sender, RoutedEventArgs e) => ImportRequested?.Invoke();
    private void Setup_Click(object sender, RoutedEventArgs e) => LinkRequested?.Invoke(HomeLink.Setup);
    private void Friend_Click(object sender, RoutedEventArgs e) => FriendRequested?.Invoke();
    private void Servers_Click(object sender, RoutedEventArgs e) => ServersRequested?.Invoke();
}

public sealed record HomeGroup(string Heading, List<object> Cards)
{
    public Visibility ShowHeading => Heading.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
}

public sealed class NewCard;

public sealed class HomeCard(LibraryRow row)
{
    private static readonly ConditionalWeakTable<Instance, ImageSource> Covers = new();

    public Instance Instance => row.Instance;
    public string Name => Instance.Name;
    public ImageSource Cover => Covers.GetValue(Instance, static i => InstanceArt.CreateCover(i.Id));
    public ImageSource? Icon => row.Icon;
    public Visibility ShowIcon => row.Icon is null ? Visibility.Collapsed : Visibility.Visible;
    public Visibility ShowPin => Instance.Pinned ? Visibility.Visible : Visibility.Collapsed;
    public string Version => $"{(Instance.Loader == "vanilla" ? "Vanilla" : GameInstaller.LoaderName(Instance.Loader))} {Instance.MinecraftVersion}";
    public int ModCount { get; } = row.Instance.CountMods();
    public string Mods => ModCount switch { 0 => "No mods", 1 => "1 mod", _ => $"{ModCount} mods" };
    public string Played => Instance.LastPlayed is { } when ? "Played " + MainWindow.Ago(when) + (Instance.PlayedMinutes > 0 ? "  ·  " + MainWindow.Playtime(Instance.PlayedMinutes) : "") : "Not played yet";
}
