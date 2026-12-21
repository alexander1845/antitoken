using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using TokenVault.Launcher;
using TokenVault.Packs;

namespace TokenVault.App;

public enum HomeLink { Setup, SignIn, Protection, Activity, Scan }

// The first screen: back into the last world, every instance, and what the vault is doing. It only shows what
// MainWindow tells it and passes clicks back.
public partial class HomeView : UserControl
{
    public static readonly DependencyProperty ColumnsProperty =
        DependencyProperty.Register(nameof(Columns), typeof(int), typeof(HomeView), new PropertyMetadata(3));
    public int Columns { get => (int)GetValue(ColumnsProperty); private set => SetValue(ColumnsProperty, value); }

    public event Action<Instance>? OpenRequested;
    public event Action<Instance>? PlayRequested;
    public event Action<string, Instance>? MenuRequested;
    public event Action<HomeLink>? LinkRequested;
    public event Action? NewRequested;
    public event Action? ImportRequested;

    private Instance? hero;
    private Instance? playing;
    private string? artId;
    private bool idle = true;
    private bool canPlay = true;
    private HomeLink loginLink = HomeLink.Protection;

    public HomeView()
    {
        InitializeComponent();
        SizeChanged += (_, e) =>
        {
            Columns = Math.Clamp((int)(e.NewSize.Width / 244), 1, 5);
            var badges = e.NewSize.Width < 720 ? Visibility.Collapsed : Visibility.Visible;
            LoginBadge.Visibility = BlockedBadge.Visibility = ModsBadge.Visibility = badges;
        };
    }

    public void ShowGreeting(string? player)
    {
        string hello = DateTime.Now.Hour switch { >= 5 and < 12 => "Good morning", >= 12 and < 18 => "Good afternoon", _ => "Good evening" };
        Greeting.Text = player is null ? hello : $"{hello}, {player}";
    }

    public void ShowInstances(IReadOnlyList<LibraryRow> rows)
    {
        var ordered = rows.OrderByDescending(r => r.Instance.LastPlayed ?? DateTimeOffset.MinValue).ToList();
        hero = playing ?? ordered.FirstOrDefault()?.Instance;
        var cards = ordered.OrderByDescending(r => r.Instance.Pinned).Select(r => new HomeCard(r)).ToList();
        int mods = cards.Sum(c => c.ModCount);
        Totals.Text = $"{(cards.Count == 1 ? "1 instance" : $"{cards.Count} instances")}  ·  {(mods == 1 ? "1 mod" : $"{mods} mods")}";
        Cards.ItemsSource = cards.Cast<object>().Append(new NewCard()).ToList();
        ShowHero();
    }

    // playing: the instance whose game is running. canPlay: false when Windows has no sandbox to run it in.
    public void SetState(bool idle, Instance? playing, bool canPlay)
    {
        (this.idle, this.playing, this.canPlay) = (idle, playing, canPlay);
        if (playing is not null) hero = playing;
        Cards.IsEnabled = idle;
        LoginTile.IsEnabled = SetupButton.IsEnabled = idle;
        ShowHero();
    }

    private async void ShowHero()
    {
        if (hero is not { } instance) return;
        bool live = playing == instance;
        HeroKicker.Text = live ? "Playing now" : instance.LastPlayed is { } when ? "Last played " + MainWindow.Ago(when) : "Ready for its first launch";
        HeroName.Text = instance.Name;
        HeroFacts.Text = $"Minecraft {instance.MinecraftVersion}   ·   {(instance.Loader == "vanilla" ? "Vanilla" : GameInstaller.LoaderName(instance.Loader))}";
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

    // ---------- Vault

    // setup: null when the sandbox is ready, otherwise what is missing.
    public void ShowSetup(string? title, string? detail, bool canFix)
    {
        SetupCard.Visibility = title is null ? Visibility.Collapsed : Visibility.Visible;
        VaultTiles.Visibility = title is null ? Visibility.Visible : Visibility.Collapsed;
        SetupTitle.Text = title ?? "";
        SetupDetail.Text = detail ?? "";
        SetupButton.Visibility = canFix ? Visibility.Visible : Visibility.Collapsed;
    }

    public void ShowLogin(string title, string detail, string tone, HomeLink link)
    {
        loginLink = link;
        Fill(LoginTile, LoginBadge, LoginIcon, LoginTitle, LoginDetail, title, detail, tone);
    }

    public void ShowBlocked(string title, string detail, string tone) => Fill(BlockedTile, BlockedBadge, BlockedIcon, BlockedTitle, BlockedDetail, title, detail, tone);
    public void ShowMods(string title, string detail, string tone) => Fill(ModsTile, ModsBadge, ModsIcon, ModsTitle, ModsDetail, title, detail, tone);

    private static void Fill(Button tile, Border badge, Path icon, TextBlock title, TextBlock detail, string titleText, string detailText, string tone)
    {
        title.Text = titleText;
        detail.Text = detailText;
        System.Windows.Automation.AutomationProperties.SetName(tile, titleText + ". " + detailText);
        badge.SetResourceReference(Border.BackgroundProperty, tone switch { "Good" => "AccentTint", "Warn" => "WarnTint", "Bad" => "BadTint", _ => "Selected" });
        icon.SetResourceReference(Shape.StrokeProperty, tone is "Good" ? "Accent" : tone is "Warn" or "Bad" ? tone : "Secondary");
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
    private void Login_Click(object sender, RoutedEventArgs e) => LinkRequested?.Invoke(loginLink);
    private void Blocked_Click(object sender, RoutedEventArgs e) => LinkRequested?.Invoke(HomeLink.Activity);
    private void Mods_Click(object sender, RoutedEventArgs e) => LinkRequested?.Invoke(HomeLink.Scan);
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
    public string Played => Instance.LastPlayed is { } when ? "Played " + MainWindow.Ago(when) : "Not played yet";
}
