using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using TokenVault.Core;
using TokenVault.Vault;

namespace TokenVault.App;

public partial class ServerBrowser : UserControl
{
    private Configuration? settings;
    internal ServerWatch Watch { get; } = new(); // shared with the home page
    public event Action<ServerEntry>? QuickPlay;
    public event Action<int>? CountChanged;
    public event Action<string>? Status;

    public ServerBrowser()
    {
        InitializeComponent();
        ServerAddress.TextChanged += (_, _) =>
        {
            ServerHint.Visibility = ServerAddress.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
            Problem.Visibility = Visibility.Collapsed;
        };
        IsVisibleChanged += (_, _) => UpdateWatch();
        IsEnabledChanged += (_, _) => UpdateWatch();
        Loaded += (_, _) => UpdateWatch();
        Unloaded += (_, _) => Watch.Show(this, false);
        Watch.Checked += () =>
        {
            RefreshButton.IsEnabled = !Watch.Checking;
            OnlineCount.Text = Watch.Checking ? "Checking…" : $"{Watch.Servers.Count(row => row.Online)} of {Watch.Servers.Count} online";
        };
    }

    public void Initialize(Configuration config)
    {
        settings = config;
        Watch.Load(config.Servers);
        var rows = Watch.Servers;
        ServerList.ItemsSource = rows;
        ListHeader.Visibility = rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        ServersEmpty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        CountChanged?.Invoke(rows.Count);
    }

    private void ServerAddress_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        AddServer();
    }

    private void AddServer_Click(object sender, RoutedEventArgs e) => AddServer();

    private void AddServer()
    {
        if (settings is null) return;
        try
        {
            var entry = ServerEntry.Parse(ServerAddress.Text);
            if (settings.Servers.Exists(entry.SameAddress))
            {
                ShowError("This server is already on your list.");
                return;
            }
            if (SaveList([.. settings.Servers, entry]))
            {
                ServerAddress.Clear();
                Status?.Invoke($"Added {entry.Host}");
            }
        }
        catch (InvalidDataException) { ShowError("Enter a server address like play.example.net or play.example.net:25565."); }
    }

    private void RemoveServer_Click(object sender, RoutedEventArgs e)
    {
        if (settings is null || sender is not Button { Tag: ServerEntry entry }) return;
        var next = settings.Servers.ToList();
        if (next.Remove(entry) && SaveList(next)) Status?.Invoke($"Removed {entry.Host}");
    }

    // Undoes "Don't ask again for this server".
    private void AskAgain_Click(object sender, RoutedEventArgs e)
    {
        if (settings is null || sender is not Button { Tag: ServerEntry entry }) return;
        if (SaveList(settings.Servers.Select(s => s == entry ? s with { SkipAsking = false } : s).ToList()))
            Status?.Invoke(settings.ConfirmJoins ? $"Token Vault will ask before joining {entry.Address}" : "Turn on \"Ask me before joining a server\" in Settings to be asked every time");
    }

    private void CopyAddress_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string address }) return;
        try { Clipboard.SetText(address); Status?.Invoke($"Copied {address}"); }
        catch (System.Runtime.InteropServices.COMException) { }
    }

    private bool SaveList(List<ServerEntry> next)
    {
        if (settings is null) return false;
        try
        {
            var config = settings.Clone();
            config.Servers = next;
            config.Save(AppPaths.Config);
            settings.Servers = next;
            Problem.Visibility = Visibility.Collapsed;
            Initialize(settings);
            return true;
        }
        catch (InvalidDataException ex) { ShowError(ex.Message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { ShowError("Couldn't save the server list. Check write access to Token Vault's data folder."); }
        return false;
    }

    private void ShowError(string message)
    {
        Problem.Text = message;
        Problem.Visibility = Visibility.Visible;
    }

    private void QuickPlay_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: ServerEntry entry } && settings?.Servers.Contains(entry) == true)
            QuickPlay?.Invoke(entry);
    }

    private void Refresh_Click(object sender, RoutedEventArgs e) => Watch.Refresh();

    private void UpdateWatch() => Watch.Show(this, IsVisible && IsLoaded && IsEnabled);
}
