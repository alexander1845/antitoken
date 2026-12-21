using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using TokenVault.Core;
using TokenVault.Vault;

namespace TokenVault.App;

public partial class ServerBrowser : UserControl
{
    private Configuration? settings;
    private List<ServerTile> rows = [];
    private CancellationTokenSource? polling;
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
        IsVisibleChanged += (_, _) => RestartPolling();
        IsEnabledChanged += (_, _) => RestartPolling();
        Loaded += (_, _) => RestartPolling();
        Unloaded += (_, _) => polling?.Cancel();
    }

    public void Initialize(Configuration config)
    {
        settings = config;
        rows = config.Servers.Select(entry => new ServerTile(entry)).ToList();
        ServerList.ItemsSource = rows;
        ListHeader.Visibility = rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        ServersEmpty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        CountChanged?.Invoke(rows.Count);
        RestartPolling();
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
            if (settings.Servers.Any(s => s.Host.Equals(entry.Host, StringComparison.OrdinalIgnoreCase) && s.Port == entry.Port))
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

    private void Refresh_Click(object sender, RoutedEventArgs e) => RestartPolling();

    private void RestartPolling()
    {
        polling?.Cancel();
        if (!IsVisible || !IsLoaded || !IsEnabled || rows.Count == 0) return;
        polling = new CancellationTokenSource();
        _ = PollAsync(rows, polling);
    }

    private async Task PollAsync(List<ServerTile> current, CancellationTokenSource lifetime)
    {
        try
        {
            var options = new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = lifetime.Token };
            while (true)
            {
                RefreshButton.IsEnabled = false;
                OnlineCount.Text = "Checking…";
                await Parallel.ForEachAsync(current, options, async (row, ct) =>
                {
                    var status = await ServerStatus.QueryAsync(row.Entry, ct);
                    var icon = status?.Icon is { } bytes ? DecodePng(bytes) : null;
                    await Dispatcher.InvokeAsync(() =>
                    {
                        if (!ct.IsCancellationRequested) row.SetStatus(status, icon);
                    });
                });
                lifetime.Token.ThrowIfCancellationRequested();
                OnlineCount.Text = $"{current.Count(row => row.Online)} of {current.Count} online";
                RefreshButton.IsEnabled = true;
                await Task.Delay(TimeSpan.FromSeconds(30), lifetime.Token);
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        finally
        {
            if (polling == lifetime) polling = null;
            lifetime.Dispose();
        }
    }

    private static ImageSource? DecodePng(byte[] data)
    {
        try
        {
            using var stream = new MemoryStream(data);
            var image = new PngBitmapDecoder(stream, BitmapCreateOptions.IgnoreColorProfile, BitmapCacheOption.OnLoad).Frames[0];
            image.Freeze();
            return image;
        }
        catch (Exception ex) when (ex is NotSupportedException or FileFormatException or IOException or ArgumentException
            or InvalidOperationException or System.Runtime.InteropServices.COMException or OverflowException) { return null; }
    }

    private sealed class ServerTile(ServerEntry entry) : INotifyPropertyChanged
    {
        private ServerStatus? status;
        public ServerEntry Entry => entry;
        public string Initial => Tiles.Initial(entry.Name);
        public Brush Tile => Tiles.For(entry.Host);
        public string Address => entry.Port == 25565 ? entry.Host : $"{entry.Host}:{entry.Port}";
        public string Title => entry.Name == entry.Host ? Address : $"{entry.Name}  ·  {Address}";
        public ImageSource? Icon { get; private set; }
        public bool Online => status is not null;
        public string State { get; private set; } = "Checking…";
        public string Message { get; private set; } = "";
        public string Details { get; private set; } = "";
        public event PropertyChangedEventHandler? PropertyChanged;

        public void SetStatus(ServerStatus? result, ImageSource? icon)
        {
            status = result;
            Icon = icon;
            State = Online ? "Online" : "Offline";
            Message = result is null ? "No reply. The server may hide its status." :
                result.Description.Length == 0 ? "No server message" : result.Description;
            Details = "";
            if (result?.Online is int n)
                Details += result.Maximum is int max ? $"   ·   {n}/{max} players" : $"   ·   {n} players";
            if (result?.PingMs is long ms) Details += $"   ·   {ms} ms";
            if (result?.Version is { Length: > 0 } version) Details += "   ·   " + version;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
        }
    }
}
