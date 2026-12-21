using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using TokenVault.Core;
using TokenVault.Vault;

namespace TokenVault.App;

// The saved servers and whether they are online. Asks them every 30 seconds, but only while something shows the answer.
internal sealed class ServerWatch
{
    private readonly HashSet<object> viewers = [];
    private CancellationTokenSource? polling;

    public IReadOnlyList<ServerTile> Servers { get; private set; } = [];
    public bool Checking { get; private set; }
    public event Action? Changed; // the list
    public event Action? Checked; // a round of checks started or finished

    public void Load(IEnumerable<ServerEntry> entries)
    {
        // Servers that stay on the list keep what is known about them.
        Servers = entries.Select(entry => Servers.FirstOrDefault(tile => tile.Entry == entry) ?? new ServerTile(entry)).ToList();
        Changed?.Invoke();
        Refresh();
    }

    public void Show(object viewer, bool visible)
    {
        if (visible ? viewers.Add(viewer) : viewers.Remove(viewer)) Refresh();
    }

    public void Refresh()
    {
        polling?.Cancel();
        if (viewers.Count == 0 || Servers.Count == 0) return;
        polling = new CancellationTokenSource();
        _ = PollAsync(Servers, polling);
    }

    private async Task PollAsync(IReadOnlyList<ServerTile> current, CancellationTokenSource lifetime)
    {
        try
        {
            var options = new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = lifetime.Token };
            while (true)
            {
                Report(true);
                await Parallel.ForEachAsync(current, options, async (row, ct) =>
                {
                    var status = await ServerStatus.QueryAsync(row.Entry, ct);
                    var icon = status?.Icon is { } bytes ? DecodePng(bytes) : null;
                    await Application.Current.Dispatcher.InvokeAsync(() =>
                    {
                        if (!ct.IsCancellationRequested) row.SetStatus(status, icon);
                    });
                });
                lifetime.Token.ThrowIfCancellationRequested();
                Report(false);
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

    private void Report(bool checking)
    {
        Checking = checking;
        Checked?.Invoke();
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
}

internal sealed class ServerTile(ServerEntry entry) : INotifyPropertyChanged
{
    private ServerStatus? status;
    public ServerEntry Entry => entry;
    public string Initial => Tiles.Initial(entry.Name);
    public Brush Tile => Tiles.For(entry.Host);
    public string Address => entry.Port == 25565 ? entry.Host : $"{entry.Host}:{entry.Port}";
    public string Title => entry.Name == entry.Host ? Address : $"{entry.Name}  ·  {Address}";
    public string ShortTitle => entry.Name == entry.Host ? Address : entry.Name;
    public ImageSource? Icon { get; private set; }
    public bool Online => status is not null;
    public string State { get; private set; } = "Checking…";
    public string Message { get; private set; } = "";
    public string Details { get; private set; } = "";
    public string Players { get; private set; } = "Checking…"; // the home page's one-line version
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
        Players = result?.Online switch { null => State, 0 => "Nobody on right now", 1 => "1 player on", int on => $"{on:N0} players on" };
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
    }
}
