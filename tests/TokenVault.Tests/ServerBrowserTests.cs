using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TokenVault.Core;
using TokenVault.Launcher;
using TokenVault.Vault;

internal static class ServerBrowserTests
{
    private const string Png = "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAAAAACPAi4CAAAAG0lEQVR4nO3BgQAAAADDoPlT3+AEVQEAAAB8AxBAAAFGOA0dAAAAAElFTkSuQmCC";

    public static async Task Run()
    {
        // Two servers with the same label must still go through their own ephemeral broker ports.
        ServerEntry first = new("SMP", "example.org"), second = new("SMP", "other.example.org", 25567);
        List<ServerEntry> servers = [first, second];
        LocalServer[] brokers = [new("SMP", 39701), new("SMP", 39702)];
        Check(ServersFile.QuickPlayArguments(servers, brokers, second, 763)
            .SequenceEqual(["--quickPlayMultiplayer", "127.0.0.1:39702"]), "Wrong modern Quick Play target.");
        Check(ServersFile.QuickPlayArguments(servers, brokers, first, 762)
            .SequenceEqual(["--server", "127.0.0.1", "--port", "39701"]), "Wrong legacy Quick Play target.");
        Refused(() => ServersFile.QuickPlayArguments(servers, brokers, first with { Port = 23456 }, 775));
        Refused(() => ServersFile.QuickPlayArguments(servers, [brokers[0]], first, 775));
        Refused(() => ServersFile.QuickPlayArguments(servers, [brokers[0], new("other", 42)], second, 775));

        var valid = await QueryAsync(JsonSerializer.Serialize(new
        {
            version = new { name = "1.21" },
            players = new { online = 4, max = 17 },
            description = new { text = "§aWelcome", extra = new object[] { "\n", new { text = "friends\u202e!" } } },
            favicon = "data:image/png;base64," + Png
        }));
        Check(valid is { Online: 4, Maximum: 17, Version: "1.21", Description: "Welcome friends!", PingMs: >= 0 }
            && valid.Icon is { } icon && Convert.ToBase64String(icon) == Png, "Server status data was lost or misread.");

        byte[] large = Convert.FromBase64String(Png);
        large[16] = 1;
        var partial = await QueryAsync(JsonSerializer.Serialize(new
        {
            description = new string('x', 500),
            players = new { online = -3, max = "unknown" },
            favicon = "data:image/png;base64," + Convert.ToBase64String(large)
        }), wrongPong: true);
        Check(partial is { Description.Length: 180, Online: null, Maximum: null, PingMs: null, Icon: null },
            "Untrusted dimensions, counters, message length or wrong pong escaped validation.");

        foreach (string malformed in new[] { "not JSON", "[]", "{}", new string('x', 32768) })
            Check(await QueryAsync(malformed, expectPing: false) is null, "Malformed status marked online.");
        await CancelAsync();
    }

    private static async Task<ServerStatus?> QueryAsync(string json, bool expectPing = true, bool wrongPong = false)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var query = ServerStatus.QueryAsync(new("Example", "127.0.0.1", port), timeout.Token);
        using var client = await listener.AcceptTcpClientAsync(timeout.Token);
        using var stream = client.GetStream();
        byte[] handshake = await PacketIO.ReadAsync(stream, -1, timeout.Token);
        Check(handshake.SequenceEqual(PacketIO.Handshake("127.0.0.1", port, 1, -1)), "Browser must only request status.");
        Check((await PacketIO.ReadAsync(stream, -1, timeout.Token)).SequenceEqual(new byte[] { 0 }), "Bad status request.");
        await PacketIO.WriteAsync(stream, PacketIO.Packet(0, s => PacketIO.WriteString(s, json)), -1, timeout.Token);
        if (expectPing)
        {
            byte[] ping = await PacketIO.ReadAsync(stream, -1, timeout.Token);
            Check(ping.Length == 9 && ping[0] == 1, "Expected ping after server status.");
            if (wrongPong) ping[1] ^= 1;
            await PacketIO.WriteAsync(stream, ping, -1, timeout.Token);
        }
        return await query;
    }

    private static async Task CancelAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var query = ServerStatus.QueryAsync(new("Slow", "127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port), timeout.Token);
        using var client = await listener.AcceptTcpClientAsync(timeout.Token);
        await PacketIO.ReadAsync(client.GetStream(), -1, timeout.Token);
        timeout.Cancel();
        try { await query.WaitAsync(TimeSpan.FromSeconds(1)); }
        catch (OperationCanceledException) { return; }
        throw new Exception("A canceled status query should stop without reporting offline.");
    }

    private static void Refused(Action action)
    {
        try { action(); }
        catch (UserVisibleException) { return; }
        throw new Exception("Unexpected Quick Play destination was accepted.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }
}
