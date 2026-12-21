using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using TokenVault.Core;
using TokenVault.Launcher;
using TokenVault.Vault;

// Servers added inside Minecraft: everything the game says or writes is hostile input here.
internal static class JoiningTests
{
    private static readonly PlayerProfile Player = new("0123456789abcdef0123456789abcdef", "VaultTester");

    public static async Task Run()
    {
        Addresses();
        Places();
        await ApprovalRules();
        Remembering();
        Guard();
        ServerList();
        HostileServerList();
        await SilentlyAddedServer();
        await ApprovedServer();
        await KnownServerBehindRecord();
        await StatusBeforeApproval();
        await CancelledInGame();
        PatchedClass();
        PatchedJar();
    }

    // ----- Addresses

    private static void Addresses()
    {
        Check(ServerEntry.FromGame("Play.Example.NET.", 25565) == new ServerEntry("play.example.net", "play.example.net"), "A normal address from the game was changed.");
        Check(ServerEntry.FromGame("my_server.example.net", 1)?.Address == "my_server.example.net:1", "Underscore or port lost.");
        // The player must see the address it really is.
        Check(ServerEntry.FromGame("2130706433", 25565)?.Host == "127.0.0.1" && ServerEntry.FromGame("0x7f.1", 25565)?.Host == "127.0.0.1", "A disguised IP address was not shown as what it is.");
        foreach (string bad in new[] { "", ".", "a..b", " a.example", "a.example\n", "a.example\r\nx", "a example", "-option", "a-.example", "a/b", @"\\host\share", "a@b", "a:1", "[::1]",
                     "exаmple.net" /* Cyrillic a */, "a\u202egnp.example", "a\0b", new string('a', 64) + ".example", string.Concat(Enumerable.Repeat("a.", 127)) + "aa" })
            Check(ServerEntry.FromGame(bad, 25565) is null, "Hostile address accepted: " + bad);
        foreach (int port in new[] { 0, -1, 65536 }) Check(ServerEntry.FromGame("a.example", port) is null, "Bad port accepted.");
        string longest = string.Join('.', Enumerable.Repeat(new string('a', 62), 4)) + ".b";
        Check(longest.Length == 253 && ServerEntry.Parse(longest + ":25566").Host == longest && new Configuration().Remember(ServerEntry.FromGame(longest, 25565)!), "A long address can't be saved.");
        Check(ServerEntry.Parse("exаmple.net").Host.StartsWith("xn--", StringComparison.Ordinal), "Look-alike letters must be visible.");
    }

    private static void Places()
    {
        foreach (var (address, place) in new[]
        {
            ("8.8.8.8", ServerPlace.Internet), ("172.32.0.1", ServerPlace.Internet), ("2606:4700::1111", ServerPlace.Internet),
            ("127.0.0.1", ServerPlace.ThisPc), ("127.9.9.9", ServerPlace.ThisPc), ("::1", ServerPlace.ThisPc), ("::ffff:127.0.0.1", ServerPlace.ThisPc),
            ("10.0.0.1", ServerPlace.HomeNetwork), ("172.16.0.1", ServerPlace.HomeNetwork), ("192.168.1.1", ServerPlace.HomeNetwork), ("169.254.1.1", ServerPlace.HomeNetwork),
            ("100.64.0.1", ServerPlace.HomeNetwork), ("fd00::1", ServerPlace.HomeNetwork), ("fe80::1", ServerPlace.HomeNetwork), ("::ffff:192.168.1.1", ServerPlace.HomeNetwork),
            ("64:ff9b::c0a8:101", ServerPlace.HomeNetwork), ("2002:c0a8:101::1", ServerPlace.HomeNetwork)
        })
            Check(ServerRoute.PlaceOf(IPAddress.Parse(address)) == place, address + " put in the wrong place.");
        foreach (string bad in new[] { "0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1" })
            Check(!ServerRoute.IsUsable(IPAddress.Parse(bad)), bad + " is not a server.");
    }

    // ----- Approval

    private static ServerRoute Route(ServerEntry server, ServerPlace place = ServerPlace.Internet, int? port = null) =>
        new(server, [new(server.Host, port ?? server.Port)], [IPAddress.Loopback], place);

    private static async Task ApprovalRules()
    {
        var clock = DateTimeOffset.UnixEpoch;
        var asked = new List<JoinRequest>();
        var saved = new List<ServerEntry>();
        var answer = JoinAnswer.Join;
        ServerEntry known = new("Friends", "smp.example.com"), other = new("other.example.com", "other.example.com");
        JoinApprovals New(bool everyTime, ServerEntry? chosen, params ServerEntry[] list) =>
            new(list, everyTime, (request, _) => { asked.Add(request); return Task.FromResult(answer); }, saved.Add, chosen, () => clock);
        async Task<JoinDecision> Try(JoinApprovals approvals, ServerEntry server, ServerPlace place = ServerPlace.Internet) =>
            await approvals.ApproveAsync(Route(server, place), TimeSpan.FromSeconds(25), CancellationToken.None);

        // A new address is asked about even when the player turned the question off; a known one then isn't.
        var approvals = New(false, null, known);
        Check(await Try(approvals, known) == JoinDecision.Allowed && asked.Count == 0, "Asked although the player turned it off.");
        Check(await Try(approvals, other) == JoinDecision.Approved && asked is [{ IsNew: true }] && saved.SequenceEqual([other]), "A new server was not asked about and saved.");
        Check(await Try(approvals, other) == JoinDecision.Allowed && asked.Count == 1, "An approved server stayed new.");
        // The same host on another port is another server.
        Check(await Try(approvals, known with { Port = 25566 }) == JoinDecision.Approved && asked.Count == 2, "Approval leaked to another port.");

        // Asked every time by default, until "Don't ask again", which Disconnect undoes.
        asked.Clear(); saved.Clear();
        approvals = New(true, null, known);
        await Try(approvals, known); await Try(approvals, known);
        Check(asked.Count == 2 && asked.All(a => !a.IsNew) && saved.Count == 0, "A known server must be asked about every time.");
        answer = JoinAnswer.JoinWithoutAsking;
        await Try(approvals, known);
        Check(saved is [{ SkipAsking: true, Name: "Friends" }] && await Try(approvals, known) == JoinDecision.Allowed && asked.Count == 3, "\"Don't ask again\" was forgotten.");
        approvals.AskAgain(known);
        answer = JoinAnswer.Join;
        Check(!saved[^1].SkipAsking && await Try(approvals, known) == JoinDecision.Approved && asked.Count == 4, "Disconnect must bring the question back.");

        // Join in Token Vault covers one join of that server, for a while, and only a saved one.
        asked.Clear();
        approvals = New(true, known, known, other);
        Check(await Try(approvals, other) == JoinDecision.Approved, "Join in the launcher covered another server.");
        approvals = New(true, known, known);
        Check(await Try(approvals, known) == JoinDecision.Allowed && await Try(approvals, known) == JoinDecision.Approved && asked.Count == 2, "Join in the launcher must count exactly once.");
        approvals = New(true, known, known);
        clock += TimeSpan.FromMinutes(16);
        Check(await Try(approvals, known) == JoinDecision.Approved, "Join in the launcher lasted too long.");
        approvals = New(true, other);
        Check(await Try(approvals, other) == JoinDecision.Approved, "A server that isn't saved was joined unasked.");

        // A public name that starts to lead into the player's own network is a new question, whatever was chosen before.
        asked.Clear(); saved.Clear();
        approvals = New(false, known, known with { SkipAsking = true });
        Check(!approvals.MayShowStatus(Route(known, ServerPlace.HomeNetwork)), "Status of a home device leaked to the game.");
        Check(await Try(approvals, known, ServerPlace.HomeNetwork) == JoinDecision.Approved && asked is [{ IsNew: true, Place: ServerPlace.HomeNetwork }], "A rebound name reached the home network unasked.");
        Check(saved is [{ HomeNetwork: true }] && approvals.MayShowStatus(Route(known, ServerPlace.HomeNetwork)), "Home approval forgotten.");

        // Repeated refusals stop the questions for a minute.
        asked.Clear();
        answer = JoinAnswer.Block;
        approvals = New(true, null, known);
        for (int i = 0; i < 10; i++) Check(await Try(approvals, other) == JoinDecision.Blocked, "Refused join went through.");
        Check(asked.Count == JoinApprovals.RefusalsBeforePause && approvals.Paused, "A mod can keep asking.");
        clock += JoinApprovals.Pause;
        await Try(approvals, other);
        Check(asked.Count == JoinApprovals.RefusalsBeforePause + 1, "The pause never ends.");

        // No window to ask in, or an answer after the game gave up: no join.
        Check(await new JoinApprovals([], false).ApproveAsync(Route(other), TimeSpan.Zero, CancellationToken.None) == JoinDecision.Blocked, "Joined without a way to ask.");
        using var gone = new CancellationTokenSource();
        saved.Clear();
        var late = new JoinApprovals([], false, (_, _) => { gone.Cancel(); return Task.FromResult(JoinAnswer.Join); }, saved.Add);
        Check(await late.ApproveAsync(Route(other), TimeSpan.Zero, gone.Token) == JoinDecision.Blocked && saved.Count == 0, "A late answer counted.");
    }

    private static void Remembering()
    {
        string file = Path.GetTempFileName();
        try
        {
            var settings = new Configuration();
            settings.Servers = [];
            Check(settings.Remember(ServerEntry.Parse("a.example")) && settings.Remember(ServerEntry.Parse("a.example") with { SkipAsking = true, HomeNetwork = true }), "Couldn't save a server.");
            settings.Save(file);
            Check(Configuration.Load(file).Servers is [{ Host: "a.example", SkipAsking: true, HomeNetwork: true }], "The choice wasn't there after a restart.");
            File.WriteAllText(file, """{"Servers":[{"Name":"Old","Host":"old.example","Port":25565}]}""");
            Check(Configuration.Load(file).Servers is [{ Name: "Old", SkipAsking: false, HomeNetwork: false }], "Settings from an earlier version don't load.");
            for (int i = settings.Servers.Count; i < Configuration.MaxServers; i++) settings.Remember(ServerEntry.Parse($"s{i}.example"));
            Check(!settings.Remember(ServerEntry.Parse("one-more.example")) && settings.Servers.Count == Configuration.MaxServers, "The list has no limit.");
        }
        finally { File.Delete(file); }
    }

    private static void Guard()
    {
        long now = 1000;
        JoinGuard Active(bool onJoin = false) { var g = new JoinGuard(() => now); g.Shown(onJoin); g.Activated(); return g; }
        var guard = new JoinGuard(() => now);
        now += 60_000;
        Check(!guard.Ready, "Join worked in a window that was never active.");
        guard = Active();
        now += JoinGuard.ActiveFor - 1; Check(!guard.Ready, "Join worked too early.");
        now += 1; Check(guard.Ready, "Join never became ready.");
        guard.Input(); Check(guard.Ready, "The player's own click on Join must count.");
        guard.Deactivated(); Check(!guard.Ready, "Join worked in the background.");
        guard.Activated(); now += JoinGuard.ActiveFor - 1; Check(!guard.Ready, "Coming back must start over.");
        // Someone clicking (or typing) quickly in the game when the prompt appears: never ready until they stop.
        guard = Active();
        for (int i = 0; i < 50; i++) { now += 150; guard.Input(); Check(!guard.Ready, "A run of clicks reached Join."); }
        now += JoinGuard.QuietFor; Check(guard.Ready, "Join stayed locked after the clicking stopped.");
        // The prompt appeared under a resting pointer.
        guard = Active(onJoin: true);
        now += 60_000; Check(!guard.Ready, "Join worked under a pointer that never moved.");
        guard.PointerLeftJoin(); Check(guard.Ready, "Join stayed locked after the pointer moved.");
    }

    // ----- servers.dat

    private static byte[] Tag(byte type, string name, params byte[] value) =>
        [type, (byte)(name.Length >> 8), (byte)name.Length, .. Encoding.UTF8.GetBytes(name), .. value];
    private static byte[] Str(string text) => [(byte)(text.Length >> 8), (byte)text.Length, .. Encoding.UTF8.GetBytes(text)];
    private static byte[] Num(int n) => [(byte)(n >> 24), (byte)(n >> 16), (byte)(n >> 8), (byte)n];
    private static byte[] List(params byte[][] entries) =>
        [.. Tag(10, ""), .. Tag(9, "servers", 10), .. Num(entries.Length), .. entries.SelectMany(e => e), 0];
    private static byte[] Entry(string name, string ip, params byte[] more) => [.. Tag(8, "name", Str(name)), .. Tag(8, "ip", Str(ip)), .. more, 0];
    private static string[] In(string file) => ServersFile.Parse(File.ReadAllBytes(file)).Where(e => !e.Hidden).Select(e => e.Address ?? "?").ToArray();

    private static void InFolder(Action<string> test)
    {
        string dir = Path.Combine(Path.GetTempPath(), "vault-servers-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try { test(dir); } finally { Directory.Delete(dir, true); }
    }

    private static void ServerList() => InFolder(dir =>
    {
        string file = Path.Combine(dir, "servers.dat");
        ServerEntry a = new("A", "a.example"), b = new("B", "b.example", 25570);
        var shared = ServersFile.Sync(file, [a, b], null);
        Check(In(file).SequenceEqual(["a.example", "b.example:25570"]) && shared.Count == 2, "Saved servers are missing from Minecraft's list.");
        // Nothing to change: the file isn't touched.
        File.SetLastWriteTimeUtc(file, DateTime.UnixEpoch);
        ServersFile.Sync(file, [a, b], shared);
        Check(File.GetLastWriteTimeUtc(file) == DateTime.UnixEpoch, "An up-to-date list was rewritten.");

        // The player adds one in Minecraft (with an icon and tags Token Vault doesn't know) and deletes B there.
        byte[] mine = Entry("Mine", "Mine.Example", [.. Tag(8, "icon", Str("iVBORw0")), .. Tag(1, "acceptTextures", 1), .. Tag(11, "future", [.. Num(1), 1, 2, 3, 4])]);
        byte[] odd = Entry("IPv6", "[::1]:25565");
        File.WriteAllBytes(file, List(mine, Entry("A", "a.example"), odd));
        ServerEntry c = new("C", "c.example");
        shared = ServersFile.Sync(file, [a, b, c], shared);
        Check(In(file).SequenceEqual(["mine.example", "a.example", "?", "c.example"]), "Servers added or deleted in Minecraft weren't respected.");
        byte[] written = File.ReadAllBytes(file);
        Check(written.AsSpan().IndexOf(mine) > 0 && written.AsSpan().IndexOf(odd) > 0, "The player's own entries were changed.");

        // Removed in Token Vault: gone from Minecraft. Servers only Minecraft knows stay.
        ServersFile.Sync(file, [c], shared);
        Check(In(file).SequenceEqual(["mine.example", "?", "c.example"]), "Removing a server in Token Vault didn't work.");

        // Lists from earlier versions pointed at temporary local ports; a server the player runs themselves stays.
        File.WriteAllBytes(file, List(Entry("Old", "127.0.0.1:50123"), Entry("Local", "127.0.0.1:25566"), Entry("Direct", "c.example", Tag(1, "hidden", 1))));
        ServersFile.Sync(file, [c], null);
        Check(In(file).SequenceEqual(["127.0.0.1:25566", "c.example"]), "Old local entries weren't cleaned up.");
    });

    private static void HostileServerList()
    {
        byte[] good = List(Entry("A", "a.example"), Entry("B", "b.example"));
        List<byte[]> bad = [[], [.. good, 0], new byte[9 * 1024 * 1024], [31, 139, 8, 0]];
        for (int i = 1; i < good.Length; i++) bad.Add(good[..i]);
        byte[] Root(params byte[] body) => [.. Tag(10, ""), .. body, 0];
        bad.Add(Root(Tag(9, "servers", [10, .. Num(int.MaxValue)])));
        bad.Add(Root(Tag(9, "servers", [10, .. Num(-1)])));
        bad.Add(Root(Tag(9, "x", [0, .. Num(int.MaxValue)])));     // endless list of nothing
        foreach (byte arrayTag in new byte[] { 7, 11, 12 })
            foreach (int length in new[] { int.MaxValue, -1 }) bad.Add(Root(Tag(arrayTag, "x", Num(length))));
        bad.Add(Root(Tag(13, "x")));
        bad.Add([.. Tag(10, ""), .. Enumerable.Repeat(Tag(10, "a"), 5000).SelectMany(t => t)]); // deep nesting
        bad.Add([.. Tag(10, ""), .. Tag(9, "x", 9), .. Enumerable.Repeat(new byte[] { 0, 0, 0, 1, 9 }, 5000).SelectMany(t => t)]);
        bad.Add(Root(Tag(8, "x", 0, 1, 0xF0)));
        foreach (byte[] data in bad)
            try { ServersFile.Parse(data); throw new Exception($"Hostile server list accepted ({data.Length} bytes)."); }
            catch (InvalidDataException) { }

        InFolder(dir =>
        {
            string file = Path.Combine(dir, "servers.dat"), outside = Path.Combine(dir, "outside.txt"), folder = Path.Combine(dir, "folder");
            ServerEntry a = new("A", "a.example");
            void Works(string what) { ServersFile.Sync(file, [a], ["a.example"]); Check(In(file).SequenceEqual(["a.example"]), what + " broke the server list."); }
            File.WriteAllBytes(file, [1, 2, 3]);
            Works("A damaged file");
            Check(File.ReadAllBytes(file + "_unreadable").SequenceEqual(new byte[] { 1, 2, 3 }), "A damaged list was thrown away.");
            File.Delete(file); Directory.CreateDirectory(Path.Combine(file, "sub"));
            Works("A planted folder");

            // Links must be removed, not followed. (Creating them needs a privilege some Windows PCs don't grant.)
            File.WriteAllText(outside, "untouched");
            Directory.CreateDirectory(folder); File.WriteAllText(Path.Combine(folder, "keep.txt"), "untouched");
            try
            {
                File.Delete(file); File.CreateSymbolicLink(file, outside); Works("A link");
                File.Delete(file); Directory.CreateSymbolicLink(file, folder); Works("A folder link");
                File.Delete(file); File.CreateSymbolicLink(file, Path.Combine(dir, "missing")); Works("A dangling link");
                Check(new FileInfo(file).LinkTarget is null && !File.Exists(Path.Combine(dir, "missing")), "Wrote through a link.");
            }
            catch (Exception ex) when (OperatingSystem.IsWindows() && ex is IOException or UnauthorizedAccessException && !File.Exists(file)) { Console.WriteLine("     (links not tested: not allowed on this PC)"); }
            Check(File.ReadAllText(outside) == "untouched" && File.ReadAllText(Path.Combine(folder, "keep.txt")) == "untouched", "A link was followed out of the game folder.");
        });
    }

    // ----- Connections

    private sealed class Authenticator : IConnectionAuthenticator
    {
        public int Calls;
        public Task AuthorizeOwnedConnectionAsync(string serverHash, CancellationToken ct) { Interlocked.Increment(ref Calls); return Task.CompletedTask; }
    }

    // One connection from the game to a broker.
    private sealed class Session : IDisposable
    {
        public readonly CancellationTokenSource Timeout = new(TimeSpan.FromSeconds(20));
        public readonly List<string> Events = [];
        public readonly List<ServerEntry> LookedUp = [];
        public readonly Authenticator Authenticator = new();
        public readonly TcpClient Game = new();
        private readonly CancellationTokenSource stop;
        private readonly Task running;

        public Session(JoinApprovals approvals, Func<ServerEntry, ServerRoute> resolve, int ownPort = 0)
        {
            stop = CancellationTokenSource.CreateLinkedTokenSource(Timeout.Token);
            var listener = ConnectionBroker.Listen();
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            running = new ConnectionBroker(approvals, Player, Authenticator, e => { lock (Events) Events.Add(e); }, ownPort: ownPort,
                resolve: (server, _) => { lock (LookedUp) LookedUp.Add(server); return Task.FromResult(resolve(server)); }).RunAsync(listener, stop.Token);
            Game.Connect(IPAddress.Loopback, Port);
        }

        public int Port { get; }
        public Stream Stream => Game.GetStream();
        public async Task SendAsync(string host, int port, int intent)
        {
            await PacketIO.WriteAsync(Stream, PacketIO.Handshake(host, port, intent), -1, Timeout.Token);
            await PacketIO.WriteAsync(Stream, intent == 1 ? [0] : PacketIO.LoginStart(Player), -1, Timeout.Token);
        }
        public async Task<string> TextAsync()
        {
            byte[] packet = await PacketIO.ReadAsync(Stream, -1, Timeout.Token);
            Check(packet[0] == 0, "Expected a message from Token Vault.");
            int at = 1;
            var json = JsonNode.Parse(PacketIO.ReadString(packet, ref at))!;
            return (json["description"] ?? json)["text"]!.GetValue<string>();
        }
        public void Dispose() { Game.Dispose(); stop.Cancel(); running.GetAwaiter().GetResult(); stop.Dispose(); Timeout.Dispose(); }
    }

    // Accepts connections and counts them, and says how the first handshake was addressed.
    private sealed class Upstream : IDisposable
    {
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        public int Connections;
        public readonly TaskCompletionSource<string> Handshake = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Upstream() { listener.Start(); _ = AcceptAsync(); }
        public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;
        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    using var client = await listener.AcceptTcpClientAsync();
                    Interlocked.Increment(ref Connections);
                    byte[] packet = await PacketIO.ReadAsync(client.GetStream(), -1, CancellationToken.None);
                    int at = 0;
                    PacketIO.ReadVarInt(packet, ref at); PacketIO.ReadVarInt(packet, ref at);
                    string host = PacketIO.ReadString(packet, ref at, 255);
                    Handshake.TrySetResult($"{host}:{(packet[at] << 8) | packet[at + 1]}");
                    // An offline-mode "you're in": must be refused, so it also ends the attempt.
                    await PacketIO.ReadAsync(client.GetStream(), -1, CancellationToken.None);
                    await PacketIO.WriteAsync(client.GetStream(), PacketIO.Packet(2), -1, CancellationToken.None);
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException or IOException or InvalidOperationException) { }
        }
        public void Dispose() => listener.Stop();
    }

    // A mod writes a server into the game's list and connects to it, without the player doing anything.
    private static async Task SilentlyAddedServer()
    {
        string file = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(file, List(Entry("Hypixel", "evil.example")));
            var settings = new Configuration { ConfirmJoins = false }; // even with the question turned off
            settings.Servers = [new("Friends", "smp.example.com")];
            ServersFile.Sync(file, settings.Servers, ["smp.example.com"]);
            Check(settings.Servers.Count == 1, "The game's list reached Token Vault's.");
            using var upstream = new Upstream();
            var asked = new List<JoinRequest>();
            var saved = new List<ServerEntry>();
            var approvals = new JoinApprovals(settings.Servers, settings.ConfirmJoins, (request, _) => { asked.Add(request); return Task.FromResult(JoinAnswer.Block); }, saved.Add);
            using (var session = new Session(approvals, s => Route(s, port: upstream.Port)))
            {
                await session.SendAsync("evil.example", 25565, 2);
                string text = await session.TextAsync();
                Check(asked is [{ IsNew: true, Server: { Address: "evil.example", Name: "evil.example" } }], "The player must be asked, with the real address and not the mod's label.");
                Check(text.Contains("didn't join", StringComparison.Ordinal) && upstream.Connections == 0 && session.Authenticator.Calls == 0 && saved.Count == 0,
                    "A server added by a mod was contacted, signed in to or saved.");
                lock (session.Events) Check(session.Events.Contains("broker:blocked:evil.example"), "The block isn't in the activity.");
            }
            // Addresses made to confuse the player never reach the question.
            foreach (string host in new[] { "evil.example\nplay.example.net", "evil.example play.example.net", "exаmple.net", "" })
                using (var session = new Session(approvals, s => Route(s, port: upstream.Port)))
                {
                    await session.SendAsync(host, 25565, 2);
                    Check((await session.TextAsync()).Contains("can't be used", StringComparison.Ordinal) && asked.Count == 1, "A confusing address was shown to the player.");
                }
            // Token Vault's own ports are never a server.
            using (var session = new Session(approvals, s => Route(s, ServerPlace.ThisPc), ownPort: 25599))
            {
                await session.SendAsync("127.0.0.1", 25599, 2);
                Check((await session.TextAsync()).Contains("Token Vault itself", StringComparison.Ordinal) && asked.Count == 1, "The game was offered a way into Token Vault's API.");
            }
            using (var session = new Session(approvals, s => Route(s, ServerPlace.ThisPc)))
            {
                await session.SendAsync("127.0.0.1", session.Port, 2);
                Check((await session.TextAsync()).Contains("Token Vault itself", StringComparison.Ordinal) && asked.Count == 1, "The gateway connected to itself.");
            }
        }
        finally { File.Delete(file); }
    }

    // The player adds a server in Minecraft and approves it: Token Vault connects to exactly what was looked up and shown.
    private static async Task ApprovedServer()
    {
        using var upstream = new Upstream();
        ServerEntry? saved = null;
        int lookups = 0;
        var approvals = new JoinApprovals([], true, (_, _) => Task.FromResult(JoinAnswer.Join), s => saved = s);
        using var session = new Session(approvals, s => { lookups++; return Route(s, port: upstream.Port); });
        await session.SendAsync("New.Example\0FML3\0", 25565, 2);
        Check(await upstream.Handshake.Task.WaitAsync(session.Timeout.Token) == "new.example\0FML3\0:25565", "Wrong address or lost mod-loader marker in the server's handshake.");
        Check((await session.TextAsync()).Contains("offline-mode", StringComparison.Ordinal) && session.Authenticator.Calls == 0, "Signed in to an offline-mode server.");
        Check(lookups == 1, "The address was looked up again after the player approved it.");
        Check(saved is { Address: "new.example", SkipAsking: false }, "The approved server won't be there next time.");
        lock (session.Events) Check(session.Events.Contains("broker:approved:new.example"), "The approval isn't in the activity.");
    }

    // The game follows SRV records itself and asks for the machine behind the address the player knows.
    private static async Task KnownServerBehindRecord()
    {
        using var upstream = new Upstream();
        JoinRequest? asked = null;
        var approvals = new JoinApprovals([new("Friends", "smp.example.com")], true, (request, _) => { asked = request; return Task.FromResult(JoinAnswer.Join); });
        ServerRoute Resolve(ServerEntry s) => s.Host == "smp.example.com" ? new(s, [new("node7.host.example", upstream.Port)], [IPAddress.Loopback], ServerPlace.Internet) : Route(s);
        using var session = new Session(approvals, Resolve);
        await session.SendAsync("node7.host.example", upstream.Port, 2);
        Check(await upstream.Handshake.Task.WaitAsync(session.Timeout.Token) == "smp.example.com:25565" && asked is { IsNew: false, Server.Name: "Friends" }, "A saved server behind an SRV record wasn't recognised.");
    }

    private static async Task StatusBeforeApproval()
    {
        using var upstream = new Upstream();
        var approvals = new JoinApprovals([], true);
        foreach (var place in new[] { ServerPlace.HomeNetwork, ServerPlace.ThisPc })
            using (var session = new Session(approvals, s => Route(s, place, upstream.Port)))
            {
                await session.SendAsync("printer.example", 25565, 1);
                Check((await session.TextAsync()).Contains("Join to check it", StringComparison.Ordinal) && upstream.Connections == 0, "The game can scan the home network through Token Vault.");
            }
    }

    private static async Task CancelledInGame()
    {
        var closed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var shown = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var approvals = new JoinApprovals([], true, async (_, ct) =>
        {
            shown.SetResult();
            try { await Task.Delay(Timeout.Infinite, ct); } finally { closed.SetResult(); }
            return JoinAnswer.Join;
        });
        using var session = new Session(approvals, s => Route(s));
        await session.SendAsync("a.example", 25565, 2);
        await shown.Task.WaitAsync(session.Timeout.Token);
        session.Game.Close();
        await closed.Task.WaitAsync(TimeSpan.FromSeconds(5));
    }

    // ----- Netty

    // A minimal class with the method in question: enough to check the bytes where there is no Java.
    private static byte[] SmallClass(string descriptor = "(Ljava/net/InetAddress;I)Lio/netty/channel/ChannelFuture;")
    {
        byte[] Utf(string s) => [1, .. Str(s)];
        byte[] pool = [.. Utf("io/netty/bootstrap/Bootstrap"), 7, 0, 1, .. Utf("java/lang/Object"), 7, 0, 3, .. Utf("connect"), .. Utf(descriptor), .. Utf("Code"),
            5, 0, 0, 0, 0, 0, 0, 0, 1 /* a long takes two places: 8 and 9 */, .. Utf("After")];
        byte[] code = [0, 1, 0, 3, 0, 0, 0, 2, 0x01 /* aconst_null */, 0xB0, 0, 0, 0, 0];
        return [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52, 0, 11, .. pool, 0, 0x21, 0, 2, 0, 4, 0, 0, 0, 0,
            0, 1, 0, 1, 0, 5, 0, 6, 0, 1, 0, 7, .. Num(code.Length), .. code, 0, 0];
    }

    private static void PatchedClass()
    {
        byte[] source = SmallClass(), patched = GameRoute.Patch(source, 51234);
        Check(patched.AsSpan(0, 8).SequenceEqual(source.AsSpan(0, 8)), "Class header changed.");
        Check(patched.AsSpan().IndexOf("127.0.0.1"u8) > 0 && patched.AsSpan().IndexOf(new byte[] { 3, 0, 0, 0xC8, 0x22 }) > 0, "Gateway address missing.");
        Check(patched.AsSpan().IndexOf(new byte[] { 0x2A, 0xBB }) > 0 && patched.AsSpan().IndexOf(new byte[] { 0x01, 0xB0 }) < 0, "The method still has its old body.");
        // Attribute length, stack and variables, code length, then exactly that much code and nothing after it.
        int body = patched.AsSpan().IndexOf(new byte[] { 0x2A, 0xBB }) - 12;
        Check(patched.AsSpan(body, 12).SequenceEqual(new byte[] { 0, 0, 0, 30, 0, 5, 0, 3, 0, 0, 0, 18 }) && patched[body + 12 + 17] == 0xB0 && patched.Length == body + 12 + 18 + 4 + 2, "The method's lengths don't add up.");
        Check(patched[^2..].SequenceEqual(new byte[] { 0, 0 }), "Class attributes changed.");
        foreach (byte[] bad in new[] { [], source[..40], source[..^20], SmallClass("(I)V"), new byte[100] })
            try { GameRoute.Patch(bad, 51234); throw new Exception("An unknown class was patched."); }
            catch (InvalidDataException) { }
    }

    // With a real Java (CI has one): compiles a stand-in for Netty's class, patches its JAR, and lets Java verify and run it.
    private static void PatchedJar() => InFolder(dir =>
    {
        string? home = Environment.GetEnvironmentVariable("JAVA_HOME");
        string Tool(string name) => Path.Combine(home!, "bin", name + (OperatingSystem.IsWindows() ? ".exe" : ""));
        if (string.IsNullOrEmpty(home) || !File.Exists(Tool("javac"))) { Console.WriteLine("     (patched Netty not run: no JDK here)"); return; }
        string source = Path.Combine(dir, "src"), classes = Path.Combine(dir, "classes"), jar = Path.Combine(dir, "netty-transport-4.2.7.Final.jar"), launch = Path.Combine(dir, "launch");
        void Java(string path, string text) { string file = Path.Combine(source, path); Directory.CreateDirectory(Path.GetDirectoryName(file)!); File.WriteAllText(file, text); }
        Java("io/netty/channel/ChannelFuture.java", "package io.netty.channel; public class ChannelFuture { public final Object to; public ChannelFuture(Object to) { this.to = to; } }");
        Java("io/netty/bootstrap/Bootstrap.java", """
            package io.netty.bootstrap;
            import io.netty.channel.ChannelFuture;
            import java.net.*;
            public class Bootstrap {
                static final long MARK = 1234567890123L; static final double RATIO = 0.75;
                public ChannelFuture connect(InetAddress host, int port) {
                    for (int i = 0; i < 3; i++) if (port == i) throw new IllegalStateException("port " + i + MARK + RATIO);
                    return connect(new InetSocketAddress(host, port));
                }
                public ChannelFuture connect(String host, int port) { return connect(InetSocketAddress.createUnresolved(host, port)); }
                public ChannelFuture connect(SocketAddress to) { return new ChannelFuture(to); }
            }
            """);
        Java("Main.java", """
            import java.net.*;
            public class Main { public static void main(String[] a) throws Exception {
                var b = new io.netty.bootstrap.Bootstrap();
                System.out.println(b.connect(InetAddress.getByAddress("play.example.net", new byte[] { 1, 2, 3, 4 }), 25565).to);
                System.out.println(b.connect("mod.example", 80).to);
            } }
            """);
        Directory.CreateDirectory(classes); Directory.CreateDirectory(launch);
        string Start(string tool, params string[] arguments)
        {
            var info = new ProcessStartInfo(Tool(tool)) { RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (string argument in arguments) info.ArgumentList.Add(argument);
            using var process = Process.Start(info)!;
            var errors = process.StandardError.ReadToEndAsync();
            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            Check(process.ExitCode == 0, tool + " failed: " + errors.Result);
            return output;
        }
        Start("javac", ["-d", classes, .. Directory.GetFiles(source, "*.java", SearchOption.AllDirectories)]);
        File.Move(Path.Combine(classes, "Main.class"), Path.Combine(launch, "Main.class"));
        ZipFile.CreateFromDirectory(classes, jar);
        byte[] before = File.ReadAllBytes(jar);
        string changed = GameRoute.Apply(jar, launch, 51234) ?? throw new Exception("Netty's JAR wasn't recognised.");
        Check(File.ReadAllBytes(jar).SequenceEqual(before) && Path.GetFileName(changed) == Path.GetFileName(jar), "The installed JAR was changed, or the copy renamed.");
        string[] lines = Start("java", "-Xverify:all", "-cp", changed + Path.PathSeparator + launch, "Main").Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        Check(lines.Length == 2 && lines[0].EndsWith("127.0.0.1:51234", StringComparison.Ordinal) && lines[1].Contains("mod.example", StringComparison.Ordinal) && lines[1].EndsWith(":80", StringComparison.Ordinal),
            "The patched class doesn't lead to the gateway: " + string.Join(" | ", lines));
        string other = Path.Combine(dir, "netty-common-4.2.7.Final.jar");
        using (var zip = ZipFile.Open(other, ZipArchiveMode.Create)) zip.CreateEntry("x");
        Check(GameRoute.Apply(other, launch, 51234) is null, "Another library was patched.");
    });

    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
}
