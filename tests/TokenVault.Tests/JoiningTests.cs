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
        Rules();
        Remembering();
        ServerList();
        HostileServerList();
        await HostileAddresses();
        await NewServer();
        await KnownServerBehindRecord();
        await HomeNetwork();
        await AfterDisconnect();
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

    // ----- Rules

    private static ServerRoute Route(ServerEntry server, ServerPlace place = ServerPlace.Internet, int? port = null) =>
        new(server, [new(server.Host, port ?? server.Port)], [IPAddress.Loopback], place);

    private static void Rules()
    {
        ServerEntry typed = new("Friends", "smp.example.com"), other = new("other.example.com", "other.example.com");
        var saved = new List<ServerEntry>();
        var rules = new JoinRules([typed], saved.Add);
        Check(rules.Allows(Route(typed)) && rules.Allows(Route(other)), "An internet server was refused.");
        foreach (var place in new[] { ServerPlace.HomeNetwork, ServerPlace.ThisPc })
        {
            Check(rules.Allows(Route(typed, place)), "A home server the player saved was refused.");
            Check(!rules.Allows(Route(other, place)) && !rules.Allows(Route(typed with { Port = 25566 }, place)), "A mod can reach the home network.");
        }
        // Joining puts a server on the list once, but a mod can do that too, so it opens no way into the home network.
        rules.Joined(other); rules.Joined(other); rules.Joined(typed);
        Check(saved is [{ Address: "other.example.com", JoinedInGame: true }], "Joined servers aren't saved exactly once.");
        Check(!rules.Allows(Route(other, ServerPlace.HomeNetwork)) && !new JoinRules(saved).Allows(Route(other, ServerPlace.HomeNetwork)), "A name saved by joining can be pointed at the home network.");
    }

    private static void Remembering()
    {
        string file = Path.GetTempFileName();
        try
        {
            var settings = new Configuration();
            settings.Servers = [];
            Check(settings.Remember(ServerEntry.Parse("a.example")) && settings.Remember(ServerEntry.Parse("a.example") with { JoinedInGame = true }), "Couldn't save a server.");
            settings.Save(file);
            Check(Configuration.Load(file).Servers is [{ Host: "a.example", JoinedInGame: true }], "The server wasn't there after a restart.");
            File.WriteAllText(file, """{"ConfirmJoins":true,"Servers":[{"Name":"Old","Host":"old.example","Port":25565}]}""");
            Check(Configuration.Load(file).Servers is [{ Name: "Old", JoinedInGame: false }], "Settings from an earlier version don't load.");
            for (int i = settings.Servers.Count; i < Configuration.MaxServers; i++) settings.Remember(ServerEntry.Parse($"s{i}.example"));
            Check(!settings.Remember(ServerEntry.Parse("one-more.example")) && settings.Servers.Count == Configuration.MaxServers, "The list has no limit.");
        }
        finally { File.Delete(file); }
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

        public Session(JoinRules rules, Func<ServerEntry, ServerRoute> resolve, int ownPort = 0, BrokerGate? gate = null)
        {
            stop = CancellationTokenSource.CreateLinkedTokenSource(Timeout.Token);
            var listener = ConnectionBroker.Listen();
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            running = new ConnectionBroker(rules, Player, Authenticator, e => { lock (Events) Events.Add(e); }, gate, ownPort: ownPort,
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

    private static async Task HostileAddresses()
    {
        using var upstream = new Upstream();
        var rules = new JoinRules([]);
        foreach (string host in new[] { "evil.example\nplay.example.net", "evil.example play.example.net", "exаmple.net", "" })
            using (var session = new Session(rules, s => Route(s, port: upstream.Port)))
            {
                await session.SendAsync(host, 25565, 2);
                Check((await session.TextAsync()).Contains("can't be used", StringComparison.Ordinal) && session.LookedUp.Count == 0, "A malformed address was looked up.");
            }
        // Token Vault's own ports are never a server, even if the player saved that address.
        rules = new JoinRules([new("x", "127.0.0.1", 25599)]);
        using (var session = new Session(rules, s => Route(s, ServerPlace.ThisPc), ownPort: 25599))
        {
            await session.SendAsync("127.0.0.1", 25599, 2);
            Check((await session.TextAsync()).Contains("Token Vault itself", StringComparison.Ordinal), "The game was offered a way into Token Vault's API.");
        }
        using (var session = new Session(rules, s => Route(s, ServerPlace.ThisPc)))
        {
            await session.SendAsync("127.0.0.1", session.Port, 2);
            Check((await session.TextAsync()).Contains("Token Vault itself", StringComparison.Ordinal), "The gateway connected to itself.");
        }
        Check(upstream.Connections == 0, "A refused address was contacted.");
    }

    // The player adds a server in Minecraft and joins it: no question, one lookup, and only saved once it let them in.
    private static async Task NewServer()
    {
        using var upstream = new Upstream();
        var saved = new List<ServerEntry>();
        int lookups = 0;
        using var session = new Session(new JoinRules([], saved.Add), s => { lookups++; return Route(s, port: upstream.Port); });
        await session.SendAsync("New.Example\0FML3\0", 25565, 2);
        Check(await upstream.Handshake.Task.WaitAsync(session.Timeout.Token) == "new.example\0FML3\0:25565", "Wrong address or lost mod-loader marker in the server's handshake.");
        Check((await session.TextAsync()).Contains("offline-mode", StringComparison.Ordinal) && session.Authenticator.Calls == 0, "Signed in to an offline-mode server.");
        Check(lookups == 1, "The address was looked up again after it was checked.");
        Check(saved.Count == 0, "A server that never let the player in was saved.");
    }

    // The game follows SRV records itself and asks for the machine behind the address the player knows.
    private static async Task KnownServerBehindRecord()
    {
        using var upstream = new Upstream();
        ServerRoute Resolve(ServerEntry s) => s.Host == "smp.example.com" ? new(s, [new("node7.host.example", upstream.Port)], [IPAddress.Loopback], ServerPlace.Internet) : Route(s);
        using var session = new Session(new JoinRules([new("Friends", "smp.example.com")]), Resolve);
        await session.SendAsync("node7.host.example", upstream.Port, 2);
        Check(await upstream.Handshake.Task.WaitAsync(session.Timeout.Token) == "smp.example.com:25565", "A saved server behind an SRV record wasn't recognised.");
    }

    // The sandbox can't reach the player's own network, so a mod mustn't get there through Token Vault either.
    private static async Task HomeNetwork()
    {
        using var upstream = new Upstream();
        foreach (var place in new[] { ServerPlace.HomeNetwork, ServerPlace.ThisPc })
            foreach (int intent in new[] { 1, 2 })
                using (var session = new Session(new JoinRules([]), s => Route(s, place, upstream.Port)))
                {
                    await session.SendAsync("printer.example", 25565, intent);
                    Check((await session.TextAsync()).Contains("dd it", StringComparison.Ordinal) && upstream.Connections == 0 && session.Authenticator.Calls == 0, "The game can reach the home network through Token Vault.");
                }
        using (var session = new Session(new JoinRules([new("Mine", "printer.example")]), s => Route(s, ServerPlace.HomeNetwork, upstream.Port)))
        {
            await session.SendAsync("printer.example", 25565, 2);
            await upstream.Handshake.Task.WaitAsync(session.Timeout.Token);
        }
    }

    // Disconnect would be useless if a mod could simply join again.
    private static async Task AfterDisconnect()
    {
        using var upstream = new Upstream();
        var gate = new BrokerGate();
        Check(!gate.DisconnectActive() && !gate.Stopped, "Disconnect without a connection must change nothing.");
        using var relay = new CancellationTokenSource();
        gate.SetActive(relay);
        Check(gate.DisconnectActive() && relay.IsCancellationRequested, "Disconnect didn't end the connection.");
        gate.SetActive(null);
        using var session = new Session(new JoinRules([]), s => Route(s, port: upstream.Port), gate: gate);
        await session.SendAsync("a.example", 25565, 2);
        Check((await session.TextAsync()).Contains("Restart Minecraft", StringComparison.Ordinal) && upstream.Connections == 0, "The game joined again after Disconnect.");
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
