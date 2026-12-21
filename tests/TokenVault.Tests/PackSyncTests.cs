using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TokenVault.Core;
using TokenVault.Packs;

internal static class PackSyncTests
{
    public static async Task Run()
    {
        string? old = Environment.GetEnvironmentVariable("TOKENVAULT_GAME_ROOT");
        string root = Directory.CreateTempSubdirectory("tv-sync-").FullName;
        Environment.SetEnvironmentVariable("TOKENVAULT_GAME_ROOT", root);
        try { Codes(); await RoundTrip(root); await Resilience(root); }
        finally
        {
            Environment.SetEnvironmentVariable("TOKENVAULT_GAME_ROOT", old);
            Directory.Delete(root, true);
        }
    }

    // Codes survive chat messages, line breaks, lower case and look-alike letters; typos are caught.
    private static void Codes()
    {
        var random = new Random(7);
        for (int i = 0; i < 200; i++)
        {
            var bytes = new byte[ShareCode.Bytes];
            random.NextBytes(bytes);
            string code = ShareCode.Format(bytes);
            Check(code.Length == 33 && ShareCode.Decode(code).AsSpan().SequenceEqual(bytes), "Code round trip failed.");
            foreach (string text in new[] { code, code.ToLowerInvariant(), $"  {code}\n", $"hey use this: **{code}** thanks", $"`{code}`, ok?", code.Replace('-', ' '),
                code.Replace("-", ""), code[4..], code.Insert(14, "\r\n"), code.Replace('-', '\u2013'), code.Replace('0', 'o').Replace('1', 'l'),
                $"Get my mods in TV1 with TV1 Token Vault\n\n{code}\n\nDownload it first" })
                Check(ShareCode.Find(text) == code, "Code not found in: " + text);
            foreach (string text in new[] { code[..^1], code[..20] + " thanks for the mods friend", code + "X", "" })
                Check(ShareCode.Find(text) is null, "Broken code accepted: " + text);
        }
        int missed = 0;
        string valid = ShareCode.Format(new byte[ShareCode.Bytes]);
        foreach (char c in "123456789ABCDEFGHJKMNPQRSTVWXYZ") if (ShareCode.Find(valid[..10] + c + valid[11..]) is not null) missed++;
        Check(missed <= 4, "Typos aren't caught.");
        Check(ShareCode.Find(null) is null && ShareCode.Find(new string('A', 100_000)) is null, "Junk accepted.");
    }

    // Sharing keeps going through relay errors and failed transfers, and serves friends side by side.
    private static async Task Resilience(string root)
    {
        var owner = new Instance { Name = "Big \U0001F468\u200D\U0001F469 pack", LoaderVersion = "0.16.1" };
        InstanceStore.CreateFolder(owner);
        File.WriteAllBytes(Path.Combine(owner.ModsDirectory, "InGameAccountSwitcher.jar"), RandomNumberGenerator.GetBytes(3_000_000));
        var network = new MockNetwork { Failures = 2, DropTransfers = 5, RestartAfter = 60 };
        using var client = new HttpClient(network);
        var relay = new PackRelay(client) { PieceSize = 50_000, Meet = TimeSpan.FromSeconds(1), Patience = TimeSpan.FromSeconds(12) };
        using var snapshot = new MemoryStream();
        var pack = await PackRelay.SealAsync(owner, [], snapshot, default);
        Check(!pack.Name.Contains('\u200D'), "Hidden characters shared.");
        string invite = PackRelay.CreateInvite(owner);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        var statuses = new ConcurrentQueue<ShareStatus>();
        var serving = relay.ServeAsync(invite, snapshot, new Sink<ShareStatus>(statuses.Enqueue), stop.Token);
        var fractions = new ConcurrentQueue<double?>();
        var friends = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => relay.ReceiveAsync(invite, stop.Token, root, new Sink<double?>(fractions.Enqueue))));
        Check(friends.All(f => f.Pack.Files.Count == 1) && fractions.Contains(null) && fractions.Contains(1), "A friend missed out.");
        foreach (var friend in friends) friend.Dispose();
        while (statuses.Last() is not { Sent: 6, Sending: 0 }) await Task.Delay(20, stop.Token);
        Check(statuses.Any(s => !s.Online) && statuses.Last() is { Online: true, Sending: 0 } && statuses.Any(s => s.Sending > 0 && s.Fraction > 0), "Wrong sharing status.");
        Check(network.Restarted && network.DropTransfers < 0, "Nothing was interrupted.");

        // Cancel answers immediately and never cuts off a piece.
        using (var cancel = new CancellationTokenSource())
        {
            var canceled = relay.ReceiveAsync(invite, cancel.Token, root, new Sink<double?>(f => { if (f > 0.2) cancel.Cancel(); }));
            try { (await canceled).Dispose(); Check(false, "Cancel was ignored."); } catch (OperationCanceledException) { }
        }
        stop.Cancel();
        try { await serving; } catch (OperationCanceledException) { }
        for (int i = 0; i < 100 && Directory.GetFiles(root, "*.tmp").Length > 0; i++) await Task.Delay(20);
        Check(Directory.GetFiles(root, "*.tmp").Length == 0, "Temporary transfer left behind.");
    }

    private sealed class Sink<T>(Action<T> report) : IProgress<T> { public void Report(T value) => report(value); }

    private static async Task RoundTrip(string root)
    {
        var owner = new Instance { Name = "Snowy SMP", MinecraftVersion = "1.21.1", LoaderVersion = "0.16.1" };
        InstanceStore.CreateFolder(owner);
        Put(owner, "mods/local.jar", "private test mod");
        Put(owner, "mods/off.jar.disabled", "disabled");
        Put(owner, "mods/published.jar", "published mod");
        Put(owner, "config/shared.json", "{\"render\":true}");
        Put(owner, "config/unselected.json", "must stay local");
        Put(owner, "config/unsafe.toml", "api_key = 'synthetic'");
        Put(owner, "resourcepacks/art.zip", "art");
        Put(owner, "shaderpacks/light.zip", "shader");
        Put(owner, "saves/world/level.dat", "owner world");
        Put(owner, "options.txt", "owner controls");
        Put(owner, "launcher_accounts.json", "synthetic");
        var network = new MockNetwork();
        owner.ModrinthHashes["published.jar"] = network.Hash;
        using var client = new HttpClient(network);
        var relay = new PackRelay(client);
        string invite = PackRelay.CreateInvite(owner);
        Check(ShareCode.Find(invite) == invite && PackRelay.CreateInvite(JsonSerializer.Deserialize<Instance>(JsonSerializer.Serialize(owner))!) == invite,
            "Invite did not survive restart.");
        foreach (string path in new[] { "../mods/example.jar", "config/../saves/a.json", "config/token.json", "config/COM1.cfg",
            "config/f.json:foo.cfg", "/config/a.cfg", "options.txt", "saves/a.json", "mods/foo.jar", "config/script.ps1" })
            await Refuse(() => Task.FromResult(PackSync.ExtraPath(path)));
        await Refuse(() => PackRelay.SealAsync(owner, ["config/unsafe.toml"], new MemoryStream(), default));
        await Refuse(() => PackRelay.SealAsync(new Instance { LoaderVersion = "0.16.1" }, [], new MemoryStream(), default));
        Check((await PackSync.FindConfigsAsync(owner, default)).SequenceEqual(["config/shared.json", "config/unselected.json"]) &&
            PackSync.FindPacks(owner).Select(p => p.Path).SequenceEqual(["resourcepacks/art.zip", "shaderpacks/light.zip"]), "Wrong extra files offered.");
        await Refuse(() => relay.ReceiveAsync("invalid invite", default, root));

        using var snapshot = new MemoryStream();
        var pack = await PackRelay.SealAsync(owner, ["config/shared.json", "resourcepacks/art.zip", "shaderpacks/light.zip"], snapshot, default);
        Check(pack.Files.Count == 5 && pack.Files.Single(f => f.Download).Path == "mods/published.jar", "Unexpected pack contents.");
        Check(!Encoding.Latin1.GetString(snapshot.ToArray()).Contains("private test mod"), "Plaintext transfer.");
        foreach (Index at in new Index[] { 0, 20, 100, 170, 180, ^1 }) // header IV, public key, signature, padding, pack IV, pack
        {
            byte[] altered = snapshot.ToArray();
            altered[at] ^= 1;
            await Refuse(() => PackRelay.OpenAsync(invite, new MemoryStream(altered), Stream.Null, default));
        }
        await Refuse(() => PackRelay.OpenAsync(invite, new MemoryStream(snapshot.ToArray()[..90]), Stream.Null, default));
        // Whoever learns the publisher's public key has the code, so the relay must never see it.
        using (var signer = ECDsa.Create())
        {
            signer.ImportPkcs8PrivateKey(owner.PublisherKey!, out _);
            Check(snapshot.ToArray().AsSpan().IndexOf(signer.ExportSubjectPublicKeyInfo().AsSpan(27)) < 0, "Public key visible to the relay.");
        }
        await Refuse(() => PackRelay.OpenAsync(PackRelay.CreateInvite(new Instance()), new MemoryStream(snapshot.ToArray()), Stream.Null, default));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serving = relay.ServeAsync(invite, snapshot, new Progress<ShareStatus>(), timeout.Token);
        using var received = await relay.ReceiveAsync(invite, timeout.Token, root);
        using var friend = await relay.ReceiveAsync(invite, timeout.Token, root);
        timeout.Cancel();
        try { await serving; } catch (OperationCanceledException) { }
        Check(friend.Pack.Revision == 1 && !network.Urls.Any(s => s.Contains(invite)), "Invite leak or second transfer failed.");
        PackSync.MarkPublished(owner, pack);
        Check((await PackRelay.SealAsync(owner, ["config/shared.json", "resourcepacks/art.zip", "shaderpacks/light.zip"], new MemoryStream(), default)).Revision == 1,
            "Sharing unchanged files looked like an update.");
        // Mods found on Modrinth by fingerprint aren't sent; changed copies are.
        owner.ModrinthHashes.Clear();
        var looked = await PackRelay.SealAsync(owner, [], new MemoryStream(), default, new ModrinthClient(client));
        Check(looked.Files.Single(f => f.Download).Path == "mods/published.jar", "Published mod not recognised.");
        owner.ModrinthHashes["published.jar"] = network.Hash;
        owner.ModrinthHashes["local.jar"] = network.Hash;
        var changed = await PackRelay.SealAsync(owner, [], new MemoryStream(), default);
        Check(!changed.Files.Single(f => f.Path == "mods/local.jar").Download, "Changed copy wasn't sent directly.");
        owner.ModrinthHashes.Remove("local.jar");
        var steps = new ConcurrentQueue<TokenVault.Launcher.InstallProgress>();
        var first = await received.InstallAsync(null, client, default, new Sink<TokenVault.Launcher.InstallProgress>(steps.Enqueue));
        Check(steps.Last().Fraction == 1 && steps.All(s => s.Fraction is >= 0 and <= 1) && first.Name == owner.Name, "Wrong install progress or name.");
        Check(first.PackInvite == invite && first.PublisherKey is null && first.LoaderVersion == owner.LoaderVersion &&
            first.MinecraftVersion == owner.MinecraftVersion && first.CountMods() == 2, "Wrong instance or private key shared.");
        Check(Read(first, "mods/published.jar") == "published mod" && Read(first, "mods/local.jar") == "private test mod" &&
            Read(first, "resourcepacks/art.zip") == "art" && Read(first, "shaderpacks/light.zip") == "shader", "Payload mismatch.");
        foreach (var path in new[] { "launcher_accounts.json", "options.txt", "saves/world/level.dat", "mods/off.jar.disabled", "config/unselected.json" })
            Check(!File.Exists(Path.Combine(first.Directory, path)), "Unexpected private file.");

        Put(first, "options.txt", "my controls");
        Put(first, "mods/my-minimap.jar", "added by the player");
        Put(first, "config/shared.json", "personal config");
        Put(first, "saves/own/level.dat", "own world");
        Put(owner, "config/shared.json", "new config");
        File.Delete(Path.Combine(owner.ModsDirectory, "local.jar"));
        Put(owner, "mods/replacement.jar", "revision two");
        using var update = new MemoryStream();
        await PackRelay.SealAsync(owner, ["config/shared.json"], update, default);
        using var plain = new MemoryStream();
        await PackRelay.OpenAsync(invite, update, plain, default);
        using var preview = await PackPreview.ReadAsync(plain, invite, default);
        var plan = await preview.CompareAsync(first, default);
        Check(preview.Previous([owner, first]) == first && plan.Contains(new("Remove", "mods/local.jar")) &&
            plan.Contains(new("Keep personal", "config/shared.json")) && plan.Contains(new("Keep personal", "mods/my-minimap.jar")) && plan.Contains(new("Add", "mods/replacement.jar")), "Wrong update plan.");
        var second = await preview.InstallAsync(first, client, default);
        Check(second.PackRevision == 2 && Read(second, "mods/my-minimap.jar") == "added by the player" && Read(second, "options.txt") == "my controls" && Read(second, "saves/own/level.dat") == "own world" &&
            Read(second, "config/shared.json") == "personal config" && Read(second, "mods/replacement.jar") == "revision two" &&
            !File.Exists(Path.Combine(second.ModsDirectory, "local.jar")) && Read(first, "mods/local.jar") == "private test mod", "Destructive update.");
        await Refuse(() => received.InstallAsync(second, client, default));
        int before = Directory.GetDirectories(AppPaths.InstanceRoot).Length;
        network.BadDownload = true;
        await Refuse(() => received.InstallAsync(null, client, default));
        Check(Directory.GetDirectories(AppPaths.InstanceRoot).Length == before, "Failed install leaked a partial instance.");
    }

    private static void Put(Instance instance, string relative, string text)
    {
        string path = Path.Combine(instance.Directory, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
    }
    private static string Read(Instance instance, string relative) => File.ReadAllText(Path.Combine(instance.Directory, relative));
    private static void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
    private static async Task Refuse(Func<Task> action)
    {
        try { await action(); } catch (UserVisibleException) { return; }
        throw new Exception("Invalid sharing input was accepted.");
    }

    // Pair the launchers in memory. No files, keys or invite codes leave the test process.
    private sealed class MockNetwork : HttpMessageHandler
    {
        private readonly Dictionary<string, Pipe> pipes = [];
        private sealed class Pipe
        {
            public TaskCompletionSource<byte[]>? Receiver, Sender; // the sender completes once a receiver took the body
            public byte[] Body = [];
        }
        public readonly ConcurrentBag<string> Urls = [];
        public readonly string Hash = Convert.ToHexString(SHA512.HashData("published mod"u8)).ToLowerInvariant();
        public bool BadDownload;
        public int Failures, DropTransfers, RestartAfter = -1;
        public bool Restarted;
        private CancellationTokenSource running = new();
        private int puts;
        // A relay restart drops every connection and forgets what was on its way.
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var relay = running;
            if (request.Method == HttpMethod.Put && Interlocked.Increment(ref puts) == RestartAfter)
            {
                running = new();
                lock (pipes) pipes.Clear();
                Restarted = true;
                relay.Cancel();
            }
            using var both = CancellationTokenSource.CreateLinkedTokenSource(ct, relay.Token);
            try { return await AnswerAsync(request, both.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new HttpRequestException("Connection reset."); }
        }

        private async Task<HttpResponseMessage> AnswerAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string url = request.RequestUri!.AbsoluteUri;
            Urls.Add(url);
            HttpResponseMessage Ok(byte[] data) => new(HttpStatusCode.OK) { Content = new ByteArrayContent(data) };
            if (url == "https://api.modrinth.com/v2/version_files" && request.Method == HttpMethod.Post)
            {
                string query = await request.Content!.ReadAsStringAsync(ct);
                Check(!query.Contains(".jar"), "Wrong Modrinth request.");
                if (!query.Contains(Hash)) return Ok("{}"u8.ToArray());
                return Ok(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
                {
                    [Hash] = new { name = "Release", project_id = "abc", files = new[] {
                        new { filename = "primary.jar", size = 13, url = "https://cdn.modrinth.com/wrong.jar", hashes = new { sha512 = new string('0', 128) } },
                        new { filename = "published.jar", size = 13, url = "https://cdn.modrinth.com/right.jar", hashes = new { sha512 = Hash } } } }
                }));
            }
            if (url == "https://cdn.modrinth.com/right.jar") return Ok(Encoding.UTF8.GetBytes(BadDownload ? "tampered" : "published mod"));
            Check(url.StartsWith("https://ppng.io/tv1-", StringComparison.Ordinal), "Unexpected network endpoint.");
            if (request.Method == HttpMethod.Get && url.Length < 100 && Interlocked.Decrement(ref Failures) >= 0) throw new HttpRequestException("Relay unavailable.");
            // Like the real relay: one sender and one receiver meet on a path, and extra ones are refused.
            bool get = request.Method == HttpMethod.Get;
            Check(get || request.Method == HttpMethod.Put, "Unexpected relay verb.");
            byte[] body = get ? [] : await request.Content!.ReadAsByteArrayAsync(ct);
            if (body.Length > 1000 && Interlocked.Decrement(ref DropTransfers) >= 0) body = body[..(body.Length / 2)];
            TaskCompletionSource<byte[]> mine = new(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (pipes)
            {
                if (!pipes.TryGetValue(url, out var pipe)) pipes[url] = pipe = new();
                if ((get ? pipe.Receiver : pipe.Sender) is not null) return new(HttpStatusCode.BadRequest);
                if (get) pipe.Receiver = mine; else (pipe.Sender, pipe.Body) = (mine, body);
                if (pipe is { Receiver: not null, Sender: not null })
                {
                    pipes.Remove(url);
                    pipe.Receiver.TrySetResult(pipe.Body);
                    pipe.Sender.TrySetResult([]);
                }
            }
            using var leave = ct.Register(() =>
            {
                lock (pipes)
                    if (mine.TrySetCanceled(ct) && pipes.TryGetValue(url, out var pipe))
                    {
                        if (get && pipe.Receiver == mine) pipe.Receiver = null;
                        if (!get && pipe.Sender == mine) pipe.Sender = null;
                    }
            });
            return Ok(await mine.Task);
        }
    }
}
