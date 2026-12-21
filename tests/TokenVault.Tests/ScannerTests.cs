using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using TokenVault.Packs;

// The mod scanner, end to end on hand-built class files and JARs. Nothing here is real malware: the "stealers" are
// empty classes whose constant pools reference the same calls and text a stealer would.
internal static class ScannerTests
{
    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }

    public static async Task Run()
    {
        string temp = Path.Combine(Path.GetTempPath(), "vault-scanner-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        string previousRoot = ScannerStore.Root;
        ScannerStore.Root = Path.Combine(temp, "store");
        try
        {
            ClassFileParsing();
            HostClassification();
            await SingleFiles(temp);
            await Packs(temp);
            await ModrinthProvenance(temp);
            await InstanceChanges();
            await Watcher();
            TrustAndQuarantine(temp);
            InstallationDiscovery(temp);
        }
        finally
        {
            ScannerStore.Root = previousRoot;
            Directory.Delete(temp, true);
        }
    }

    // ---------- Building blocks

    internal static byte[] Class(string name, IEnumerable<string>? strings = null, IEnumerable<string>? calls = null,
        IEnumerable<string>? methods = null, bool source = true, string super = "java/lang/Object")
    {
        var pool = new List<byte[]>();
        var index = new Dictionary<string, int>();
        int Entry(string key, Func<byte[]> make)
        {
            if (index.TryGetValue(key, out int i)) return i;
            byte[] bytes = make();
            pool.Add(bytes);
            return index[key] = pool.Count;
        }
        static byte[] U2(int v) => [(byte)(v >> 8), (byte)v];
        int Utf(string s) => Entry("u:" + s, () => { var b = Encoding.UTF8.GetBytes(s); return [1, .. U2(b.Length), .. b]; });
        int Cls(string s) { int u = Utf(s); return Entry("c:" + s, () => [7, .. U2(u)]); }
        int Str(string s) { int u = Utf(s); return Entry("s:" + s, () => [8, .. U2(u)]); }
        int Method(string owner, string member)
        {
            int c = Cls(owner), n = Utf(member), d = Utf("()V");
            int nat = Entry($"n:{member}", () => [12, .. U2(n), .. U2(d)]);
            return Entry($"m:{owner}.{member}", () => [10, .. U2(c), .. U2(nat)]);
        }
        int self = Cls(name), parent = Cls(super);
        foreach (string s in strings ?? []) Str(s);
        foreach (string call in calls ?? []) { int dot = call.LastIndexOf('.'); Method(call[..dot], call[(dot + 1)..]); }
        var methodInfo = (methods ?? []).Select(m => (Name: Utf(m), Desc: Utf("()V"))).ToList();
        int sourceName = source ? Utf("SourceFile") : 0, sourceValue = source ? Utf("Source.java") : 0;

        var output = new List<byte>();
        output.AddRange([0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 61]);
        output.AddRange(U2(pool.Count + 1));
        foreach (var entry in pool) output.AddRange(entry);
        output.AddRange(U2(0x21)); output.AddRange(U2(self)); output.AddRange(U2(parent)); output.AddRange(U2(0)); output.AddRange(U2(0));
        output.AddRange(U2(methodInfo.Count));
        foreach (var (n, d) in methodInfo) { output.AddRange(U2(0x09)); output.AddRange(U2(n)); output.AddRange(U2(d)); output.AddRange(U2(0)); }
        output.AddRange(U2(source ? 1 : 0));
        if (source) { output.AddRange(U2(sourceName)); output.AddRange([0, 0, 0, 2]); output.AddRange(U2(sourceValue)); }
        return output.ToArray();
    }

    internal static byte[] Jar(Dictionary<string, byte[]> entries)
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, bytes) in entries)
            {
                using var stream = zip.CreateEntry(name).Open();
                stream.Write(bytes);
            }
        return buffer.ToArray();
    }

    internal static byte[] FabricMod(string id, string name, string version, params (string Name, byte[] Bytes)[] classes)
    {
        var entries = new Dictionary<string, byte[]>
        {
            ["fabric.mod.json"] = Encoding.UTF8.GetBytes($"{{\"schemaVersion\":1,\"id\":\"{id}\",\"name\":\"{name}\",\"version\":\"{version}\"}}")
        };
        foreach (var (n, b) in classes) entries[n] = b;
        return Jar(entries);
    }

    private static byte[] CleanMod(string version = "1.0.0", params (string, byte[])[] extra) =>
        FabricMod("coolmod", "Cool Mod", version, [("com/cool/CoolMod.class", Class("com/cool/CoolMod", ["Hello from Cool Mod"], ["net/minecraft/class_310.method_1551"])), .. extra]);

    private static byte[] Stealer() => Class("com/evil/Grabber",
        ["https://discord.com/api/webhooks/1234567890/abcdefTOKEN", "Local State", "encrypted_key", "\\Google\\Chrome\\User Data\\Default\\Login Data"],
        ["net/minecraft/class_320.method_1674", "java/net/URL.openConnection", "java/net/HttpURLConnection.setDoOutput"]);

    private static async Task<ScanReport> ScanBytes(string folder, string name, byte[] jar, ScanOptions? options = null)
    {
        string path = Path.Combine(folder, name);
        await File.WriteAllBytesAsync(path, jar);
        return await ModScanner.ScanPathsAsync([path], options ?? new ScanOptions(), default);
    }

    private static string Sha512(byte[] data) => Convert.ToHexString(SHA512.HashData(data)).ToLowerInvariant();
    private static bool Has(ScannedFile file, string code, Severity? severity = null) => file.Findings.Any(f => f.Code == code && (severity is null || f.Severity == severity));

    // ---------- Tests

    private static void ClassFileParsing()
    {
        var parsed = ClassFile.Parse(Class("a/b/C", ["ünïcödé text", "x"], ["java/lang/Runtime.exec"], ["_d1385bd3c36f464882460aa4f0484c53"], source: false));
        Check(parsed.Name == "a/b/C" && parsed.Super == "java/lang/Object", "Class names weren't read from the constant pool.");
        Check(parsed.Strings.Contains("ünïcödé text"), "Modified UTF-8 text wasn't decoded.");
        Check(parsed.Methods.Contains("java/lang/Runtime.exec") && parsed.MemberNames.Contains("_d1385bd3c36f464882460aa4f0484c53"), "Calls or method names were missed.");
        Check(!parsed.HasSourceFile && ClassFile.Parse(Class("x/Y")).HasSourceFile, "SourceFile attribute detection is wrong.");
        foreach (byte[] bad in new[] { new byte[] { 0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 61, 0xFF, 0xFF, 1, 0xFF, 0xFF }, new byte[] { 0xCA, 0xFE }, Class("t/T")[..40] })
            try { ClassFile.Parse(bad); throw new Exception("A truncated class file parsed."); }
            catch (InvalidDataException) { }
    }

    private static void HostClassification()
    {
        Check(ThreatIntel.IsPublicIp("85.217.144.130") && !ThreatIntel.IsPublicIp("192.168.1.10") && !ThreatIntel.IsPublicIp("127.0.0.1") &&
              !ThreatIntel.IsPublicIp("1.20.1.0") && !ThreatIntel.IsPublicIp("10.0.0.5"), "Public IP detection is wrong.");
        var kinds = ThreatIntel.Hosts("post to https://discordapp.com/api/v10/webhooks/1/x then http://abc.ngrok-free.app/x and 45.12.33.9:4444, docs at https://modrinth.com/mod/x")
            .Select(h => h.Kind).ToList();
        Check(kinds.SequenceEqual([ThreatIntel.HostKind.DiscordWebhook, ThreatIntel.HostKind.Tunnel, ThreatIntel.HostKind.IpAddress]), "Hosts were misclassified: " + string.Join(",", kinds));
        Check(ThreatIntel.IsKnownHash("33677CA0E4C565B1F34BAA74A79C09A3B690BF41") && !ThreatIntel.IsKnownHash(new string('0', 40)), "Known malware hash lookup is wrong.");
    }

    private static async Task SingleFiles(string temp)
    {
        // A plain mod: identified, nothing above "worth a look", unknown (offline).
        var clean = (await ScanBytes(temp, "coolmod.jar", CleanMod())).Files.Single();
        Check(clean.ModName == "Cool Mod" && clean.ModVersion == "1.0.0" && clean.Loader == "fabric" && clean.Classes == 1, "Mod metadata wasn't read.");
        Check(clean.Verdict == Verdict.Unknown && clean.Worst < Severity.Medium, "A clean mod was flagged: " + string.Join("; ", clean.Findings.Select(f => f.Title)));

        // Stealer: session + network + webhook + browser data.
        var stealer = (await ScanBytes(temp, "stealer.jar", FabricMod("freecapes", "Free Capes", "2.0", ("com/evil/Grabber.class", Stealer())))).Files.Single();
        Check(stealer.Verdict == Verdict.Dangerous, "A session stealer wasn't marked dangerous.");
        Check(Has(stealer, "session-exfil", Severity.High) && Has(stealer, "webhook", Severity.High) && Has(stealer, "secrets", Severity.High), "Stealer findings missing: " + string.Join(", ", stealer.Findings.Select(f => f.Code)));
        Check(stealer.Findings.First(f => f.Code == "webhook").Evidence.Any(e => e.Contains("com.evil.Grabber") && e.Contains("discord.com/api/webhooks")), "Evidence doesn't name the class and webhook.");

        // Shell commands and hidden code.
        var shell = (await ScanBytes(temp, "shell.jar", FabricMod("s", "S", "1", ("p/Run.class", Class("p/Run", ["powershell -windowstyle hidden -enc AAAA"], ["java/lang/ProcessBuilder.start", "java/lang/ProcessBuilder.<init>"]))))).Files.Single();
        Check(Has(shell, "malicious-command", Severity.High) && Has(shell, "shell", Severity.High), "Hidden PowerShell wasn't flagged.");
        var packed = (await ScanBytes(temp, "packed.jar", FabricMod("p", "P", "1", ("p/L.class", Class("p/L", null, ["java/util/Base64$Decoder.decode", "java/lang/ClassLoader.defineClass"]))))).Files.Single();
        Check(Has(packed, "hidden-code", Severity.High), "Decode + defineClass in one class wasn't flagged as hidden code.");
        var persistent = (await ScanBytes(temp, "persist.jar", FabricMod("q", "Q", "1", ("q/P.class", Class("q/P", ["\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.jar"]))))).Files.Single();
        Check(Has(persistent, "persistence", Severity.High), "Startup-folder persistence wasn't flagged.");

        // fractureiser's injected loader and its packages are known malware.
        var injected = (await ScanBytes(temp, "infected.jar", CleanMod("1.0.0", ("com/cool/Inject.class",
            Class("com/cool/Inject", null, ["java/net/URLClassLoader.<init>"], ["_d1385bd3c36f464882460aa4f0484c53"]))))).Files.Single();
        Check(injected.Verdict == Verdict.Malware && Has(injected, "fractureiser", Severity.Critical), "The fractureiser injection pattern wasn't recognised.");
        var neko = (await ScanBytes(temp, "neko.jar", Jar(new() { ["dev/neko/nekoclient/Client.class"] = Class("dev/neko/nekoclient/Client") }))).Files.Single();
        Check(neko.Verdict == Verdict.Malware, "The fractureiser client package wasn't recognised.");

        // Libraries: generic abilities don't count, specific indicators still do.
        var library = (await ScanBytes(temp, "lib.jar", FabricMod("l", "L", "1",
            ("com/google/net/Fetch.class", Class("com/google/net/Fetch", ["cmd.exe /c dir"], ["java/net/URL.openConnection", "java/lang/Runtime.exec"])),
            ("com/google/net/Hook.class", Class("com/google/net/Hook", ["https://discord.com/api/webhooks/1/abc"]))))).Files.Single();
        Check(!Has(library, "shell") && !Has(library, "process") && Has(library, "webhook"), "Library filtering is wrong: " + string.Join(", ", library.Findings.Select(f => f.Code)));

        // Structure: disguised and encrypted classes, nested JARs, missing metadata, obfuscation.
        var disguised = (await ScanBytes(temp, "disguised.jar", FabricMod("d", "D", "1", ("assets/d/logo.png", Class("x/Hidden"))))).Files.Single();
        Check(Has(disguised, "disguised-class", Severity.High), "A class disguised as a PNG wasn't flagged.");
        var encrypted = (await ScanBytes(temp, "encrypted.jar", FabricMod("e", "E", "1", ("e/A.class", RandomNumberGenerator.GetBytes(300))))).Files.Single();
        Check(Has(encrypted, "encrypted-class"), "A non-class .class file wasn't flagged.");
        var damaged = (await ScanBytes(temp, "damaged.jar", FabricMod("m", "M", "1", ("m/A.class", Class("m/A")[..30])))).Files.Single();
        Check(Has(damaged, "incomplete") && !Has(damaged, "obfuscated"), "One damaged class should make the scan incomplete, not 'obfuscated'.");
        byte[] inner = Jar(new() { ["com/evil/Grabber.class"] = Stealer() });
        var nested = (await ScanBytes(temp, "nested.jar", FabricMod("n", "N", "1", ("META-INF/jars/helper.jar", inner)))).Files.Single();
        Check(nested.Verdict == Verdict.Dangerous && nested.NestedJars.Contains("META-INF/jars/helper.jar") &&
              nested.Findings.SelectMany(f => f.Evidence).Any(e => e.StartsWith("META-INF/jars/helper.jar → ")), "A stealer inside a nested JAR wasn't found or attributed.");
        var bare = (await ScanBytes(temp, "bare.jar", Jar(new() { ["x/Y.class"] = Class("x/Y") }))).Files.Single();
        Check(Has(bare, "not-a-mod", Severity.Low) && bare.Verdict == Verdict.Unknown, "A JAR without mod metadata wasn't noted.");
        var obfuscated = Enumerable.Range(0, 50).Select(i => ($"{(char)('a' + i % 26)}{(i >= 26 ? "a" : "")}.class", Class($"{(char)('a' + i % 26)}{(i >= 26 ? "a" : "")}", source: false))).ToArray();
        var obf = (await ScanBytes(temp, "obf.jar", FabricMod("o", "O", "1", obfuscated))).Files.Single();
        Check(Has(obf, "obfuscated", Severity.Medium) && obf.Verdict == Verdict.Suspicious, "Short names with no debug info weren't reported as obfuscation.");

        // Malformed archives never crash a scan.
        var junk = (await ScanBytes(temp, "junk.jar", RandomNumberGenerator.GetBytes(2000))).Files.Single();
        Check(junk.Findings.Any(f => f.Code == "incomplete"), "A non-ZIP .jar wasn't reported as unreadable.");

        // Reports: disclaimer, counts, HTML escaping of names taken from the JAR.
        var tricky = await ScanBytes(temp, "tricky.jar", FabricMod("t", "<script>alert(1)</script>", "1"));
        string html = ScanReportText.ToHtml(tricky), text = ScanReportText.ToText(tricky);
        Check(!html.Contains("<script>alert") && html.Contains("&lt;script&gt;"), "A mod name reached the HTML report unescaped.");
        Check(text.Contains(ScanReport.Disclaimer) && html.Contains("clean scan can"), "Reports must always say a clean scan isn't a guarantee.");
        Check(!text.Contains(temp), "The text report includes local folder paths.");
    }

    private static async Task Packs(string temp)
    {
        // A pack with an embedded stealer and a listed download from an unknown website.
        byte[] pack = Jar(new()
        {
            ["modrinth.index.json"] = Encoding.UTF8.GetBytes("""{"formatVersion":1,"game":"minecraft","files":[{"path":"mods/fine.jar","hashes":{"sha512":"aa"},"downloads":["https://cdn.modrinth.com/data/x/fine.jar"]},{"path":"mods/odd.jar","hashes":{"sha512":"bb"},"downloads":["https://evil.example/odd.jar"]}]}"""),
            ["overrides/mods/capes.jar"] = FabricMod("capes", "Capes", "1", ("com/evil/Grabber.class", Stealer())),
            ["overrides/mods/coolmod.jar"] = CleanMod()
        });
        string path = Path.Combine(temp, "pack.mrpack");
        await File.WriteAllBytesAsync(path, pack);
        var report = await ModScanner.ScanPathsAsync([path], new ScanOptions(), default);
        Check(report.Files.Count == 2 && report.Files[0].Path == "pack.mrpack / overrides/mods/capes.jar" && report.Files[0].Verdict == Verdict.Dangerous,
            "Embedded pack mods weren't scanned, or the worst file isn't first.");
        Check(report.Listed.Count == 2 && report.Listed.Single(l => !l.Trusted).Path == "mods/odd.jar" && report.Notes.Any(n => n.Contains("other than Modrinth")),
            "Downloads from unknown sites in a pack weren't reported.");
        Check(report.Headline == "1 dangerous file found" && report.Dangerous == 1 && report.Unknown == 1, "Report summary is wrong: " + report.Headline);

        // A folder: a game folder's mods, recursively.
        string game = Path.Combine(temp, "gamefolder");
        Directory.CreateDirectory(Path.Combine(game, "mods", "sub"));
        await File.WriteAllBytesAsync(Path.Combine(game, "mods", "a.jar"), CleanMod());
        await File.WriteAllBytesAsync(Path.Combine(game, "mods", "sub", "b.jar.disabled"), CleanMod("2.0.0"));
        await File.WriteAllTextAsync(Path.Combine(game, "options.txt"), "not a mod");
        var folder = await ModScanner.ScanPathsAsync([game], new ScanOptions(), default);
        Check(folder.Files.Count == 2 && folder.Files.Any(f => f.Disabled), "Folder scan didn't find enabled and disabled mods in the mods folder.");
    }

    private static async Task ModrinthProvenance(string temp)
    {
        byte[] original = CleanMod();
        string originalHash = Sha512(original);
        string release = "{\"project_id\":\"AAAA1111\",\"id\":\"VVVV1111\",\"version_number\":\"1.0.0\",\"name\":\"Cool Mod 1.0.0\",\"files\":[{\"filename\":\"coolmod-1.0.0.jar\"," +
            "\"url\":\"https://cdn.modrinth.com/data/AAAA1111/coolmod-1.0.0.jar\",\"size\":" + original.Length + ",\"hashes\":{\"sha512\":\"" + originalHash + "\"}}]}";

        // The published file: verified.
        var verifiedApi = new MockModrinth(original)
        {
            ["version_files"] = "{\"" + originalHash + "\":" + release + "}",
            ["projects"] = """[{"id":"AAAA1111","title":"Cool Mod","slug":"cool-mod"}]"""
        };
        using (var http = new HttpClient(verifiedApi))
        {
            var report = await ScanBytes(temp, "coolmod-1.0.0.jar", original, new ScanOptions { Modrinth = new ModrinthClient(http) });
            var file = report.Files.Single();
            Check(report.CheckedOnline && file.Verdict == Verdict.Verified && file.Origin?.Title == "Cool Mod" && file.Origin.Page == "https://modrinth.com/project/cool-mod",
                "The published file wasn't verified against Modrinth.");
            Check(verifiedApi.Requests.All(r => !r.Contains(temp)) && verifiedApi.Bodies.All(b => !b.Contains("Cool Mod")), "Something other than fingerprints was sent to Modrinth.");
        }

        // A reupload with one extra class: a modified copy, compared with the downloaded original.
        byte[] copy = CleanMod("1.0.0", ("com/cool/Updater.class", Class("com/cool/Updater", null, ["java/net/URL.openConnection"])));
        var copyApi = new MockModrinth(original)
        {
            ["version_files"] = "{}",
            ["projects"] = "[]",
            ["project/coolmod"] = """{"id":"AAAA1111","title":"Cool Mod","slug":"cool-mod"}""",
            ["project/AAAA1111/version"] = "[" + release + "]"
        };
        using (var http = new HttpClient(copyApi))
        {
            var file = (await ScanBytes(temp, "coolmod-1.0.0-fixed.jar", copy, new ScanOptions { Modrinth = new ModrinthClient(http) })).Files.Single();
            Check(file.Comparison is { AddedCount: 1, ChangedCount: 0 } c && c.AddedClasses.Single() == "com.cool.Updater", "The added class wasn't found by comparison.");
            Check(Has(file, "modified-copy", Severity.Medium) && file.Verdict == Verdict.Suspicious && file.Origin is null, "A modified copy wasn't reported as suspicious.");
            Check(copyApi.Requests.Any(r => r.StartsWith("https://cdn.modrinth.com/")), "The original wasn't downloaded for comparison.");
        }

        // Offline or failing: the scan still completes and says why nothing was verified.
        var failing = new MockModrinth(original);
        using (var http = new HttpClient(failing))
        {
            var report = await ScanBytes(temp, "coolmod.jar", original, new ScanOptions { Modrinth = new ModrinthClient(http) });
            Check(!report.CheckedOnline && report.OnlineProblem is not null && report.Files.Single().Verdict == Verdict.Unknown, "A Modrinth failure wasn't reported or broke the scan.");
        }
    }

    private static async Task InstanceChanges()
    {
        var instance = new Instance { Name = "scanner-test" };
        InstanceStore.CreateFolder(instance);
        try
        {
            string a = Path.Combine(instance.ModsDirectory, "a.jar"), b = Path.Combine(instance.ModsDirectory, "b.jar");
            await File.WriteAllBytesAsync(a, CleanMod());
            var first = await ModScanner.ScanInstanceAsync(instance, new ScanOptions(), quick: false, default);
            Check(first.Files.Single().Change == FileChange.None && first.Notes.Any(n => n.Contains("first scan")), "The first scan of an instance should only set a baseline.");
            ModBaseline.Accept(first, includeFlagged: false);

            var again = await ModScanner.ScanInstanceAsync(instance, new ScanOptions(), quick: true, default);
            Check(again.Files.Single() is { Remembered: true, Change: FileChange.None } && again.Changed == 0, "An unchanged file was inspected again before play.");

            await File.WriteAllBytesAsync(a, CleanMod("1.0.1", ("com/cool/More.class", Class("com/cool/More"))));
            await File.WriteAllBytesAsync(b, FabricMod("x", "X", "1", ("com/evil/Grabber.class", Stealer())));
            var changed = await ModScanner.ScanInstanceAsync(instance, new ScanOptions(), quick: true, default);
            var fa = changed.Files.Single(f => f.Path == "a.jar"); var fb = changed.Files.Single(f => f.Path == "b.jar");
            Check(fa.Change == FileChange.Changed && Has(fa, "changed") && !fa.Remembered, "A rewritten mod wasn't reported as changed.");
            Check(fb.Change == FileChange.New && fb.Verdict == Verdict.Dangerous && changed.Changed == 2, "A new dangerous mod wasn't reported.");

            Check(ModBaseline.Summarize([instance]) is { Mods: 2, Waiting: 2, Warnings: 0 }, "New and changed mods must count as not checked yet.");
            ModBaseline.Accept(changed, includeFlagged: false);
            Check(ModBaseline.Summarize([instance]) is { Mods: 2, Waiting: 1, Warnings: 0 }, "A checked mod still counts as waiting.");
            ModBaseline.Accept(changed, includeFlagged: true);
            Check(ModBaseline.Summarize([instance]) is { Mods: 2, Waiting: 0, Warnings: 1 } s && s.WarnedInstance == instance.Id, "A kept mod with a warning wasn't counted.");
            ModBaseline.Save(instance.Id, ModBaseline.Load(instance.Id).Where(e => e.Key != "b.jar").ToDictionary(e => e.Key, e => e.Value));
            var after = ModBaseline.Load(instance.Id);
            Check(after.ContainsKey("a.jar") && !after.ContainsKey("b.jar"), "Accepting a scan must skip flagged files unless asked.");

            File.Delete(a);
            File.Move(b, b + ModInfo.DisabledSuffix);
            var removed = await ModScanner.ScanInstanceAsync(instance, new ScanOptions(), quick: true, default);
            Check(removed.Removed.SequenceEqual(["a.jar"]) && removed.Files.Count == 0, "A deleted mod wasn't listed as removed (or a disabled one was).");

            await File.WriteAllBytesAsync(a, CleanMod("3.0.0"));
            await ModScanner.RecordAsync(instance, ["a.jar"], default);
            var recorded = await ModScanner.ScanInstanceAsync(instance, new ScanOptions(), quick: true, default);
            Check(recorded.Files.Single(f => f.Path == "a.jar").Change == FileChange.None, "A file Token Vault recorded still showed as changed.");

            // Installed from Modrinth with a matching recorded hash: verified without going online.
            instance.ModrinthHashes["a.jar"] = Sha512(await File.ReadAllBytesAsync(a));
            instance.ModrinthFiles["a.jar"] = "AAAA1111";
            var offline = await ModScanner.ScanInstanceAsync(instance, new ScanOptions(), quick: false, default);
            Check(offline.Files.Single(f => f.Path == "a.jar").Verdict == Verdict.Verified, "A Modrinth install with its recorded hash wasn't verified offline.");
        }
        finally { InstanceStore.DeleteFolder(instance); ModBaseline.Forget(instance.Id); }
    }

    private static async Task Watcher()
    {
        var instance = new Instance { Name = "watcher-test" };
        InstanceStore.CreateFolder(instance);
        using var watcher = new ModWatcher(TimeSpan.FromMilliseconds(200));
        try
        {
            string a = Path.Combine(instance.ModsDirectory, "a.jar");
            await File.WriteAllBytesAsync(a, CleanMod());
            ModBaseline.Accept(await ModScanner.ScanInstanceAsync(instance, new ScanOptions(), false, default), true);
            var alert = new TaskCompletionSource<ScanReport>(TaskCreationOptions.RunContinuationsAsynchronously);
            watcher.Changed += (_, report) => alert.TrySetResult(report);
            watcher.Track([instance]);

            using (watcher.Pause(instance))
            {
                await File.WriteAllBytesAsync(Path.Combine(instance.ModsDirectory, "b.jar"), CleanMod("2.0.0"));
                await ModScanner.RecordAsync(instance, ["b.jar"], default);
            }
            await Task.Delay(800);
            Check(!alert.Task.IsCompleted, "A change Token Vault made itself raised an alert.");

            await File.WriteAllBytesAsync(a, CleanMod("1.0.0", ("com/evil/Grabber.class", Stealer())));
            var done = await Task.WhenAny(alert.Task, Task.Delay(15000));
            if (done != alert.Task)
            {
                // Some CI file systems don't deliver change events; the explicit check must still catch it.
                var report = await watcher.CheckAsync(instance.Id);
                Check(report is { Changed: 1 }, "An explicit check didn't find the rewritten mod.");
                return;
            }
            var changed = alert.Task.Result.Files.Single(f => f.Path == "a.jar");
            Check(changed.Change == FileChange.Changed && changed.Verdict == Verdict.Dangerous, "The watcher didn't report the rewritten mod as changed and dangerous.");
        }
        finally { InstanceStore.DeleteFolder(instance); ModBaseline.Forget(instance.Id); }
    }

    private static void TrustAndQuarantine(string temp)
    {
        var suspicious = ScanBytes(temp, "trusted.jar", FabricMod("o", "O", "1", ("o/P.class", Class("o/P", ["https://discord.com/api/webhooks/1/x"])))).GetAwaiter().GetResult().Files.Single();
        Check(suspicious.Verdict == Verdict.Suspicious, "Expected a suspicious file to trust.");
        ModTrust.Set(suspicious.Sha512!, true);
        var trusted = ModScanner.ScanPathsAsync([Path.Combine(temp, "trusted.jar")], new ScanOptions(), default).GetAwaiter().GetResult().Files.Single();
        Check(trusted.Verdict == Verdict.Trusted && trusted.Findings.Count > 0, "Trust wasn't applied, or findings were hidden.");
        ModTrust.Set(suspicious.Sha512!, false);

        var neko = ScanBytes(temp, "neko2.jar", Jar(new() { ["dev/neko/nekoclient/Client.class"] = Class("dev/neko/nekoclient/Client") })).GetAwaiter().GetResult().Files.Single();
        ModTrust.Set(neko.Sha512!, true);
        Check(ModScanner.ScanPathsAsync([Path.Combine(temp, "neko2.jar")], new ScanOptions(), default).GetAwaiter().GetResult().Files.Single().Verdict == Verdict.Malware,
            "Trusting known malware must not change its verdict.");

        string path = Path.Combine(temp, "neko2.jar");
        var item = ModQuarantine.Move(path, null, neko.Sha512, "Known malware");
        Check(!File.Exists(path) && ModQuarantine.List().Any(q => q.Id == item.Id && q.Name == "neko2.jar"), "Quarantine didn't move the file away.");
        Check(ModQuarantine.Restore(item.Id) == Path.GetFullPath(path) && File.Exists(path) && ModQuarantine.List().Count == 0, "Restoring from quarantine failed.");
        item = ModQuarantine.Move(path, null, neko.Sha512, "Known malware");
        ModQuarantine.Delete(item.Id);
        Check(!File.Exists(path) && ModQuarantine.List().Count == 0 && !Directory.EnumerateFiles(Path.Combine(ScannerStore.Root, "Quarantine")).Any(), "Deleting from quarantine left files behind.");

        var report = new ScanReport { Title = "History test", Finished = DateTimeOffset.Now };
        report.Files.Add(suspicious);
        ScanHistory.Save(report);
        Check(ScanHistory.List().Single().Headline == "1 file needs a closer look" && ScanHistory.Open(report.Id)?.Files.Single().Findings.Count == suspicious.Findings.Count,
            "Scan history didn't round-trip.");
    }

    private static void InstallationDiscovery(string temp)
    {
        string home = Path.Combine(temp, "home"), roaming = Path.Combine(home, "AppData", "Roaming"), local = Path.Combine(home, "AppData", "Local");
        foreach (string mods in new[] { Path.Combine(roaming, ".minecraft", "mods"), Path.Combine(roaming, "PrismLauncher", "instances", "Fabulous", ".minecraft", "mods"),
                     Path.Combine(home, "curseforge", "minecraft", "Instances", "Empty", "mods") })
            Directory.CreateDirectory(mods);
        File.WriteAllBytes(Path.Combine(roaming, ".minecraft", "mods", "x.jar"), CleanMod());
        File.WriteAllBytes(Path.Combine(roaming, "PrismLauncher", "instances", "Fabulous", ".minecraft", "mods", "y.jar"), CleanMod());
        File.WriteAllText(Path.Combine(roaming, ".minecraft", "launcher_accounts.json"), "{}");
        var found = Installations.Find(home, roaming, local);
        Check(found.Count == 2 && found.Any(i => i.Name == "Prism Launcher: Fabulous" && i.Mods == 1) && found.All(i => i.Mods > 0),
            "Other launchers' mod folders weren't found (or empty ones were listed): " + string.Join(", ", found.Select(f => f.Name)));
        var report = ModScanner.ScanFoldersAsync(found, new ScanOptions(), default).GetAwaiter().GetResult();
        Check(report.Files.Count == 2 && report.Files.All(f => f.Path.Contains(" / ")), "Installs weren't scanned.");
    }
}
