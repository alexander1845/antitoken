using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace TokenVault.Packs;

// What one JAR (and the libraries nested in it) contains and can do. A JAR is data here: no class loader, no
// extraction to disk, no subprocesses, no network. Everything read is bounded, and a malformed file is reported as
// incomplete rather than crashing the scan.
internal sealed class JarAnalyzer
{
    // Bump whenever indicators or rules change, so a file checked under older rules is inspected again.
    public const int RulesVersion = 3;

    private const int MiB = 1024 * 1024;
    private const int MaxDepth = 3;
    private const int MaxClass = 8 * MiB;
    private const int MaxNested = 128 * MiB;
    private const int MaxStringChars = 8 * MiB;
    private readonly CancellationToken ct;
    private long budget = 768L * MiB;
    private int entries = 80_000;
    // Text by nested JAR and the first two parts of the package ("com.evil"), for indicators split across classes.
    private readonly Dictionary<string, StringBuilder> relatedStrings = new(StringComparer.Ordinal);
    private int stringChars;

    internal readonly Signals Found = new();
    public string? ModId { get; private set; }
    public string? ModName { get; private set; }
    public string? ModVersion { get; private set; }
    public string? Loader { get; private set; }
    public int Classes { get; private set; }
    public List<string> NestedJars { get; } = [];
    public List<string> Problems { get; } = [];
    // Top-level entries and a fingerprint of each, for comparing with an original release.
    public Dictionary<string, string> Entries { get; } = new(StringComparer.Ordinal);

    private int appClasses, shortNames, oddNames, noSource, indyClasses, malformed, encryptedStrings, encryptedStringClasses;
    private string? implementationVersion;
    private readonly List<string> malformedExamples = [];
    private readonly List<string> scripts = []; // JavaScript files in folders

    private JarAnalyzer(CancellationToken ct) => this.ct = ct;

    public static JarAnalyzer Analyze(Stream jar, CancellationToken ct)
    {
        var analyzer = new JarAnalyzer(ct);
        try { analyzer.Visit(jar, "", 0); }
        catch (InvalidDataException) { analyzer.Problems.Add("This JAR, or a library inside it, is damaged or uses a format Token Vault can't read."); }
        catch (IOException) { analyzer.Problems.Add("Part of this JAR couldn't be read."); }
        catch (NotSupportedException) { analyzer.Problems.Add("This JAR uses an archive feature Token Vault can't read."); }
        analyzer.Finish();
        return analyzer;
    }

    public bool Incomplete => Problems.Count > 0;

    private void Visit(Stream stream, string prefix, int depth)
    {
        ct.ThrowIfCancellationRequested();
        stream.Position = 0;
        string sha1 = Convert.ToHexString(SHA1.HashData(stream));
        stream.Position = 0;
        string sha256 = Convert.ToHexString(SHA256.HashData(stream));
        if (ThreatIntel.IsKnownHash(sha1) || ThreatIntel.IsKnownHash(sha256))
            Found.Add(Signal.KnownMalwareFile, prefix.Length == 0 ? "This file's fingerprint (SHA-1 " + sha1.ToLowerInvariant() + ")" : prefix.TrimEnd(' ', '→'));

        stream.Position = 0;
        Span<byte> head = stackalloc byte[4];
        int got = stream.Read(head);
        if (got < 4 || !(head[0] == 'P' && head[1] == 'K'))
            Found.Add(Signal.PrefixedData, prefix + "starts with data that isn't part of a JAR");
        stream.Position = 0;

        using var zip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
        if (zip.Entries.Count == 0) Problems.Add((prefix.Length == 0 ? "The JAR" : prefix.TrimEnd(' ', '→')) + " is empty.");
        foreach (var group in zip.Entries.GroupBy(e => e.FullName, StringComparer.Ordinal).Where(g => g.Count() > 1))
            Found.Add(HidesCode(group, depth) ? Signal.DuplicateEntries : Signal.RepeatedFiles, prefix + group.Key);

        var metadata = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in zip.Entries)
        {
            ct.ThrowIfCancellationRequested();
            if (--entries < 0 || budget <= 0) { Problems.Add("The JAR is too large to inspect completely."); return; }
            string name = entry.FullName;
            if (name.EndsWith('/')) continue;
            if (name.Contains("..", StringComparison.Ordinal) || name.StartsWith('/') || name.Contains('\\') || name.Contains(':'))
                Found.Add(Signal.UnsafeEntryName, prefix + name);
            string ext = Path.GetExtension(name).ToLowerInvariant();
            if (depth == 0 && IsMetadata(name)) metadata[name] = entry;
            else if (name.Equals("META-INF/MANIFEST.MF", StringComparison.OrdinalIgnoreCase)) metadata["nested-manifest"] = entry;

            if (ext == ".class") VisitClass(entry, prefix, depth);
            else if (ext == ".jar") VisitNested(entry, prefix, depth);
            else VisitResource(entry, prefix, ext, depth);
        }

        if (depth == 0) ReadMetadata(metadata);
        else if (metadata.TryGetValue("nested-manifest", out var nestedManifest)) ReadManifest(nestedManifest, prefix);
    }

    private static bool IsMetadata(string name) => name is "fabric.mod.json" or "quilt.mod.json" or "META-INF/mods.toml" or "META-INF/neoforge.mods.toml" or
        "mcmod.info" or "plugin.yml" or "paper-plugin.yml" or "bungee.yml" or "velocity-plugin.json" or "META-INF/MANIFEST.MF";

    // The same name twice hides something when the copies differ and decide what runs: tools and Java may each pick another
    // one. A license or a bundled library's description stored twice is a build script merging folders.
    // Compared by content: the checksums an archive states about itself can be made up.
    private bool HidesCode(IGrouping<string, ZipArchiveEntry> copies, int depth)
    {
        string ext = Path.GetExtension(copies.Key).ToLowerInvariant();
        if (ext is not (".class" or ".jar") && !(depth == 0 && IsMetadata(copies.Key))) return false;
        var contents = new HashSet<string>(StringComparer.Ordinal);
        foreach (var copy in copies)
        {
            if (Read(copy, ext == ".jar" ? MaxNested : MaxClass) is not { } bytes) return true;
            if (contents.Add(Convert.ToHexString(SHA256.HashData(bytes))) && contents.Count > 1) return true;
        }
        return false;
    }

    private byte[]? Read(ZipArchiveEntry entry, long limit)
    {
        if (entry.Length < 0 || entry.Length > limit || entry.Length > budget)
        {
            Problems.Add($"{entry.FullName} is too large to inspect.");
            return null;
        }
        budget -= entry.Length;
        using var input = entry.Open();
        var bytes = new byte[(int)entry.Length];
        input.ReadExactly(bytes);
        if (input.ReadByte() != -1) throw new InvalidDataException("Entry is larger than it claims.");
        return bytes;
    }

    private void VisitClass(ZipArchiveEntry entry, string prefix, int depth)
    {
        byte[]? bytes = Read(entry, MaxClass);
        if (bytes is null) return;
        if (depth == 0) Entries[entry.FullName] = Convert.ToHexString(SHA256.HashData(bytes));
        Classes++;
        string where = prefix + Readable(entry.FullName[..^".class".Length]);
        if (!ClassFile.LooksLikeClass(bytes))
        {
            // Multi-release and module-info entries are still class files; anything else here is encrypted or fake.
            Found.Add(Signal.EncryptedClass, where);
            return;
        }
        ClassFile cls;
        try { cls = ClassFile.Parse(bytes); }
        catch (Exception ex) when (ex is InvalidDataException or OverflowException)
        {
            if (++malformed <= 6) malformedExamples.Add(where);
            return;
        }
        Inspect(cls, prefix + Readable(cls.Name));
    }

    // One parsed class: what it calls, what text it contains, and how its names look.
    private void Inspect(ClassFile cls, string where)
    {
        bool library = ThreatIntel.IsLibrary(cls.Name);
        bool Calls(string method) => cls.Methods.Contains(method);
        bool CallsAny(params string[] methods) => methods.Any(cls.Methods.Contains);
        bool Uses(string type) => cls.Classes.Contains(type);
        Signals.Entry Add(Signal signal, string detail) => Found.Add(signal, where + ": " + detail);
        void Generic(Signal signal, string detail) { if (!library) Add(signal, detail); }

        // ----- Shape of the code (obfuscation)
        if (!library && cls.Name != "module-info" && !cls.Name.EndsWith("/package-info", StringComparison.Ordinal))
        {
            appClasses++;
            string simple = cls.Name[(cls.Name.LastIndexOf('/') + 1)..];
            if (simple.Length <= 2) shortNames++;
            if (IsOddName(simple) || cls.MemberNames.Count(IsOddName) >= 3) oddNames++;
            if (!cls.HasSourceFile) noSource++;
            if (cls.CustomBootstraps > 0 && !cls.BootstrapOwners.All(o => ThreatIntel.IsLibrary(o) && !o.StartsWith("java/", StringComparison.Ordinal)))
                indyClasses++;
            if (cls.StaticInitializerBytes >= 32 * 1024) Add(Signal.BigInitializer, $"{cls.StaticInitializerBytes / 1024} KB of start-up code");
        }

        // ----- Known malware
        foreach (string package in ThreatIntel.MalwarePackages)
            if (cls.Name.StartsWith(package, StringComparison.Ordinal) || cls.Classes.Any(c => c.StartsWith(package, StringComparison.Ordinal)))
                Found.Add(Signal.MalwarePackage, where + " (fractureiser " + package.TrimEnd('/').Replace('/', '.') + ")");
        if (cls.MemberNames.FirstOrDefault(ThreatIntel.InjectedMethod.IsMatch) is { } injected)
            Add(Signal.InjectedMethod, "method " + injected);

        // ----- Abilities, from the calls the class makes
        bool network = CallsAny("java/net/URL.openConnection", "java/net/URL.openStream", "java/net/http/HttpClient.send", "java/net/http/HttpClient.sendAsync",
                "java/net/Socket.<init>", "java/net/Socket.connect", "java/nio/channels/SocketChannel.open", "okhttp3/OkHttpClient.newCall",
                "java/net/DatagramSocket.send", "org/apache/http/impl/client/HttpClients.createDefault");
        if (network) Generic(Signal.Network, "connects to the internet");
        if (Calls("java/net/HttpURLConnection.setDoOutput") || Calls("java/net/URLConnection.setDoOutput") || cls.Strings.Any(s => s.Contains("multipart/form-data", StringComparison.OrdinalIgnoreCase)))
            Generic(Signal.Upload, "sends data to a web server");
        bool process = CallsAny("java/lang/Runtime.exec", "java/lang/ProcessBuilder.start", "java/lang/ProcessBuilder.<init>");
        if (process) Generic(Signal.RunsProcess, "starts other programs");
        bool loads = CallsAny("java/net/URLClassLoader.<init>", "java/net/URLClassLoader.newInstance", "java/lang/ClassLoader.defineClass",
            "java/security/SecureClassLoader.defineClass", "java/lang/invoke/MethodHandles$Lookup.defineClass", "java/lang/invoke/MethodHandles$Lookup.defineHiddenClass",
            "sun/misc/Unsafe.defineClass", "sun/misc/Unsafe.defineAnonymousClass", "jdk/internal/misc/Unsafe.defineClass") ||
            cls.Super is "java/lang/ClassLoader" or "java/net/URLClassLoader" or "java/security/SecureClassLoader" && cls.Methods.Any(m => m.EndsWith(".defineClass", StringComparison.Ordinal));
        if (loads) Generic(Signal.LoadsCode, "creates program code while running");
        if (CallsAny("javax/script/ScriptEngine.eval", "groovy/lang/GroovyShell.evaluate", "bsh/Interpreter.eval"))
            Generic(Signal.LoadsCode, "runs script text as code");
        if (CallsAny("java/lang/instrument/Instrumentation.addTransformer", "java/lang/instrument/Instrumentation.redefineClasses", "java/lang/instrument/Instrumentation.retransformClasses"))
            Generic(Signal.LoadsCode, "rewrites other loaded code (Java agent)");
        bool decodes = CallsAny("java/util/Base64$Decoder.decode", "javax/crypto/Cipher.doFinal", "javax/xml/bind/DatatypeConverter.parseBase64Binary",
            "org/apache/commons/codec/binary/Base64.decodeBase64");
        if (decodes) Generic(Signal.Decodes, "decodes or decrypts data");
        if (loads && decodes) Add(Signal.UnpacksCode, "decodes data and turns it into program code");
        // A class loader that opens only the addresses its own resource lookup gave it reads files that are already here.
        bool webText = cls.Strings.Any(s => s.StartsWith("http", StringComparison.OrdinalIgnoreCase));
        bool local = !webText && !Calls("java/net/URL.<init>") && !Calls("java/net/URI.toURL") && !cls.Methods.Any(m => m.StartsWith("java/net/", StringComparison.Ordinal) &&
                !m.StartsWith("java/net/URL.", StringComparison.Ordinal) && !m.StartsWith("java/net/URLConnection.", StringComparison.Ordinal)) &&
            cls.Methods.Any(m => m.EndsWith(".findResource", StringComparison.Ordinal) || m.EndsWith(".getResource", StringComparison.Ordinal));
        if (loads && (network && !local || webText) && !library)
            Add(Signal.RemoteCode, "loads program code from the internet");
        if (CallsAny("java/lang/System.load", "java/lang/System.loadLibrary", "java/lang/Runtime.load", "java/lang/Runtime.loadLibrary",
                "com/sun/jna/Native.load", "com/sun/jna/Native.loadLibrary"))
            Generic(Signal.Native, "loads native (non-Java) code");
        if (Calls("java/lang/reflect/Method.invoke") && Calls("java/lang/Class.forName")) Generic(Signal.Reflection, "calls code by name at run time");
        if (Calls("java/awt/Robot.createScreenCapture")) Generic(Signal.ScreenCapture, "takes screenshots of your whole screen");
        // Getting hold of the clipboard isn't reading it: "copy screenshot" features only write to it.
        if (CallsAny("java/awt/datatransfer/Clipboard.getContents", "java/awt/datatransfer/Clipboard.getData") ||
            Calls("java/awt/Toolkit.getSystemClipboard") && Calls("java/awt/datatransfer/Transferable.getTransferData"))
            Generic(Signal.Clipboard, "reads the system clipboard");
        if (Uses("com/github/kwhat/jnativehook/GlobalScreen") || Uses("org/jnativehook/GlobalScreen")) Add(Signal.Keylogger, "listens to keys pressed in every program");
        if (Uses("com/github/sarxos/webcam/Webcam")) Add(Signal.Webcam, "uses the webcam");
        if (Calls("java/net/NetworkInterface.getHardwareAddress")) Generic(Signal.HardwareId, "reads network card IDs");
        if (CallsAny("java/util/jar/JarOutputStream.<init>", "java/util/zip/ZipOutputStream.<init>") &&
            CallsAny("java/nio/file/Files.walk", "java/io/File.listFiles", "java/nio/file/Files.newDirectoryStream", "java/nio/file/Files.list", "java/nio/file/Files.walkFileTree") &&
            cls.Strings.Any(s => s.Equals(".jar", StringComparison.OrdinalIgnoreCase) || s.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)))
            Add(Signal.JarWriter, "searches folders and writes JAR files");

        // Minecraft's sign-in, by mapping: Mojang names (NeoForge, 1.20.5+ Forge), Fabric intermediary, and legacy Forge SRG.
        if (CallsAny("net/minecraft/client/User.getAccessToken", "net/minecraft/class_320.method_1674", "net/minecraft/util/Session.func_148254_d",
                "net/minecraft/util/Session.getToken", "net/minecraft/client/util/Session.getAccessToken", "net/minecraft/util/Session.func_111286_b",
                "net/minecraft/util/Session.getSessionID") || cls.Strings.Contains("--accessToken"))
        {
            // Handing the token to Mojang's own library is how a mod proves to its website who is playing, exactly as when
            // joining a server: the website never sees the token. Only when the class has no other way to send it.
            if (Calls("com/mojang/authlib/minecraft/MinecraftSessionService.joinServer") && !network && !cls.Strings.Contains("--accessToken") &&
                !Calls("java/net/HttpURLConnection.setDoOutput") && !Calls("java/net/URLConnection.setDoOutput") && !cls.Strings.Any(s => ThreatIntel.Hosts(s).Any()))
                Add(Signal.SessionHandshake, "passes the game's sign-in token to Mojang's server check");
            else Add(Signal.SessionAccess, "reads the game's sign-in token");
        }
        if (cls.Strings.Any(s => s.Contains("sessionserver.mojang.com/session/minecraft/join", StringComparison.OrdinalIgnoreCase) ||
                                 s.Contains("login.live.com/oauth20_token", StringComparison.OrdinalIgnoreCase) ||
                                 s.Contains("user.auth.xboxlive.com", StringComparison.OrdinalIgnoreCase)))
            Add(Signal.MojangAuth, "talks to Microsoft or Mojang sign-in servers directly");

        // ----- Text the class contains
        int highEntropy = 0;
        bool encoded = false, takesEncoded = false;
        string? runsText = null;
        bool fetchesText = false;
        // A class that encodes a script itself, to get it past PowerShell's quoting, has the script in the file as readable text.
        bool ownText = Calls("java/util/Base64$Encoder.encodeToString") && !cls.Strings.Any(HasBase64);
        bool ssh = ThreatIntel.IsSshLibrary(cls.Name);
        var related = Related(cls.Name, where);
        // Base64 is no hiding place: what it decodes to is checked like any other text.
        foreach (string text in cls.Strings.Concat(cls.Strings.SelectMany(DecodedText)))
        {
            InspectText(text, where, library);
            if (stringChars < MaxStringChars && !(ssh && (text.Contains(".ssh", StringComparison.Ordinal) || text.Contains("id_rsa", StringComparison.Ordinal))))
            {
                related.Append(text.ToLowerInvariant()).Append('\n');
                stringChars += text.Length + 1;
            }
            string lower = text.ToLowerInvariant();
            takesEncoded |= ThreatIntel.TakesEncodedScript(lower);
            encoded |= HasWideText(text);
            fetchesText |= ThreatIntel.FetchesText.Any(f => lower.Contains(f, StringComparison.Ordinal) && !(ownText && f == "frombase64string"));
            if (ThreatIntel.RunsText.Any(r => lower.Contains(r, StringComparison.Ordinal))) runsText ??= text;
            if (ThreatIntel.AnalysisTools.FirstOrDefault(t => lower.Contains(t, StringComparison.Ordinal)) is { } tool)
                Add(Signal.AnalysisTools, tool);
            if (ThreatIntel.HardwareIds.FirstOrDefault(h => lower.Contains(h, StringComparison.Ordinal)) is { } hwid)
                Generic(Signal.HardwareId, "mentions " + hwid);
            if (ThreatIntel.Obfuscators.FirstOrDefault(o => lower.Contains(o, StringComparison.Ordinal)) is { } marker)
                Add(Signal.ObfuscatorMarker, marker);
            if (!library && LooksEncrypted(text)) highEntropy++;
        }
        if (takesEncoded && encoded) Add(Signal.MaliciousCommand, "a PowerShell script hidden as Base64");
        if (runsText is not null && fetchesText) Add(Signal.MaliciousCommand, "command \"" + Clean(runsText) + "\"");
        if (cls.Classes.FirstOrDefault(c => ThreatIntel.Obfuscators.Any(o => c.Contains(o, StringComparison.OrdinalIgnoreCase))) is { } markerClass)
            Add(Signal.ObfuscatorMarker, Readable(markerClass));
        if (highEntropy > 0) { encryptedStrings += highEntropy; encryptedStringClasses++; }
        if (process && cls.Strings.Any(s => ThreatIntel.Shells.Any(sh => s.Contains(sh, StringComparison.OrdinalIgnoreCase))) && !library)
            Add(Signal.ShellCommand, "starts a command shell");
    }

    // What any text says, in a class or in a script file: addresses, malware names and commands.
    private void InspectText(string text, string where, bool library)
    {
        Signals.Entry Add(Signal signal, string detail) => Found.Add(signal, where + ": " + detail);
        foreach (var (kind, url) in ThreatIntel.Hosts(text)) Add(Signal.ExfilHost, Clean(url)).Kinds.Add(kind.ToString());
        string lower = text.ToLowerInvariant();
        foreach (string ioc in ThreatIntel.MalwareStrings)
            if (text.Contains(ioc, StringComparison.OrdinalIgnoreCase)) Add(Signal.MalwareString, "contains \"" + ioc + "\"");
        if (ThreatIntel.MaliciousCommands.Any(c => lower.Contains(c, StringComparison.Ordinal)) || ThreatIntel.HasEncodedScript(text))
            Add(Signal.MaliciousCommand, "command \"" + Clean(text) + "\"");
        if (!library && ThreatIntel.Shells.FirstOrDefault(s => lower.Contains(s, StringComparison.Ordinal)) is { } shell)
            Add(Signal.ShellString, "mentions " + shell);
        if (ThreatIntel.Persistence.Any(p => lower.Contains(p, StringComparison.Ordinal)))
            Add(Signal.Persistence, "mentions \"" + Clean(text) + "\"");
    }

    private static readonly HashSet<string> Scripts = new(StringComparer.OrdinalIgnoreCase) { ".ps1", ".bat", ".cmd", ".vbs", ".sh", ".command" };

    // A script file is readable text, so it is checked for the same commands as the code that starts it.
    private void VisitScript(ZipArchiveEntry entry, string where)
    {
        if (entry.Length > MiB || Read(entry, MiB) is not { } bytes) return;
        string script = Encoding.UTF8.GetString(bytes), lower = script.ToLowerInvariant();
        foreach (string line in script.Split('\n').Concat(DecodedText(script))) InspectText(line, where, library: false);
        if (ThreatIntel.RunsText.Any(r => lower.Contains(r, StringComparison.Ordinal)) && ThreatIntel.FetchesText.Any(f => lower.Contains(f, StringComparison.Ordinal)))
            Found.Add(Signal.MaliciousCommand, where + ": runs text it downloads or decodes");
        if (stringChars < MaxStringChars)
        {
            if (!relatedStrings.TryGetValue(where, out var text)) relatedStrings[where] = text = new StringBuilder("\n");
            text.Append(lower).Append('\n');
            stringChars += lower.Length + 1;
        }
    }

    private StringBuilder Related(string className, string where)
    {
        string[] parts = className.Split('/');
        string package = string.Join('.', parts.Take(Math.Min(2, parts.Length - 1)));
        string key = where[..^Readable(className).Length] + (package.Length == 0 ? "(no package)" : package);
        if (!relatedStrings.TryGetValue(key, out var text)) relatedStrings[key] = text = new StringBuilder("\n");
        return text;
    }

    private static readonly Regex Base64Run = new("[A-Za-z0-9+/]{40,}={0,2}", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));

    // Readable text inside a string's Base64 parts, such as the JSON of a player head texture. Random bytes give nothing.
    private static IEnumerable<string> DecodedText(string text)
    {
        if (text.Length is < 40 or > 256 * 1024) return [];
        try { return Base64Run.Matches(text).Take(64).Select(m => Decode(m.Value)).OfType<string>().ToList(); }
        catch (RegexMatchTimeoutException) { return []; }
    }

    private static string? Decode(string run)
    {
        string body = run.TrimEnd('=');
        if (body.Length % 4 == 1) body = body[..^1];
        byte[] bytes;
        try { bytes = Convert.FromBase64String(body.PadRight((body.Length + 3) / 4 * 4, '=')); }
        catch (FormatException) { return null; }
        static bool Printable(byte b) => b is >= 0x20 and < 0x7F or (byte)'\n' or (byte)'\r' or (byte)'\t';
        if (bytes.All(Printable)) return Encoding.ASCII.GetString(bytes);
        return IsWide(bytes) ? Encoding.Unicode.GetString(bytes) : null;
    }

    // UTF-16 text, the form PowerShell's encoded scripts have.
    private static bool IsWide(byte[] bytes) => bytes.Length >= 16 && bytes.Length % 2 == 0 &&
        Enumerable.Range(0, bytes.Length / 2).All(i => bytes[2 * i + 1] == 0 && bytes[2 * i] is >= 0x20 and < 0x7F or (byte)'\n' or (byte)'\r' or (byte)'\t');

    private static bool HasBase64(string text)
    {
        if (text.Length < 40) return false;
        try { return Base64Run.IsMatch(text); }
        catch (RegexMatchTimeoutException) { return true; }
    }

    private static bool HasWideText(string text)
    {
        if (text.Length is < 40 or > 256 * 1024) return false;
        try
        {
            return Base64Run.Matches(text).Take(64).Any(m =>
            {
                try { return IsWide(Convert.FromBase64String(m.Value)); }
                catch (FormatException) { return false; }
            });
        }
        catch (RegexMatchTimeoutException) { return true; }
    }

    // Long text without spaces that looks random, leaving out Base64 that decodes to something readable.
    private static bool LooksEncrypted(string text)
    {
        if (text.Length < 40 || text.Contains(' ') || Entropy(text) < 5.2) return false;
        string rest;
        try { rest = Base64Run.Replace(text, m => Decode(m.Value) is null ? m.Value : ""); }
        catch (RegexMatchTimeoutException) { return true; }
        return rest.Length == text.Length || rest.Length >= 40 && Entropy(rest) >= 5.2;
    }

    private void VisitNested(ZipArchiveEntry entry, string prefix, int depth)
    {
        string where = prefix + entry.FullName;
        NestedJars.Add(where);
        if (!entry.FullName.StartsWith("META-INF/", StringComparison.OrdinalIgnoreCase)) Found.Add(Signal.OddNestedJar, where);
        if (depth >= MaxDepth) { Problems.Add($"{where} is nested too deeply to inspect."); return; }
        byte[]? bytes = Read(entry, MaxNested);
        if (bytes is null) return;
        if (depth == 0) Entries[entry.FullName] = Convert.ToHexString(SHA256.HashData(bytes));
        using var nested = new MemoryStream(bytes, writable: false);
        try { Visit(nested, where + " → ", depth + 1); }
        catch (InvalidDataException) { Problems.Add($"{where} is damaged or isn't really a JAR."); }
    }

    private static readonly HashSet<string> Executables = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".scr", ".msi", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".sh", ".command", ".app", ".apk" };
    private static readonly HashSet<string> Natives = new(StringComparer.OrdinalIgnoreCase) { ".dll", ".so", ".dylib", ".jnilib", ".sys" };
    private static readonly HashSet<string> Disguises = new(StringComparer.OrdinalIgnoreCase)
        { ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ogg", ".wav", ".txt", ".json", ".lang", ".mcmeta", ".properties", ".toml", ".cfg", ".nbt", ".md", ".xml" };
    private static readonly HashSet<string> Opaque = new(StringComparer.OrdinalIgnoreCase) { "", ".bin", ".dat", ".enc", ".data", ".tmp", ".payload", ".x", ".key" };

    private void VisitResource(ZipArchiveEntry entry, string prefix, string ext, int depth)
    {
        string where = prefix + entry.FullName;
        if (depth == 0) Entries[entry.FullName] = $"{entry.Length:x}-{entry.Crc32:x8}";
        // JavaScript in a folder nearly always belongs to a web page or a script engine, not to Windows (see Finish).
        if (ext == ".js" && entry.FullName.Contains('/')) scripts.Add(where);
        else if (Executables.Contains(ext)) Found.Add(Signal.BundledExecutable, where);
        if (Scripts.Contains(ext)) VisitScript(entry, where);
        if (Natives.Contains(ext)) Found.Add(Signal.BundledNative, where);
        if (entry.Length < 8) return;
        bool disguise = Disguises.Contains(ext), opaque = Opaque.Contains(ext) && !entry.FullName.StartsWith("META-INF/", StringComparison.OrdinalIgnoreCase);
        if (!disguise && !opaque) return;
        Span<byte> head = stackalloc byte[8];
        using (var input = entry.Open())
        {
            int got = input.ReadAtLeast(head, 8, throwOnEndOfStream: false);
            if (got < 8) return;
        }
        // A Mac program for several processors starts with the same four bytes as a Java class. Then comes how many it is for;
        // in a class that is its version, and Java runs none below 45.
        if (ClassFile.LooksLikeClass(head) && head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] is > 0 and < 45) Found.Add(Signal.BundledNative, where);
        else if (ClassFile.LooksLikeClass(head)) VisitDisguised(entry, where);
        else if (head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4 && disguise) Found.Add(Signal.DisguisedArchive, where);
        else if (head[0] == 'M' && head[1] == 'Z') Found.Add(Signal.BundledExecutable, where + " (a Windows program)");
        else if (opaque && entry.Length is >= 64 * 1024 and <= 16 * MiB && Read(entry, 16 * MiB) is { } data && Entropy(data) >= 7.9)
            Found.Add(Signal.EncryptedBlob, $"{where} ({entry.Length / 1024} KB)");
    }

    // Program code under another file type. What it does is checked like any class.
    private void VisitDisguised(ZipArchiveEntry entry, string where)
    {
        ClassFile? cls = null;
        try { if (Read(entry, MaxClass) is { } bytes) cls = ClassFile.Parse(bytes); }
        catch (Exception ex) when (ex is InvalidDataException or OverflowException) { }
        if (cls is not null) Inspect(cls, where + " → " + Readable(cls.Name));
        if (cls is null || !IsKotlinDebugProbes(entry.FullName, cls)) Found.Add(Signal.DisguisedClass, where);
    }

    // kotlinx-coroutines ships one class as DebugProbesKt.bin, for its debugger to swap in. Every mod using Kotlin has it.
    // The name alone proves nothing, so it may only call Kotlin itself.
    private static bool IsKotlinDebugProbes(string file, ClassFile cls) =>
        file == "DebugProbesKt.bin" && cls.Name == "kotlin/coroutines/jvm/internal/DebugProbesKt" &&
        cls.Methods.All(m => m.StartsWith("kotlin/", StringComparison.Ordinal) || m.StartsWith("kotlinx/coroutines/", StringComparison.Ordinal));

    // ---------- Mod metadata: what the file says it is

    private void ReadMetadata(Dictionary<string, ZipArchiveEntry> found)
    {
        string? Text(string name) => found.TryGetValue(name, out var e) && e.Length is > 0 and < 512 * 1024 && Read(e, 512 * 1024) is { } b
            ? Encoding.UTF8.GetString(b) : null;
        if (found.TryGetValue("META-INF/MANIFEST.MF", out var manifest)) ReadManifest(manifest, "");
        try
        {
            if (Text("fabric.mod.json") is { } fabric)
            {
                using var json = Json(fabric);
                var root = json.RootElement;
                (Loader, ModId, ModName, ModVersion) = ("fabric", Field(root, "id"), Field(root, "name"), Field(root, "version"));
            }
            else if (Text("quilt.mod.json") is { } quilt)
            {
                using var json = Json(quilt);
                var loader = json.RootElement.TryGetProperty("quilt_loader", out var l) ? l : default;
                var meta = loader.ValueKind == JsonValueKind.Object && loader.TryGetProperty("metadata", out var m) ? m : default;
                (Loader, ModId, ModName, ModVersion) = ("quilt", Field(loader, "id"), Field(meta, "name"), Field(loader, "version"));
            }
            else if ((Text("META-INF/neoforge.mods.toml") ?? Text("META-INF/mods.toml")) is { } toml)
            {
                Loader = found.ContainsKey("META-INF/neoforge.mods.toml") ? "neoforge" : "forge";
                int mods = toml.IndexOf("[[mods]]", StringComparison.Ordinal);
                string section = mods >= 0 ? toml[mods..] : toml;
                ModId = Toml(section, "modId");
                ModName = Toml(section, "displayName");
                ModVersion = Toml(section, "version");
            }
            else if (Text("mcmod.info") is { } info)
            {
                using var json = Json(info);
                var first = json.RootElement.ValueKind == JsonValueKind.Array ? json.RootElement.EnumerateArray().FirstOrDefault()
                    : json.RootElement.TryGetProperty("modList", out var list) && list.ValueKind == JsonValueKind.Array ? list.EnumerateArray().FirstOrDefault() : default;
                (Loader, ModId, ModName, ModVersion) = ("forge", Field(first, "modid"), Field(first, "name"), Field(first, "version"));
            }
            else if ((Text("plugin.yml") ?? Text("paper-plugin.yml") ?? Text("bungee.yml")) is { } yml)
            {
                Loader = "plugin";
                ModName = Yaml(yml, "name");
                ModId = ModName?.ToLowerInvariant();
                ModVersion = Yaml(yml, "version");
            }
            else if (Text("velocity-plugin.json") is { } velocity)
            {
                using var json = Json(velocity);
                (Loader, ModId, ModName, ModVersion) = ("plugin", Field(json.RootElement, "id"), Field(json.RootElement, "name"), Field(json.RootElement, "version"));
            }
        }
        catch (JsonException) { Found.Add(Signal.BadMetadata, "the mod's description file isn't valid"); }
        if (ModVersion is null or "${file.jarVersion}" or "${version}") ModVersion = implementationVersion ?? (ModVersion?.StartsWith("${", StringComparison.Ordinal) == true ? null : ModVersion);
        ModName ??= ModId;
        if (Loader is null) Found.Add(Signal.NoMetadata, "no fabric.mod.json, quilt.mod.json, mods.toml or plugin.yml");
    }

    private void ReadManifest(ZipArchiveEntry entry, string prefix)
    {
        if (entry.Length is <= 0 or > 256 * 1024 || Read(entry, 256 * 1024) is not { } bytes) return;
        foreach (string raw in Encoding.UTF8.GetString(bytes).Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;
            string key = line[..colon].Trim(), value = Clean(line[(colon + 1)..].Trim());
            switch (key.ToLowerInvariant())
            {
                // kotlinx-coroutines and others carry an agent for their own debugger. Java ignores it in a bundled library.
                case "premain-class" or "agent-class" or "launcher-agent-class":
                    if (prefix.Length == 0 || !ThreatIntel.IsLibrary(value.Replace('.', '/'))) Found.Add(Signal.JavaAgent, prefix + key + ": " + value);
                    break;
                case "main-class" when prefix.Length == 0: Found.Add(Signal.MainClass, value); break;
                case "implementation-version" when prefix.Length == 0: implementationVersion = Short(value); break;
                case "obfuscated-by" or "protected-by": Found.Add(Signal.ObfuscatorMarker, prefix + value); break;
            }
        }
    }

    private static JsonDocument Json(string text) => JsonDocument.Parse(text, new JsonDocumentOptions
        { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip, MaxDepth = 32 });

    private static string? Field(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? Short(v.GetString()) : null;

    private static string? Toml(string text, string key)
    {
        var match = Regex.Match(text, "(?m)^\\s*" + key + "\\s*=\\s*[\"']([^\"'\\r\\n]*)[\"']", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
        return match.Success ? Short(match.Groups[1].Value) : null;
    }

    private static string? Yaml(string text, string key)
    {
        var match = Regex.Match(text, "(?m)^" + key + "\\s*:\\s*['\"]?([^'\"\\r\\n#]+)", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
        return match.Success ? Short(match.Groups[1].Value.Trim()) : null;
    }

    // ---------- Whole-JAR conclusions

    private void Finish()
    {
        foreach (var (package, strings) in relatedStrings)
        foreach (var (kind, evidence) in ThreatIntel.SecretPaths(strings.ToString()))
            Found.Add(kind == ThreatIntel.SecretKind.MinecraftLauncher ? Signal.GameAccounts : Signal.SecretPath, package + ": " + kind switch
            {
                ThreatIntel.SecretKind.MinecraftLauncher => "saved Minecraft sign-ins",
                ThreatIntel.SecretKind.Browser => "web browser passwords or cookies",
                ThreatIntel.SecretKind.Discord => "Discord sign-in tokens",
                ThreatIntel.SecretKind.CryptoWallet => "cryptocurrency wallets",
                _ => "other apps' saved sign-ins"
            } + " (" + evidence + ")").Kinds.Add(kind.ToString());

        // Windows can run a .js file too, but something has to start it by name.
        if (Found.Has(Signal.RunsProcess))
            foreach (string script in scripts)
                if (relatedStrings.Values.Any(t => t.ToString().Contains(script[(script.LastIndexOf('/') + 1)..].ToLowerInvariant(), StringComparison.Ordinal)))
                    Found.Add(Signal.BundledExecutable, script);

        if (appClasses >= 40 && shortNames * 5 >= appClasses * 4) Found.Add(Signal.ObfuscatedNames, $"{shortNames} of {appClasses} classes have one- or two-letter names");
        if (appClasses >= 10 && oddNames * 10 >= appClasses * 3) Found.Add(Signal.ScrambledNames, $"{oddNames} of {appClasses} classes use scrambled or invalid names");
        if (indyClasses >= 5 && indyClasses * 5 >= appClasses) Found.Add(Signal.HiddenCalls, $"{indyClasses} classes route calls through their own dispatcher");
        if (encryptedStrings >= 15 && encryptedStringClasses >= 5) Found.Add(Signal.EncryptedStrings, $"{encryptedStrings} encrypted-looking text values in {encryptedStringClasses} classes");
        if (appClasses >= 20 && noSource * 10 >= appClasses * 9) Found.Add(Signal.NoDebugInfo, $"{noSource} of {appClasses} classes have had their source information removed");
        if (malformed >= 3)
        {
            Found.Add(Signal.MalformedClass, $"{malformed} class files are malformed in ways that break analysis tools");
            foreach (string example in malformedExamples) Found.Add(Signal.MalformedClass, example);
        }
        else if (malformed > 0) Problems.Add($"{string.Join(", ", malformedExamples)} couldn't be read as Java code.");
    }

    // Names an obfuscator produces: invisible or non-Latin characters, Windows device names, keywords, or I/l/1 and O/0 soup.
    private static bool IsOddName(string name)
    {
        if (name.Length == 0 || name.StartsWith('<') || name.Contains('$')) return false;
        if (name.Any(c => c > 0x7E || c < 0x21 || c is '.' or ';' or '[' or '/')) return true;
        string lower = name.ToLowerInvariant();
        if (lower is "con" or "prn" or "aux" or "nul" or "if" or "do" or "for" or "int" or "new" or "try" or "goto" or "const") return true;
        return name.Length >= 6 && (name.All(c => c is 'I' or 'l' or '1' or 'i') || name.All(c => c is 'O' or '0' or 'o'));
    }

    private static double Entropy(ReadOnlySpan<byte> data)
    {
        Span<int> counts = stackalloc int[256];
        foreach (byte b in data) counts[b]++;
        double total = data.Length, bits = 0;
        foreach (int c in counts) if (c > 0) { double p = c / total; bits -= p * Math.Log2(p); }
        return bits;
    }

    private static double Entropy(string text)
    {
        var counts = new Dictionary<char, int>();
        foreach (char c in text) counts[c] = counts.GetValueOrDefault(c) + 1;
        double bits = 0;
        foreach (int c in counts.Values) { double p = c / (double)text.Length; bits -= p * Math.Log2(p); }
        return bits;
    }

    private static string Readable(string className) => className.Replace('/', '.');

    // Text from inside a JAR shown in the window: one line, no control characters, bounded.
    internal static string Clean(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        string flat = new(text.Select(c => char.IsControl(c) || c is '\u202E' or '\u202D' or '\u200B' ? ' ' : c).ToArray());
        flat = Regex.Replace(flat, @"\s+", " ").Trim();
        return flat.Length <= 160 ? flat : flat[..159] + "…";
    }

    private static string? Short(string? text)
    {
        string cleaned = Clean(text);
        return cleaned.Length == 0 ? null : cleaned.Length > 80 ? cleaned[..80] : cleaned;
    }
}

internal enum Signal
{
    KnownMalwareFile, MalwarePackage, MalwareString, InjectedMethod,
    Network, Upload, RunsProcess, ShellString, ShellCommand, MaliciousCommand, LoadsCode, UnpacksCode, RemoteCode, Decodes, Native,
    Reflection, SessionAccess, SessionHandshake, MojangAuth, SecretPath, GameAccounts, ExfilHost, Persistence, AnalysisTools, HardwareId, JarWriter, ScreenCapture,
    Clipboard, Keylogger, Webcam,
    EncryptedClass, MalformedClass, DisguisedClass, DisguisedArchive, EncryptedBlob, BundledExecutable, BundledNative, JavaAgent, MainClass,
    DuplicateEntries, RepeatedFiles, UnsafeEntryName, PrefixedData, OddNestedJar, NoMetadata, BadMetadata, BigInitializer,
    ObfuscatedNames, ScrambledNames, HiddenCalls, EncryptedStrings, NoDebugInfo, ObfuscatorMarker
}

// Evidence per signal, a few examples each, plus sub-kinds (which secrets, which kinds of host).
internal sealed class Signals
{
    internal sealed class Entry
    {
        public readonly List<string> Evidence = [];
        public readonly HashSet<string> Kinds = new(StringComparer.Ordinal);
        public int Count;
    }

    private readonly Dictionary<Signal, Entry> found = [];
    private const int Examples = 6;

    public Entry Add(Signal signal, string evidence)
    {
        if (!found.TryGetValue(signal, out var entry)) found[signal] = entry = new Entry();
        if (!entry.Evidence.Contains(evidence))
        {
            entry.Count++;
            if (entry.Evidence.Count < Examples) entry.Evidence.Add(evidence);
        }
        return entry;
    }

    public bool Has(Signal signal) => found.ContainsKey(signal);
    public bool Has(Signal signal, string wherePrefix) => found.TryGetValue(signal, out var e) && e.Evidence.Any(x => x.StartsWith(wherePrefix + ":", StringComparison.Ordinal));
    public bool HasKind(Signal signal, string kind) => found.TryGetValue(signal, out var e) && e.Kinds.Contains(kind);
    public IReadOnlyList<string> Evidence(Signal signal) => found.TryGetValue(signal, out var e) ? e.Evidence : [];
    public int Count(Signal signal) => found.TryGetValue(signal, out var e) ? e.Count : 0;
    public IEnumerable<string> Kinds(Signal signal) => found.TryGetValue(signal, out var e) ? e.Kinds : [];
    public IEnumerable<Signal> All => found.Keys;
}
