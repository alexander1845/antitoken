using System.Text.RegularExpressions;

namespace TokenVault.Packs;

// Indicators of known Minecraft malware, plus the strings and hosts that stealers use. Every hash, host and name in
// the known-malware lists is quoted from a published investigation; nothing is guessed. Indicators are historical:
// the servers are long gone, but infected copies of those jars still circulate.
internal static class ThreatIntel
{
    // fractureiser (June 2023): https://github.com/trigram-mrp/fractureiser/blob/main/docs/tech.md
    // Stage 0 infected mods (SHA-1, one listed value is SHA-256), stage 1 dl.jar, stage 2 lib.jar/libWebGL64.jar, stage 3 client.jar.
    private static readonly HashSet<string> KnownHashes = new(StringComparer.OrdinalIgnoreCase)
    {
        "33677ca0e4c565b1f34baa74a79c09a3b690bf41", "2db855a7f40c015f8c9ca7cbab69e1f1aafa210b",
        "284a4449e58868036b2bafdfb5a210fd0480ef4a", "0c6576bdc6d1b92d581c18f3a150905ad97fa080",
        "c55c3e9d6a4355f36b0710ab189d5131a290df26", "32536577d5bb074abd493ad98dc12ccc86f30172",
        "a4b6385d1140c111549d95eab25cb51922eefba2", "dc43c4685c3f47808ac207d1667cc1eb915b2d82",
        "52d08736543a240b0cbbbf2da03691ae525bb119", "6ec85c8112c25abe4a71998eb32480d266408863",
        "c2d0c87a1fe99e3c44a52c48d8bcf65a67b3e9a5", "e299bf5a025f5c3fff45d017c3c2f467fa599915",
        "1d1aaccdc13244e980c0c024610ecc77ea2674a33a52129edf1bb4ce3b2cc2fc"
    };

    public static bool IsKnownHash(string hex) => KnownHashes.Contains(hex);

    // Packages of the fractureiser client and injector, and the stage 3b C&C hosts and stage 2 persistence names.
    public static readonly string[] MalwarePackages = ["dev/neko/nekoclient/", "dev/neko/nekoinjector/"];
    public static readonly string[] MalwareStrings =
    [
        "85.217.144.130", "107.189.3.101", "files-8ie.pages.dev", "connect.skyrage.de", "skyrage.de/qqqqqqqqq",
        "95.214.27.172", "MicrosoftEdgeUpdateTaskMachineVM", "microsoft-vm-core", "libWebGL64.jar", "vmd-gnu", "neko.run"
    ];

    // Stage 0 adds a static method named "_" plus 32 hex digits to the mod's main class, which loads the next stage.
    public static readonly Regex InjectedMethod = new("^_[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    // ---------- Hosts that receive stolen data or serve follow-up payloads

    public enum HostKind { None, DiscordWebhook, Telegram, ChatTemplate, Paste, PasteTemplate, FileDrop, FileUpload, Tunnel, Catcher, IpAddress }

    private static readonly Regex Url = new(@"(?i)\b(?:https?|wss?|ftp)://([a-z0-9.\-]+|\[[0-9a-f:]+\])(?::(\d{1,5}))?(/[^\s""'<>]*)?",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
    private static readonly Regex IpPort = new(@"\b((?:\d{1,3}\.){3}\d{1,3}):(\d{2,5})\b", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));

    private static readonly string[] PasteHosts = ["pastebin.com", "paste.ee", "hastebin.com", "rentry.co", "rentry.org", "controlc.com", "justpaste.it", "ghostbin.", "pastebin.pl"];
    private static readonly string[] FileDropHosts = ["transfer.sh", "file.io", "gofile.io", "anonfiles.", "catbox.moe", "filebin.net", "bashupload.com", "temp.sh", "0x0.st", "uguu.se"];
    // Where these sites receive files. Nothing can be downloaded from there, so it is no hiding place for a next stage.
    private static readonly string[] UploadAddresses = ["catbox.moe/user/api.php", "litterbox.catbox.moe/resources/internals/api.php", "upload.gofile.io/", "api.gofile.io/upload"];
    private static readonly string[] TunnelHosts = ["ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "duckdns.org", "ddns.net", "no-ip.org", "no-ip.biz", "hopto.org", "serveo.net", "localhost.run", "portmap.io", "loca.lt", "zapto.org"];
    private static readonly string[] CatcherHosts = ["webhook.site", "requestbin.", "pipedream.net", "beeceptor.com", "interact.sh", "oast.", "burpcollaborator.net", "canarytokens."];

    public static IEnumerable<(HostKind Kind, string Text)> Hosts(string text)
    {
        if (text.Length > 4096) text = text[..4096];
        MatchCollection urls;
        try { urls = Url.Matches(text); }
        catch (RegexMatchTimeoutException) { yield break; }
        foreach (Match match in urls)
        {
            string host = match.Groups[1].Value.ToLowerInvariant();
            string path = match.Groups[3].Value;
            var kind = Classify(host, path);
            if (kind != HostKind.None) yield return (kind, match.Value);
        }
        MatchCollection pairs;
        try { pairs = IpPort.Matches(text); }
        catch (RegexMatchTimeoutException) { yield break; }
        foreach (Match match in pairs)
            if (IsPublicIp(match.Groups[1].Value) && !text.Contains("://" + match.Value, StringComparison.Ordinal))
                yield return (HostKind.IpAddress, match.Value);
    }

    // Where a value goes in when the text is put together: Java's own marks for "a" + b, and the usual written ones.
    private static readonly Regex Placeholder = new(@"[\u0001\u0002]|%s|\{\}", RegexOptions.CultureInvariant);

    private static HostKind Classify(string host, string path)
    {
        bool Is(string domain) => host == domain || host.EndsWith("." + domain, StringComparison.Ordinal) ||
            domain.EndsWith('.') && (host.StartsWith(domain, StringComparison.Ordinal) || host.Contains("." + domain, StringComparison.Ordinal));
        // An address with an id and a secret posts to one chat the author chose. Without them it is the pattern every Discord
        // library and chat bridge contains, filled in with the address the player sets.
        if ((Is("discord.com") || Is("discordapp.com")) && Regex.IsMatch(path, @"(?i)^/api/(v\d+/)?webhooks/"))
            return Regex.IsMatch(path, @"(?i)^/api/(v\d+/)?webhooks/\d+/[\w-]") ? HostKind.DiscordWebhook : HostKind.ChatTemplate;
        if (Is("api.telegram.org") && path.StartsWith("/bot", StringComparison.OrdinalIgnoreCase))
            return Regex.IsMatch(path, @"(?i)^/bot\d+:[\w-]") ? HostKind.Telegram : HostKind.ChatTemplate;
        if (UploadAddresses.Any(u => (host + path).StartsWith(u, StringComparison.OrdinalIgnoreCase))) return HostKind.FileUpload;
        // "https://pastebin.com/raw/" alone names no paste: mods that show text from a link you enter recognise the site by it.
        if (PasteHosts.Any(Is)) return Placeholder.Replace(path, "").Trim('/').ToLowerInvariant() is "" or "raw" or "raw.php" or "r" or "api" ? HostKind.PasteTemplate : HostKind.Paste;
        if (FileDropHosts.Any(Is)) return HostKind.FileDrop;
        if (TunnelHosts.Any(Is)) return HostKind.Tunnel;
        if (CatcherHosts.Any(Is)) return HostKind.Catcher;
        if (IsPublicIp(host)) return HostKind.IpAddress;
        return HostKind.None;
    }

    // A dotted quad that isn't private, loopback, link-local or a version number in disguise (1.20.1.0).
    public static bool IsPublicIp(string text)
    {
        var parts = text.Split('.');
        if (parts.Length != 4 || parts.Any(p => p.Length is 0 or > 3 || !p.All(char.IsAsciiDigit) || p.Length > 1 && p[0] == '0')) return false;
        var b = parts.Select(int.Parse).ToArray();
        if (b.Any(x => x > 255)) return false;
        return !(b[0] is 0 or 10 or 127 || b[0] >= 224 || b[0] == 169 && b[1] == 254 || b[0] == 172 && b[1] is >= 16 and <= 31 ||
                 b[0] == 192 && b[1] == 168 || b[0] == 100 && b[1] is >= 64 and <= 127 || b[0] < 10 && b[1] < 30 && b[2] < 30 && b[3] < 30);
    }

    // ---------- Saved sign-ins and personal data that no Minecraft mod needs to open

    public enum SecretKind { MinecraftLauncher, Browser, Discord, CryptoWallet, OtherApp }

    private static readonly (SecretKind Kind, string[] AllOf)[] Secrets =
    [
        (SecretKind.MinecraftLauncher, ["launcher_accounts"]),
        (SecretKind.MinecraftLauncher, ["launcher_msa_credentials"]),
        (SecretKind.MinecraftLauncher, ["microsoft_accounts.json"]),
        (SecretKind.MinecraftLauncher, ["tlauncherprofiles"]),
        (SecretKind.MinecraftLauncher, ["tlauncher_profiles"]),
        (SecretKind.MinecraftLauncher, [".lunarclient", "accounts"]),
        (SecretKind.MinecraftLauncher, [".feather", "accounts"]),
        (SecretKind.MinecraftLauncher, ["prismlauncher", "accounts.json"]),
        (SecretKind.MinecraftLauncher, ["polymc", "accounts.json"]),
        (SecretKind.MinecraftLauncher, ["multimc", "accounts.json"]),
        (SecretKind.MinecraftLauncher, ["badlion", "accounts"]),
        // Chrome's password file as a whole path segment, not the words in a sentence.
        (SecretKind.Browser, ["\nlogin data\n"]),
        (SecretKind.Browser, ["\\login data"]),
        (SecretKind.Browser, ["/login data"]),
        (SecretKind.Browser, ["local state", "encrypted_key"]),
        (SecretKind.Browser, ["logins.json", "key4.db"]),
        (SecretKind.Browser, ["google\\chrome\\user data"]),
        (SecretKind.Browser, ["google/chrome/user data"]),
        (SecretKind.Browser, ["bravesoftware"]),
        (SecretKind.Browser, ["opera software"]),
        (SecretKind.Browser, ["yandexbrowser"]),
        (SecretKind.Browser, ["microsoft\\edge\\user data"]),
        (SecretKind.Browser, ["mozilla\\firefox\\profiles"]),
        (SecretKind.Discord, ["discord", "leveldb"]),
        (SecretKind.Discord, ["discord", "local storage"]),
        // The profile folders of Discord's test builds. "com.discordapp.DiscordCanary" is only
        // the Flatpak id that Rich Presence libraries use to find Discord's socket, and the bare word is their name for it.
        (SecretKind.Discord, ["\ndiscordcanary\n", "appdata"]),
        (SecretKind.Discord, ["\\discordcanary"]),
        (SecretKind.Discord, ["/discordcanary"]),
        (SecretKind.Discord, ["\ndiscordptb\n", "appdata"]),
        (SecretKind.Discord, ["\\discordptb"]),
        (SecretKind.Discord, ["/discordptb"]),
        // Discord marks an encrypted token with a joke: the id of a famous music video and a colon. Without the colon it is
        // usually just a link to the video.
        (SecretKind.Discord, ["dqw4w9wgxcq:"]),
        (SecretKind.Discord, ["\ndqw4w9wgxcq\n", "leveldb"]),
        (SecretKind.Discord, ["\ndqw4w9wgxcq\n", "local state"]),
        (SecretKind.Discord, ["[\\w-]{24"]),
        (SecretKind.Discord, ["mfa\\.[\\w-]{84"]),
        (SecretKind.CryptoWallet, ["wallet.dat"]),
        (SecretKind.CryptoWallet, ["exodus.wallet"]),
        (SecretKind.CryptoWallet, ["electrum", "wallets"]),
        (SecretKind.CryptoWallet, ["nkbihfbeogaeaoehlefnkodbefgpgknn"]),
        (SecretKind.CryptoWallet, ["ethereum", "keystore"]),
        (SecretKind.OtherApp, ["telegram desktop", "tdata"]),
        (SecretKind.OtherApp, ["loginusers.vdf"]),
        (SecretKind.OtherApp, ["filezilla", "recentservers.xml"]),
        (SecretKind.OtherApp, ["filezilla", "sitemanager.xml"]),
        (SecretKind.OtherApp, [".ssh", "id_rsa"]),
    ];

    // Matched against the strings of related classes together (lower case, one per line, starting with a line break), so
    // a path split across constants still counts. Never against a whole JAR: unrelated words from unrelated libraries
    // ("multimc" in one, "accounts.json" in another) would add up to a path that no code contains.
    public static IEnumerable<(SecretKind Kind, string Evidence)> SecretPaths(string stringsLower)
    {
        foreach (var (kind, parts) in Secrets)
            if (parts.All(p => stringsLower.Contains(p, StringComparison.Ordinal)))
                yield return (kind, string.Join(" + ", parts.Select(p => p.Trim('\n', '\\', '/'))));
    }

    // SSH and Git libraries name the default key files. That says nothing about the mod bundling them.
    private static readonly string[] SshLibraries = ["org/eclipse/jgit/", "com/jcraft/jsch/", "org/apache/sshd/", "net/schmizz/sshj/"];
    public static bool IsSshLibrary(string className) => SshLibraries.Any(p => className.StartsWith(p, StringComparison.Ordinal));

    // ---------- Commands

    // Command lines that download and run something, hide a file or disable protection. Always reported, wherever they appear.
    public static readonly string[] MaliciousCommands =
    [
        "invoke-webrequest", "downloadstring(", "downloadfile(", "certutil -urlcache", "certutil.exe -urlcache", "bitsadmin /transfer", "mshta ", "mshta.exe",
        "regsvr32 /s /n /u /i:", "add-mppreference", "set-mppreference", "vssadmin delete", "attrib +h +s", "| bash", "|bash",
        "chmod +x /tmp", "curl -s http", "wget -q", "-windowstyle hidden", "-w hidden"
    ];

    // PowerShell takes a script as Base64, which is also the usual way around its quoting rules. It hides something only when
    // the script itself is in the file as Base64 instead of readable text.
    private static readonly Regex EncodedScript = new(@"(?i)powershell(\.exe)?\b.*\s-e(c|nc|ncodedcommand)?\s+[""']?[a-z0-9+/]{4,}", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
    public static bool HasEncodedScript(string text)
    {
        try { return text.Length < 256 * 1024 && EncodedScript.IsMatch(text); }
        catch (RegexMatchTimeoutException) { return true; }
    }
    public static bool TakesEncodedScript(string lower) => lower.Trim() is "-encodedcommand" or "-enc" or "-ec" || lower.Contains("-encodedcommand", StringComparison.Ordinal) ||
        lower.Contains("powershell", StringComparison.Ordinal) && lower.Contains(" -enc", StringComparison.Ordinal);

    // Running text as a script is ordinary; running text that was just downloaded or decoded is not.
    public static readonly string[] RunsText = ["invoke-expression", "iex(", "iex (", "| iex", "|iex"];
    public static readonly string[] FetchesText = ["http://", "https://", "webclient", "invoke-restmethod", "frombase64string", "downloaddata"];

    // Ways to start a shell. Fine in a few legitimate tools, so these only count together with process creation.
    public static readonly string[] Shells =
        ["cmd.exe", "cmd /c", "powershell", "pwsh", "/bin/sh", "/bin/bash", "wscript", "cscript", "osascript", "schtasks", "reg add", "reg.exe", "taskkill"];

    public static readonly string[] Persistence =
    [
        "start menu\\programs\\startup", "start menu/programs/startup", "currentversion\\run", "schtasks /create", "schtasks.exe /create",
        "library/launchagents", ".config/autostart", "/etc/systemd/system", ".config/systemd/user", "crontab -", "/etc/cron", "/etc/rc.local", ".bashrc"
    ];

    public static readonly string[] AnalysisTools =
    [
        "vboxservice", "vboxtray", "vmtoolsd", "vmwaretray", "qemu-ga", "wireshark", "procmon", "processhacker", "fiddler", "httpdebugger",
        "x64dbg", "ollydbg", "ida64", "dnspy", "recaf", "jd-gui", "bytecode-viewer", "-agentlib:jdwp", "sbiedll", "wdagutilityaccount"
    ];

    public static readonly string[] HardwareIds =
        ["wmic csproduct", "win32_computersystemproduct", "machineguid", "software\\microsoft\\cryptography", "wmic bios", "wmic diskdrive", "/etc/machine-id", "ioplatformuuid"];

    public static readonly string[] Obfuscators =
    [
        "allatori", "zelix", "klassmaster", "stringer java obfuscator", "branchlock", "skidfuscator", "paramorphism", "radon obfuscator",
        "bozar", "superblaues", "qprotect", "binscure", "obzcure", "jnic/jnicloader"
    ];

    // Well-known libraries mods bundle. Inside these packages only the most specific indicators count (webhooks, saved
    // sign-ins, known malware); generic abilities such as networking or starting processes are what libraries are for.
    public static readonly string[] Libraries =
    [
        "kotlin/", "kotlinx/", "org/jetbrains/", "com/google/", "org/apache/", "io/netty/", "org/lwjgl/", "com/sun/jna/", "oshi/",
        "org/slf4j/", "ch/qos/logback/", "org/objectweb/asm/", "org/spongepowered/", "net/fabricmc/", "com/llamalad7/", "org/yaml/",
        "com/fasterxml/", "okhttp3/", "okio/", "org/sqlite/", "com/mojang/", "org/joml/", "it/unimi/", "com/electronwill/", "org/json/",
        "javassist/", "net/bytebuddy/", "org/codehaus/", "groovy/", "scala/", "clojure/", "com/github/benmanes/", "io/github/classgraph/",
        "org/luaj/", "org/mozilla/", "org/graalvm/", "com/oracle/", "org/openjdk/", "jdk/nashorn/", "org/bouncycastle/", "com/jcraft/",
        "org/eclipse/", "org/intellij/", "javax/", "jakarta/", "com/ibm/icu/", "net/kyori/", "org/tukaani/", "com/github/luben/",
        "io/github/spair/", "dev/architectury/", "me/shedaniel/", "org/quiltmc/", "net/neoforged/", "net/minecraftforge/", "cpw/mods/"
    ];

    public static bool IsLibrary(string className) => Libraries.Any(p => className.StartsWith(p, StringComparison.Ordinal));
}
