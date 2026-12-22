namespace TokenVault.Packs;

// Turns what a JAR contains into findings a player can act on. Most single abilities are ordinary (plenty of mods go
// online, read files or use reflection), so severity comes from combinations: reading your sign-in is a question,
// reading it and having somewhere to send it is how account stealers work.
internal static class ScanRules
{
    private const string StandIn =
        " Token Vault only gives the game a stand-in sign-in, so this can't take your account while you play here, but in another launcher it could.";

    public static List<ScanFinding> Evaluate(Signals s, IReadOnlyList<string> problems)
    {
        var findings = new List<ScanFinding>();
        void Add(string code, Severity severity, string title, string explanation, string advice, params Signal[] evidence) =>
            findings.Add(new(code, severity, title, explanation, advice, evidence.SelectMany(s.Evidence).Distinct().Take(8).ToList()));

        bool canSend = s.Has(Signal.Network) || s.Has(Signal.Upload) || s.Has(Signal.ExfilHost);
        bool exfilHost = s.HasKind(Signal.ExfilHost, nameof(ThreatIntel.HostKind.DiscordWebhook)) ||
                         s.HasKind(Signal.ExfilHost, nameof(ThreatIntel.HostKind.Telegram)) ||
                         s.HasKind(Signal.ExfilHost, nameof(ThreatIntel.HostKind.ChatTemplate)) ||
                         s.HasKind(Signal.ExfilHost, nameof(ThreatIntel.HostKind.Catcher));
        bool stealsSomething = s.Has(Signal.SessionAccess) || s.Has(Signal.SessionHandshake) || s.Has(Signal.SecretPath) || s.Has(Signal.GameAccounts) || s.Has(Signal.ScreenCapture) || s.Has(Signal.Keylogger) || s.Has(Signal.Webcam);

        // ---------- Known malware
        if (s.Has(Signal.KnownMalwareFile))
            Add("known-malware", Severity.Critical, "This is a known malware file",
                "Its fingerprint matches a file from the fractureiser attack, which spread through infected Minecraft mods in 2023 and stole " +
                "browser passwords, Discord and Microsoft sign-ins, and cryptocurrency.",
                "Delete it, and don't run it in any launcher. If you already ran it outside Token Vault, scan your PC with antivirus and change your passwords.",
                Signal.KnownMalwareFile);
        if (s.Has(Signal.MalwarePackage) || s.Has(Signal.MalwareString) || s.Has(Signal.InjectedMethod) && s.Has(Signal.LoadsCode))
            Add("fractureiser", Severity.Critical, "Contains fractureiser malware code",
                "Parts of this file match the published description of fractureiser: its code, its servers or the hidden loader it injected into mods. " +
                "Infected copies of popular mods still circulate on reupload sites.",
                "Delete it and download the mod again from its official Modrinth or CurseForge page. If you ran it outside Token Vault, scan your PC with antivirus.",
                Signal.MalwarePackage, Signal.MalwareString, Signal.InjectedMethod);
        else if (s.Has(Signal.InjectedMethod))
            Add("injected-loader", Severity.High, "Has a hidden method in the style of injected malware",
                "A method named with an underscore and 32 random characters is how fractureiser hid its loader inside real mods. Legitimate mods don't name methods this way.",
                "Get the mod from its official page instead and compare. Don't run this copy.", Signal.InjectedMethod);

        // ---------- Stealing
        if (s.Has(Signal.SessionAccess))
        {
            if (canSend)
                Add("session-exfil", Severity.High, "Reads your Minecraft sign-in and can send data online",
                    "This mod reads the game's sign-in token and also contains code that connects to the internet. Together, that is exactly how most Minecraft account stealers work." + StandIn,
                    "Don't run it unless you know why it needs your sign-in. Account switchers and a few chat or skin mods read it legitimately; most mods never touch it.",
                    Signal.SessionAccess, Signal.ExfilHost, Signal.Upload, Signal.Network);
            else
                Add("session-read", Severity.Medium, "Reads your Minecraft sign-in",
                    "This mod reads the game's sign-in token. Very few mods need it: account switchers do, ordinary gameplay and performance mods don't." + StandIn,
                    "Check that the mod's purpose explains this.", Signal.SessionAccess);
        }
        else if (s.Has(Signal.SessionHandshake))
            Add("session-handshake", Severity.Medium, "Uses your Minecraft sign-in to prove who you are",
                "This mod passes the game's sign-in token to Mojang's own check, the one used when you join a server. Mods do this to log you in to their website " +
                "or chat without a password, and the website never gets the token." + StandIn,
                "Normal for mods with online features. Check that the mod's page mentions them.", Signal.SessionHandshake);
        if (s.Has(Signal.GameAccounts))
            Add("game-accounts", Severity.High, "Looks for saved Minecraft sign-ins",
                "This mod names files where launchers and account mods keep your Minecraft accounts. Account managers open them to list your accounts; stealers open them to take them. " +
                "In Token Vault the game's sandbox can't open other launchers' files, but in another launcher it could.",
                "Don't run it unless managing accounts is what the mod is for and you got it from its official page.", Signal.GameAccounts);
        if (s.Has(Signal.SecretPath))
        {
            var kinds = s.Kinds(Signal.SecretPath).ToHashSet();
            string what = string.Join(", ", new[]
            {
                kinds.Contains(nameof(ThreatIntel.SecretKind.Browser)) ? "web browser passwords and cookies" : null,
                kinds.Contains(nameof(ThreatIntel.SecretKind.Discord)) ? "your Discord sign-in" : null,
                kinds.Contains(nameof(ThreatIntel.SecretKind.CryptoWallet)) ? "cryptocurrency wallets" : null,
                kinds.Contains(nameof(ThreatIntel.SecretKind.OtherApp)) ? "other apps' saved sign-ins" : null
            }.Where(x => x is not null));
            Add("secrets", Severity.High, "Looks for your saved passwords and sign-ins",
                $"This mod contains the file locations of {what}. No Minecraft mod has a reason to open them; info stealers do. " +
                "In Token Vault the game's sandbox can't open these files, but in another launcher it could.",
                "Don't run it. If you ran it outside Token Vault, change the affected passwords, sign out of Discord everywhere, and scan your PC.",
                Signal.SecretPath);
        }
        if (s.Has(Signal.ExfilHost))
        {
            var kinds = s.Kinds(Signal.ExfilHost).ToHashSet();
            if (kinds.Contains(nameof(ThreatIntel.HostKind.DiscordWebhook)) || kinds.Contains(nameof(ThreatIntel.HostKind.Telegram)))
                Add("webhook", stealsSomething ? Severity.High : Severity.Medium, "Can post data to a Discord or Telegram chat",
                    "This mod contains a Discord webhook or Telegram bot address. Anything sent there lands in someone's chat. Stealers use these to collect " +
                    "stolen sign-ins because they're free and anonymous. A few mods use webhooks for crash reports or server chat bridges.",
                    stealsSomething ? "Don't run it: it also reads data that would be worth stealing." : "Check whether the mod's description mentions Discord or Telegram features.",
                    Signal.ExfilHost);
            else if (kinds.Contains(nameof(ThreatIntel.HostKind.ChatTemplate)))
                Add("chat-template", stealsSomething ? Severity.High : Severity.Low, "Can post to a Discord or Telegram chat you choose",
                    "This mod can send messages to a Discord webhook or Telegram bot, but contains no address of its own. Chat bridges work like this: you enter the address in their settings.",
                    stealsSomething ? "Be careful: it also reads data that would be worth stealing, and the address may be put together while it runs." : "Fine for mods that connect to Discord or Telegram.",
                    Signal.ExfilHost);
            // Three codes for one finding, because being published or widely used answers them differently (see ApplyOrigin).
            if (kinds.Contains(nameof(ThreatIntel.HostKind.IpAddress)) || kinds.Contains(nameof(ThreatIntel.HostKind.Tunnel)) || kinds.Contains(nameof(ThreatIntel.HostKind.Catcher)))
                Add(stealsSomething ? "raw-host-theft" : s.Has(Signal.LoadsCode) ? "raw-host-code" : "raw-host",
                    stealsSomething || s.Has(Signal.LoadsCode) ? Severity.High : Severity.Medium, "Connects to an anonymous server",
                    "This mod contains a bare IP address or a tunnel or request-catching service (such as ngrok or webhook.site) instead of a normal website. " +
                    "Malware uses these to hide where it sends data and where it downloads more code from.",
                    "Be careful. Mods that connect to their own game server sometimes list its address, but most mods don't.", Signal.ExfilHost);
            if (kinds.Contains(nameof(ThreatIntel.HostKind.Paste)) || kinds.Contains(nameof(ThreatIntel.HostKind.FileDrop)))
                Add(s.Has(Signal.LoadsCode) || s.Has(Signal.RunsProcess) ? "paste-host-code" : "paste-host",
                    s.Has(Signal.LoadsCode) || s.Has(Signal.RunsProcess) ? Severity.High : Severity.Low, "Downloads from a paste or file-sharing site",
                    "This mod refers to a paste site or anonymous file host. Malware often keeps its next stage or its server address there so it can be changed later.",
                    "Check what the mod downloads. If it also loads code or starts programs, don't run it.", Signal.ExfilHost);
            else if (kinds.Contains(nameof(ThreatIntel.HostKind.PasteTemplate)))
                Add("paste-host", Severity.Low, "Can read text from a paste site",
                    "This mod recognises links to a paste site, but contains no link of its own. Mods that show text from a link you enter work like this.",
                    "Fine if the mod shows or loads text from links.", Signal.ExfilHost);
            if (kinds.Contains(nameof(ThreatIntel.HostKind.FileUpload)))
                Add("file-upload", stealsSomething ? Severity.High : Severity.Low, "Uploads files to a file-sharing site",
                    "This mod can upload files to an anonymous file-sharing site. Screenshot mods do this to give you a link to share. Stealers use the same sites to collect what they take.",
                    stealsSomething ? "Don't run it: it also reads data that would be worth stealing." : "Fine for mods that share screenshots or logs.", Signal.ExfilHost);
        }
        if (s.Has(Signal.ScreenCapture))
            Add("screenshots", canSend ? Severity.High : Severity.Low, "Takes screenshots of your whole screen",
                "This uses Java's desktop screen capture, which sees everything on your monitor, not just the game. Minecraft's own screenshots don't need it." +
                (canSend ? " It can also send data online." : ""),
                canSend ? "Don't run it unless you know why it needs this." : "Check that the mod's purpose explains this.", Signal.ScreenCapture);
        if (s.Has(Signal.Keylogger))
            Add("keylogger", canSend ? Severity.High : Severity.Medium, "Listens to every key you press",
                "This includes a global keyboard hook, which records keys typed in every program, including passwords in your browser.",
                "Don't run it unless you know exactly why it needs this.", Signal.Keylogger);
        if (s.Has(Signal.Webcam))
            Add("webcam", Severity.Medium, "Uses your webcam", "This includes a webcam library. Very few Minecraft mods have a reason to use a camera.",
                "Check that the mod's purpose explains this.", Signal.Webcam);
        if (s.Has(Signal.Clipboard))
            Add("clipboard", stealsSomething && canSend ? Severity.Medium : Severity.Info, "Reads your clipboard",
                "This reads the system clipboard, where copied passwords and crypto addresses end up. Some mods paste text legitimately." +
                " In Token Vault the sandbox blocks the clipboard unless you allow it.", "Fine for chat and editing mods; unusual otherwise.", Signal.Clipboard);
        if (s.Has(Signal.MojangAuth))
            Add("auth-servers", canSend && s.Has(Signal.SessionAccess) ? Severity.High : Severity.Low, "Talks to Microsoft or Mojang sign-in servers itself",
                "The game signs in by itself, so a mod rarely needs these addresses. Stealers use them to check that a stolen sign-in works.",
                "Fine for account switchers; unusual for anything else.", Signal.MojangAuth);

        // ---------- Running and loading code
        if (s.Has(Signal.MaliciousCommand))
            Add("malicious-command", Severity.High, "Contains commands that download or hide programs",
                "This mod contains command lines like those malware uses to download and run programs, hide files or switch off antivirus " +
                "(for example PowerShell with a hidden window or encoded command, certutil or bitsadmin downloads).",
                "Don't run it.", Signal.MaliciousCommand);
        if (s.Has(Signal.ShellCommand))
            Add("shell", Severity.High, "Runs commands on your computer",
                "This mod can start a command shell (such as cmd.exe, PowerShell or /bin/sh). That lets it do anything you can do on your PC, outside the game. " +
                "In Token Vault it would stay inside the sandbox.",
                "Don't run it unless the mod's purpose clearly needs it.", Signal.ShellCommand, Signal.ShellString);
        else if (s.Has(Signal.RunsProcess))
            Add("process", Severity.Low, "Can start other programs",
                "This mod can launch programs on your computer. Many mods do this harmlessly, for example to open a folder or web page.",
                "Usually fine. Look closer if other findings appear.", Signal.RunsProcess);
        if (s.Has(Signal.RemoteCode))
            Add("remote-code", Severity.High, "Downloads and runs code from the internet",
                "This mod can fetch program code while it's running and execute it. Whatever it downloads was never checked by Token Vault, Modrinth or anyone else, " +
                "and can change at any time. This is how fractureiser and most mod malware load their real payload.",
                "Don't run it unless it is a well-known mod that explains this (for example a scripting or plugin loader).", Signal.RemoteCode);
        if (s.Has(Signal.UnpacksCode))
            Add("hidden-code", Severity.High, "Unpacks hidden code",
                "This mod decodes or decrypts data and turns it into program code. The real code is hidden inside, so neither Token Vault nor a person reading the mod can see it.",
                "Don't run it.", Signal.UnpacksCode);
        else if (s.Has(Signal.LoadsCode) && !s.Has(Signal.RemoteCode))
            Add("dynamic-code", Severity.Low, "Creates program code while running",
                "This mod defines or loads classes on the fly. Libraries for mixins, scripting and performance do this legitimately.",
                "Usually fine on its own.", Signal.LoadsCode);
        if (s.Has(Signal.JarWriter))
            Add("modifies-jars", s.Has(Signal.Network) || s.Has(Signal.LoadsCode) ? Severity.High : Severity.Medium, "Can modify other JAR files",
                "This mod searches folders and writes JAR files. That's how fractureiser infected every other mod and Minecraft install on a PC. " +
                "Token Vault alerts you if a mod file changes, and the sandbox keeps the game out of your other folders.",
                "Don't run it unless it is a tool that is meant to build or patch JARs.", Signal.JarWriter);
        if (s.Has(Signal.Persistence))
            Add("persistence", Severity.High, "Tries to start itself with your computer",
                "This mod refers to Windows startup folders, the Run registry key, scheduled tasks or their macOS and Linux equivalents. " +
                "A Minecraft mod never needs to run when the game is closed; malware does, so it can keep stealing.",
                "Don't run it. If you ran it outside Token Vault, check your startup apps and scan your PC.", Signal.Persistence);
        if (s.Count(Signal.AnalysisTools) >= 2)
            Add("anti-analysis", canSend || s.Has(Signal.LoadsCode) ? Severity.High : Severity.Medium, "Checks whether it's being watched",
                "This mod looks for virtual machines, debuggers or network monitors. Malware does this to hide what it does from security researchers.",
                "Don't run it.", Signal.AnalysisTools);
        if (s.Has(Signal.HardwareId))
            Add("hardware-id", canSend ? Severity.Medium : Severity.Low, "Reads your computer's hardware ID",
                "This reads identifiers of your PC, such as its machine ID or network card address. Licensing and ban systems do this; so do stealers that tag their victims.",
                "Fine for anti-cheat or licensed mods; unusual otherwise.", Signal.HardwareId);
        if (s.Has(Signal.Native))
            Add("native", Severity.Info, "Loads native code", "Part of this mod is not Java, so Token Vault can't inspect it. Some performance and hardware mods need this.",
                "Fine for well-known mods.", Signal.Native);
        if (s.Has(Signal.Network) && !findings.Any(f => f.Code is "session-exfil" or "webhook" or "raw-host"))
            Add("network", Severity.Info, "Connects to the internet",
                "Many mods go online to check for updates, show capes or load content. Combined with other findings this matters more.",
                "Usually fine.", Signal.Network);

        // ---------- What's inside
        if (s.Has(Signal.DisguisedClass))
            Add("disguised-class", Severity.High, "Hides program code inside other files",
                "Some files that claim to be images, text or sounds are actually Java program code. Hiding code like this has no legitimate purpose.",
                "Don't run it.", Signal.DisguisedClass);
        if (s.Has(Signal.EncryptedClass))
            Add("encrypted-class", s.Has(Signal.LoadsCode) ? Severity.High : Severity.Medium, "Contains encrypted program files",
                "Some .class files aren't readable Java classes. They're probably encrypted and decrypted by a hidden loader when the game runs.",
                "Don't run it unless the author explains why.", Signal.EncryptedClass);
        if (s.Has(Signal.DisguisedArchive))
            Add("disguised-archive", Severity.Medium, "Hides an archive inside another file type",
                "A file named like an image or text file is really a ZIP or JAR archive, which could carry more code.", "Be careful.", Signal.DisguisedArchive);
        if (s.Has(Signal.EncryptedBlob))
            Add("encrypted-blob", s.Has(Signal.LoadsCode) || s.Has(Signal.Decodes) ? Severity.Medium : Severity.Low, "Contains a large encrypted-looking file",
                "A large data file looks completely random, as encrypted or packed data does. It may be harmless (a compressed asset) or a hidden payload.",
                "Look closer if other findings appear.", Signal.EncryptedBlob);
        if (s.Has(Signal.BundledExecutable))
            Add("executable", Severity.Medium, "Includes a program or script",
                "This mod carries Windows programs or scripts (.exe, .bat, .ps1, .vbs, .sh…). Minecraft mods run inside Java and don't need them.",
                "Find out why before running it.", Signal.BundledExecutable);
        if (s.Has(Signal.BundledNative))
            Add("native-library", Severity.Info, "Includes native libraries",
                "This mod ships .dll, .so or .dylib files. Some performance, audio and controller mods need these; Token Vault can't look inside them.",
                "Fine for well-known mods.", Signal.BundledNative);
        if (s.Has(Signal.JavaAgent))
            Add("java-agent", Severity.Medium, "Can act as a Java agent",
                "The JAR is set up to attach to Java and rewrite other code as it loads. Mods don't need this; profilers and cheats do.", "Be careful.", Signal.JavaAgent);
        if (s.Has(Signal.PrefixedData) || s.Has(Signal.DuplicateEntries) || s.Has(Signal.UnsafeEntryName))
            Add("archive-tricks", Severity.Medium, "The archive is built in an unusual way",
                "The JAR has extra data in front, the same file name twice, or file names that point outside the archive. These tricks make different tools see different contents.",
                "Download the mod again from its official page.", Signal.PrefixedData, Signal.DuplicateEntries, Signal.UnsafeEntryName);
        if (s.Has(Signal.RepeatedFiles))
            Add("repeated-files", Severity.Info, "Contains some files twice",
                "The same file is stored more than once, which happens when a build merges folders. None of the copies hides different program code.", "Fine.", Signal.RepeatedFiles);
        if (s.Has(Signal.OddNestedJar))
            Add("nested-jar", Severity.Info, "Contains other JAR files in unusual places",
                "Mods normally bundle their libraries under META-INF. These JARs were scanned too.", "Usually fine.", Signal.OddNestedJar);
        if (s.Has(Signal.MainClass))
            Add("program", Severity.Info, "Can also run as a program",
                "The JAR names a main class, so it can be started on its own by double-clicking. Some mods include an installer this way.",
                "Only double-click JARs from authors you trust.", Signal.MainClass);
        if (s.Has(Signal.NoMetadata))
            Add("not-a-mod", Severity.Low, "Doesn't look like a Minecraft mod",
                "This JAR doesn't have the description file a Fabric, Quilt, Forge or NeoForge mod (or a server plugin) needs. It may be a library, a tool, or something disguised as a mod.",
                "If it was sent to you as a mod, ask why it isn't one.", Signal.NoMetadata);
        if (s.Has(Signal.BadMetadata))
            Add("bad-metadata", Severity.Low, "Its mod description is broken", "The mod's description file couldn't be read, so its name and version are unknown.",
                "Download it again from its official page.", Signal.BadMetadata);

        // ---------- Obfuscation
        Signal[] strong = [Signal.ScrambledNames, Signal.HiddenCalls, Signal.EncryptedStrings, Signal.ObfuscatorMarker, Signal.MalformedClass];
        Signal[] weak = [Signal.ObfuscatedNames, Signal.NoDebugInfo, Signal.BigInitializer];
        int strongCount = strong.Count(s.Has), weakCount = weak.Count(s.Has);
        if (strongCount > 0 || weakCount >= 2)
            Add("obfuscated", strongCount >= 2 && (canSend || s.Has(Signal.LoadsCode)) ? Severity.High : Severity.Medium, "Heavily obfuscated",
                "The code has been deliberately scrambled so people and tools can't read it. That isn't malware by itself, but it hides what the mod does, " +
                "so a clean result here means much less. Modrinth doesn't allow obfuscated mods, and well-known mods rarely are.",
                "Only run it if you trust the author and got it from their official page.", [.. strong, .. weak]);
        else if (weakCount == 1)
            Add("partly-obfuscated", Severity.Low, "Partly obfuscated",
                "Some code is harder to read than usual (short names, missing debug information or a large start-up block). Size-reducing tools do this too.",
                "Usually fine.", weak);

        foreach (string problem in problems.Distinct().Take(3))
            findings.Add(new("incomplete", Severity.Medium, "Not everything could be checked",
                problem + " Parts Token Vault couldn't read could contain anything.",
                "Download a fresh copy from the official page and scan again.", []));

        return findings.OrderByDescending(f => f.Severity).ToList();
    }

    // ---------- Files confirmed to be exactly what their author published on Modrinth

    // The most a finding can count for once nobody can have tampered with the file. These are abilities that published mods
    // openly use; what stays out is what only malware does (saved passwords, hidden or downloaded code, commands that hide
    // or download programs, starting with Windows, known malware), because a bad mod can be published there too.
    private static readonly Dictionary<string, Severity> Published = new(StringComparer.Ordinal)
    {
        ["session-exfil"] = Severity.Medium, ["file-upload"] = Severity.Medium, // still worth asking why, whoever published it
        ["session-read"] = Severity.Low, ["session-handshake"] = Severity.Low, ["auth-servers"] = Severity.Low,
        ["shell"] = Severity.Low, ["modifies-jars"] = Severity.Low, ["executable"] = Severity.Low, ["java-agent"] = Severity.Low,
        ["raw-host"] = Severity.Low, ["chat-template"] = Severity.Low, // alone; combined with loading code or an anonymous server that gets your data it has another code
        ["hardware-id"] = Severity.Low, ["clipboard"] = Severity.Low, ["archive-tricks"] = Severity.Low,
        ["process"] = Severity.Info, ["dynamic-code"] = Severity.Info, ["partly-obfuscated"] = Severity.Info, ["not-a-mod"] = Severity.Info
    };

    // Handling Minecraft accounts is the whole purpose of some mods, and code can't show whether they mean well. What tells
    // them apart is that many people have run this exact file for a while without it being taken down (ModOrigin.Established).
    // The same goes for a bare address or a paste link in a mod that also loads code or starts programs somewhere else.
    // No mod is listed by name. Passwords, Discord and wallets aren't here: no number of downloads explains those.
    private static readonly string[] SettledByUse = ["session-exfil", "game-accounts", "raw-host-code", "paste-host-code"];

    // What only being established would settle.
    public static IReadOnlyList<ScanFinding> Unsettled(IEnumerable<ScanFinding> findings) =>
        findings.Where(f => f.Severity >= Severity.Medium && SettledByUse.Contains(f.Code)).ToList();

    // Nothing new: every such finding was in the older file too, for the same reasons. The class it is in may differ.
    public static bool SameAs(IReadOnlyList<ScanFinding> now, IReadOnlyList<ScanFinding> before)
    {
        static string Reason(string evidence) => evidence[(evidence.LastIndexOf(": ", StringComparison.Ordinal) + 1)..].Trim();
        return now.All(f => before.FirstOrDefault(b => b.Code == f.Code) is { } old && f.Evidence.Select(Reason).ToHashSet().IsSubsetOf(old.Evidence.Select(Reason)));
    }

    public static void ApplyOrigin(ScannedFile file)
    {
        if (file.Origin is not { } origin) return;
        file.Findings = file.Findings.Select(f =>
        {
            Severity most = origin.Established && SettledByUse.Contains(f.Code) ? Severity.Low : Published.GetValueOrDefault(f.Code, Severity.Critical);
            return f.Severity <= most ? f : f with
            {
                Severity = most,
                Advice = most == Severity.Medium ? f.Advice
                    : "This is the exact file its author published on Modrinth, and mods there do this openly. Check the mod's page if it surprises you."
            };
        }).OrderByDescending(f => f.Severity).ToList();
    }
}
