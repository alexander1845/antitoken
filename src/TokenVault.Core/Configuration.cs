using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace TokenVault.Core;

public sealed class Configuration
{
    // Empty: use the built-in public sign-in app (see AuthenticationDefaults). Publishers set their own.
    public string ClientId { get; set; } = "";
    public bool UseDeviceCode { get; set; }
    public int OAuthPort { get; set; } = 25597;
    public int HttpsPort { get; set; } = 25599;
    // The servers the player approved, by typing them into Token Vault or by pressing Join in its window. Token Vault
    // signs in to no other server without asking first (see JoinApprovals).
    public List<ServerEntry> Servers { get; set; } = [];
    public const int MaxServers = 100;
    // Token Vault's own game install (versions/, libraries/, assets/, runtime/). Fixed, never the official launcher's
    // .minecraft (whose root holds that launcher's sign-in files), and not persisted, so old settings can't move it.
    [JsonIgnore] public string MinecraftDirectory { get; set; } = Path.Combine(AppPaths.GameRoot, "Minecraft");
    public string JavaPath { get; set; } = ""; // Empty: the Java runtime Token Vault installs
    public string SelectedInstance { get; set; } = "";
    public int MemoryMb { get; set; } = 4096;
    public int SessionMinutes { get; set; } = 240;
    public bool AllowClipboard { get; set; }
    // Ask in Token Vault's window before every server join, so a mod can't quietly join as you.
    public bool ConfirmJoins { get; set; } = true;
    // Serve the 1.19+ chat-signing key to the game. Many servers (vanilla's default "enforce-secure-profile") require it,
    // but any mod can copy the key and sign chat as you until it expires (about two days). Off: unsigned chat only.
    public bool AllowChatSigning { get; set; } = true;
    // Look for a newer Token Vault on GitHub and install it after its signature checks out.
    public bool CheckForUpdates { get; set; } = true;
    // Check an instance's mods before every launch (only new or changed files are inspected) and warn when a mod file
    // changes without Token Vault changing it.
    public bool ScanBeforePlay { get; set; } = true;
    // Let the mod scanner send file fingerprints and mod ids to Modrinth to verify files and spot modified copies.
    public bool ScanWithModrinth { get; set; } = true;
    // The first-run introduction (security, sandbox setup, sign-in) has been shown and finished.
    public bool OnboardingCompleted { get; set; }
    // Anonymous usage statistics. null: the player hasn't been asked yet (treated as off).
    public bool? ShareUsageStatistics { get; set; }
    // Random, per-install identifier for usage statistics. Never derived from the account or the PC.
    public string InstallId { get; set; } = "";
    public bool RememberSignIn { get; set; } = true;
    // Window colours: "dark" (the default, also on first launch), "light", or "system" to follow Windows.
    public string Theme { get; set; } = "dark";
    // Last window size, restored on the next start. 0: the default size. Purely cosmetic.
    public int WindowWidth { get; set; }
    public int WindowHeight { get; set; }
    public bool WindowMaximized { get; set; }
    // Vault activity from before this moment was cleared by the player and isn't shown or counted.
    public DateTimeOffset? ActivityCleared { get; set; }
    public bool ObserveDeniedEndpoints { get; set; }
    // Can only narrow Token Vault's built-in list of read-only requests (see VaultPolicy); never widen it.
    public string[] Allowlist { get; set; } =
        ["GET /services/player/attributes", "POST /services/player/certificates", "GET /services/publickeys",
         "GET /services/privileges", "GET /session/minecraft/profile"];

    // Per launch, filled from the selected instance; never persisted.
    [JsonIgnore] public string MinecraftVersion { get; set; } = DefaultVersion;
    [JsonIgnore] public string Loader { get; set; } = "fabric";            // vanilla | fabric | quilt | forge | neoforge
    [JsonIgnore] public string Profile { get; set; } = "fabric-loader-0.19.5-26.1.2"; // version id to launch
    [JsonIgnore] public string LoaderDirectory { get; set; } = "";       // Forge/NeoForge install folder, if any
    [JsonIgnore] public int Protocol { get; set; }                       // the client's network protocol, set at launch
    [JsonIgnore] public string GameDirectory { get; set; } = Path.Combine(AppPaths.InstanceRoot, "default");
    [JsonIgnore] public string ModsDirectory { get; set; } = Path.Combine(AppPaths.InstanceRoot, "default", "mods");

    public const string DefaultVersion = "26.1.2";

    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true, WriteIndented = true };

    public static bool IsVersionId(string id) => Regex.IsMatch(id, @"^[0-9A-Za-z][0-9A-Za-z._+\- ]{0,63}$") && !id.Contains("..");

    public static Configuration Load(string path)
    {
        var c = JsonSerializer.Deserialize<Configuration>(File.ReadAllText(path), Json)
            ?? throw new InvalidDataException("Empty configuration.");
        c.Servers ??= [];
        c.Allowlist ??= [];
        // Settings saved by earlier builds list the original three requests; add the read-only ones introduced since.
        if (c.Allowlist.Order().SequenceEqual(new[] { "GET /services/player/attributes", "GET /services/publickeys", "POST /services/player/certificates" }))
            c.Allowlist = new Configuration().Allowlist;
        c.Validate();
        return c;
    }

    public static Configuration LoadOrDefault(string path) => File.Exists(path) ? Load(path) : new Configuration();

    public Configuration Clone() => JsonSerializer.Deserialize<Configuration>(JsonSerializer.SerializeToUtf8Bytes(this, Json), Json)!;

    public void Save(string path)
    {
        Validate();
        string temp = path + ".new";
        File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(this, Json));
        File.Move(temp, path, overwrite: true);
    }

    public void Validate()
    {
        if (!IsVersionId(MinecraftVersion) || !IsVersionId(Profile)) throw new InvalidDataException("Invalid Minecraft version.");
        if (new[] { HttpsPort, OAuthPort }.Any(p => p is < 1024 or > 65535) || HttpsPort == OAuthPort)
            throw new InvalidDataException("Use two distinct ports in 1024..65535.");
        if (Servers.Count > MaxServers) throw new InvalidDataException("Too many servers.");
        foreach (var server in Servers) server.Validate();
        if (SessionMinutes is < 1 or > 1440 || MemoryMb is < 512 or > 65536)
            throw new InvalidDataException("Invalid session duration or memory size.");
        if (InstallId.Length > 0 && !Guid.TryParseExact(InstallId, "N", out _))
            throw new InvalidDataException("Invalid install identifier.");
        if (Theme is not ("dark" or "light" or "system")) throw new InvalidDataException("Choose a dark, light or system theme.");
        if (WindowWidth is < 0 or > 16384 || WindowHeight is < 0 or > 16384) throw new InvalidDataException("Invalid window size.");
        if (ClientId.Length > 0 && !Guid.TryParse(ClientId, out _))
            throw new InvalidDataException("That isn't a Microsoft app ID. Leave it empty to use the built-in one.");
    }

    // Adds a server the player approved, or updates the one with the same address. False: the list is full.
    public bool Remember(ServerEntry server)
    {
        server.Validate();
        int index = Servers.FindIndex(server.SameAddress);
        if (index < 0 && Servers.Count >= MaxServers) return false;
        List<ServerEntry> next = [.. Servers];
        if (index < 0) next.Add(server);
        else next[index] = server;
        Servers = next;
        return true;
    }

    public static string Expand(string path) => Path.GetFullPath(Environment.ExpandEnvironmentVariables(path));
}

// HomeNetwork: the player was told this address leads to their own PC or home network and joined it anyway.
// SkipAsking: the player chose "Don't ask again for this server".
public sealed record ServerEntry(string Name, string Host, int Port = 25565, bool HomeNetwork = false, bool SkipAsking = false)
{
    // As a player would type it.
    [JsonIgnore] public string Address => Port == 25565 ? Host : $"{Host}:{Port}";
    public bool SameAddress(ServerEntry other) => Port == other.Port && Host.Equals(other.Host, StringComparison.OrdinalIgnoreCase);

    public void Validate()
    {
        if (Port is < 1 or > 65535 || Host.Length is < 1 or > 253 || Name.Length > 253 /* often the address */ ||
            Host.Any(ch => char.IsControl(ch) || char.IsWhiteSpace(ch) || ch is '/' or '\\' or '@' or ':') || Name.Any(char.IsControl))
            throw new InvalidDataException("Invalid server address.");
    }

    // Accepts "host" or "host:port" as typed by a player.
    public static ServerEntry Parse(string text, string? name = null)
    {
        text = text.Trim();
        string host = text;
        int port = 25565, colon = text.IndexOf(':');
        if (colon >= 0)
        {
            host = text[..colon];
            if (!int.TryParse(text[(colon + 1)..], System.Globalization.NumberStyles.None, null, out port))
                throw new InvalidDataException("Use an address like play.example.net or play.example.net:25565.");
        }
        try { host = new System.Globalization.IdnMapping().GetAscii(host.ToLowerInvariant()); } // as the game does
        catch (ArgumentException) { throw new InvalidDataException("Invalid server address."); }
        var entry = FromGame(host, port) ?? throw new InvalidDataException("Invalid server address.");
        if (!string.IsNullOrWhiteSpace(name)) entry = entry with { Name = name.Trim() };
        entry.Validate();
        return entry;
    }

    // An address the game asked for. Any mod can send one, so it is held to plain host names and IPv4 addresses: no spaces,
    // control characters, option-like names or look-alike letters (those arrive as "xn--"). The player sees all of it before
    // anything is signed in, and the name is always the address itself, never a label the game chose. null: not usable.
    public static ServerEntry? FromGame(string host, int port)
    {
        host = host.ToLowerInvariant();
        if (host.EndsWith('.')) host = host[..^1];
        if (port is < 1 or > 65535 || host.Length is < 1 or > 253 || !GameHost.IsMatch(host)) return null;
        // "127.1" and "2130706433" are also IPv4 addresses. Show the address they really mean.
        if (System.Net.IPAddress.TryParse(host, out var address)) host = address.ToString();
        return new ServerEntry(host, host, port);
    }

    private static readonly Regex GameHost = new(@"\A[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*\z",
        RegexOptions.CultureInvariant);
}

// Fixed per-user locations. Data is private to the Windows user and never granted to the game sandbox.
public static class AppPaths
{
    public static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TokenVault");
    public static string Data => Path.Combine(Root, "Data");
    public static string Config => Path.Combine(Data, "config.json");
    public static string Instances => Path.Combine(Data, "instances.json");
    public static string RefreshCache => Path.Combine(Data, "vault.bin");
    public static string AuditLog => Path.Combine(Data, "requests.log");
    // Everything the game touches lives under one folder at the top of the system drive. Java resolves real paths
    // by listing every parent folder, and a sandboxed process can't list folders inside the user profile, so the
    // game files can't live there. Locked to this Windows user (and SYSTEM/Administrators).
    // TOKENVAULT_GAME_ROOT can move it (e.g. to another drive); the one-time setup then covers that drive's root.
    public static string GameRoot => Environment.GetEnvironmentVariable("TOKENVAULT_GAME_ROOT") is { Length: > 0 } custom
        ? Path.GetFullPath(custom)
        : OperatingSystem.IsWindows()
        ? Path.Combine(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? "C:" + Path.DirectorySeparatorChar, "TokenVault")
        : Path.Combine(Root, "Game");
    // Game folders (saves, mods, options) per instance. Created by the vault, then handed to the sandbox.
    public static string InstanceRoot => Path.Combine(GameRoot, "Instances");
    // Per-launch folders (natives, truststore, temp). Created by the vault, then handed to the sandbox.
    public static string Run => Path.Combine(GameRoot, "Run");
    // Where earlier builds kept instances, inside the user profile (migrated on start).
    public static string LegacyInstanceRoot => Path.Combine(Root, "Instances");
    // The official launcher's folder. Its root holds that launcher's sign-in files; never shared.
    public static string OfficialMinecraft => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), ".minecraft");
}

public sealed record PlayerProfile(string Id, string Name);

// GatewayPort: the local port every server connection of the game goes to (see GameRoute and ConnectionBroker).
// Deliberately contains no real credential, upstream secret, or encryption key.
public sealed record SessionDescriptor(PlayerProfile Profile, string FakeToken, string CertificateDer,
    int HttpsPort, int GatewayPort, string MinecraftVersion, DateTimeOffset ExpiresAt);
