using System.Text.Json;
using System.Text.Json.Serialization;
using TokenVault.Core;

namespace TokenVault.Packs;

// A file a pack lists that could not be downloaded automatically (some CurseForge authors block third-party
// downloads). The player downloads it from the page and drops it into the mods folder.
public sealed record MissingFile(string Name, string Page);

// Metadata lives in Token Vault's private data folder, never inside the (sandbox-writable) game folder,
// so a mod cannot change what Token Vault believes about an instance.
public sealed partial class Instance
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Minecraft";
    // A folder is a library label only. Neither it nor the name is used to construct a disk path.
    public string Folder { get; set; } = "";
    public bool Pinned { get; set; }
    public byte[]? IconPng { get; set; }
    public string Source { get; set; } = "New";
    public string MinecraftVersion { get; set; } = Configuration.DefaultVersion;
    public string Loader { get; set; } = "fabric";   // vanilla | fabric | quilt | forge | neoforge
    public string? LoaderVersion { get; set; }       // null: newest stable, pinned on first install
    public List<MissingFile> Missing { get; set; } = [];
    // Both maps use the enabled filename, even while a .jar is disabled.
    public Dictionary<string, string> ModrinthFiles { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> ModrinthHashes { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string? PackId { get; set; }
    public int PackRevision { get; set; }
    public string? PackInvite { get; set; }
    // Only the publishing instance holds this key, in private launcher metadata.
    public byte[]? PublisherKey { get; set; }
    public int PublishedRevision { get; set; }
    public string? PublishedContents { get; set; }   // fingerprint of the last shared version
    // What to share besides mods, remembered so an update doesn't silently drop it.
    public bool SharePacks { get; set; }
    public bool ShareConfigs { get; set; }
    public Dictionary<string, string> PackFiles { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public DateTimeOffset Created { get; set; } = DateTimeOffset.UtcNow;
    // When Play last started this instance (shown in the library). null: never.
    public DateTimeOffset? LastPlayed { get; set; }
    // Time spent in the game, added up when it closes.
    public long PlayedMinutes { get; set; }

    // Servers that were both in Token Vault's list and in this instance's at the last launch (see ServersFile.Sync).
    public List<string>? SharedServers { get; set; }

    [JsonIgnore] public string Directory => Path.Combine(AppPaths.InstanceRoot, Id);
    [JsonIgnore] public string ModsDirectory => Path.Combine(Directory, "mods");

    // Modrinth projects whose files are still in the mods folder.
    public HashSet<string> ModrinthProjects() =>
        ModrinthFiles.Where(f => HasMod(f.Key)).Select(f => f.Value).ToHashSet(StringComparer.Ordinal);

    internal bool HasMod(string name) => File.Exists(Path.Combine(ModsDirectory, name)) ||
        File.Exists(Path.Combine(ModsDirectory, name + ModInfo.DisabledSuffix));

    public int CountMods()
    {
        try
        {
            if (!System.IO.Directory.Exists(ModsDirectory) ||
                (File.GetAttributes(ModsDirectory) & FileAttributes.ReparsePoint) != 0) return 0;
            return System.IO.Directory.EnumerateFiles(ModsDirectory).Count(PackImporter.IsModFile);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    // Launch settings for this instance on top of the player's settings (before and after installation).
    public Configuration Apply(Configuration settings, TokenVault.Launcher.InstalledProfile? installed = null)
    {
        var c = settings.Clone();
        c.MinecraftVersion = MinecraftVersion;
        c.Loader = Loader;
        c.GameDirectory = Directory;
        c.ModsDirectory = ModsDirectory;
        if (installed is not null) { c.Profile = installed.Profile; c.LoaderDirectory = installed.LoaderDirectory; }
        return c;
    }

    public string Describe() => $"Minecraft {MinecraftVersion} · {TokenVault.Launcher.GameInstaller.LoaderName(Loader)}" +
        (Loader == "vanilla" ? "" : " " + (LoaderVersion ?? "(newest)"));
}

public static class InstanceStore
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static List<Instance> Load()
    {
        List<Instance> list = [];
        try
        {
            if (File.Exists(AppPaths.Instances))
                list = JsonSerializer.Deserialize<List<Instance>>(File.ReadAllText(AppPaths.Instances)) ?? [];
        }
        catch (JsonException) { }
        foreach (var i in list)
        {
            i.Folder ??= "";
            i.ModrinthFiles = FileMap(i.ModrinthFiles);
            i.ModrinthHashes = FileMap(i.ModrinthHashes);
            i.PackFiles = FileMap(i.PackFiles);
        }
        list.RemoveAll(i => !Guid.TryParseExact(i.Id, "N", out _) || i.Name is null || i.Missing is null ||
            !Configuration.IsVersionId(i.MinecraftVersion ?? "") || !TokenVault.Launcher.GameInstaller.Loaders.Contains(i.Loader));
        if (list.Count == 0) list.Add(new Instance { Name = "Fabric " + Configuration.DefaultVersion, Source = "New" });
        return list;
    }

    // System.Text.Json doesn't persist the Windows case-insensitive filename comparer.
    private static Dictionary<string, string> FileMap(Dictionary<string, string>? source)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (source is not null)
            foreach (var item in source) result[item.Key] = item.Value;
        return result;
    }

    public static void Save(IEnumerable<Instance> instances)
    {
        string temp = AppPaths.Instances + ".new";
        File.WriteAllText(temp, JsonSerializer.Serialize(instances.ToList(), Json));
        File.Move(temp, AppPaths.Instances, overwrite: true);
    }

    // Creates the game folder fresh. A folder the vault creates has never been reachable by the sandbox.
    public static void CreateFolder(Instance instance)
    {
        SafeFiles.NoLinks(AppPaths.GameRoot, instance.ModsDirectory);
        System.IO.Directory.CreateDirectory(AppPaths.InstanceRoot);
        System.IO.Directory.CreateDirectory(instance.Directory);
        System.IO.Directory.CreateDirectory(instance.ModsDirectory);
    }

    // Duplicate an idle instance into a fresh folder. Never carry a pack subscription, the game process's
    // temporary files, or the original's identity into the copy. The caller saves the instance only on success.
    public static async Task<Instance> DuplicateAsync(Instance source, string name, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!Guid.TryParseExact(source.Id, "N", out _)) throw new UserVisibleException("Invalid instance folder.");
        SafeFiles.NoLinks(AppPaths.GameRoot, source.Directory);
        var copy = new Instance
        {
            Name = name, Folder = source.Folder, IconPng = source.IconPng?.ToArray(), Source = source.Source,
            MinecraftVersion = source.MinecraftVersion, Loader = source.Loader, LoaderVersion = source.LoaderVersion,
            Missing = [.. source.Missing]
        };
        try
        {
            CreateFolder(copy);
            if (Directory.Exists(source.Directory)) await CopyGameFilesAsync(source.Directory, copy.Directory, ct);
            foreach (var (file, id) in source.ModrinthFiles)
                if (copy.HasMod(file)) copy.ModrinthFiles[file] = id;
            foreach (var (file, hash) in source.ModrinthHashes)
                if (copy.HasMod(file)) copy.ModrinthHashes[file] = hash;
            return copy;
        }
        catch
        {
            try { DeleteFolder(copy); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            throw;
        }
    }

    private static async Task CopyGameFilesAsync(string source, string destination, CancellationToken ct)
    {
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false
        };
        long remaining = SafeFiles.MaxPackBytes;
        int entries = 0;
        foreach (string path in Directory.EnumerateFiles(source, "*", options))
        {
            ct.ThrowIfCancellationRequested();
            if (++entries > SafeFiles.MaxEntries) throw new UserVisibleException("Too many files to duplicate this instance.");
            string relative = Path.GetRelativePath(source, path).Replace('\\', '/');
            if (!(SafeFiles.IsGameContent(relative) || relative.StartsWith("screenshots/", StringComparison.OrdinalIgnoreCase))
                || SafeFiles.IsCredentialFile(relative)) continue;
            string target = SafeFiles.Under(destination, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            using var input = File.OpenRead(path);
            using var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            remaining -= await SafeFiles.CopyBoundedAsync(input, output, Math.Min(remaining, SafeFiles.MaxFileBytes), ct);
        }
    }

    // Removes an instance folder. .NET deletes links themselves rather than following them.
    public static void DeleteFolder(Instance instance)
    {
        if (System.IO.Directory.Exists(instance.Directory)) System.IO.Directory.Delete(instance.Directory, recursive: true);
    }
}
