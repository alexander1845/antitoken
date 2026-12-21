using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using TokenVault.Core;
using TokenVault.Launcher;

namespace TokenVault.Packs;

// Only these fields cross the sharing boundary. In particular, never serialize Instance,
// settings, local paths, download URLs or the list of servers entrusted with sign-in.
public sealed record SharedFile(string Path, long Size, string Sha512, bool Download);
public sealed record SharedPack(int Format, string Id, int Revision, string Name, string Minecraft,
    string Loader, string? LoaderVersion, List<SharedFile> Files);

public static class PackSync
{
    internal const int MaxFiles = 4096;
    internal const int MaxManifest = 2 * 1024 * 1024;
    internal const int MaxArchive = 2_000_000_000;
    internal const int MaxFile = 512 * 1024 * 1024;
    internal static readonly StringComparer Names = StringComparer.OrdinalIgnoreCase;

    // Build a fixed snapshot before sharing. The game never has access to this stream.
    // Mods that Modrinth has go as fingerprints and friends download them there; everything else goes in the pack.
    internal static async Task<SharedPack> WriteAsync(Instance source, Stream output, IEnumerable<string> extras, CancellationToken ct,
        ModrinthClient? modrinth = null, IProgress<double>? progress = null)
    {
        if (source.Missing.Count != 0)
            throw new UserVisibleException(source.Missing.Count == 1 ? $"{source.Missing[0].Name} still needs downloading by hand. Add it, then share."
                : $"{source.Missing.Count} mods still need downloading by hand. Add them, then share.");
        if (source.Loader != "vanilla" && source.LoaderVersion is null)
            throw new UserVisibleException("Press Play once to install the loader so everyone gets the same build.");
        var pack = new SharedPack(1, source.Id, 1, PackName(source.Name), source.MinecraftVersion, source.Loader, source.LoaderVersion, []);
        Validate(pack);
        var mods = source.Loader == "vanilla" ? [] : ModInfo.List(source.ModsDirectory).Where(m => m.Enabled).Select(m => "mods/" + m.File);
        var paths = mods.Concat(extras.Select(ExtraPath)).Distinct(Names).Take(MaxFiles + 1).ToList();
        if (paths.Count > MaxFiles) throw new UserVisibleException("There are too many files to share.");
        if (paths.Count == 0) throw new UserVisibleException("There's nothing to share yet. Add some mods first.");
        long total = 0;
        foreach (string relative in paths)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report((double)pack.Files.Count / paths.Count);
            CheckPath(relative);
            await using var input = File.OpenRead(SafeFiles.Under(source.Directory, relative));
            if (input.Length is <= 0 or > MaxFile || (total += input.Length) > MaxArchive)
                throw new UserVisibleException(input.Length == 0 ? $"{Path.GetFileName(relative)} is empty. Remove it, then share."
                    : input.Length > MaxFile ? $"{Path.GetFileName(relative)} is larger than 512 MB, so it can't be shared."
                    : "This pack is larger than 2 GB, so it can't be shared.");
            if (relative.StartsWith("config/", StringComparison.Ordinal)) await CheckConfigAsync(input, ct);
            string hash = await HashAsync(input, ct);
            // A copy that no longer matches what Modrinth published is sent as it is.
            bool download = IsMod(relative) && source.ModrinthHashes.TryGetValue(Path.GetFileName(relative), out string? expected) &&
                hash.Equals(expected, StringComparison.OrdinalIgnoreCase);
            pack.Files.Add(new(relative, input.Length, hash, download));
        }
        if (modrinth is not null)
        {
            // Finds dropped-in copies of published mods, and mods Modrinth has taken down since.
            try
            {
                var published = await modrinth.LookupHashesAsync(pack.Files.Where(f => IsMod(f.Path)).Select(f => f.Sha512), ct);
                for (int i = 0; i < pack.Files.Count; i++)
                    if (IsMod(pack.Files[i].Path))
                        pack.Files[i] = pack.Files[i] with { Download = published.TryGetValue(pack.Files[i].Sha512, out var match) && match.Size == pack.Files[i].Size };
            }
            catch (Exception ex) when (ex is HttpRequestException or UserVisibleException or JsonException || ex is OperationCanceledException && !ct.IsCancellationRequested) { }
        }
        // Sharing the same files again isn't an update.
        pack = pack with { Revision = source.PublishedRevision > 0 && source.PublishedContents == Contents(pack)
            ? source.PublishedRevision : checked(source.PublishedRevision + 1) };
        Validate(pack);
        byte[] manifest = JsonSerializer.SerializeToUtf8Bytes(pack);
        if (manifest.Length > MaxManifest) throw new UserVisibleException("The pack's file list is too large.");
        byte[] size = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(size, manifest.Length);
        await output.WriteAsync(size, ct);
        await output.WriteAsync(manifest, ct);
        foreach (var file in pack.Files.Where(f => !f.Download))
        {
            await using var input = File.OpenRead(SafeFiles.Under(source.Directory, file.Path));
            if (input.Length != file.Size || await HashAsync(input, ct) != file.Sha512)
                throw new UserVisibleException("A file changed while preparing the pack. Try sharing again.");
            input.Position = 0;
            await SafeFiles.CopyBoundedAsync(input, output, file.Size, ct);
        }
        return pack;
    }

    // Identifies what friends get, apart from the revision number and where each file is downloaded.
    private static string Contents(SharedPack pack) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
    {
        pack.Name, pack.Minecraft, pack.Loader, pack.LoaderVersion,
        Files = pack.Files.OrderBy(f => f.Path, StringComparer.Ordinal).Select(f => f.Path + "|" + f.Sha512)
    })));

    // Call once the snapshot is complete, then save the library.
    public static void MarkPublished(Instance owner, SharedPack pack) =>
        (owner.PublishedRevision, owner.PublishedContents) = (pack.Revision, Contents(pack));

    // Emoji joiners and the like are fine in the library but not in a shared pack.
    private static string PackName(string name)
    {
        name = new string(name.Where(c => !IsHidden(c)).ToArray()).Trim();
        if (name.Length > 80) name = name[..80].Trim();
        return name.Length == 0 ? "Minecraft" : name;
    }

    private static bool IsHidden(char c) => char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format;

    private static readonly EnumerationOptions ExtraFiles = new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true };

    // Resource pack and shader ZIPs that can be shared.
    public static List<(string Path, long Size)> FindPacks(Instance source) => Find(source, "resourcepacks", ExtraFiles)
        .Concat(Find(source, "shaderpacks", ExtraFiles)).ToList();

    // Mod settings that can be shared. Files that look private, aren't text or are too large are left out.
    public static async Task<List<string>> FindConfigsAsync(Instance source, CancellationToken ct)
    {
        var found = new List<string>();
        foreach (var (path, _) in Find(source, "config", new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true, RecurseSubdirectories = true, MaxRecursionDepth = 8 }))
        {
            try
            {
                await using var input = File.OpenRead(SafeFiles.Under(source.Directory, path));
                await CheckConfigAsync(input, ct);
                found.Add(path);
            }
            catch (Exception ex) when (ex is UserVisibleException or IOException or UnauthorizedAccessException) { }
        }
        return found;
    }

    private static IEnumerable<(string Path, long Size)> Find(Instance source, string folder, EnumerationOptions options)
    {
        string root = Path.Combine(source.Directory, folder);
        if (!Directory.Exists(root) || (File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0) yield break;
        foreach (string path in Directory.EnumerateFiles(root, "*", options).Order(StringComparer.OrdinalIgnoreCase).Take(MaxFiles))
        {
            string relative = Path.GetRelativePath(source.Directory, path).Replace('\\', '/');
            long size = new FileInfo(path).Length;
            if (size is <= 0 or > MaxFile) continue;
            try { CheckPath(relative); } catch (UserVisibleException) { continue; }
            yield return (relative, size);
        }
    }

    internal static async Task<string> HashAsync(Stream stream, CancellationToken ct) =>
        Convert.ToHexString(await SHA512.HashDataAsync(stream, ct)).ToLowerInvariant();

    // Paths in the extra-file picker must be relative to the selected instance.
    public static string ExtraPath(string path)
    {
        string relative = path.Replace('\\', '/');
        CheckPath(relative);
        if (IsMod(relative)) throw new UserVisibleException("Enabled mods are already included.");
        return relative;
    }

    public static bool IsMod(string path) => path.StartsWith("mods/", StringComparison.Ordinal);

    private static void CheckPath(string relative)
    {
        string[] parts = relative.Split('/');
        if (relative.Length > 240 || relative.Contains('\\') || relative.Contains('~') ||
            parts.Length is < 2 or > 10 || parts.Any(p => p.Length is 0 or > 180 || p.StartsWith('.') ||
                p.Any(IsHidden) || (parts[0] != "mods" && SafeFiles.IsCredentialFile(p)))) // "AccountSwitcher.jar" is a mod, not a sign-in file
            throw new UserVisibleException($"{new string(parts[^1].Where(c => !IsHidden(c)).Take(80).ToArray())} can't be shared because of its filename. Rename it or turn it off.");
        // Apply the Windows path policy even before creating an instance.
        SafeFiles.CheckRelative(relative);
        string ext = Path.GetExtension(relative).ToLowerInvariant();
        bool allowed = parts[0] switch
        {
            "mods" => parts.Length == 2 && ext == ".jar",
            "resourcepacks" or "shaderpacks" => parts.Length == 2 && ext == ".zip",
            "config" => ext is ".json" or ".json5" or ".toml" or ".properties" or ".cfg" or ".yml" or ".yaml",
            _ => false
        };
        if (!allowed) throw new UserVisibleException("Only enabled mods, selected text configs, resource pack ZIPs and shader ZIPs can be shared.");
    }

    // Defense in depth for explicitly selected configs. Arbitrary mod settings can contain
    // private data, so no config is ever selected or published automatically.
    internal static async Task CheckConfigAsync(Stream stream, CancellationToken ct)
    {
        if (stream.Length > 1024 * 1024) throw new UserVisibleException("Each shared config must be smaller than 1 MB.");
        var bytes = new byte[stream.Length];
        await stream.ReadExactlyAsync(bytes, ct);
        stream.Position = 0;
        string text;
        try { text = new UTF8Encoding(false, true).GetString(bytes); }
        catch (DecoderFallbackException) { throw new UserVisibleException("Only UTF-8 text configs can be shared."); }
        if (text.Contains('\0') || Regex.IsMatch(text,
                @"password|passwd|secret|token|credential|api[\s_-]*key|authorization|bearer |webhooks?/|private key|session[\s_-]*id|[\w.+-]+@[\w.-]+\.\w+|[a-z]:[\\/]+users[\\/]",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking))
            throw new UserVisibleException("A selected config looks like it contains private data. Remove it from the pack.");
    }

    internal static void Validate(SharedPack pack)
    {
        if (pack.Format != 1 || !Guid.TryParseExact(pack.Id, "N", out _) || pack.Revision is < 1 or int.MaxValue ||
            string.IsNullOrWhiteSpace(pack.Name) || pack.Name.Length > 80 ||
            pack.Name.Any(IsHidden) ||
            !Configuration.IsVersionId(pack.Minecraft ?? "") || !GameInstaller.Loaders.Contains(pack.Loader) ||
            (pack.Loader == "vanilla" ? pack.LoaderVersion != null : !Configuration.IsVersionId(pack.LoaderVersion ?? "")) ||
            pack.Files is null || pack.Files.Count > MaxFiles)
            throw new UserVisibleException("Invalid pack name, version, loader or file list.");
        var paths = new HashSet<string>(Names);
        long total = 0;
        int mods = 0;
        foreach (var file in pack.Files)
        {
            if (file?.Path is null || !paths.Add(file.Path) || file.Size is <= 0 or > MaxFile || (total += file.Size) > MaxArchive ||
                file.Sha512 is not { Length: 128 } || !file.Sha512.All(Uri.IsHexDigit) || (file.Download && !IsMod(file.Path)))
                throw new UserVisibleException("Invalid or duplicate file in this pack.");
            CheckPath(file.Path);
            if (IsMod(file.Path)) mods++;
        }
        if (mods > 2000 || (mods > 0 && pack.Loader == "vanilla"))
            throw new UserVisibleException("This mod list isn't supported for the selected loader.");
    }
}
