using System.Buffers.Binary;
using System.Text.Json;
using TokenVault.Core;
using TokenVault.Launcher;

namespace TokenVault.Packs;

public sealed record PackChange(string Action, string Path)
{
    [System.Text.Json.Serialization.JsonIgnore] public string File => System.IO.Path.GetFileName(Path);
}

// Owns a private, delete-on-close transfer. Nothing is installed until the player accepts.
public sealed class PackPreview : IDisposable
{
    private readonly Stream payload;
    private readonly long start;
    public SharedPack Pack { get; }
    public string Invite { get; }
    private PackPreview(Stream payload, SharedPack pack, string invite) =>
        (this.payload, start, Pack, Invite) = (payload, payload.Position, pack, invite);
    public void Dispose() => payload.Dispose();

    internal static async Task<PackPreview> ReadAsync(Stream stream, string invite, CancellationToken ct)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, ct);
        int size = BinaryPrimitives.ReadInt32BigEndian(header);
        if (size is <= 0 or > PackSync.MaxManifest) throw new UserVisibleException("Invalid pack header.");
        byte[] data = new byte[size];
        await stream.ReadExactlyAsync(data, ct);
        var pack = JsonSerializer.Deserialize<SharedPack>(data) ?? throw new UserVisibleException("Missing pack details.");
        PackSync.Validate(pack);
        if (pack.Files.Where(f => !f.Download).Sum(f => f.Size) != stream.Length - stream.Position)
            throw new UserVisibleException("Pack size doesn't match the file list.");
        return new(stream, pack, invite);
    }

    public Instance? Previous(IEnumerable<Instance> instances) => instances
        .Where(i => i.PackInvite == Invite && i.PackId == Pack.Id).MaxBy(i => i.PackRevision);

    public async Task<List<PackChange>> CompareAsync(Instance? previous, CancellationToken ct)
    {
        var changes = new List<PackChange>();
        if (previous is not null)
        {
            if (previous.PackInvite != Invite || previous.PackId != Pack.Id || previous.PackRevision > Pack.Revision)
                throw new UserVisibleException("Your friend is sharing an older version than the one you have.");
            if (previous.MinecraftVersion != Pack.Minecraft || previous.Loader != Pack.Loader || previous.LoaderVersion != Pack.LoaderVersion)
                changes.Add(new("Change game", $"{previous.Describe()} → {Pack.Minecraft} · {Pack.Loader} {Pack.LoaderVersion}"));
            var active = Pack.Files.Select(f => f.Path).ToHashSet(PackSync.Names);
            foreach (var mod in ModInfo.List(previous.ModsDirectory).Where(m => m.Enabled))
                if (!active.Contains("mods/" + mod.File)) // mods the player added themselves stay
                    changes.Add(new(previous.PackFiles.ContainsKey("mods/" + mod.File) ? "Remove" : "Keep personal", "mods/" + mod.File));
            foreach (string removed in previous.PackFiles.Keys.Where(p => !PackSync.IsMod(p) && !active.Contains(p)))
            {
                string path = SafeFiles.Under(previous.Directory, PackSync.ExtraPath(removed));
                if (!File.Exists(path)) continue;
                await using var input = File.OpenRead(path);
                bool edited = await PackSync.HashAsync(input, ct) != previous.PackFiles[removed];
                changes.Add(new(edited ? "Keep personal" : "Remove", removed));
            }
        }
        foreach (var file in Pack.Files)
        {
            string action = "Add";
            if (previous is not null)
            {
                string path = SafeFiles.Under(previous.Directory, file.Path);
                if (File.Exists(path))
                {
                    await using var input = File.OpenRead(path);
                    string hash = await PackSync.HashAsync(input, ct);
                    action = hash == file.Sha512 ? "Unchanged" :
                        !PackSync.IsMod(file.Path) && hash != previous.PackFiles.GetValueOrDefault(file.Path) ? "Keep personal" : "Replace";
                }
            }
            changes.Add(new(action, file.Path));
        }
        return changes;
    }

    // Always install into a new instance. Duplicating a previous version preserves worlds,
    // controls, shaders and personal config edits. The original is available as a rollback.
    public async Task<Instance> InstallAsync(Instance? previous, HttpClient http, CancellationToken ct, IProgress<InstallProgress>? progress = null)
    {
        var plan = await CompareAsync(previous, ct);
        if (previous?.PackRevision == Pack.Revision) throw new UserVisibleException("You already have this version.");
        progress?.Report(new(previous is null ? "Getting ready" : "Copying your worlds and settings", 0));
        string name = previous?.Name ?? Pack.Name;
        var next = previous is null ? new Instance { Name = name } : await InstanceStore.DuplicateAsync(previous, name, ct);
        try
        {
            next.Source = "Friend";
            next.PackInvite = Invite;
            next.PackId = Pack.Id;
            next.PackRevision = Pack.Revision;
            next.MinecraftVersion = Pack.Minecraft;
            next.Loader = Pack.Loader;
            next.LoaderVersion = Pack.LoaderVersion;
            next.Missing.Clear();
            InstanceStore.CreateFolder(next);
            foreach (var change in plan.Where(c => c.Action == "Remove"))
            {
                if (PackSync.IsMod(change.Path)) ModInfo.Delete(next, Path.GetFileName(change.Path));
                else File.Delete(SafeFiles.Under(next.Directory, change.Path));
            }
            var actions = plan.TakeLast(Pack.Files.Count).ToDictionary(c => c.Path, c => c.Action, PackSync.Names);
            bool Keep(SharedFile file) => actions[file.Path] is "Unchanged" or "Keep personal" && File.Exists(SafeFiles.Under(next.Directory, file.Path));
            var remote = Pack.Files.Where(f => f.Download && !Keep(f)).Select(f => f.Sha512);
            var matches = await new ModrinthClient(http).LookupHashesAsync(remote, ct);
            long total = Math.Max(1, Pack.Files.Where(f => !Keep(f)).Sum(f => f.Size)), done = 0;
            var importer = new PackImporter(http);
            payload.Position = start;
            foreach (var file in Pack.Files)
            {
                ct.ThrowIfCancellationRequested();
                string path = SafeFiles.Under(next.Directory, file.Path);
                string filename = Path.GetFileName(path);
                next.PackFiles[file.Path] = file.Sha512;
                if (Keep(file))
                {
                    if (!file.Download) payload.Position += file.Size;
                    continue;
                }
                progress?.Report(new(filename, (double)done / total));
                done += file.Size;
                if (PackSync.IsMod(file.Path))
                {
                    // Remove a disabled twin from the new copy only.
                    ModInfo.Delete(next, filename + ModInfo.DisabledSuffix);
                    ModInfo.Delete(next, filename);
                }
                if (file.Download)
                {
                    if (!matches.TryGetValue(file.Sha512, out var match) || match.Size != file.Size)
                        throw new UserVisibleException($"{filename} was just taken off Modrinth. Ask your friend to press Share again.");
                    await RetryAsync(() => importer.InstallModAsync(next, match with { FileName = filename }, ct), ct);
                    continue;
                }
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.Delete(path);
                await using var output = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                var buffer = new byte[81920];
                for (long left = file.Size; left > 0;)
                {
                    int count = (int)Math.Min(left, buffer.Length);
                    await payload.ReadExactlyAsync(buffer.AsMemory(0, count), ct);
                    await output.WriteAsync(buffer.AsMemory(0, count), ct);
                    left -= count;
                }
                output.Position = 0;
                if (await PackSync.HashAsync(output, ct) != file.Sha512)
                    throw new UserVisibleException($"{filename} arrived damaged, so nothing was installed. Try again.");
                if (file.Path.StartsWith("config/", StringComparison.Ordinal))
                {
                    output.Position = 0;
                    await PackSync.CheckConfigAsync(output, ct);
                }
            }
            progress?.Report(new("Finishing", 1));
            return next;
        }
        catch
        {
            InstanceStore.DeleteFolder(next);
            throw;
        }
    }

    // A long mod list shouldn't fail on one dropped connection.
    private static async Task RetryAsync(Func<Task> download, CancellationToken ct)
    {
        for (int attempt = 1; ; attempt++)
        {
            try { await download(); return; }
            catch (Exception ex) when (ex is HttpRequestException or HttpIOException && attempt < 3) { await Task.Delay(1000 * attempt, ct); }
        }
    }
}
