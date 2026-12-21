using System.Text.Json;
using TokenVault.Core;

namespace TokenVault.Packs;

// Everything the scanner remembers lives in Token Vault's private data folder, never next to the mods: the game runs
// with write access to its mods folder, and a mod must not be able to mark itself as checked or trusted.
public static class ScannerStore
{
    private static string? root;
    // Tests point this somewhere temporary.
    public static string Root { get => root ?? Path.Combine(AppPaths.Data, "Scanner"); set => root = value; }
    internal static readonly JsonSerializerOptions Json = new() { WriteIndented = false };
    private static readonly object Gate = new();

    internal static T Load<T>(string file, Func<T> empty)
    {
        string path = Path.Combine(Root, file);
        lock (Gate)
        {
            try
            {
                if (!File.Exists(path) || new FileInfo(path).Length > 64L * 1024 * 1024) return empty();
                return JsonSerializer.Deserialize<T>(File.ReadAllBytes(path), Json) ?? empty();
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException) { return empty(); }
        }
    }

    internal static void Save<T>(string file, T value)
    {
        string path = Path.Combine(Root, file);
        lock (Gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            string temp = path + "." + Guid.NewGuid().ToString("N") + ".new";
            File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(value, Json));
            File.Move(temp, path, true);
        }
    }

    internal static void Delete(string file)
    {
        lock (Gate) File.Delete(Path.Combine(Root, file));
    }
}

// What each installed mod file looked like the last time Token Vault checked or installed it, per instance and keyed by
// its enabled file name. A file whose bytes differ from its entry is "changed"; a file with no entry is "new".
public sealed class BaselineEntry
{
    public string Sha512 { get; set; } = "";
    public long Size { get; set; }
    public int Rules { get; set; }
    public DateTimeOffset Checked { get; set; } = DateTimeOffset.Now;
    public Verdict Verdict { get; set; }
    public ModOrigin? Origin { get; set; }
    public List<ScanFinding> Findings { get; set; } = [];
    public string? ModName { get; set; }
    public string? ModVersion { get; set; }
}

// Waiting: new or changed since the last check. Warnings: kept by the player although something was found.
public sealed record ModCheckSummary(int Mods, int Waiting, int Warnings, string? WarnedInstance);

public static class ModBaseline
{
    private static string File(string instanceId)
    {
        if (!Guid.TryParseExact(instanceId, "N", out _)) throw new UserVisibleException("Invalid instance.");
        return $"baseline-{instanceId}.json";
    }

    public static Dictionary<string, BaselineEntry> Load(string instanceId)
    {
        var loaded = ScannerStore.Load(File(instanceId), () => new Dictionary<string, BaselineEntry>());
        return new Dictionary<string, BaselineEntry>(loaded, StringComparer.OrdinalIgnoreCase);
    }

    public static bool Exists(string instanceId) => System.IO.File.Exists(Path.Combine(ScannerStore.Root, File(instanceId)));

    internal static void Save(string instanceId, Dictionary<string, BaselineEntry> entries) => ScannerStore.Save(File(instanceId), entries);

    public static void Forget(string instanceId) => ScannerStore.Delete(File(instanceId));

    // Accept what a report saw for an instance: those exact bytes become the new "last checked" state. Known malware is
    // never accepted, so it is reported again every time.
    public static void Accept(ScanReport report, bool includeFlagged)
    {
        if (report.InstanceId is not { } id) return;
        var entries = Load(id);
        foreach (string removed in report.Removed) entries.Remove(ActiveName(removed));
        foreach (var file in report.Files)
        {
            if (file.Sha512 is null || file.Verdict == Verdict.Malware || !includeFlagged && file.NeedsAttention) continue;
            entries[ActiveName(file.Path)] = new BaselineEntry
            {
                Sha512 = file.Sha512, Size = file.Size, Rules = report.RulesVersion, Verdict = file.Verdict, Origin = file.Origin,
                Findings = file.Findings, ModName = file.ModName, ModVersion = file.ModVersion
            };
        }
        Save(id, entries);
    }

    // How many installed mods have been checked, for the home page. Reads file names and sizes only.
    public static ModCheckSummary Summarize(IEnumerable<Instance> instances)
    {
        int mods = 0, waiting = 0, warnings = 0;
        string? warned = null;
        var trusted = ModTrust.Load();
        foreach (var instance in instances)
        {
            try
            {
                var folder = new DirectoryInfo(instance.ModsDirectory);
                if (!folder.Exists || (folder.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                var entries = Load(instance.Id);
                foreach (var file in folder.EnumerateFiles().Where(f => PackImporter.IsModFile(f.Name)))
                {
                    mods++;
                    if (!entries.TryGetValue(ActiveName(file.Name), out var entry) || entry.Size != file.Length) { waiting++; continue; }
                    if (entry.Verdict is not (Verdict.Malware or Verdict.Dangerous or Verdict.Suspicious or Verdict.Unreadable) || trusted.Contains(entry.Sha512)) continue;
                    warnings++;
                    warned ??= instance.Id;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or UserVisibleException) { }
        }
        return new(mods, waiting, warnings, warned);
    }

    internal static string ActiveName(string path)
    {
        string name = System.IO.Path.GetFileName(path.Replace('\\', '/'));
        return name.EndsWith(ModInfo.DisabledSuffix, StringComparison.OrdinalIgnoreCase) ? name[..^ModInfo.DisabledSuffix.Length] : name;
    }
}

// Files the player has explicitly vouched for, by exact SHA-512. Any change to the file ends the trust.
public static class ModTrust
{
    private const string FileName = "trusted.json";
    public static HashSet<string> Load() => new(ScannerStore.Load(FileName, () => new HashSet<string>()), StringComparer.OrdinalIgnoreCase);
    public static bool IsTrusted(string sha512) => Load().Contains(sha512);

    public static void Set(string sha512, bool trusted)
    {
        var all = Load();
        if (trusted ? all.Add(sha512) : all.Remove(sha512)) ScannerStore.Save(FileName, all);
    }
}

public sealed record QuarantinedFile(string Id, string Name, string OriginalPath, string? InstanceId, string? Sha512, string Reason, DateTimeOffset When);

// Suspicious files moved out of reach: into the private data folder, which the game's sandbox can't read, under a name
// no launcher or loader will pick up. Restoring puts the file back exactly where it was.
public static class ModQuarantine
{
    private const string Index = "quarantine.json";
    private static string Folder => Path.Combine(ScannerStore.Root, "Quarantine");

    public static List<QuarantinedFile> List() => ScannerStore.Load(Index, () => new List<QuarantinedFile>());

    public static QuarantinedFile Move(string path, string? instanceId, string? sha512, string reason)
    {
        if (!System.IO.File.Exists(path) || (System.IO.File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new UserVisibleException("That file is no longer there.");
        Directory.CreateDirectory(Folder);
        var item = new QuarantinedFile(Guid.NewGuid().ToString("N"), Path.GetFileName(path), Path.GetFullPath(path), instanceId, sha512,
            JarAnalyzer.Clean(reason), DateTimeOffset.Now);
        System.IO.File.Move(path, Path.Combine(Folder, item.Id + ".quarantined"));
        var all = List();
        all.Add(item);
        ScannerStore.Save(Index, all);
        return item;
    }

    public static string Restore(string id)
    {
        var all = List();
        var item = all.FirstOrDefault(q => q.Id == id) ?? throw new UserVisibleException("That file is no longer in quarantine.");
        string stored = Path.Combine(Folder, item.Id + ".quarantined");
        if (System.IO.File.Exists(item.OriginalPath)) throw new UserVisibleException($"A file named {item.Name} is already back in its folder. Remove it first.");
        Directory.CreateDirectory(Path.GetDirectoryName(item.OriginalPath)!);
        System.IO.File.Move(stored, item.OriginalPath);
        all.Remove(item);
        ScannerStore.Save(Index, all);
        return item.OriginalPath;
    }

    public static void Delete(string id)
    {
        var all = List();
        var item = all.FirstOrDefault(q => q.Id == id);
        if (item is null) return;
        System.IO.File.Delete(Path.Combine(Folder, item.Id + ".quarantined"));
        all.Remove(item);
        ScannerStore.Save(Index, all);
    }
}

public sealed record ScanSummary(string Id, string Title, string Target, DateTimeOffset When, string Headline, Verdict Overall, int Files);

// The last reports, so a scan can be reopened later or shared after the fact.
public static class ScanHistory
{
    private const int Keep = 25;
    private static string Folder => Path.Combine(ScannerStore.Root, "History");

    public static void Save(ScanReport report)
    {
        if (!Guid.TryParseExact(report.Id, "N", out _)) return;
        ScannerStore.Save(Path.Combine("History", report.Id + ".json"), report);
        if (!Directory.Exists(Folder)) return;
        foreach (var old in new DirectoryInfo(Folder).GetFiles("*.json").OrderByDescending(f => f.LastWriteTimeUtc).Skip(Keep))
            try { old.Delete(); } catch (IOException) { }
    }

    public static List<ScanSummary> List()
    {
        if (!Directory.Exists(Folder)) return [];
        return new DirectoryInfo(Folder).GetFiles("*.json").OrderByDescending(f => f.LastWriteTimeUtc).Take(Keep)
            .Select(f => Open(Path.GetFileNameWithoutExtension(f.Name)))
            .OfType<ScanReport>()
            .Select(r => new ScanSummary(r.Id, r.Title, r.Target, r.Finished, r.Headline, r.Overall, r.Files.Count)).ToList();
    }

    public static ScanReport? Open(string id) =>
        Guid.TryParseExact(id, "N", out _) ? ScannerStore.Load<ScanReport?>(Path.Combine("History", id + ".json"), () => null) : null;

    public static void Clear()
    {
        if (Directory.Exists(Folder)) Directory.Delete(Folder, true);
    }
}
