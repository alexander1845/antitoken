using System.Net;
using System.Text.Json;
using TokenVault.Core;

namespace TokenVault.Packs;

public sealed class ScanOptions
{
    // Null: offline. Then nothing can be verified against Modrinth, but every file is still inspected.
    public ModrinthClient? Modrinth { get; init; }
    public IProgress<ScanProgress>? Progress { get; init; }
    // Download the published original of a file that claims to be a Modrinth release but doesn't match, and compare.
    public bool CompareOriginals { get; init; } = true;
}

internal sealed record ScanInput(string Path, long Size, Func<Stream> Open, string? FullPath = null, string? InstanceId = null,
    bool Disabled = false, string? ExpectedSha512 = null, string? ProjectId = null);

// Checks mod files without running them: a single JAR from Discord, a folder, a whole modpack, a Token Vault instance
// or another launcher's install. Every scan ends in a report of verified, unknown and suspicious files.
public static class ModScanner
{
    private const int MaxJars = 2_000;
    private const long MaxJar = 512L * 1024 * 1024;
    private const long MaxBufferedJar = 128L * 1024 * 1024;

    public static bool IsScannable(string path) => PackImporter.IsModFile(path) || IsDisabled(path) || Directory.Exists(path) ||
        PackImporter.Extensions.Contains(Path.GetExtension(path).ToLowerInvariant());

    // ---------- Files, folders and packs from anywhere. Read-only: nothing is moved, extracted or downloaded from a pack.

    public static async Task<ScanReport> ScanPathsAsync(IReadOnlyList<string> paths, ScanOptions options, CancellationToken ct)
    {
        var report = new ScanReport
        {
            Title = paths.Count == 1 ? "Scan of " + Path.GetFileName(Path.TrimEndingDirectorySeparator(paths[0])) : $"Scan of {paths.Count} items",
            Target = string.Join(", ", paths.Take(3).Select(p => Path.GetFileName(Path.TrimEndingDirectorySeparator(p)))) + (paths.Count > 3 ? $" and {paths.Count - 3} more" : "")
        };
        var inputs = new List<ScanInput>();
        var owners = new List<IDisposable>();
        try
        {
            foreach (string path in paths)
            {
                ct.ThrowIfCancellationRequested();
                if (!File.Exists(path) && !Directory.Exists(path)) throw new UserVisibleException($"{Path.GetFileName(path)} is no longer there.");
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                    throw new UserVisibleException("Choose the original file or folder instead of a shortcut or link.");
                if (Directory.Exists(path)) inputs.AddRange(FolderInputs(ModsFolderOf(path), null));
                else if (PackImporter.IsModFile(path) || IsDisabled(path))
                    inputs.Add(new(Path.GetFileName(path), new FileInfo(path).Length, () => File.OpenRead(path), Path.GetFullPath(path), Disabled: IsDisabled(path)));
                else
                {
                    var archive = PackSource.Open(path);
                    owners.Add(archive);
                    string label = Path.GetFileName(path);
                    ReadPackLists(archive, label, report);
                    foreach (var entry in archive.Entries.Where(e => PackImporter.IsModFile(e.Path) || IsDisabled(e.Path)))
                        inputs.Add(new(label + " / " + entry.Path, entry.Size, entry.Open, Disabled: IsDisabled(entry.Path)));
                }
                if (inputs.Count > MaxJars) throw new UserVisibleException("Scan fewer files at once. The limit is 2,000 JARs.");
            }
            await RunAsync(report, inputs, options, null, null, quick: false, ct);
            await VerifyListedAsync(report, options, ct);
        }
        finally { owners.ForEach(o => o.Dispose()); }
        return report;
    }

    // A Prism or MultiMC instance folder, a .minecraft or a game folder: scan its mods. Otherwise the folder itself.
    private static string ModsFolderOf(string folder)
    {
        foreach (string candidate in new[] { "mods", ".minecraft/mods", "minecraft/mods" })
        {
            string mods = Path.Combine(folder, candidate);
            if (Directory.Exists(mods) && (File.GetAttributes(mods) & FileAttributes.ReparsePoint) == 0) return mods;
        }
        return folder;
    }

    // ---------- Token Vault instances

    // A full check of an instance, compared with what Token Vault last saw there. quick: before Play, reuse results
    // for files whose bytes haven't changed since they were checked under the current rules, and skip disabled files.
    public static async Task<ScanReport> ScanInstanceAsync(Instance instance, ScanOptions options, bool quick, CancellationToken ct)
    {
        if (!Guid.TryParseExact(instance.Id, "N", out _)) throw new UserVisibleException("Invalid instance.");
        if (Directory.Exists(instance.ModsDirectory)) SafeFiles.NoLinks(AppPaths.InstanceRoot, instance.ModsDirectory);
        var report = new ScanReport { Title = "Scan of " + instance.Name, Target = instance.Name, InstanceId = instance.Id };
        var baseline = ModBaseline.Exists(instance.Id) ? ModBaseline.Load(instance.Id) : null;
        var inputs = Directory.Exists(instance.ModsDirectory) ? FolderInputs(instance.ModsDirectory, instance).ToList() : [];
        if (quick) inputs.RemoveAll(i => i.Disabled);
        await RunAsync(report, inputs, options, baseline, instance, quick, ct);
        if (baseline is not null)
        {
            var present = inputs.Select(i => ModBaseline.ActiveName(i.Path)).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var disabled = quick && Directory.Exists(instance.ModsDirectory)
                ? Directory.EnumerateFiles(instance.ModsDirectory).Where(IsDisabled).Select(ModBaseline.ActiveName).ToHashSet(StringComparer.OrdinalIgnoreCase)
                : [];
            report.Removed.AddRange(baseline.Keys.Where(k => !present.Contains(k) && !disabled.Contains(k)).Order(StringComparer.OrdinalIgnoreCase));
        }
        else report.Notes.Add("This is the first scan of this instance. From now on Token Vault tells you when a mod file changes.");
        return report;
    }

    // Hash, inspect and record the given mod files right after Token Vault itself put them there (installed from
    // Modrinth, added from disk, renamed), so they don't show up as unexpected changes later.
    public static async Task RecordAsync(Instance instance, IEnumerable<string> names, CancellationToken ct)
    {
        var wanted = names.Select(ModBaseline.ActiveName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (wanted.Count == 0 || !Directory.Exists(instance.ModsDirectory)) return;
        var inputs = FolderInputs(instance.ModsDirectory, instance).Where(i => wanted.Contains(ModBaseline.ActiveName(i.Path))).ToList();
        var report = new ScanReport { InstanceId = instance.Id };
        await RunAsync(report, inputs, new ScanOptions(), null, instance, quick: false, ct);
        var entries = ModBaseline.Load(instance.Id);
        foreach (string name in wanted.Where(n => !inputs.Any(i => ModBaseline.ActiveName(i.Path).Equals(n, StringComparison.OrdinalIgnoreCase))))
            entries.Remove(name);
        ModBaseline.Save(instance.Id, entries);
        ModBaseline.Accept(report, includeFlagged: true);
    }

    // ---------- Everything installed: every Token Vault instance, plus other launchers' mod folders, in one report.

    public static async Task<ScanReport> ScanEverythingAsync(IReadOnlyList<Instance> instances, IReadOnlyList<Installation> others, ScanOptions options, CancellationToken ct)
    {
        var all = new ScanReport { Title = "Everything installed", Target = others.Count == 0 ? "All instances" : "All instances and other launchers" };
        var offline = new ScanOptions { CompareOriginals = options.CompareOriginals };
        var perInstance = new List<(Instance Instance, ScanReport Report)>();
        int step = 0, steps = instances.Count + (others.Count > 0 ? 1 : 0);
        foreach (var instance in instances)
        {
            ct.ThrowIfCancellationRequested();
            int at = step++;
            var progress = new Progress<ScanProgress>(p => options.Progress?.Report(p with
            {
                Stage = $"{instance.Name}: {p.Stage.ToLowerInvariant()}", Fraction = ((p.Fraction ?? 0) + at) / Math.Max(1, steps)
            }));
            var report = await ScanInstanceAsync(instance, new ScanOptions { Progress = progress }, quick: false, ct);
            perInstance.Add((instance, report));
            foreach (var file in report.Files) { file.Path = instance.Name + " / " + file.Path; all.Files.Add(file); }
            all.Removed.AddRange(report.Removed.Select(r => instance.Name + " / " + r));
        }
        if (others.Count > 0)
        {
            int at = step;
            var progress = new Progress<ScanProgress>(p => options.Progress?.Report(p with { Stage = "Other launchers: " + p.Stage.ToLowerInvariant(), Fraction = ((p.Fraction ?? 0) + at) / Math.Max(1, steps) }));
            all.Files.AddRange((await ScanFoldersAsync(others, new ScanOptions { Progress = progress }, ct)).Files);
        }
        if (options.Modrinth is { } modrinth && all.Files.Any(f => f.Sha512 is not null))
        {
            options.Progress?.Report(new("Checking with Modrinth", null));
            try { await ModrinthVerifier.VerifyAsync(all, modrinth, options, ct); all.CheckedOnline = true; }
            catch (Exception ex) when (ex is HttpRequestException or UserVisibleException or JsonException || ex is TaskCanceledException && !ct.IsCancellationRequested)
            {
                all.OnlineProblem = ex is UserVisibleException ? ex.Message : "Couldn't reach Modrinth, so no file could be verified. Check your connection and scan again.";
            }
        }
        // Clean files become each instance's new baseline. Flagged ones keep being reported until reviewed.
        foreach (var (instance, report) in perInstance) ModBaseline.Accept(report, includeFlagged: false);
        if (perInstance.Any(p => p.Report.Notes.Count > 0)) all.Notes.Add("From now on Token Vault tells you when a mod file in your instances changes.");
        all.Files = all.Files.OrderByDescending(f => f.NeedsAttention).ThenByDescending(f => f.Worst).ThenBy(f => f.Change == FileChange.None)
            .ThenBy(f => f.Path, StringComparer.OrdinalIgnoreCase).ToList();
        all.Finished = DateTimeOffset.Now;
        options.Progress?.Report(new("Done", 1));
        return all;
    }

    // ---------- Other launchers' installs (see Installations)

    public static async Task<ScanReport> ScanFoldersAsync(IReadOnlyList<Installation> installs, ScanOptions options, CancellationToken ct)
    {
        var report = new ScanReport
        {
            Title = installs.Count == 1 ? "Scan of " + installs[0].Name : $"Scan of {installs.Count} Minecraft installs",
            Target = string.Join(", ", installs.Take(3).Select(i => i.Name)) + (installs.Count > 3 ? $" and {installs.Count - 3} more" : "")
        };
        var inputs = new List<ScanInput>();
        foreach (var install in installs)
        {
            if (!Directory.Exists(install.ModsPath)) continue;
            foreach (var input in FolderInputs(install.ModsPath, null))
                inputs.Add(input with { Path = install.Name + " / " + input.Path });
            if (inputs.Count > MaxJars) throw new UserVisibleException("Scan fewer installs at once. The limit is 2,000 JARs.");
        }
        await RunAsync(report, inputs, options, null, null, quick: false, ct);
        return report;
    }

    // ---------- The scan itself

    private static async Task RunAsync(ScanReport report, List<ScanInput> inputs, ScanOptions options,
        Dictionary<string, BaselineEntry>? baseline, Instance? instance, bool quick, CancellationToken ct)
    {
        if (inputs.Count > MaxJars) throw new UserVisibleException("Scan fewer files at once. The limit is 2,000 JARs.");
        if (inputs.Sum(i => Math.Max(0, i.Size)) > SafeFiles.MaxPackBytes) throw new UserVisibleException("Scan fewer files at once. The limit is 16 GB.");
        var trusted = ModTrust.Load();
        for (int i = 0; i < inputs.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var input = inputs[i];
            options.Progress?.Report(new($"Checking {i + 1:N0} of {inputs.Count:N0}", inputs.Count == 0 ? null : (double)i / inputs.Count, input.Path));
            var last = baseline?.GetValueOrDefault(ModBaseline.ActiveName(input.Path));
            var file = await Task.Run(() => ScanOneAsync(input, trusted, baseline is not null, last, quick, ct), ct);
            report.Files.Add(file);
        }
        if (options.Modrinth is { } modrinth && report.Files.Any(f => f.Sha512 is not null))
        {
            options.Progress?.Report(new("Checking with Modrinth", null));
            try
            {
                await ModrinthVerifier.VerifyAsync(report, modrinth, options, ct);
                report.CheckedOnline = true;
            }
            catch (Exception ex) when (ex is HttpRequestException or UserVisibleException or JsonException ||
                                       ex is TaskCanceledException && !ct.IsCancellationRequested)
            {
                report.OnlineProblem = ex is UserVisibleException ? ex.Message : "Couldn't reach Modrinth, so no file could be verified. Check your connection and scan again.";
            }
        }
        // Files that need attention first, worst first, then anything that changed.
        report.Files = report.Files.OrderByDescending(f => f.NeedsAttention).ThenByDescending(f => f.Worst).ThenBy(f => f.Change == FileChange.None)
            .ThenBy(f => f.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
        report.Finished = DateTimeOffset.Now;
        options.Progress?.Report(new("Done", 1));
    }

    private static async Task<ScannedFile> ScanOneAsync(ScanInput input, HashSet<string> trusted, bool hasBaseline, BaselineEntry? last, bool quick, CancellationToken ct)
    {
        var file = new ScannedFile { Path = input.Path, FullPath = input.FullPath, InstanceId = input.InstanceId, Size = input.Size, Disabled = input.Disabled };
        void Unreadable(string why) => file.Findings.Add(new("unreadable", Severity.Medium, "Couldn't read this file", why,
            "Check that the file isn't open in another program, or download a fresh copy, then scan again.", []));
        try
        {
            if (input.Size is < 0 or > MaxJar) { Unreadable("It is larger than 512 MB, which no real mod is."); return file; }
            using var source = input.Open();
            using var buffer = new MemoryStream();
            Stream stream = source;
            if (!source.CanSeek)
            {
                if (input.Size > MaxBufferedJar) { Unreadable("JARs inside archives are limited to 128 MB. Extract it and scan it directly."); return file; }
                await SafeFiles.CopyBoundedAsync(source, buffer, input.Size, ct);
                buffer.Position = 0;
                stream = buffer;
            }
            if (stream.Length != input.Size) { Unreadable("The file changed while it was being checked."); return file; }
            string sha512 = await PackSync.HashAsync(stream, ct);
            file.Sha512 = sha512;
            file.Trusted = trusted.Contains(sha512);
            if (hasBaseline) file.Change = last is null ? FileChange.New : last.Sha512.Equals(sha512, StringComparison.OrdinalIgnoreCase) ? FileChange.None : FileChange.Changed;

            bool fromModrinth = input.ExpectedSha512 is { } expected && expected.Equals(sha512, StringComparison.OrdinalIgnoreCase);
            if (quick && last is not null && file.Change == FileChange.None && last.Rules == JarAnalyzer.RulesVersion)
            {
                file.Remembered = true;
                file.Findings = last.Findings;
                file.Origin = last.Origin;
                file.ModName = last.ModName;
                file.ModVersion = last.ModVersion;
                return file;
            }

            var analysis = JarAnalyzer.Analyze(stream, ct);
            file.ModId = analysis.ModId;
            file.ModName = analysis.ModName;
            file.ModVersion = analysis.ModVersion;
            file.Loader = analysis.Loader;
            file.Classes = analysis.Classes;
            file.NestedJars = analysis.NestedJars.Take(50).ToList();
            file.Entries = analysis.Entries;
            file.Findings = ScanRules.Evaluate(analysis.Found, analysis.Problems);
            if (fromModrinth)
                file.Origin = new ModOrigin(input.ProjectId ?? "", file.ModName ?? Path.GetFileName(input.Path), file.ModVersion, null, Path.GetFileName(input.Path));
            if (quick && file.Change == FileChange.None && last?.Origin is { } confirmed) file.Origin = confirmed; // same bytes that were confirmed before
            ScanRules.ApplyOrigin(file);
            if (file.Change == FileChange.Changed)
                file.Findings.Add(new("changed", Severity.Low, "Changed since Token Vault last checked it",
                    "This file's contents are different from the copy Token Vault checked before" + (last?.ModVersion is { } v ? $" (version {v})" : "") +
                    ". That's expected if you updated the mod yourself. If you didn't, something else rewrote it: mods that infect other mods spread this way.",
                    "If you didn't change it, quarantine it and download the mod again from its official page.", []));
            else if (file.Change == FileChange.New)
                file.Findings.Add(new("new", Severity.Info, "New since the last check",
                    "This file appeared in the mods folder without going through Token Vault.", "If you didn't add it, quarantine it.", []));
            file.Findings = file.Findings.OrderByDescending(f => f.Severity).ToList();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or UserVisibleException or NotSupportedException)
        {
            file.Sha512 = null;
            Unreadable(ex is UnauthorizedAccessException ? "Windows didn't allow Token Vault to open it." : "It couldn't be read to the end.");
        }
        return file;
    }

    private static bool IsDisabled(string path) => path.EndsWith(".jar" + ModInfo.DisabledSuffix, StringComparison.OrdinalIgnoreCase);

    private static IEnumerable<ScanInput> FolderInputs(string folder, Instance? instance)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = instance is null, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint, MaxRecursionDepth = 6 };
        int count = 0;
        foreach (var file in new DirectoryInfo(folder).EnumerateFiles("*", options))
        {
            if (++count > SafeFiles.MaxEntries) throw new UserVisibleException("Too many files. Select the mods folder directly.");
            if (!PackImporter.IsModFile(file.Name) && !IsDisabled(file.Name)) continue;
            string relative = Path.GetRelativePath(folder, file.FullName);
            string active = ModBaseline.ActiveName(file.Name);
            yield return new(relative, file.Length, file.OpenRead, file.FullName, instance?.Id, IsDisabled(file.Name),
                instance?.ModrinthHashes.GetValueOrDefault(active), instance?.ModrinthFiles.GetValueOrDefault(active));
        }
    }

    // ---------- Files a pack downloads at install time instead of carrying

    private static readonly string[] PackHosts = ["cdn.modrinth.com", "github.com", "raw.githubusercontent.com", "gitlab.com"];

    private static void ReadPackLists(PackSource archive, string label, ScanReport report)
    {
        if (archive.TryGet("modrinth.index.json") is { } index)
        {
            using var json = archive.ReadJson(index);
            if (!json.RootElement.TryGetProperty("files", out var files) || files.ValueKind != JsonValueKind.Array) return;
            foreach (var file in files.EnumerateArray().Take(MaxJars))
            {
                string path = file.TryGetProperty("path", out var p) && p.ValueKind == JsonValueKind.String ? JarAnalyzer.Clean(p.GetString()) : "?";
                string? sha512 = file.TryGetProperty("hashes", out var h) && h.TryGetProperty("sha512", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() : null;
                var hosts = file.TryGetProperty("downloads", out var d) && d.ValueKind == JsonValueKind.Array
                    ? d.EnumerateArray().Select(u => Uri.TryCreate(u.GetString(), UriKind.Absolute, out var url) ? url : null).ToList() : [];
                bool known = hosts.Count > 0 && hosts.All(u => u is { Scheme: "https" } && PackHosts.Contains(u.Host, StringComparer.OrdinalIgnoreCase));
                string host = hosts.FirstOrDefault()?.Host ?? "nowhere";
                report.Listed.Add(new(path, sha512?.ToLowerInvariant() ?? "", known,
                    known ? $"Downloaded from {host} and checked against its fingerprint when installed."
                          : $"Downloaded from {JarAnalyzer.Clean(host)}, which isn't Modrinth or GitHub. Token Vault won't download it automatically."));
            }
            int unusual = report.Listed.Count(l => !l.Trusted);
            if (unusual > 0) report.Notes.Add($"{label} lists {ScanReport.Count(unusual, "file", "files")} from websites other than Modrinth and GitHub.");
        }
        else if (archive.TryGet("manifest.json") is { } manifest && archive.ReadText(manifest).Contains("\"projectID\"", StringComparison.Ordinal))
        {
            using var json = archive.ReadJson(manifest);
            int count = json.RootElement.TryGetProperty("files", out var files) && files.ValueKind == JsonValueKind.Array ? files.GetArrayLength() : 0;
            if (count > 0)
                report.Notes.Add($"{label} downloads {ScanReport.Count(count, "mod", "mods")} from CurseForge when it's imported. " +
                    "Token Vault checks the new instance as soon as the import finishes.");
        }
    }

    private static async Task VerifyListedAsync(ScanReport report, ScanOptions options, CancellationToken ct)
    {
        if (options.Modrinth is not { } modrinth || report.Listed.Count == 0) return;
        try
        {
            var found = await modrinth.IdentifyAsync(report.Listed.Select(l => l.Source).Where(h => h.Length == 128), ct);
            var titles = await modrinth.ProjectsAsync(found.Values.Select(r => r.ProjectId), ct);
            report.Listed = report.Listed.Select(l => found.TryGetValue(l.Source, out var release)
                ? l with { Detail = $"Verified: {(titles.TryGetValue(release.ProjectId, out var t) ? t.Title : release.ProjectId)} {release.VersionNumber} on Modrinth." }
                : l with { Detail = l.Detail + " Not found on Modrinth.", Trusted = false }).ToList();
        }
        catch (Exception ex) when (ex is HttpRequestException or UserVisibleException or JsonException || ex is TaskCanceledException && !ct.IsCancellationRequested) { }
        report.Listed = report.Listed.Select(l => l with { Source = l.Source.Length == 128 ? "pack list" : l.Source }).ToList();
    }
}

internal static class ModrinthVerifier
{
    private const long MaxOriginal = 64L * 1024 * 1024;
    private const long MaxDownloads = 384L * 1024 * 1024;
    private const int MaxLookups = 40;

    public static async Task VerifyAsync(ScanReport report, ModrinthClient modrinth, ScanOptions options, CancellationToken ct)
    {
        var files = report.Files.Where(f => f.Sha512 is not null).ToList();
        var releases = await modrinth.IdentifyAsync(files.Select(f => f.Sha512!), ct);
        var projects = await modrinth.ProjectsAsync(releases.Values.Select(r => r.ProjectId), ct);
        var updates = new List<(ScannedFile File, ModrinthRelease Release)>();
        foreach (var file in files)
        {
            if (!releases.TryGetValue(file.Sha512!, out var release)) continue;
            var (title, slug, downloads) = projects.TryGetValue(release.ProjectId, out var p) ? p : (file.ModName ?? release.ProjectId, release.ProjectId, 0);
            file.Origin = new ModOrigin(release.ProjectId, title, release.VersionNumber.Length > 0 ? release.VersionNumber : null, slug, release.Files[0].FileName)
                { Established = ModOrigin.IsEstablished(downloads, release.Published, DateTimeOffset.UtcNow) };
            ScanRules.ApplyOrigin(file);
            if (!file.Origin.Established && ModOrigin.WidelyUsed(downloads) && ScanRules.Unsettled(file.Findings).Count > 0) updates.Add((file, release));
        }
        if (!options.CompareOriginals) return;
        long downloaded = await SettleUpdatesAsync(updates, modrinth, options, ct);

        // Unverified files that say which mod they are: is this a modified copy of a published release?
        var projectCache = new Dictionary<string, (string Id, string Title, string Slug)?>(StringComparer.OrdinalIgnoreCase);
        var releaseCache = new Dictionary<string, IReadOnlyList<ModrinthRelease>>(StringComparer.Ordinal);
        foreach (var file in files.Where(f => f.Origin is null && f.ModId is { Length: > 0 } && f.Entries is not null && f.Verdict != Verdict.Malware).Take(MaxLookups))
        {
            ct.ThrowIfCancellationRequested();
            options.Progress?.Report(new("Comparing with the original on Modrinth", null, file.Path));
            if (!projectCache.TryGetValue(file.ModId!, out var project))
                projectCache[file.ModId!] = project = await modrinth.FindProjectAsync(file.ModId!.Replace('_', '-'), ct);
            if (project is not { } found) continue;
            if (!releaseCache.TryGetValue(found.Id, out var list))
            {
                try { releaseCache[found.Id] = list = await modrinth.ReleasesAsync(found.Id, ct); }
                catch (UserVisibleException) { continue; }
            }
            string name = ModBaseline.ActiveName(file.Path);
            var candidate = list.SelectMany(r => r.Files.Select(f => (Release: r, File: f)))
                .OrderByDescending(c => c.File.FileName.Equals(name, StringComparison.OrdinalIgnoreCase))
                .ThenByDescending(c => c.Release.VersionNumber.Equals(file.ModVersion, StringComparison.OrdinalIgnoreCase))
                .FirstOrDefault(c => c.File.FileName.Equals(name, StringComparison.OrdinalIgnoreCase) ||
                                     file.ModVersion is { Length: > 0 } v && (c.Release.VersionNumber.Equals(v, StringComparison.OrdinalIgnoreCase) ||
                                                                              c.Release.VersionNumber.Contains(v, StringComparison.OrdinalIgnoreCase)));
            if (candidate.File is null)
            {
                file.Findings.Add(new("unpublished", Severity.Info, $"Not a file {found.Title} publishes on Modrinth",
                    $"{found.Title} is on Modrinth, but not this version{(file.ModVersion is null ? "" : $" ({file.ModVersion})")}. It may be a test build, from another site, or altered.",
                    $"For a copy you can verify, download {found.Title} from Modrinth.", ["https://modrinth.com/project/" + found.Slug]));
                continue;
            }
            if (candidate.File.Size > MaxOriginal || downloaded + candidate.File.Size > MaxDownloads) continue;
            byte[] original;
            try { original = await modrinth.DownloadAsync(candidate.File, MaxOriginal, ct); }
            catch (UserVisibleException) { continue; }
            downloaded += original.Length;
            using var stream = new MemoryStream(original, writable: false);
            var reference = JarAnalyzer.Analyze(stream, ct);
            if (!string.Equals(reference.ModId, file.ModId, StringComparison.Ordinal)) continue;
            string version = candidate.Release.VersionNumber.Length > 0 ? candidate.Release.VersionNumber : file.ModVersion ?? "";
            file.Comparison = Compare(found.Title, version, file.Entries!, reference.Entries);
            AddComparisonFinding(file, found.Title, version, found.Slug);
        }
    }

    // Popular mods update often, so the file someone has is often only days old. If the newest version that has been public
    // long enough did the same things for the same reasons, the update changed nothing worth asking about. If it didn't,
    // the finding stays: that is what a hijacked update looks like. Returns how much was downloaded.
    private static async Task<long> SettleUpdatesAsync(List<(ScannedFile File, ModrinthRelease Release)> updates, ModrinthClient modrinth, ScanOptions options, CancellationToken ct)
    {
        long downloaded = 0;
        foreach (var group in updates.GroupBy(u => u.Release.VersionId + u.File.Sha512, StringComparer.Ordinal).Take(MaxLookups))
        {
            ct.ThrowIfCancellationRequested();
            var (file, release) = group.First();
            options.Progress?.Report(new("Comparing with an earlier version on Modrinth", null, file.Path));
            try
            {
                if (await modrinth.EarlierAsync(release, DateTimeOffset.UtcNow - ModOrigin.TimeToNotice, ct) is not { } earlier) continue;
                var published = earlier.Files[0];
                if (published.Size > MaxOriginal || downloaded + published.Size > MaxDownloads) continue;
                using var stream = new MemoryStream(await modrinth.DownloadAsync(published, MaxOriginal, ct), writable: false);
                downloaded += published.Size;
                var before = JarAnalyzer.Analyze(stream, ct);
                if (!string.Equals(before.ModId, file.ModId, StringComparison.Ordinal) ||
                    !ScanRules.SameAs(ScanRules.Unsettled(file.Findings), ScanRules.Evaluate(before.Found, before.Problems))) continue;
            }
            catch (Exception ex) when (ex is UserVisibleException or HttpRequestException) { continue; } // can't tell, so the finding stays
            foreach (var (same, _) in group)
            {
                same.Origin = same.Origin! with { Established = true };
                ScanRules.ApplyOrigin(same);
            }
        }
        return downloaded;
    }

    private static readonly string[] Signatures = [".sf", ".rsa", ".dsa", ".ec"];

    internal static ModComparison Compare(string title, string version, IReadOnlyDictionary<string, string> copy, IReadOnlyDictionary<string, string> original)
    {
        static bool IsClass(string n) => n.EndsWith(".class", StringComparison.Ordinal);
        static bool Noise(string n) => n.Equals("META-INF/MANIFEST.MF", StringComparison.OrdinalIgnoreCase) ||
            n.StartsWith("META-INF/", StringComparison.OrdinalIgnoreCase) && Signatures.Any(s => n.EndsWith(s, StringComparison.OrdinalIgnoreCase));
        static string Name(string n) => n[..^".class".Length].Replace('/', '.');
        var added = copy.Keys.Where(k => IsClass(k) && !original.ContainsKey(k)).Order(StringComparer.Ordinal).ToList();
        var changed = copy.Keys.Where(k => IsClass(k) && original.TryGetValue(k, out var o) && o != copy[k]).Order(StringComparer.Ordinal).ToList();
        var removed = original.Keys.Where(k => IsClass(k) && !copy.ContainsKey(k)).Order(StringComparer.Ordinal).ToList();
        var resources = copy.Keys.Where(k => !IsClass(k) && !Noise(k) && (!original.TryGetValue(k, out var o) || o != copy[k]))
            .Concat(original.Keys.Where(k => !IsClass(k) && !Noise(k) && !copy.ContainsKey(k))).Distinct().Order(StringComparer.Ordinal).ToList();
        return new(title, version, added.Take(20).Select(Name).ToList(), changed.Take(20).Select(Name).ToList(), removed.Take(20).Select(Name).ToList(),
            resources.Take(20).ToList(), added.Count, changed.Count, removed.Count);
    }

    private static void AddComparisonFinding(ScannedFile file, string title, string version, string slug)
    {
        var c = file.Comparison!;
        string page = "https://modrinth.com/project/" + slug;
        if (c.CodeChanged)
        {
            bool alsoFlagged = file.Findings.Any(f => f.Severity >= Severity.Medium);
            file.Findings.Add(new("modified-copy", alsoFlagged ? Severity.High : Severity.Medium, $"Modified copy of {title} {version}",
                $"This file says it is {title} {version}, but it isn't the file the author published on Modrinth: {c.Summary.ToLowerInvariant()}. " +
                "Reuploads of popular mods with extra code slipped in are one of the most common ways Minecraft malware spreads.",
                $"Delete this copy and download {title} from its Modrinth page.",
                [.. c.AddedClasses.Take(6).Select(n => "added " + n), .. c.ChangedClasses.Take(6).Select(n => "changed " + n), page]));
        }
        else if (c.ChangedResources.Count > 0 || c.RemovedCount > 0)
            file.Findings.Add(new("repackaged", Severity.Low, $"Altered copy of {title} {version}",
                $"The code matches {title} {version} on Modrinth, but other files differ: {c.Summary.ToLowerInvariant()}. Often harmless (translations, textures), but it isn't the original.",
                $"For a verified copy, download {title} from Modrinth.", [.. c.ChangedResources.Take(6), page]));
        else
            file.Findings.Add(new("repacked", Severity.Info, $"Same contents as {title} {version}",
                $"Every file inside matches {title} {version} on Modrinth; only the archive itself was rebuilt.", "Fine to use.", [page]));
        file.Findings = file.Findings.OrderByDescending(f => f.Severity).ToList();
    }
}
