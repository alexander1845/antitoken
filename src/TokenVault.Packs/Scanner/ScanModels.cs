using System.Text.Json.Serialization;

namespace TokenVault.Packs;

// How much a finding matters on its own. Info is a plain fact ("connects to the internet"), Low is worth a look,
// Medium is unusual for a mod, High is a combination that malware uses, Critical is a match for known malware.
public enum Severity { Info, Low, Medium, High, Critical }

public enum Verdict { Verified, Trusted, Unknown, Suspicious, Dangerous, Malware, Unreadable }

// How an installed file compares with the last copy Token Vault checked.
public enum FileChange { None, New, Changed, Removed }

public sealed record ScanFinding(string Code, Severity Severity, string Title, string Explanation, string Advice, IReadOnlyList<string> Evidence)
{
    [JsonIgnore] public string SeverityLabel => Severity switch
    {
        Severity.Critical => "Known malware",
        Severity.High => "Dangerous",
        Severity.Medium => "Suspicious",
        Severity.Low => "Worth a look",
        _ => "For information"
    };
}

// Where a file was confirmed to come from: Modrinth (published file with this exact SHA-512) or a Token Vault install
// from Modrinth whose recorded hash still matches.
public sealed record ModOrigin(string ProjectId, string Title, string? Version, string? Slug, string? FileName)
{
    // Widely used, and this version has been public long enough for a bad one to be noticed. A hijacked update to a popular
    // mod is the likeliest way for malware to arrive with a real fingerprint, so popularity alone never counts. A newer
    // version counts too if it does nothing in question that an older one didn't (ModrinthVerifier.SettleUpdatesAsync).
    public bool Established { get; init; }
    public static readonly TimeSpan TimeToNotice = TimeSpan.FromDays(14);
    public static bool WidelyUsed(long downloads) => downloads >= 100_000;
    public static bool IsEstablished(long downloads, DateTimeOffset? published, DateTimeOffset now) =>
        WidelyUsed(downloads) && published is { } date && now - date >= TimeToNotice;

    [JsonIgnore] public string? Page => Slug is { Length: > 0 } ? "https://modrinth.com/project/" + Slug : $"https://modrinth.com/project/{ProjectId}";
}

// A file that says it is a Modrinth release but doesn't match it, compared entry by entry with the published original.
public sealed record ModComparison(string Title, string Version, IReadOnlyList<string> AddedClasses, IReadOnlyList<string> ChangedClasses,
    IReadOnlyList<string> RemovedClasses, IReadOnlyList<string> ChangedResources, int AddedCount, int ChangedCount, int RemovedCount)
{
    [JsonIgnore] public bool CodeChanged => AddedCount + ChangedCount > 0;
    [JsonIgnore]
    public string Summary
    {
        get
        {
            var parts = new List<string>();
            if (AddedCount > 0) parts.Add(AddedCount == 1 ? "1 class added" : $"{AddedCount} classes added");
            if (ChangedCount > 0) parts.Add(ChangedCount == 1 ? "1 class changed" : $"{ChangedCount} classes changed");
            if (RemovedCount > 0) parts.Add(RemovedCount == 1 ? "1 class removed" : $"{RemovedCount} classes removed");
            if (ChangedResources.Count > 0) parts.Add(ChangedResources.Count == 1 ? "1 other file differs" : $"{ChangedResources.Count} other files differ");
            return parts.Count == 0 ? "Only the archive packaging differs" : string.Join(", ", parts);
        }
    }
}

public sealed class ScannedFile
{
    // Display path: a file name, a path inside a folder, or "pack.zip / mods/x.jar".
    public string Path { get; set; } = "";
    // The file on disk, when there is one the player can act on (show, quarantine, add to an instance).
    public string? FullPath { get; set; }
    public string? InstanceId { get; set; }
    public string? Sha512 { get; set; }
    public long Size { get; set; }
    public string? ModId { get; set; }
    public string? ModName { get; set; }
    public string? ModVersion { get; set; }
    public string? Loader { get; set; }
    public int Classes { get; set; }
    public List<string> NestedJars { get; set; } = [];
    public List<ScanFinding> Findings { get; set; } = [];
    public ModOrigin? Origin { get; set; }
    public ModComparison? Comparison { get; set; }
    public FileChange Change { get; set; }
    public bool Disabled { get; set; }
    public bool Trusted { get; set; }
    // True when this exact file was checked before and nothing about the rules changed: inspection was skipped.
    public bool Remembered { get; set; }
    // Fingerprints of the JAR's top-level entries, kept only while scanning (comparison with an original release).
    [JsonIgnore] internal Dictionary<string, string>? Entries { get; set; }

    [JsonIgnore] public Severity Worst => Findings.Count == 0 ? Severity.Info : Findings.Max(f => f.Severity);

    [JsonIgnore]
    public Verdict Verdict
    {
        get
        {
            if (Findings.Any(f => f.Severity == Severity.Critical)) return Verdict.Malware;
            if (Sha512 is null) return Verdict.Unreadable;
            if (Trusted) return Verdict.Trusted;
            if (Worst == Severity.High) return Verdict.Dangerous;
            if (Worst == Severity.Medium) return Verdict.Suspicious;
            return Origin is not null ? Verdict.Verified : Verdict.Unknown;
        }
    }

    [JsonIgnore] public bool NeedsAttention => Verdict is Verdict.Malware or Verdict.Dangerous or Verdict.Suspicious or Verdict.Unreadable;
    [JsonIgnore] public string DisplayName => ModName ?? System.IO.Path.GetFileName(Path.Replace('\\', '/'));

    [JsonIgnore]
    public string VerdictLabel => Verdict switch
    {
        Verdict.Verified => "Verified",
        Verdict.Trusted => "Trusted by you",
        Verdict.Unknown => "Unknown",
        Verdict.Suspicious => "Suspicious",
        Verdict.Dangerous => "Dangerous",
        Verdict.Malware => "Known malware",
        _ => "Couldn't check"
    };

    [JsonIgnore]
    public string VerdictDetail => Verdict switch
    {
        Verdict.Verified when Origin is { } o => $"Identical to {o.Title}{(o.Version is null ? "" : " " + o.Version)} on Modrinth.",
        Verdict.Trusted => "You marked this exact file as trusted. Its findings are still listed below.",
        Verdict.Unknown when Comparison is { } c => $"Says it is {c.Title} {c.Version}, but differs from the published file: {c.Summary.ToLowerInvariant()}.",
        Verdict.Unknown => "Not found on Modrinth, and nothing suspicious was found in its code.",
        Verdict.Suspicious => "Contains code that is unusual for a Minecraft mod. Read the findings before running it.",
        Verdict.Dangerous => "Contains code that matches how account stealers and other malware work.",
        Verdict.Malware => "Matches known Minecraft malware. Don't run it.",
        _ => "Token Vault couldn't read all of this file, so it can't say what it does."
    };
}

// A file a pack lists for download instead of embedding (Modrinth .mrpack, CurseForge manifest).
public sealed record ListedFile(string Path, string Source, bool Trusted, string Detail);

public sealed class ScanReport
{
    public const string Disclaimer =
        "A clean scan can't guarantee a mod is safe. Token Vault reads the code without running it and looks for known " +
        "malware and the patterns stealers use, but new or well-hidden malware can still get through. Only run mods from " +
        "people and sites you trust, and keep playing them in Token Vault, where the game never sees your real sign-in.";

    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Title { get; set; } = "Scan";
    public string Target { get; set; } = "";
    public string? InstanceId { get; set; }
    public DateTimeOffset Started { get; set; } = DateTimeOffset.Now;
    public DateTimeOffset Finished { get; set; }
    public int RulesVersion { get; set; } = JarAnalyzer.RulesVersion;
    // Whether Modrinth was asked about these files. Offline, nothing can be verified.
    public bool CheckedOnline { get; set; }
    public string? OnlineProblem { get; set; }
    public List<ScannedFile> Files { get; set; } = [];
    public List<string> Removed { get; set; } = [];
    public List<ListedFile> Listed { get; set; } = [];
    public List<string> Notes { get; set; } = [];

    [JsonIgnore] public int Verified => Files.Count(f => f.Verdict is Verdict.Verified or Verdict.Trusted);
    [JsonIgnore] public int Unknown => Files.Count(f => f.Verdict == Verdict.Unknown);
    [JsonIgnore] public int Suspicious => Files.Count(f => f.Verdict == Verdict.Suspicious);
    [JsonIgnore] public int Dangerous => Files.Count(f => f.Verdict is Verdict.Dangerous or Verdict.Malware);
    [JsonIgnore] public int Unreadable => Files.Count(f => f.Verdict == Verdict.Unreadable);
    [JsonIgnore] public int Changed => Files.Count(f => f.Change is FileChange.Changed or FileChange.New) + Removed.Count;
    [JsonIgnore] public bool HasMalware => Files.Any(f => f.Verdict == Verdict.Malware);
    [JsonIgnore] public bool NeedsAttention => Files.Any(f => f.NeedsAttention);
    [JsonIgnore] public Verdict Overall => Files.Count == 0 ? Verdict.Unknown : Files.Max(f => Rank(f.Verdict)) switch
    {
        6 => Verdict.Malware, 5 => Verdict.Dangerous, 4 => Verdict.Suspicious, 3 => Verdict.Unreadable, 2 => Verdict.Unknown, _ => Verdict.Verified
    };

    [JsonIgnore]
    public string Headline => Files.Count == 0 ? "No mod files found" : Overall switch
    {
        Verdict.Malware => Count(Files.Count(f => f.Verdict == Verdict.Malware), "file matches", "files match") + " known malware",
        Verdict.Dangerous => Count(Dangerous, "dangerous file", "dangerous files") + " found",
        Verdict.Suspicious => Count(Suspicious, "file needs", "files need") + " a closer look",
        Verdict.Unreadable => Count(Unreadable, "file", "files") + " couldn't be checked",
        Verdict.Unknown => "Nothing suspicious found",
        _ => Files.Count == 1 ? "Verified on Modrinth" : "Every file verified"
    };

    private static int Rank(Verdict v) => v switch
    {
        Verdict.Malware => 6, Verdict.Dangerous => 5, Verdict.Suspicious => 4, Verdict.Unreadable => 3, Verdict.Unknown => 2, _ => 1
    };

    public static string Count(int n, string one, string many) => n == 1 ? "1 " + one : $"{n:N0} {many}";
}

public sealed record ScanProgress(string Stage, double? Fraction, string? File = null);
