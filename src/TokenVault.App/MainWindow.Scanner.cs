using System.IO;
using System.Windows;
using TokenVault.Core;
using TokenVault.Packs;

namespace TokenVault.App;

// The mod scanner's place in the launcher: the Scan tab, the check before Play, checking dropped JARs before they are
// added, and alerts when a mod file changes without Token Vault changing it.
public partial class MainWindow
{
    private readonly ModWatcher watcher = new();
    private ScanReport? alertReport;

    private void ConnectScanner()
    {
        Scanner.Instances = () => instances;
        Scanner.Selected = () => Selected;
        Scanner.ModrinthHttp = ModrinthHttp;
        Scanner.PauseWatch = watcher.Pause;
        Scanner.AddToSelected = AddCheckedModAsync;
        Scanner.Status += text => Status(text);
        Scanner.ModsChanged += () => RefreshLibrary();
        Scanner.SettingsChanged += () =>
        {
            settings.ScanBeforePlay = Scanner.CheckBeforePlay;
            settings.ScanWithModrinth = Scanner.CheckOnline;
            TrySaveSettings();
        };
        watcher.Options = () => new ScanOptions(); // quick local checks; the Scan tab verifies online
        watcher.Changed += (instance, report) => Dispatcher.BeginInvoke(() => OnModsChanged(instance, report));
        Closed += (_, _) => { watcher.Dispose(); Scanner.Shutdown(); };
    }

    private void LoadScannerSettings()
    {
        Scanner.CheckBeforePlay = settings.ScanBeforePlay;
        Scanner.CheckOnline = settings.ScanWithModrinth;
        watcher.Track(instances);
    }

    private void ShowScanTab(ScanReport report)
    {
        OpenTab(TabScan);
        Scanner.ShowReport(report);
    }

    // ---------- Alerts

    private void OnModsChanged(Instance instance, ScanReport report)
    {
        if (!settings.ScanBeforePlay || !instances.Contains(instance)) return;
        var changed = report.Files.Where(f => f.Change != FileChange.None).ToList();
        string names = string.Join(", ", changed.Take(3).Select(f => f.DisplayName).Concat(report.Removed.Take(Math.Max(0, 3 - changed.Count))));
        int count = changed.Count + report.Removed.Count;
        string what = count == 1 ? $"{names} changed" : $"{count} mod files changed ({names}{(count > 3 ? "…" : "")})";
        string when = running is not null ? " while Minecraft was running" : " outside Token Vault";
        bool bad = report.NeedsAttention;
        string text = $"In {instance.Name}, {what}{when}." + (bad ? $" {report.Headline}." : " Nothing suspicious was found in them.");
        AddActivity(new ActivityItem(bad ? "\uE7BA" : "\uE946", Brush(bad ? "Bad" : "Warn"), bad ? "A mod changed and looks dangerous" : "Mod files changed",
            text, Alert: bad));
        ShowScanAlert(text, report, bad);
        if (!bad && running is null) ModBaseline.Accept(report, includeFlagged: false);
    }

    private void AddActivity(ActivityItem item)
    {
        activity.Insert(0, item);
        if (activity.Count > 200) activity.RemoveAt(activity.Count - 1);
        if (item.Alert && !ActivityScroll.IsVisible) unseenBlocks++;
        Log(item.Title + ": " + item.Detail);
        RefreshSecurity();
    }

    private void ShowScanAlert(string text, ScanReport report, bool bad)
    {
        alertReport = report;
        BannerText.Text = text;
        Banner.SetResourceReference(BackgroundProperty, bad ? "BadTint" : "WarnTint");
        Banner.SetResourceReference(BorderBrushProperty, bad ? "Bad" : "Warn");
        BannerIcon.SetResourceReference(ForegroundProperty, bad ? "Bad" : "Warn");
        BannerAction.Visibility = Visibility.Visible;
        Banner.Visibility = Visibility.Visible;
        if (TabScan.IsChecked != true) ScanDot.Visibility = Visibility.Visible;
    }

    // Error banners look like errors again after a scan alert.
    private void ResetBanner()
    {
        alertReport = null;
        BannerAction.Visibility = Visibility.Collapsed;
        Banner.SetResourceReference(BackgroundProperty, "BadTint");
        Banner.SetResourceReference(BorderBrushProperty, "Bad");
        BannerIcon.SetResourceReference(ForegroundProperty, "Bad");
    }

    private void BannerAction_Click(object sender, RoutedEventArgs e)
    {
        if (alertReport is { } report) ShowScanTab(report);
        HideBanner();
    }

    // ---------- Before Play

    // Inspects only new and changed files, so it is quick once an instance has been checked. Returns false to stop the launch.
    private async Task<bool> CheckModsBeforePlayAsync(Instance instance, CancellationToken ct)
    {
        if (!settings.ScanBeforePlay || instance.Loader == "vanilla" || !Directory.Exists(instance.ModsDirectory)) return true;
        LaunchStep(0, "Checking mods", "Making sure no mod changed or looks dangerous.", null);
        var progress = new Progress<ScanProgress>(p => { if (p.File is { } file) LaunchStep(0, "Checking mods", file, p.Fraction); });
        var report = await Task.Run(() => ModScanner.ScanInstanceAsync(instance, new ScanOptions { Progress = progress }, quick: true, ct), ct);
        watcher.Forget(instance.Id);
        if (report.HasMalware)
        {
            var bad = report.Files.First(f => f.Verdict == Verdict.Malware);
            ShowScanTab(report);
            Error($"Token Vault stopped the launch: {bad.DisplayName} matches known malware. Quarantine it on the Scan tab.");
            return false;
        }
        // Flagged files that weren't already reviewed (new, changed, or checked under older rules).
        var flagged = report.Files.Where(f => f.NeedsAttention && !f.Remembered).ToList();
        if (flagged.Count > 0)
        {
            string list = string.Join("\n", flagged.Take(4).Select(f => $"•  {f.DisplayName}: {f.Findings.FirstOrDefault(x => x.Severity >= Severity.Medium)?.Title ?? f.VerdictLabel}"));
            bool review = await OpenDialogAsync(flagged.Count == 1 ? "Check this mod before playing" : $"Check {flagged.Count} mods before playing",
                $"{list}{(flagged.Count > 4 ? "\n…" : "")}\n\nThe game runs in Token Vault's sandbox and never gets your real sign-in, but a bad mod can still act as you on servers while you play.",
                "Review", "Play anyway");
            if (review)
            {
                ShowScanTab(report);
                return false;
            }
            ModBaseline.Accept(report, includeFlagged: true);
            Log($"Played {instance.Name} with {flagged.Count} flagged mod{(flagged.Count == 1 ? "" : "s")} after a warning.");
            return true;
        }
        if (report.Changed > 0)
            Log($"{instance.Name}: {report.Changed} mod file{(report.Changed == 1 ? "" : "s")} changed since the last check. Nothing suspicious found.");
        ModBaseline.Accept(report, includeFlagged: false);
        return true;
    }

    // ---------- Adding mods

    // Checks JARs before they go into an instance. Returns the ones to add: none if the player wants to look first.
    private async Task<List<string>> CheckBeforeAddingAsync(List<string> jars)
    {
        if (jars.Count == 0) return jars;
        Status(jars.Count == 1 ? $"Checking {Path.GetFileName(jars[0])}…" : $"Checking {jars.Count} mods…", 0);
        var options = Scanner.Options(); // reads the settings on screen, so not inside Task.Run
        var report = await Task.Run(() => ModScanner.ScanPathsAsync(jars, options, CancellationToken.None));
        _ = Task.Run(() => { try { ScanHistory.Save(report); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } });
        var malware = report.Files.Where(f => f.Verdict == Verdict.Malware && f.FullPath is not null).Select(f => f.FullPath!).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (malware.Count > 0)
        {
            ShowScanTab(report);
            Error(malware.Count == 1 ? $"{Path.GetFileName(malware.First())} is known malware, so it wasn't added." : $"{malware.Count} files are known malware, so they weren't added.");
            return [];
        }
        if (!report.NeedsAttention) return jars;
        var flagged = report.Files.Where(f => f.NeedsAttention).ToList();
        string list = string.Join("\n", flagged.Take(4).Select(f => $"•  {f.DisplayName}: {f.Findings.FirstOrDefault(x => x.Severity >= Severity.Medium)?.Title ?? f.VerdictLabel}"));
        bool add = await OpenDialogAsync(flagged.Count == 1 ? $"{flagged[0].DisplayName} needs a closer look" : $"{flagged.Count} mods need a closer look",
            list + (flagged.Count > 4 ? "\n…" : "") + "\n\nRead what Token Vault found before adding it.", "Add anyway", "See what was found", danger: true);
        if (add) return jars;
        ShowScanTab(report);
        return [];
    }

    // From the Scan tab, after the player has read the report.
    private async Task<bool> AddCheckedModAsync(string path)
    {
        if (busy || running is not null) { Status("Close the game before adding mods.", tone: "Warn"); return false; }
        if (Selected is not { } target || target.Loader == "vanilla") { Status("Select a modded instance first.", tone: "Warn"); return false; }
        SetBusy(true);
        try
        {
            using (watcher.Pause(target))
            {
                await Task.Run(() => { InstanceStore.CreateFolder(target); PackImporter.AddMods(target, [path]); });
                await RecordModsAsync(target, [Path.GetFileName(path)]);
            }
            InstanceStore.Save(instances);
            Status($"Added {Path.GetFileName(path)} to {target.Name}");
            return true;
        }
        catch (Exception ex) { Error(ex); return false; }
        finally { SetBusy(false); RefreshLibrary(target.Id); }
    }

    // Remember files Token Vault itself just put in place (or removed), so they don't count as unexpected changes.
    private async Task RecordModsAsync(Instance instance, IEnumerable<string> names)
    {
        var list = names.ToList();
        try { await Task.Run(() => ModScanner.RecordAsync(instance, list, CancellationToken.None)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or UserVisibleException) { Log("Couldn't record mod changes for the scanner."); }
    }

    // After a pack import, check the new instance right away and set its baseline.
    private async Task CheckImportedAsync(Instance instance)
    {
        try
        {
            var options = Scanner.Options(); // reads the settings on screen, so not inside Task.Run
            var report = await Task.Run(() => ModScanner.ScanInstanceAsync(instance, options, quick: false, CancellationToken.None));
            ModBaseline.Accept(report, includeFlagged: false);
            report.Title = "Scan of the imported pack " + instance.Name;
            _ = Task.Run(() => { try { ScanHistory.Save(report); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } });
            if (report.NeedsAttention)
                ShowScanAlert($"{instance.Name} was imported, but {report.Headline.ToLowerInvariant()}.", report, report.Dangerous > 0);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or UserVisibleException) { Log("Couldn't check the imported pack's mods."); }
    }
}
