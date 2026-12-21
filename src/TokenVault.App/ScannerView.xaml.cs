using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using TokenVault.Core;
using TokenVault.Packs;

namespace TokenVault.App;

// The Scan tab: check a file before running it, check everything installed, and read the report. Three states only:
// start, scanning, report.
public partial class ScannerView : UserControl
{
    public Func<IReadOnlyList<Instance>> Instances { get; set; } = () => [];
    public Func<Instance?> Selected { get; set; } = () => null;
    public Func<HttpClient>? ModrinthHttp { get; set; }
    public Func<Instance, IDisposable>? PauseWatch { get; set; }
    public Func<string, Task<bool>>? AddToSelected { get; set; }
    public event Action<string>? Status;
    public event Action? ModsChanged;
    public event Action? SettingsChanged;

    private CancellationTokenSource? scanning;
    private ScanReport? report;
    private IReadOnlyList<Installation> others = [];

    public ScannerView()
    {
        InitializeComponent();
        Disclaimer.Text = ScanReport.Disclaimer;
    }

    public bool CheckBeforePlay { get => BeforePlayBox.IsChecked == true; set => BeforePlayBox.IsChecked = value; }
    public bool CheckOnline { get => OnlineBox.IsChecked == true; set => OnlineBox.IsChecked = value; }
    public bool IsScanning => scanning is not null;

    public ScanOptions Options(IProgress<ScanProgress>? progress = null) => new()
    {
        Modrinth = CheckOnline && ModrinthHttp is not null ? new ModrinthClient(ModrinthHttp()) : null,
        Progress = progress
    };

    // Called when the tab is shown: refresh what "everything installed" covers, quarantine and history.
    public async void Refresh()
    {
        if (scanning is not null) return;
        QuarantineList.ItemsSource = ModQuarantine.List().OrderByDescending(q => q.When).ToList();
        QuarantinePanel.Visibility = QuarantineList.Items.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        var history = await Task.Run(ScanHistory.List);
        HistoryList.ItemsSource = history.Take(6).Select(h => new HistoryRow(h, Tone(h.Overall).Brush)).ToList();
        HistoryPanel.Visibility = history.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        int count = Instances().Count;
        ScanAllDetail.Text = $"Checks your {ScanReport.Count(count, "Token Vault instance", "Token Vault instances")}.";
        others = await Task.Run(Installations.Find);
        if (others.Count > 0)
        {
            var launchers = others.Select(o => o.Launcher).Distinct().ToList();
            ScanAllDetail.Text = $"Checks your {ScanReport.Count(count, "Token Vault instance", "Token Vault instances")} and " +
                $"{ScanReport.Count(others.Sum(o => o.Mods), "mod", "mods")} in {string.Join(", ", launchers.Take(3))}{(launchers.Count > 3 ? " and others" : "")}.";
        }
    }

    // ---------- Starting scans

    private void DropZone_Click(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is DependencyObject source && FindParent<Button>(source) is not null) return;
        ChooseFile_Click(sender, e);
    }

    private async void ChooseFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Choose mods or modpacks to check", Multiselect = true,
            Filter = "Mods and modpacks|*.jar;*.disabled;*.mrpack;*.zip;*.7z;*.rar;*.tar;*.gz;*.tgz|All files|*.*"
        };
        if (dialog.ShowDialog(Window.GetWindow(this)) == true) await ScanPathsAsync(dialog.FileNames);
    }

    private async void ChooseFolder_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Choose a mods folder or a Minecraft folder to check" };
        if (dialog.ShowDialog(Window.GetWindow(this)) == true) await ScanPathsAsync([dialog.FolderName]);
    }

    private async void ScanAll_Click(object sender, RoutedEventArgs e)
    {
        var instances = Instances();
        var installs = others;
        await RunAsync(o => ModScanner.ScanEverythingAsync(instances, installs, o, scanning!.Token));
    }

    public Task ScanPathsAsync(IReadOnlyList<string> paths)
    {
        var usable = paths.Where(ModScanner.IsScannable).ToList();
        if (usable.Count == 0)
        {
            Status?.Invoke("Drop .jar files, modpacks or folders to check them.");
            return Task.CompletedTask;
        }
        return RunAsync(o => ModScanner.ScanPathsAsync(usable, o, scanning!.Token));
    }

    public Task ScanInstanceAsync(Instance instance) => RunAsync(o => ModScanner.ScanInstanceAsync(instance, o, quick: false, scanning!.Token));

    private async Task RunAsync(Func<ScanOptions, Task<ScanReport>> scan)
    {
        if (scanning is not null) return;
        using var cts = new CancellationTokenSource();
        scanning = cts;
        Show(ScanningPage);
        ScanStage.Text = "Getting ready…";
        ScanFile.Text = "";
        ScanBar.IsIndeterminate = true;
        var progress = new Progress<ScanProgress>(p =>
        {
            ScanStage.Text = p.Stage;
            ScanFile.Text = p.File ?? "";
            ScanBar.IsIndeterminate = p.Fraction is null;
            if (p.Fraction is double f) ScanBar.Value = f;
        });
        try
        {
            var options = Options(progress);
            var result = await Task.Run(() => scan(options), cts.Token);
            ShowReport(result);
            _ = Task.Run(() => { try { ScanHistory.Save(result); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } });
        }
        catch (OperationCanceledException) { Show(StartPage); Status?.Invoke("Scan canceled."); }
        catch (UserVisibleException ex) { Show(StartPage); Status?.Invoke(ex.Message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            Show(StartPage);
            Status?.Invoke("Couldn't read those files. Check that they aren't open in another program.");
        }
        finally { scanning = null; }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => scanning?.Cancel();

    public void Shutdown() => scanning?.Cancel();

    // ---------- The report

    public void ShowReport(ScanReport shown)
    {
        report = shown;
        Show(ReportPage);
        var tone = Tone(shown.Overall);
        Summary.Background = tone.Tint;
        Summary.BorderBrush = tone.Brush;
        SummaryGlyph.Text = tone.Glyph;
        SummaryGlyph.Foreground = tone.Brush;
        Headline.Text = shown.Headline;
        int attention = shown.Files.Count(f => f.NeedsAttention);
        var parts = new List<string> { ScanReport.Count(shown.Files.Count, "file checked", "files checked") };
        if (shown.Verified > 0) parts.Add($"{shown.Verified:N0} verified");
        if (shown.Unknown > 0) parts.Add($"{shown.Unknown:N0} unknown");
        if (attention > 0) parts.Add($"{attention:N0} need{(attention == 1 ? "s" : "")} attention");
        Counts.Text = string.Join("  ·  ", parts) + (shown.CheckedOnline ? "" : "\n" + (shown.OnlineProblem ?? "Not compared with Modrinth, so nothing could be verified."));

        NotesList.ItemsSource = shown.Notes;
        var rows = shown.Files.Select(f => new ScanFileRow(f, AddToSelected is not null ? Selected()?.Name : null)).ToList();
        Fill(AttentionList, AttentionTitle, AttentionCard, rows.Where(r => r.File.NeedsAttention).ToList(), "NEEDS ATTENTION");
        Section(ChangedSection, ChangedTitle, ChangedList, rows.Where(r => !r.File.NeedsAttention && r.File.Change != FileChange.None).ToList(), "CHANGED SINCE THE LAST CHECK");
        Section(UnknownSection, UnknownTitle, UnknownList, rows.Where(r => r.File.Verdict == Verdict.Unknown && r.File.Change == FileChange.None).ToList(), "UNKNOWN");
        Section(VerifiedSection, VerifiedTitle, VerifiedList, rows.Where(r => r.File.Verdict is Verdict.Verified or Verdict.Trusted && r.File.Change == FileChange.None).ToList(), "VERIFIED");
        ListedList.ItemsSource = shown.Listed;
        ListedTitle.Text = $"DOWNLOADED BY THE PACK ({shown.Listed.Count})";
        ListedSection.Visibility = shown.Listed.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        ListedSection.IsExpanded = shown.Listed.Any(l => !l.Trusted);
        RemovedList.ItemsSource = shown.Removed;
        ReviewedButton.Visibility = shown.Files.Any(f => f.InstanceId is not null && (f.Change != FileChange.None || f.NeedsAttention) && f.Verdict != Verdict.Malware) ||
                                    shown.Removed.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        ReportScroll.ScrollToTop();
    }

    private static void Fill(ItemsControl list, TextBlock title, FrameworkElement card, List<ScanFileRow> rows, string name)
    {
        list.ItemsSource = rows;
        title.Text = $"{name} ({rows.Count})";
        title.Visibility = card.Visibility = rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static void Section(Expander section, TextBlock title, ItemsControl list, List<ScanFileRow> rows, string name)
    {
        list.ItemsSource = rows;
        title.Text = $"{name} ({rows.Count})";
        section.Visibility = rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        Show(StartPage);
        Refresh();
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (report is null) return;
        try { Clipboard.SetText(ScanReportText.ToText(report)); Status?.Invoke("Report copied. Paste it wherever you're asking for help."); }
        catch (System.Runtime.InteropServices.COMException) { Status?.Invoke("Couldn't use the clipboard. Try again."); }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (report is null) return;
        var dialog = new SaveFileDialog
        {
            Title = "Save scan report", FileName = "Token Vault scan " + report.Finished.ToString("yyyy-MM-dd HHmm"),
            Filter = "Web page (*.html)|*.html|Text file (*.txt)|*.txt", AddExtension = true
        };
        if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;
        try
        {
            File.WriteAllText(dialog.FileName, dialog.FilterIndex == 2 ? ScanReportText.ToText(report) : ScanReportText.ToHtml(report));
            Status?.Invoke("Report saved.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Status?.Invoke("Couldn't save the report there. Choose another folder."); }
    }

    // Accept what this report saw in Token Vault instances, so the same changes aren't reported again.
    private void Reviewed_Click(object sender, RoutedEventArgs e)
    {
        if (report is null) return;
        foreach (var instance in Instances())
        {
            var files = report.Files.Where(f => f.InstanceId == instance.Id).ToList();
            string prefix = instance.Name + " / ";
            var removed = report.InstanceId == instance.Id ? report.Removed
                : report.Removed.Where(r => r.StartsWith(prefix, StringComparison.Ordinal)).Select(r => r[prefix.Length..]).ToList();
            if (files.Count == 0 && removed.Count == 0) continue;
            var part = new ScanReport { InstanceId = instance.Id, RulesVersion = report.RulesVersion };
            part.Files.AddRange(files);
            part.Removed.AddRange(removed);
            try { ModBaseline.Accept(part, includeFlagged: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Status?.Invoke("Couldn't save the review. Try again."); return; }
        }
        foreach (var file in report.Files.Where(f => f.InstanceId is not null)) file.Change = FileChange.None;
        report.Removed.Clear();
        ShowReport(report);
        Status?.Invoke("Marked as reviewed. Token Vault will tell you if these files change again.");
    }

    // ---------- Actions on one file

    private async void Quarantine_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ScanFileRow row } || row.File.FullPath is not { } path || report is null) return;
        var instance = Instances().FirstOrDefault(i => i.Id == row.File.InstanceId);
        try
        {
            using (instance is not null ? PauseWatch?.Invoke(instance) : null)
            {
                ModQuarantine.Move(path, row.File.InstanceId, row.File.Sha512, row.File.Findings.FirstOrDefault()?.Title ?? row.File.VerdictLabel);
                if (instance is not null) await ModScanner.RecordAsync(instance, [Path.GetFileName(path)], CancellationToken.None);
            }
            report.Files.Remove(row.File);
            report.Notes.Insert(0, $"{Path.GetFileName(path)} was moved to quarantine. Restore it from the Scan tab if you need it back.");
            ShowReport(report);
            Status?.Invoke($"Quarantined {Path.GetFileName(path)}.");
            if (instance is not null) ModsChanged?.Invoke();
        }
        catch (UserVisibleException ex) { Status?.Invoke(ex.Message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Status?.Invoke("That file is in use. Close the game and try again."); }
    }

    private void Trust_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ScanFileRow row } || row.File.Sha512 is not { } hash || report is null) return;
        row.File.Trusted = !row.File.Trusted;
        try { ModTrust.Set(hash, row.File.Trusted); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Status?.Invoke("Couldn't save that. Try again."); return; }
        ShowReport(report);
    }

    private async void Add_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ScanFileRow row } || row.File.FullPath is not { } path || AddToSelected is null) return;
        if (await AddToSelected(path)) row.Added();
    }

    private void Modrinth_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: ScanFileRow { Page: { } page } } && Uri.TryCreate(page, UriKind.Absolute, out var uri) &&
            uri.Scheme == "https" && uri.Host == "modrinth.com")
            Open(uri.AbsoluteUri);
    }

    private void Show_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: ScanFileRow { File.FullPath: { } path } } && File.Exists(path))
            try { Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = false })?.Dispose(); }
            catch (System.ComponentModel.Win32Exception) { }
    }

    // ---------- Quarantine and history on the start page

    private void QuarantineRestore_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string id }) return;
        try
        {
            string path = ModQuarantine.Restore(id);
            Status?.Invoke($"Restored {Path.GetFileName(path)}.");
            if (Instances().FirstOrDefault(i => path.StartsWith(i.ModsDirectory, StringComparison.OrdinalIgnoreCase)) is { } instance)
            {
                _ = ModScanner.RecordAsync(instance, [Path.GetFileName(path)], CancellationToken.None);
                ModsChanged?.Invoke();
            }
        }
        catch (UserVisibleException ex) { Status?.Invoke(ex.Message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Status?.Invoke("Couldn't put the file back. Check that its folder still exists."); }
        Refresh();
    }

    private void QuarantineDelete_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string id }) return;
        if (MessageBox.Show(Window.GetWindow(this), "Delete this file for good? This can't be undone.", "Token Vault", MessageBoxButton.OKCancel, MessageBoxImage.Warning) != MessageBoxResult.OK) return;
        try { ModQuarantine.Delete(id); Status?.Invoke("Deleted."); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Status?.Invoke("Couldn't delete it. Try again."); }
        Refresh();
    }

    private void History_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string id } && ScanHistory.Open(id) is { } old) ShowReport(old);
    }

    private void Setting_Click(object sender, RoutedEventArgs e) => SettingsChanged?.Invoke();

    // ---------- Helpers

    private void Show(FrameworkElement page)
    {
        foreach (var p in new FrameworkElement[] { StartPage, ScanningPage, ReportPage }) p.Visibility = p == page ? Visibility.Visible : Visibility.Collapsed;
    }

    internal static (Brush Brush, Brush Tint, string Glyph) Tone(Verdict verdict) => verdict switch
    {
        Verdict.Malware or Verdict.Dangerous => (Res("Bad"), Res("BadTint"), "\uE783"),
        Verdict.Suspicious or Verdict.Unreadable => (Res("Warn"), Res("WarnTint"), "\uE7BA"),
        Verdict.Verified or Verdict.Trusted => (Res("Good"), Res("AccentTint"), "\uE73E"),
        _ => (Res("Secondary"), Res("Raised"), "\uE9CE")
    };

    internal static Brush Res(string key) => (Brush)Application.Current.FindResource(key);

    private static T? FindParent<T>(DependencyObject? child) where T : DependencyObject
    {
        while (child is not null && child is not T) child = VisualTreeHelper.GetParent(child);
        return child as T;
    }

    private static void Open(string target)
    {
        try { Process.Start(new ProcessStartInfo(target) { UseShellExecute = true })?.Dispose(); }
        catch (System.ComponentModel.Win32Exception) { }
    }
}

public sealed record HistoryRow(ScanSummary Summary, Brush Brush)
{
    public string Id => Summary.Id;
    public string Title => Summary.Title + "   ";
    public string Headline => Summary.Headline;
    public DateTimeOffset When => Summary.When;
}

public sealed record FindingRow(ScanFinding Finding)
{
    public string Label => "   " + Finding.SeverityLabel;
    public Brush Brush => Finding.Severity switch
    {
        Severity.Critical or Severity.High => ScannerView.Res("Bad"),
        Severity.Medium => ScannerView.Res("Warn"),
        Severity.Low => ScannerView.Res("Secondary"),
        _ => ScannerView.Res("Tertiary")
    };
    public bool HasEvidence => Finding.Evidence.Count > 0;
}

public sealed class ScanFileRow(ScannedFile file, string? addTarget) : System.ComponentModel.INotifyPropertyChanged
{
    private bool added;
    public ScannedFile File { get; } = file;
    public string Title => File.DisplayName + (File.ModVersion is null ? "" : " " + File.ModVersion);
    public string Change => File.Change switch { FileChange.New => "   New", FileChange.Changed => "   Changed", _ => "" } + (File.Disabled ? "   Disabled" : "");
    public string Where => File.ModName is null ? File.Path : File.Path + (File.Loader is { } l ? "  ·  " + GameName(l) : "");
    public string Glyph => ScannerView.Tone(File.Verdict).Glyph;
    public Brush Brush => ScannerView.Tone(File.Verdict).Brush;
    public Brush Tint => ScannerView.Tone(File.Verdict).Tint;
    public IReadOnlyList<FindingRow> Findings => File.Findings.Where(f => f.Severity >= Severity.Low).Select(f => new FindingRow(f)).ToList();
    public IReadOnlyList<FindingRow> Minor => File.Findings.Where(f => f.Severity == Severity.Info).Select(f => new FindingRow(f)).ToList();
    public bool HasMinor => Minor.Count > 0;
    public string MinorHeader => Minor.Count == 1 ? "1 more note" : $"{Minor.Count} more notes";
    public string? Page => File.Origin?.Page ?? File.Findings.SelectMany(f => f.Evidence).FirstOrDefault(e => e.StartsWith("https://modrinth.com/project/", StringComparison.Ordinal));
    public bool HasPage => Page is not null;
    public bool HasFile => File.FullPath is not null && System.IO.File.Exists(File.FullPath);
    public bool CanQuarantine => HasFile && (File.NeedsAttention || File.Change != FileChange.None);
    public bool CanTrust => File.Sha512 is not null && File.Verdict != Verdict.Malware && (File.NeedsAttention || File.Trusted) && File.Worst < Severity.Critical;
    public string TrustLabel => File.Trusted ? "Stop trusting" : "I trust this file";
    public bool CanAdd => !added && addTarget is not null && File.InstanceId is null && HasFile && File.Verdict != Verdict.Malware &&
                          File.Path == Path.GetFileName(File.FullPath ?? "") && PackImporter.IsModFile(File.FullPath ?? "");
    public string AddLabel => File.NeedsAttention ? $"Add to {addTarget} anyway" : $"Add to {addTarget}";
    public string Note => File.Trusted ? "Trusted by you" : File.Origin is { } o ? "Modrinth: " + o.Title : "";

    public void Added()
    {
        added = true;
        PropertyChanged?.Invoke(this, new(nameof(CanAdd)));
    }

    private static string GameName(string loader) => loader == "plugin" ? "Server plugin" : TokenVault.Launcher.GameInstaller.LoaderName(loader);

    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;
}
