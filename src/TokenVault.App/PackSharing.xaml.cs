using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media.Animation;
using TokenVault.Core;
using TokenVault.Launcher;
using TokenVault.Packs;
using TokenVault.Vault;

namespace TokenVault.App;

// The Share tab. Left side: explain, make a code, then show it with live progress. Right side: enter a friend's code,
// look at what's inside, install, play. PackRelay does the transfer.
public partial class PackSharing : UserControl
{
    public event Action<bool>? BusyChanged;
    public event Action<bool>? LiveChanged;             // sharing started or stopped
    public event Action<string>? Status;                // short confirmations, also seen from other tabs
    public event Action? SaveLibrary;
    public event Action? PlayRequested, ModsRequested;  // for the instance that was just installed (it is selected)
    public Func<IReadOnlyList<Instance>> Instances = () => [];
    public Func<Instance, Instance?, Task>? AddInstance; // the new instance, and the version it updates
    public Func<bool> LookUpOnline = () => true;         // may mod fingerprints be looked up on Modrinth when sharing?

    private enum Page { Setup, Review, Done }
    private readonly HttpClient http = PackRelay.CreateHttp();
    private CancellationTokenSource? operation, hosting;
    private Instance? selected, shared, previous;
    private PackPreview? preview;
    private Page page;
    private ShareStatus live = new(true, 0, 0, 0);
    private bool idle = true;

    public PackSharing()
    {
        InitializeComponent();
        SizeChanged += (_, _) => FitColumns();
        IsVisibleChanged += (_, _) => { if (IsVisible) { RefreshSetup(); OfferClipboard(); } };
        Update();
    }

    public bool IsLive => hosting is not null;
    public bool IsSending => hosting is not null && live.Sending > 0;

    // ===================== Called by the main window =====================

    public void Select(Instance instance)
    {
        if (instance != selected && page == Page.Done && operation is null) page = Page.Setup;
        selected = instance;
        RefreshSetup();
        Update();
    }

    public void SetIdle(bool value)
    {
        idle = value;
        Update();
    }

    public void ShowSend()
    {
        if (operation is null) SendTab.IsChecked = true;
    }

    // code: already known (pasted into the window), or null to let the player enter it.
    public void ShowReceive(string? code = null)
    {
        if (operation is not null) return;
        ReceiveTab.IsChecked = true;
        if (page == Page.Done || code is not null) { CloseReview(); page = Page.Setup; Update(); }
        if (code is not null) Incoming.Text = code;
        else OfferClipboard();
        Dispatcher.BeginInvoke(() => { if (Incoming.IsVisible) { Incoming.Focus(); Incoming.CaretIndex = Incoming.Text.Length; } });
    }

    public static string? ClipboardCode()
    {
        try { return Clipboard.ContainsText() ? ShareCode.Find(Clipboard.GetText()) : null; }
        catch (ExternalException) { return null; } // another program has the clipboard open
    }

    public void Shutdown()
    {
        operation?.Cancel();
        hosting?.Cancel();
        preview?.Dispose();
        http.Dispose();
    }

    // ===================== Layout =====================

    private bool Sending => SendTab.IsChecked == true;

    private void Update()
    {
        bool working = operation is not null;
        void Show(UIElement element, bool visible) => element.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        Show(Working, working);
        Show(SendSetup, !working && Sending && hosting is null);
        Show(Live, !working && Sending && hosting is not null);
        Show(ReceiveSetup, !working && !Sending && page == Page.Setup);
        Show(Review, !working && !Sending && page == Page.Review);
        Show(Done, !working && !Sending && page == Page.Done);
        Show(BusyNote, !idle && !working);
        SendTab.IsEnabled = ReceiveTab.IsEnabled = !working;
        SendSetup.IsEnabled = ReceiveSetup.IsEnabled = InstallButton.IsEnabled = PlayNow.IsEnabled = Again.IsEnabled = idle;
        Receive.IsEnabled = ShareCode.Find(Incoming.Text) is not null;
        if (hosting is not null && selected is not null)
            Again.Content = selected == shared ? "Changed something? Send your latest mods with the same code" : $"Share {selected.Name} instead";
    }

    // Two columns need room; on a narrow window the explanation moves below.
    private void FitColumns()
    {
        bool narrow = ActualWidth < 700;
        foreach (var (grid, how) in new[] { (SendSetup, SendHow), (ReceiveSetup, ReceiveHow) })
        {
            grid.ColumnDefinitions[1].Width = narrow ? new GridLength(0) : new GridLength(44, GridUnitType.Star);
            Grid.SetColumn(how, narrow ? 0 : 1);
            Grid.SetRow(how, narrow ? 1 : 0);
            how.Margin = narrow ? new Thickness(0, 12, 0, 0) : new Thickness(12, 0, 0, 0);
        }
    }

    private void Side_Checked(object sender, RoutedEventArgs e)
    {
        if (!IsInitialized) return;
        HideProblem();
        Update();
        Scroll.ScrollToTop();
        if (!Sending) OfferClipboard();
    }

    private void RefreshSetup()
    {
        if (selected is not { } instance || !IsVisible) return;
        int mods = instance.Loader == "vanilla" ? 0 : instance.CountMods();
        List<(string Path, long Size)> packs;
        bool configs;
        try
        {
            packs = PackSync.FindPacks(instance);
            string folder = Path.Combine(instance.Directory, "config");
            configs = Directory.Exists(folder) && Directory.EnumerateFileSystemEntries(folder).Any();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { (packs, configs) = ([], false); }
        PackName.Text = instance.Name;
        PackInfo.Text = $"{Count(mods, "mod")} · Minecraft {instance.MinecraftVersion} · {GameInstaller.LoaderName(instance.Loader)}";
        PacksRow.Visibility = packs.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        PacksInfo.Text = $"{Count(packs.Count, "file")} · {Size(packs.Sum(p => p.Size))}";
        ConfigsRow.Visibility = configs ? Visibility.Visible : Visibility.Collapsed;
        IncludePacks.IsChecked = instance.SharePacks;
        IncludeConfigs.IsChecked = instance.ShareConfigs;
        bool any = mods > 0 || packs.Count > 0 && instance.SharePacks || configs && instance.ShareConfigs;
        Publish.IsEnabled = any;
        Publish.Content = any ? "Get a code" : "Add some mods first";
        UpdateRow.Visibility = instance.PackInvite is null ? Visibility.Collapsed : Visibility.Visible;
        UpdateName.Text = instance.Name;
    }

    private void Include_Click(object sender, RoutedEventArgs e)
    {
        if (selected is null) return;
        selected.SharePacks = IncludePacks.IsChecked == true;
        selected.ShareConfigs = IncludeConfigs.IsChecked == true;
        try { SaveLibrary?.Invoke(); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        RefreshSetup();
    }

    private static string Count(int count, string what) => count == 1 ? "1 " + what : $"{count:N0} {what}s";
    private static string Size(long bytes) => bytes < 1_000_000 ? $"{Math.Max(1, bytes / 1000)} KB" : bytes < 1_000_000_000 ? $"{bytes / 1e6:0.#} MB" : $"{bytes / 1e9:0.##} GB";

    // ===================== Working, canceling and problems =====================

    private void ShowProblem(string text)
    {
        ProblemText.Text = text;
        Problem.Visibility = Visibility.Visible;
        Scroll.ScrollToTop();
    }

    private void HideProblem() => Problem.Visibility = Visibility.Collapsed;

    // fraction: null shows a pulsing bar (working, length unknown).
    private void ShowWork(string title, string detail, double? fraction)
    {
        WorkTitle.Text = title;
        WorkDetail.Text = detail;
        bool pulsing = WorkBar.HasAnimatedProperties;
        if (fraction is { } value)
        {
            if (pulsing) WorkBar.BeginAnimation(OpacityProperty, null);
            WorkBar.Value = Math.Clamp(value, 0, 1);
        }
        else
        {
            WorkBar.Value = 1;
            if (!pulsing && SystemParameters.ClientAreaAnimation)
                WorkBar.BeginAnimation(OpacityProperty, new DoubleAnimation(1, 0.25, TimeSpan.FromMilliseconds(900)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever });
        }
    }

    // One operation at a time. Reports from an operation that has ended are ignored.
    private async Task RunAsync(string title, string detail, Func<CancellationToken, Task> action)
    {
        if (!idle || operation is not null) return;
        using var cts = new CancellationTokenSource();
        operation = cts;
        BusyChanged?.Invoke(true);
        HideProblem();
        ShowWork(title, detail, null);
        Update();
        string? problem = null;
        try { await action(cts.Token); }
        catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
        catch (UserVisibleException ex) { problem = ex.Message; }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException) { problem = "Couldn't connect. Check your internet connection and try again."; }
        catch (UnauthorizedAccessException) { problem = "Windows wouldn't let Token Vault use one of the files. Close the game and any program using it, then try again."; }
        catch (IOException) { problem = "A file couldn't be read or saved. Check that your disk isn't full, then try again."; }
        catch (Exception ex) { problem = $"Something went wrong ({ex.GetType().Name}). Try again."; }
        finally
        {
            operation = null;
            WorkBar.BeginAnimation(OpacityProperty, null);
            BusyChanged?.Invoke(false);
            RefreshSetup();
            Update();
            if (problem is not null) ShowProblem(problem);
        }
    }

    private Progress<T> Report<T>(CancellationToken ct, Action<T> show) => new(value => { if (operation is not null && !ct.IsCancellationRequested) show(value); });

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        ShowWork("Canceling…", "", null);
        operation?.Cancel();
    }

    // ===================== Sharing =====================

    private async void Share_Click(object sender, RoutedEventArgs e) => await RunAsync("Packing up your mods", "This takes a few seconds.", async ct =>
    {
        if (selected is not { } owner) return;
        if (owner.LoaderVersion is null && owner.Loader != "vanilla")
        {
            // Never played yet: settle on the loader build now, so everyone gets the same one.
            using var client = GameInstaller.CreateHttp();
            var game = new GameInstaller(client);
            owner.LoaderVersion = await (owner.Loader switch
            {
                "fabric" => game.LatestFabricAsync(owner.MinecraftVersion, ct),
                "quilt" => game.LatestQuiltAsync(owner.MinecraftVersion, ct),
                "forge" => game.LatestForgeAsync(owner.MinecraftVersion, ct),
                _ => game.LatestNeoForgeAsync(owner.MinecraftVersion, ct)
            });
        }
        string code = PackRelay.CreateInvite(owner);
        var progress = Report<double>(ct, f => ShowWork("Packing up your mods", "This takes a few seconds.", f));
        using var modrinth = LookUpOnline() ? ModrinthClient.CreateHttp("TokenVault/1.0 (pack sharing)") : null;
        var snapshot = PackRelay.Temporary(AppPaths.Data);
        SharedPack pack;
        try
        {
            pack = await Task.Run(async () =>
            {
                var extras = owner.SharePacks ? PackSync.FindPacks(owner).Select(p => p.Path).ToList() : [];
                if (owner.ShareConfigs) extras.AddRange(await PackSync.FindConfigsAsync(owner, ct));
                return await PackRelay.SealAsync(owner, extras, snapshot, ct, modrinth is null ? null : new ModrinthClient(modrinth), progress);
            }, ct);
            ct.ThrowIfCancellationRequested();
            PackSync.MarkPublished(owner, pack);
            SaveLibrary?.Invoke();
        }
        catch { await snapshot.DisposeAsync(); throw; }

        hosting?.Cancel();
        var session = hosting = new CancellationTokenSource();
        shared = owner;
        Code.Text = code;
        int mods = pack.Files.Count(f => PackSync.IsMod(f.Path)), others = pack.Files.Count - mods;
        LiveInfo.Text = $"{pack.Name} · {Count(mods, "mod")}{(others > 0 ? $" and {Count(others, "other file")}" : "")} · Minecraft {pack.Minecraft}";
        CopyCode.Content = "Copy code";
        CopyMessage.Content = "Copy with instructions";
        ShowLive(new(true, 0, 0, 0));
        LiveChanged?.Invoke(true);
        _ = ServeAsync(code, snapshot, session);
    });

    private async Task ServeAsync(string code, FileStream snapshot, CancellationTokenSource session)
    {
        var progress = new Progress<ShareStatus>(status => { if (hosting == session) ShowLive(status); });
        try { await Task.Run(() => new PackRelay(http).ServeAsync(code, snapshot, progress, session.Token)); }
        catch (OperationCanceledException) when (session.IsCancellationRequested) { }
        catch (Exception) when (hosting != session) { }
        catch (Exception)
        {
            EndLive();
            if (Sending && operation is null) ShowProblem("Sharing stopped unexpectedly. Get the code again to continue; it stays the same.");
        }
        finally { await snapshot.DisposeAsync(); }
    }

    private void ShowLive(ShareStatus status)
    {
        if (status.Sent > live.Sent && hosting is not null) Status?.Invoke(status.Sent == 1 ? "Your friend has your mods" : $"{status.Sent} friends have your mods");
        live = status;
        LiveDot.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, status.Online ? "Good" : "Warn");
        LiveBar.Visibility = status.Sending > 0 ? Visibility.Visible : Visibility.Collapsed;
        LiveBar.Value = status.Fraction;
        string sent = status.Sent == 0 ? "" : status.Sent == 1 ? "1 friend has everything. " : $"{status.Sent} friends have everything. ";
        (LiveTitle.Text, LiveDetail.Text) = status switch
        {
            { Sending: > 0 } => ($"Sending to {(status.Sending == 1 ? "your friend" : $"{status.Sending} friends")} · {status.Fraction:P0}", sent + "Keep Token Vault open until it's done."),
            { Online: false } => ("Reconnecting…", "Check your internet connection. The code stays the same."),
            { Sent: > 0 } => ("Sent!", sent + "Others can still use the code, or you can stop sharing."),
            _ => ("Waiting for your friend to enter the code", "Keep Token Vault open. You can play in the meantime.")
        };
    }

    private void EndLive()
    {
        hosting = null;
        shared = null;
        live = new(true, 0, 0, 0);
        Code.Clear();
        LiveChanged?.Invoke(false);
        RefreshSetup();
        Update();
    }

    private void Stop_Click(object sender, RoutedEventArgs e)
    {
        hosting?.Cancel();
        EndLive();
    }

    private void Copy_Click(object sender, RoutedEventArgs e) => Copy(Code.Text, CopyCode, CopyMessage);

    private void CopyMessage_Click(object sender, RoutedEventArgs e) => Copy(
        $"Get my Minecraft mods ({shared?.Name}): open Token Vault, go to Share > I have a code, and paste this:\n\n{Code.Text}" +
        (BuildInfo.UpdateRepository.Length == 0 ? "" : $"\n\nNo Token Vault yet? https://github.com/{BuildInfo.UpdateRepository}/releases/latest"), CopyMessage, CopyCode);

    private void Copy(string text, Button button, Button other)
    {
        try { Clipboard.SetText(text); }
        catch (ExternalException) { Code.Focus(); Code.SelectAll(); Status?.Invoke("The clipboard is busy. Press Ctrl+C to copy the code."); return; }
        CopyCode.Content = "Copy code";
        CopyMessage.Content = "Copy with instructions";
        button.Content = "Copied";
    }

    private void Code_Focused(object sender, KeyboardFocusChangedEventArgs e) => Dispatcher.BeginInvoke(Code.SelectAll);

    // ===================== Receiving =====================

    private bool IsOwn(string code) => Instances().Any(i => i.PublisherKey is not null && PackRelay.CreateInvite(i) == code);

    // Friends copy the code from a chat, so it's usually on the clipboard already.
    private void OfferClipboard()
    {
        if (!IsVisible || Sending || page != Page.Setup || operation is not null || Incoming.Text.Length > 0) return;
        if (ClipboardCode() is { } code && !IsOwn(code) && !Instances().Any(i => i.PackInvite == code)) Incoming.Text = code;
    }

    private void Paste_Click(object sender, RoutedEventArgs e)
    {
        if (ClipboardCode() is { } code) Incoming.Text = code;
        else { Incoming.Clear(); Check("There's no share code on your clipboard. Copy it from your friend's message first.", "Warn"); }
    }

    // A single-line box would cut a pasted message at its first line break.
    private void Incoming_Pasting(object sender, DataObjectPastingEventArgs e)
    {
        if (e.DataObject.GetData(DataFormats.UnicodeText) is not string text || ShareCode.Find(text) is not { } code) return;
        e.CancelCommand();
        Incoming.Text = code;
        Incoming.CaretIndex = code.Length;
    }

    private void Incoming_TextChanged(object sender, TextChangedEventArgs e)
    {
        string text = Incoming.Text;
        IncomingHint.Visibility = text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        string? code = ShareCode.Find(text);
        Receive.IsEnabled = code is not null;
        if (code is not null) Check("That's a valid code.", "Good");
        else if (text.Count(char.IsLetterOrDigit) >= 28) Check("That code has a typo or a part is missing. Copy it again.", "Warn");
        else Check("", "Tertiary");
    }

    private void Check(string text, string tone)
    {
        IncomingCheck.Text = text;
        IncomingCheck.SetResourceReference(TextBlock.ForegroundProperty, tone);
    }

    private void Incoming_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true; // never the default Play button
        if (Receive.IsEnabled) Receive_Click(sender, e);
    }

    private async void Receive_Click(object sender, RoutedEventArgs e)
    {
        if (ShareCode.Find(Incoming.Text) is { } code) await LookAsync(code);
    }

    private async void Update_Click(object sender, RoutedEventArgs e)
    {
        if (selected?.PackInvite is { } code) await LookAsync(code);
    }

    private Task LookAsync(string code) => RunAsync("Connecting to your friend", "They need Token Vault open with sharing on.", async ct =>
    {
        CloseReview();
        if (IsOwn(code)) throw new UserVisibleException("That's your own code. Send it to a friend so they can get your mods.");
        var progress = Report<double?>(ct, f =>
        {
            if (f is { } value) ShowWork("Getting the pack", "Receiving it from your friend's PC.", value);
        });
        var received = await Task.Run(() => new PackRelay(http).ReceiveAsync(code, ct, null, progress), ct);
        try
        {
            var before = received.Previous(Instances());
            var changes = await Task.Run(() => received.CompareAsync(before, ct), ct);
            ShowReview(received, before, changes);
            (preview, previous, page) = (received, before, Page.Review);
        }
        catch { received.Dispose(); throw; }
    });

    private sealed record ChangeRow(string Label, string File, string Path);

    private void ShowReview(PackPreview received, Instance? before, List<PackChange> changes)
    {
        var pack = received.Pack;
        bool current = before?.PackRevision == pack.Revision;
        int mods = pack.Files.Count(f => PackSync.IsMod(f.Path)), others = pack.Files.Count - mods;
        ReviewTitle.Text = current ? $"{before!.Name} is up to date" : before is null ? pack.Name : $"Update for {before.Name}";
        ReviewDetail.Text = $"Minecraft {pack.Minecraft} · {GameInstaller.LoaderName(pack.Loader)}{(pack.LoaderVersion is { } v ? " " + v : "")}";
        int Changed(string action) => changes.Count(c => c.Action == action);
        if (before is null)
        {
            int direct = pack.Files.Count(f => PackSync.IsMod(f.Path) && !f.Download);
            ReviewContents.Text = $"{Count(mods, "mod")}{(others > 0 ? $" and {Count(others, "other file")}" : "")}, {Size(pack.Files.Sum(f => f.Size))} in total." +
                (direct == 0 ? "" : direct == mods ? " They come straight from your friend." : $" {Count(mods - direct, "mod")} from Modrinth, {direct} straight from your friend.");
            ReviewNote.Text = "Mods are programs, so only install packs from people you trust. Token Vault scans these right after installing.";
        }
        else
        {
            var parts = new[] { (Changed("Add"), "new"), (Changed("Replace"), "changed"), (Changed("Remove"), "removed") }.Where(p => p.Item1 > 0).Select(p => $"{p.Item1} {p.Item2}").ToList();
            ReviewContents.Text = current ? "You already have your friend's latest mods." : parts.Count == 0 ? "The game or loader version changed; the files are the same." : string.Join(", ", parts) + ".";
            ReviewNote.Text = current ? "" : "Your worlds, controls and the mods you added carry over. The old version stays in your list in case you want it back.";
        }
        ReviewNote.Visibility = ReviewNote.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        InstallButton.Content = before is null ? "Install" : "Update";
        InstallButton.Visibility = current ? Visibility.Collapsed : Visibility.Visible;
        ReviewBack.Content = current ? "Done" : "Not now";
        ReviewFiles.Header = $"Show all {Count(changes.Count, "file")}";
        ReviewFiles.IsExpanded = false;
        ReviewFiles.Visibility = current ? Visibility.Collapsed : Visibility.Visible;
        Changes.ItemsSource = changes.OrderBy(c => c.Action == "Unchanged").Select(c => new ChangeRow(c.Action switch
        {
            "Add" => before is null ? PackSync.IsMod(c.Path) ? "Mod" : c.Path.Split('/')[0] switch { "resourcepacks" => "Resource pack", "shaderpacks" => "Shader", _ => "Setting" } : "New",
            "Replace" => "Changed", "Remove" => "Removed", "Unchanged" => "Same", "Keep personal" => "Keeps yours", _ => "Game"
        }, c.Action == "Change game" ? c.Path : c.File, c.Path)).ToArray();
    }

    private async void Install_Click(object sender, RoutedEventArgs e) => await RunAsync(previous is null ? "Installing the mods" : "Updating", "Getting ready", async ct =>
    {
        if (preview is not { } received || AddInstance is null) return;
        if (previous != received.Previous(Instances()))
        {
            CloseReview();
            throw new UserVisibleException("Your instances changed in the meantime. Enter the code again.");
        }
        string title = previous is null ? "Installing the mods" : "Updating";
        var progress = Report<InstallProgress>(ct, p => ShowWork(title, p.Stage, p.Fraction));
        using var client = ModrinthClient.CreateHttp("TokenVault/1.0 (pack sharing)");
        var before = previous;
        var added = await Task.Run(() => received.InstallAsync(before, client, ct, progress), ct);
        ShowWork("Almost done", "Checking the mods.", 1);
        await AddInstance(added, before);
        CloseReview();
        Incoming.Clear();
        DoneTitle.Text = $"{added.Name} is ready";
        DoneDetail.Text = $"{Count(added.CountMods(), "mod")} {(before is null ? "installed" : "in the updated version")}. Minecraft downloads the first time you play.";
        page = Page.Done;
    });

    private void CloseReview()
    {
        preview?.Dispose();
        (preview, previous) = (null, null);
        Changes.ItemsSource = null;
        if (page == Page.Review) page = Page.Setup;
    }

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        CloseReview();
        Incoming.Clear();
        HideProblem();
        Update();
    }

    private void PlayNow_Click(object sender, RoutedEventArgs e) { page = Page.Setup; Update(); PlayRequested?.Invoke(); }
    private void ShowMods_Click(object sender, RoutedEventArgs e) { page = Page.Setup; Update(); ModsRequested?.Invoke(); }
}
