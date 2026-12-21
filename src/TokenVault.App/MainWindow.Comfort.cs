using System.IO;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using TokenVault.Core;
using TokenVault.Packs;
using TokenVault.Vault;

namespace TokenVault.App;

// Small conveniences: instance menus and filter, window size, theme, memory presets, log and link helpers.
public partial class MainWindow
{
    private bool loadingTheme;

    // ===================== Instance actions =====================

    private void More_Click(object sender, RoutedEventArgs e)
    {
        if (MoreButton.ContextMenu is not { } menu) return;
        menu.PlacementTarget = MoreButton;
        menu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
        menu.VerticalOffset = 6;
        menu.IsOpen = true;
    }

    private void DuplicateInstance_Click(object sender, RoutedEventArgs e) => EditInstance(duplicate: true);

    private void Library_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left || !IsOnInstance(e.OriginalSource)) return;
        e.Handled = true;
        if (running is null) _ = StartGameAsync(null);
    }

    // Only right-clicks on an instance open its menu (ListBox selects the row on right-click first).
    private void Library_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        if (busy || !IsOnInstance(e.OriginalSource)) e.Handled = true;
    }

    private static bool IsOnInstance(object source)
    {
        for (var node = source as DependencyObject; node is not null; node = node is Visual or System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetParent(node) : LogicalTreeHelper.GetParent(node))
            if (node is ListBoxItem) return true;
        return false;
    }

    private bool LibraryMatches(Instance instance)
    {
        string query = LibraryFilter.Text.Trim();
        return query.Length == 0 || instance.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               instance.MinecraftVersion.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               instance.Folder.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               TokenVault.Launcher.GameInstaller.LoaderName(instance.Loader).Contains(query, StringComparison.OrdinalIgnoreCase);
    }

    private void UpdateLibrarySearch(int shown)
    {
        bool filtering = LibraryFilter.Text.Length > 0;
        LibrarySearch.Visibility = instances.Count >= 7 || filtering ? Visibility.Visible : Visibility.Collapsed;
        LibraryFilterHint.Visibility = filtering ? Visibility.Collapsed : Visibility.Visible;
        ClearLibraryFilter.Visibility = filtering ? Visibility.Visible : Visibility.Collapsed;
        LibraryEmpty.Visibility = filtering && shown == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void LibraryFilter_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (IsLoaded) RefreshLibrary(settings.SelectedInstance);
    }

    private void ClearLibraryFilter_Click(object sender, RoutedEventArgs e)
    {
        LibraryFilter.Clear();
        LibraryFilter.Focus();
    }

    private void OpenModsFolder_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } instance) return;
        try { InstanceStore.CreateFolder(instance); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or UserVisibleException) { Error(ex); return; }
        Open(instance.ModsDirectory);
    }

    // Opens the mod's page on modrinth.com in the browser. Only a plain slug or id ever goes into the address.
    private void ModrinthPage_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ModrinthRow row }) return;
        string? id = new[] { row.Hit.Slug, row.Hit.ProjectId }.FirstOrDefault(v => Regex.IsMatch(v, "^[A-Za-z0-9._-]{1,64}$"));
        if (id is not null) Open("https://modrinth.com/mod/" + id);
    }

    internal static string Ago(DateTimeOffset when)
    {
        var local = when.ToLocalTime();
        int days = (DateTime.Now.Date - local.Date).Days;
        return days switch
        {
            <= 0 => "today",
            1 => "yesterday",
            < 7 => $"{days} days ago",
            _ => "on " + local.ToString(local.Year == DateTime.Now.Year ? "d MMM" : "d MMM yyyy", System.Globalization.CultureInfo.CurrentCulture)
        };
    }

    // ===================== Window size =====================

    // Read before the window shows, so it opens at the size it was closed at instead of jumping.
    private void RestoreWindowSize()
    {
        Configuration saved;
        try { saved = Configuration.LoadOrDefault(AppPaths.Config); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException) { return; }
        var area = SystemParameters.WorkArea;
        if (saved.WindowWidth >= MinWidth && saved.WindowHeight >= MinHeight)
        {
            Width = Math.Min(saved.WindowWidth, area.Width);
            Height = Math.Min(saved.WindowHeight, area.Height);
        }
        if (saved.WindowMaximized) WindowState = WindowState.Maximized;
        FitMaximized(); // StateChanged doesn't fire for a window that opens maximized
    }

    private void RememberWindowSize()
    {
        var bounds = WindowState == WindowState.Normal ? new Rect(Left, Top, ActualWidth, ActualHeight) : RestoreBounds;
        if (bounds.IsEmpty || bounds.Width < 1 || bounds.Height < 1) return;
        settings.WindowWidth = (int)Math.Clamp(bounds.Width, 0, 16384);
        settings.WindowHeight = (int)Math.Clamp(bounds.Height, 0, 16384);
        settings.WindowMaximized = WindowState == WindowState.Maximized;
        try { settings.Save(AppPaths.Config); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException) { }
    }

    // ===================== Settings conveniences =====================

    private void Theme_Checked(object sender, RoutedEventArgs e)
    {
        if (loadingTheme || sender is not RadioButton { Tag: string theme } || theme == settings.Theme) return;
        settings.Theme = theme;
        TrySaveSettings();
        App.ApplyTheme(theme);
        // Brushes set from code (launch steps, account tile, activity) pick up the new palette.
        RefreshSecurity();
        RefreshAccount();
    }

    private void LoadMemoryPresets()
    {
        long total = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
        int totalGb = total > 0 ? (int)Math.Round(total / (1024.0 * 1024 * 1024)) : 0;
        // Leave room for Windows: offer sizes up to the PC's memory minus about 3 GB.
        int[] sizes = [2, 4, 6, 8, 12, 16];
        var offered = sizes.Where(gb => totalGb == 0 || gb == 2 || gb <= totalGb - 3).ToList();
        int recommended = totalGb >= 16 ? 6 : totalGb >= 8 ? 4 : 2;
        MemoryPresets.ItemsSource = offered.Select(gb => new MemoryPreset(
            gb == recommended ? $"{gb} GB  ·  recommended" : $"{gb} GB", gb * 1024,
            gb == recommended ? "A good fit for most modpacks on this PC" : $"{gb * 1024:N0} MB", gb == recommended)).ToList();
        MemoryHint.Text = totalGb > 0
            ? $"This PC has {totalGb} GB. More isn't always faster; big modpacks need 6–8 GB."
            : "512–65,536 MB for Minecraft.";
    }

    private void MemoryPreset_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: int megabytes })
            MemoryBox.Text = megabytes.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private async void CheckUpdatesNow_Click(object sender, RoutedEventArgs e)
    {
        CheckUpdatesButton.IsEnabled = false;
        CheckUpdatesButton.Content = "Checking…";
        try
        {
            bool? found = await CheckForUpdateAsync();
            if (found == true && update is not null)
                Status(updateInstalled ? $"Token Vault {update.Version} is installed. Restart to use it." : $"Token Vault {update.Version} is available.", tone: "Accent");
            else if (found == false) Status($"You have the latest version ({BuildInfo.Version}).");
            else Status("Couldn't check for updates. Check your connection and try again.", tone: "Warn");
        }
        finally
        {
            CheckUpdatesButton.Content = "Check for updates now";
            CheckUpdatesButton.IsEnabled = true;
        }
    }

    private void CopyLog_Click(object sender, RoutedEventArgs e)
    {
        if (ActivityLog.Text.Length == 0) return;
        try { Clipboard.SetText(ActivityLog.Text); Status("Log copied"); }
        catch (System.Runtime.InteropServices.COMException) { Status("Couldn't use the clipboard. Try again.", tone: "Warn"); }
    }

    private void OpenLog()
    {
        Drawer_Open(this, new RoutedEventArgs());
        LogTab.IsChecked = true;
        ActivityLog.ScrollToEnd();
    }

    // ===================== First run =====================

    private void MarkStep(Border badge, TextBlock glyph)
    {
        badge.SetResourceReference(Border.BackgroundProperty, "Accent");
        badge.SetResourceReference(Border.BorderBrushProperty, "Accent");
        glyph.Text = "\uE73E";
        glyph.FontFamily = (FontFamily)FindResource("IconFont");
        glyph.SetResourceReference(TextBlock.ForegroundProperty, "OnAccent");
    }
}

public sealed record MemoryPreset(string Label, int Megabytes, string Hint, bool Recommended);
