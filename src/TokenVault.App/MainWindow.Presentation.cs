using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace TokenVault.App;

public partial class MainWindow
{
    private string? landscapeId;

    // Only keep the selected full-size landscape. Ignore work that finishes after a selection change.
    private async void ShowLandscape(string id)
    {
        if (landscapeId == id) return;
        landscapeId = id;
        var source = await Task.Run(() => InstanceArt.Create(id));
        if (landscapeId != id) return;
        Landscape.ImageSource = source;
        WelcomeLandscape.ImageSource = source;
    }

    private void ShowDropTarget(object sender, DragEventArgs e)
    {
        if (!e.Data.GetDataPresent(DataFormats.FileDrop)) return;
        e.Handled = true;
        bool scan = TabScan.IsChecked == true;
        e.Effects = (scan ? !Scanner.IsScanning : !busy) && Workspace.IsEnabled ? DragDropEffects.Copy : DragDropEffects.None;
        if (e.Effects == DragDropEffects.None || DropTarget.IsVisible) return;
        DropHint.Text = scan ? "Drop to check these files. Nothing gets installed." : $"Mods go to {Selected?.Name}. Packs create new instances.";
        DropTarget.Visibility = Visibility.Visible;
    }

    private void UpdateLayers()
    {
        bool prompt = Overlay.Visibility == Visibility.Visible;
        bool settingsOpen = Drawer.Visibility == Visibility.Visible;
        bool setup = Onboarding.Visibility == Visibility.Visible;
        Sidebar.IsEnabled = Workspace.IsEnabled = !prompt && !settingsOpen && !setup;
        Onboarding.IsEnabled = Drawer.IsEnabled = !prompt;
        SettingsButton.IsEnabled = !prompt && !settingsOpen;
    }

    private void HandleShortcut(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && ModFilter.IsKeyboardFocused)
        {
            // Filtering is live. Enter here must not activate the default Play button.
            e.Handled = true;
            return;
        }
        if (e.Key == Key.Enter && LibraryFilter.IsKeyboardFocused)
        {
            e.Handled = true; // Enter in the instance filter must not start the game
            return;
        }
        if (e.Key == Key.Escape)
        {
            if (NewVersion.IsDropDownOpen || NewLoader.IsDropDownOpen || ModSort.IsDropDownOpen) return;
            if (LibraryFilter.IsKeyboardFocused && LibraryFilter.Text.Length > 0) { LibraryFilter.Clear(); e.Handled = true; return; }
            if (Overlay.IsVisible) DialogSecondary_Click(this, e);
            else if (Drawer.IsVisible) CloseDrawer();
            else if (ModFilter.IsKeyboardFocused && ModFilter.Text.Length > 0) ModFilter.Clear();
            else return;
        }
        else if (!Workspace.IsEnabled || e.IsRepeat) return;
        else if (e.Key == Key.F2 && Keyboard.Modifiers == ModifierKeys.None) EditInstance_Click(this, e);
        else if (Keyboard.Modifiers == ModifierKeys.Control)
        {
            switch (e.Key)
            {
                case Key.N when !busy: NewInstance_Click(this, e); break;
                case Key.I when !busy: Import_Click(this, e); break;
                // Pasting a friend's code anywhere takes you straight to it.
                case Key.V when !busy && Keyboard.FocusedElement is not TextBox && PackSharing.ClipboardCode() is { } code: EnterFriendCode(code); break;
                case Key.OemComma: Drawer_Open(this, e); break;
                case Key.L: OpenLog(); break;
                case Key.D1 or Key.NumPad1: TabMods.IsChecked = true; break;
                case Key.D2 or Key.NumPad2: TabFind.IsChecked = true; ModSearch.Focus(); break;
                case Key.D3 or Key.NumPad3: TabServers.IsChecked = true; break;
                case Key.D4 or Key.NumPad4: TabPacks.IsChecked = true; break;
                case Key.D5 or Key.NumPad5: TabScan.IsChecked = true; break;
                case Key.F:
                    if (ModsView.IsVisible && ModToolbar.IsVisible) { ModFilter.Focus(); ModFilter.SelectAll(); }
                    else { TabFind.IsChecked = true; ModSearch.Focus(); ModSearch.SelectAll(); }
                    break;
                default: return;
            }
        }
        else return;
        e.Handled = true;
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e)
    {
        ActivityLog.Clear();
        LogPlaceholder.Visibility = Visibility.Visible;
    }

    private void ClearFilter_Click(object sender, RoutedEventArgs e)
    {
        ModFilter.Clear();
        ModFilter.Focus();
    }

    private void ClearSearch_Click(object sender, RoutedEventArgs e)
    {
        ModSearch.Clear();
        ModSearch.Focus();
    }

    private void ModSort_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ShowInstalledMods();
        InstalledScroll.ScrollToTop();
    }

    private void SettingsFeedback(string message, string tone)
    {
        DrawerStatus.Text = message;
        DrawerStatus.Foreground = Brush(tone);
        DrawerStatus.Visibility = Visibility.Visible;
    }
}

internal static class InstanceArt
{
    internal static BitmapSource Create(string id, bool thumbnail = false)
    {
        int width = thumbnail ? Terrain.ThumbnailSize : Terrain.Width;
        int height = thumbnail ? Terrain.ThumbnailSize : Terrain.Height;
        var bitmap = BitmapSource.Create(width, height, 96, 96, PixelFormats.Bgr32, null,
            Terrain.Render(id, thumbnail), width * sizeof(int));
        bitmap.Freeze();
        return bitmap;
    }
}

public sealed partial record LibraryRow
{
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<TokenVault.Packs.Instance, ImageSource> Thumbnails = new();
    public ImageSource Thumbnail => Icon ?? Thumbnails.GetValue(Instance, static i => InstanceArt.Create(i.Id, thumbnail: true));
}
