using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using TokenVault.Packs;

namespace TokenVault.App;

public partial class MainWindow
{
    private List<LibraryRow> LibraryRows()
    {
        bool grouped = instances.Any(i => i.Pinned || i.Folder.Length > 0);
        var rows = new List<LibraryRow>();
        foreach (var group in instances.Where(LibraryMatches).OrderByDescending(i => i.Pinned)
                     .ThenBy(i => i.Folder.Length == 0).ThenBy(i => i.Folder, StringComparer.OrdinalIgnoreCase)
                     .GroupBy(i => (i.Pinned, i.Folder)))
        {
            string heading = group.Key.Pinned
                ? group.Key.Folder.Length > 0 ? "Pinned · " + group.Key.Folder : "Pinned"
                : group.Key.Folder.Length > 0 ? group.Key.Folder : "Unfiled";
            bool first = true;
            foreach (var i in group)
            {
                rows.Add(new LibraryRow(i)
                {
                    GroupHeading = grouped && first ? heading : "",
                    Icon = i.IconPng is { Length: > 0 and <= 65536 } ? DecodeIcon(i.IconPng) : null
                });
                first = false;
            }
        }
        UpdateLibrarySearch(rows.Count);
        return rows;
    }

    private void EditInstance_Click(object sender, RoutedEventArgs e) => EditInstance(duplicate: false);

    private async void EditInstance(bool duplicate)
    {
        if (busy || Selected is not { } source) return;
        var editor = new InstanceEditor(source, instances) { Owner = this };
        if (duplicate) editor.StartCopy();
        if (editor.ShowDialog() != true) return;
        SetBusy(true);
        HideBanner();
        try
        {
            Instance target = source;
            if (editor.Copy)
            {
                Status("Copying worlds, mods and settings…", 0);
                string name = editor.InstanceName;
                target = await Task.Run(() => InstanceStore.DuplicateAsync(source, name, CancellationToken.None));
                instances.Add(target);
            }
            var before = (target.Name, target.Folder, target.Pinned, target.IconPng);
            target.Name = editor.InstanceName;
            target.Folder = editor.Folder;
            target.Pinned = editor.Pinned;
            target.IconPng = editor.IconPng;
            try { InstanceStore.Save(instances); }
            catch
            {
                (target.Name, target.Folder, target.Pinned, target.IconPng) = before;
                if (editor.Copy)
                {
                    instances.Remove(target);
                    InstanceStore.DeleteFolder(target);
                }
                throw;
            }
            RefreshLibrary(target.Id);
            Library.ScrollIntoView(Library.SelectedItem);
            Status(editor.Copy ? $"Created {target.Name}" : "Instance saved");
        }
        catch (Exception ex) { Error(ex); }
        finally { SetBusy(false); }
    }

    private static string ModSummary(IReadOnlyList<ModInfo> mods)
    {
        int enabled = mods.Count(m => m.Enabled);
        if (enabled != mods.Count) return $"{enabled} of {mods.Count} mods enabled";
        return enabled switch { 0 => "no mods", 1 => "1 mod", _ => $"{enabled} mods" };
    }

    private IReadOnlyList<ModRow> ShownMods => ModList.ItemsSource as IReadOnlyList<ModRow> ?? [];

    private void ConnectModActions()
    {
        BulkMods.SelectVisible += select =>
        {
            foreach (var row in ShownMods) row.Marked = select;
            UpdateModActions();
        };
        BulkMods.SetEnabled += enabled =>
        {
            var selected = ShownMods.Where(row => row.Marked).ToList();
            ChangeMods(selected.Count > 0 ? selected : ShownMods, enabled);
        };
    }

    private void UpdateModActions() => BulkMods.Update(ShownMods, !string.IsNullOrWhiteSpace(ModFilter.Text));

    private void MarkMod_Click(object sender, RoutedEventArgs e) => UpdateModActions();

    private void SwitchMod_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox { DataContext: ModRow row } check) ChangeMods([row], check.IsChecked == true);
    }

    private async void ChangeMods(IReadOnlyList<ModRow> rows, bool enabled)
    {
        if (busy || Selected is not { } instance || rows.Count == 0) return;
        // Don't act on old rows if the library selection changed while the list was loading.
        if (rows.Any(r => !string.Equals(Path.GetDirectoryName(r.Path), instance.ModsDirectory, StringComparison.OrdinalIgnoreCase))) return;
        SetBusy(true);
        HideBanner();
        try
        {
            int count;
            using (watcher.Pause(instance))
            {
                count = await Task.Run(() => ModInfo.SetEnabled(instance, rows.Select(row => row.Mod), enabled));
                await RecordModsAsync(instance, rows.Select(row => row.Mod.File));
            }
            string action = enabled ? "Enabled" : "Disabled";
            Status(rows.Count == 1 ? $"{action} {rows[0].Name}" : $"{action} {count} {(count == 1 ? "mod" : "mods")}");
        }
        catch (Exception ex) { Error(ex); }
        finally
        {
            RefreshLibrary(instance.Id);
            SetBusy(false);
        }
    }
}

public sealed partial record LibraryRow
{
    public ImageSource? Icon { get; init; }
    public string GroupHeading { get; init; } = "";
    public Visibility ShowGroupHeading => GroupHeading.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
}

public sealed partial record ModRow : INotifyPropertyChanged
{
    private bool marked;
    public bool Marked
    {
        get => marked;
        set
        {
            if (marked == value) return;
            marked = value;
            PropertyChanged?.Invoke(this, new(nameof(Marked)));
        }
    }
    public event PropertyChangedEventHandler? PropertyChanged;
}
