using System.Windows;
using System.Windows.Controls;

namespace TokenVault.App;

public partial class ModActions : UserControl
{
    public event Action<bool>? SetEnabled;
    public event Action<bool>? SelectVisible;

    public ModActions() => InitializeComponent();

    internal void Update(IReadOnlyList<ModRow> shown, bool filtered)
    {
        Visibility = shown.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        var selected = shown.Where(row => row.Marked).ToList();
        var targets = selected.Count > 0 ? selected : shown;
        SelectAll.Content = selected.Count > 0 ? $"{selected.Count} selected" : filtered ? "Select shown" : "Select all";
        SelectAll.IsChecked = selected.Count == 0 ? false : selected.Count == shown.Count ? true : null;
        string scope = selected.Count > 0 ? "selected" : filtered ? "shown" : "all";
        Enable.Content = "Enable " + scope;
        Disable.Content = "Disable " + scope;
        Enable.IsEnabled = targets.Any(row => !row.Mod.Enabled);
        Disable.IsEnabled = targets.Any(row => row.Mod.Enabled);
    }

    private void Select_Click(object sender, RoutedEventArgs e) => SelectVisible?.Invoke(SelectAll.IsChecked == true);
    private void Enable_Click(object sender, RoutedEventArgs e) => SetEnabled?.Invoke(true);
    private void Disable_Click(object sender, RoutedEventArgs e) => SetEnabled?.Invoke(false);
}
