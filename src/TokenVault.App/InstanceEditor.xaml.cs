using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using TokenVault.Packs;

namespace TokenVault.App;

public partial class InstanceEditor : Window
{
    public bool Copy { get; private set; }
    public string InstanceName => NameBox.Text.Trim();
    public string Folder => FolderBox.Text.Trim();
    public bool Pinned => Pin.IsChecked == true;
    public byte[]? IconPng { get; private set; }

    public InstanceEditor(Instance source, IEnumerable<Instance> library)
    {
        InitializeComponent();
        MaxHeight = SystemParameters.WorkArea.Height;
        SourceInitialized += (_, _) => { App.MatchTitleBar(this); App.RoundCorners(this); };
        Loaded += (_, _) => { NameBox.Focus(); NameBox.SelectAll(); };
        FolderBox.Text = source.Folder;
        var folders = library.Select(i => i.Folder).Where(s => s.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        Folders.Visibility = folders.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        Folders.ItemsSource = new[] { "Choose folder", "No folder" }.Concat(folders).ToList();
        Folders.SelectedIndex = 0;
        Pin.IsChecked = source.Pinned;
        NameBox.Text = source.Name;
        UpdatePreview(source.IconPng);
    }

    private void Folders_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Folders.SelectedIndex < 1) return;
        FolderBox.Text = Folders.SelectedIndex == 1 ? "" : (string)Folders.SelectedItem;
        Folders.SelectedIndex = 0;
    }

    private void NameBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        Tile.Background = Tiles.For(InstanceName);
        Initial.Text = Tiles.Initial(InstanceName);
    }

    private void UpdatePreview(byte[]? png)
    {
        IconPng = png;
        Preview.Source = png is null ? null : BitmapFrame.Create(new MemoryStream(png), BitmapCreateOptions.IgnoreColorProfile, BitmapCacheOption.OnLoad);
        Initial.Visibility = png is null ? Visibility.Visible : Visibility.Collapsed;
        Reset.IsEnabled = png is not null;
        Warning.Visibility = Visibility.Collapsed;
    }

    private void Reset_Click(object sender, RoutedEventArgs e) => UpdatePreview(null);

    private void ChooseIcon_Click(object sender, RoutedEventArgs e)
    {
        var picker = new OpenFileDialog { Title = "Choose an instance icon", Filter = "PNG or JPEG|*.png;*.jpg;*.jpeg" };
        if (picker.ShowDialog(this) != true) return;
        try
        {
            using var input = picker.OpenFile();
            if (input.Length > 8 * 1024 * 1024) { Warn("Choose an image under 8 MB."); return; }
            var decoder = BitmapDecoder.Create(input, BitmapCreateOptions.IgnoreColorProfile, BitmapCacheOption.OnDemand);
            if (decoder is not (PngBitmapDecoder or JpegBitmapDecoder)) { Warn("Choose a PNG or JPEG file."); return; }
            var image = decoder.Frames[0];
            if (image.PixelWidth is < 1 or > 4096 || image.PixelHeight is < 1 or > 4096)
            { Warn("Choose an image up to 4096 pixels on each side."); return; }

            // Store only a small square of pixels in the launcher's private metadata, never the source path or EXIF.
            int side = Math.Min(image.PixelWidth, image.PixelHeight);
            var square = new CroppedBitmap(image, new Int32Rect((image.PixelWidth - side) / 2, (image.PixelHeight - side) / 2, side, side));
            var scaled = new TransformedBitmap(square, new ScaleTransform(96d / side, 96d / side));
            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(new FormatConvertedBitmap(scaled, PixelFormats.Bgra32, null, 0)));
            using var output = new MemoryStream();
            encoder.Save(output);
            UpdatePreview(output.ToArray());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or
                                   InvalidOperationException or FileFormatException or System.Runtime.InteropServices.COMException)
        { Warn("Unable to read this image. Choose another PNG or JPEG."); }
    }

    // Opens straight into "duplicate" (the instance menu's Duplicate…).
    public void StartCopy() => Duplicate_Click(this, new RoutedEventArgs());

    private void Duplicate_Click(object sender, RoutedEventArgs e)
    {
        Copy = true;
        Title = "Duplicate instance";
        Duplicate.Visibility = Visibility.Collapsed;
        CopyHint.Visibility = Visibility.Visible;
        Confirm.Content = "Create copy";
        Pin.IsChecked = false;
        string name = InstanceName;
        NameBox.Text = name[..Math.Min(name.Length, 55)] + " copy";
        NameBox.Focus();
        NameBox.SelectAll();
    }

    private void Confirm_Click(object sender, RoutedEventArgs e)
    {
        if (InstanceName.Length is < 1 or > 60 || InstanceName.Any(char.IsControl))
        { Warn("Enter a name between 1 and 60 characters."); return; }
        if (Folder.Length > 40 || Folder.Any(char.IsControl))
        { Warn("Choose a folder name up to 40 characters long."); return; }
        DialogResult = true;
    }

    private void Warn(string message)
    {
        Warning.Text = message;
        Warning.Visibility = Visibility.Visible;
    }
}
