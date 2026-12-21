namespace TokenVault.App;

// A local, deterministic isometric map. Its only input is the instance ID. Covers on the home page sample the middle
// of the same valley. The small icon is one block of it, since a whole valley is unreadable at that size.
internal sealed class Terrain
{
    internal const int Width = 1920, Height = 640, IconSize = 126, CoverWidth = 400, CoverHeight = 180;
    private const int Unit = 12;
    private enum Biome { Forest, Basalt, Frost, Dunes, Crystal, Blossom }
    private record Palette(int Ground, int Ridge, int Water, int Ripple, int Haze);
    private static readonly Palette[] Palettes =
    [
        new(0x25936A, 0xA5EA92, 0x126879, 0x3CABB2, 0x95E7CD),
        new(0x402237, 0x985052, 0xFF5014, 0xFFEB62, 0xF95322),
        new(0x83B7CC, 0xFFFFFF, 0x3879A5, 0x80E7F8, 0xBEF0FF),
        new(0xD68348, 0xFFE19B, 0xC75438, 0xEC9051, 0xFFCC94),
        new(0x352C62, 0x936ED0, 0x191731, 0x8F49DC, 0x9D75D3),
        new(0x369477, 0xB9DD82, 0x376793, 0x80DECB, 0xFFCDDF)
    ];

    // Behind the icon's block. Several for each kind of land, so two forests still look different.
    private static readonly int[][] Backdrops =
    [
        [0x3D4FA3, 0xD98A3D, 0x7B4397, 0x3E8FC4, 0xC4574F, 0xE3B94E],
        [0x2B4A7F, 0x1F6E72, 0xD9A441, 0x5C4B8A, 0x7E8C99, 0x3F7D4E],
        [0x33508F, 0xC65A66, 0x6A4C9C, 0x1F7F7A, 0xDB8E45, 0x3A4656],
        [0x2F7F9E, 0x6B4A99, 0x3B5BA8, 0x2C8A6B, 0xA84A5E, 0x44566B],
        [0x1F7C80, 0xD08A3A, 0x2F5AA0, 0xB84E7A, 0x4B8A57, 0x5A6675],
        [0x2A6F8F, 0x4A4FA0, 0x2F8068, 0xD19A45, 0x7A3F6E, 0x3E4C5E]
    ];

    private readonly Random random;
    private readonly Biome biome;
    private readonly Palette palette;
    private readonly int width, height, step, offsetX, offsetY;
    private readonly int[] pixels;

    // step: how many map pixels each picture pixel stands for.
    private Terrain(string id, int width, int height, int step)
    {
        int seed = 0;
        foreach (char c in id) seed = unchecked(31 * seed + c);
        random = new Random(seed);
        biome = (Biome)random.Next(Palettes.Length);
        palette = Palettes[(int)biome];
        (this.width, this.height, this.step) = (width, height, step);
        offsetX = width is Width or IconSize ? 0 : Width * 2 / 3 - width * step / 2;
        offsetY = height == IconSize ? 0 : (Height - height * step) / 2;
        pixels = new int[width * height];
    }

    internal static int[] Render(string id)
    {
        var map = new Terrain(id, Width, Height, 1);
        map.Draw();
        return map.pixels;
    }

    internal static int[] RenderIcon(string id)
    {
        var icon = new Terrain(id, IconSize, IconSize, 1);
        icon.DrawIcon();
        return icon.pixels;
    }

    internal static int[] RenderCover(string id)
    {
        var map = new Terrain(id, CoverWidth, CoverHeight, 3);
        map.Draw();
        return map.pixels;
    }

    private void Draw()
    {
        double a = random.NextDouble() * 6, b = random.NextDouble() * 6;
        double bend = 65 + random.Next(65);
        double period = .07 + random.NextDouble() * .07;
        int bank = random.Next(48, 110);
        double scale = .75 + random.NextDouble() * .55;
        double angle = (random.NextDouble() - .5) * 8;
        double ridgeBias = .7 + random.NextDouble() * .4;
        // Staggered rows of diamonds. Extra rows at the edges let tall columns overlap the frame.
        for (int row = -4; row <= Height / Unit + 40; row++)
        {
            int ground = row * Unit;
            double river = Width * .67 + bend * Math.Sin(row * period + a) + 46 * Math.Cos(row * .18 + b)
                + (row - 28) * angle;
            for (int col = -4 + (row & 1); col <= Width / (2 * Unit) + 4; col += 2)
            {
                int x = col * 2 * Unit;
                double distance = Math.Abs(x - river);
                double slope = Math.Clamp((distance - bank) / (250 * scale), 0, 1);
                double hills = Math.Sin(col * .24 * scale + a) * 2.4 + Math.Cos(row * .18 + b) * 2.1
                    + Math.Cos(row * .3 - col * .41) + Math.Sin(col * .52 + row * .36 + b);
                double roughness = biome is Biome.Basalt or Biome.Crystal ? 1.8 : .55;
                int levels = (int)Math.Floor(slope * (7 + hills + random.NextDouble() * roughness) * ridgeBias);
                if (biome == Biome.Basalt && distance < bank + 25) levels = 0;
                if (biome == Biome.Crystal && hills < -1.4) levels = 0;
                if (biome == Biome.Dunes) levels = levels / 2 * 2;
                int variation = random.Next(12);
                double fog = Math.Clamp((400 - ground) / 560.0, 0, .76);
                int y = ground - levels * (biome == Biome.Dunes ? 14 : 20);
                if (levels == 0)
                {
                    double light = biome == Biome.Basalt ? variation * .073 : variation * .037;
                    int water = Mix(palette.Water, palette.Ripple, variation == 0 ? 1 : light);
                    Block(x, y, Unit, 24, water, fog);
                    continue;
                }

                int cap = Mix(palette.Ground, palette.Ridge, Math.Min(1, (levels + variation * .3) / 15));
                Block(x, y, Unit, ground - y + 24, cap, fog);
                if (variation == 0 && levels > 1) Landmark(x, y, fog);
            }
        }
    }

    private void DrawIcon()
    {
        int[] choices = Backdrops[(int)biome];
        int backdrop = choices[random.Next(choices.Length)];
        for (int y = 0; y < height; y++)
            pixels.AsSpan(y * width, width).Fill(Mix(Mix(backdrop, 0xFFFFFF, .16), Mix(backdrop, 0x000000, .22), (double)y / height));
        const int middle = IconSize / 2, top = 82;
        Block(middle, top, 20, 21, Mix(palette.Ground, biome is Biome.Forest or Biome.Blossom ? 0x7A4E33 : 0x14202B, biome is Biome.Forest or Biome.Blossom ? .85 : .25), 0);
        Block(middle, top, 20, 8, Mix(palette.Ground, palette.Ridge, .45), 0);
        Landmark(middle, top, 0, 9);
    }

    private void Landmark(int x, int y, double fog, int size = 0)
    {
        if (size == 0) size = random.Next(8, 13);
        switch (biome)
        {
            case Biome.Forest:
            case Biome.Frost:
                bool snowy = biome == Biome.Frost;
                Block(x, y - 20, 3, 20, 0x945E3D, fog);
                Block(x, y - 38, size, 22, snowy ? 0x5687A0 : 0x167554, fog);
                Block(x, y - 58, size - 3, 24, snowy ? 0x99CEE0 : 0x2C9668, fog);
                Block(x, y - 73, size - 6, 18, snowy ? 0xFFFFFF : 0x5BBE78, fog);
                break;
            case Biome.Basalt:
                int height = (size - 7) * 22;
                Block(x, y - height, size, height, 0x322137, fog);
                Block(x, y - height - 5, size - 2, 6, 0xFF8227, fog);
                Block(x + 6, y - height - 18, 2, 4, 0xFFE264, fog);
                break;
            case Biome.Dunes:
                Block(x, y - size * 6, 5, size * 6, 0x4CA761, fog);
                Block(x + 12, y - 32, 4, 10, 0x3D9B5A, fog);
                Block(x + 16, y - 48, 3, 20, 0x58B671, fog);
                Block(x - 12, y - 25, 4, 10, 0x3D9B5A, fog);
                Block(x - 16, y - 34, 3, 16, 0x58B671, fog);
                break;
            case Biome.Crystal:
                Block(x, y - size * 6, 7, size * 6, 0xBF81FC, fog);
                Block(x, y - size * 6 - 15, 4, 16, 0xFFE6FF, fog);
                Block(x + 11, y - 32, 5, 34, 0x86D0FD, fog);
                break;
            case Biome.Blossom:
                Block(x, y - 42, 4, 42, 0x7D4B52, fog);
                Block(x, y - 54, size + 4, 24, 0xFB91AC, fog);
                Block(x - 4, y - 68, size, 16, 0xFFCDDC, fog);
                break;
        }
    }

    // Each scanline of a voxel splits into its left face, lit cap and right face.
    private void Block(int x, int y, int radius, int depth, int color, double fog)
    {
        x -= offsetX;
        y -= offsetY;
        if (x + radius * 2 < 0 || x - radius * 2 >= width * step || y + depth + radius < 0 || y - radius >= height * step) return;
        int haze = palette.Haze;
        int cap = Mix(color, haze, fog);
        int left = Mix(Mix(color, 0x092C33, .43), haze, fog);
        int right = Mix(Mix(color, 0x041D29, .75), haze, fog);
        int first = Math.Max(0, y - radius);
        first += (step - first % step) % step;
        for (int line = first; line < Math.Min(height * step, y + depth + radius); line += step)
        {
            int dy = line - y;
            int half = 2 * Math.Min(radius, Math.Min(radius + dy, depth + radius - dy));
            int top = 2 * Math.Max(0, radius - Math.Abs(dy));
            Span<int> span = pixels.AsSpan(line / step * width, width);
            Fill(span, x - half, x - top, left);
            Fill(span, x - top, x + top, cap);
            Fill(span, x + top, x + half, right);
        }
    }

    private void Fill(Span<int> row, int start, int end, int color)
    {
        start = Math.Max(0, start / step);
        end = Math.Min(width, end / step);
        if (start < end) row[start..end].Fill(color);
    }

    private static int Mix(int from, int to, double fraction)
    {
        int Channel(int shift) => (int)(((from >> shift) & 255) * (1 - fraction) + ((to >> shift) & 255) * fraction);
        return Channel(16) << 16 | Channel(8) << 8 | Channel(0);
    }
}
