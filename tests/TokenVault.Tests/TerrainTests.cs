using TokenVault.App;
using TokenVault.Packs;

internal static class TerrainTests
{
    public static Task Run()
    {
        var instance = new Instance { Name = "Survival" };
        var first = Terrain.Render(instance.Id);
        instance.Name = "Renamed";
        if (!first.SequenceEqual(Terrain.Render(instance.Id)))
            throw new Exception("The same instance must reproduce its banner.");

        var second = new Instance { Name = instance.Name, Source = "Import" };
        if (first.SequenceEqual(Terrain.Render(second.Id)))
            throw new Exception("Separate instances rendered identical terrain.");

        // The thumbnail samples the same map rather than rerolling smaller terrain.
        const int size = Terrain.ThumbnailSize;
        const int left = Terrain.Width * 2 / 3 - size * 3, top = Terrain.Height / 2 - size * 3;
        var tile = Terrain.Render(instance.Id, thumbnail: true);
        if (tile.Length != size * size || first.Length != Terrain.Width * Terrain.Height || first.Contains(0))
            throw new Exception("Incomplete terrain image.");
        for (int y = 0; y < size; y++)
            for (int x = 0; x < size; x++)
                if (tile[y * size + x] != first[(top + y * 6) * Terrain.Width + left + x * 6 + 5])
                    throw new Exception("Sidebar and banner show different terrain.");
        var cover = Terrain.RenderCover(instance.Id);
        const int coverLeft = Terrain.Width * 2 / 3 - Terrain.CoverWidth * 3 / 2, coverTop = (Terrain.Height - Terrain.CoverHeight * 3) / 2;
        if (cover.Length != Terrain.CoverWidth * Terrain.CoverHeight || cover.Contains(0)) throw new Exception("Incomplete home page cover.");
        int same = 0;
        for (int y = 0; y < Terrain.CoverHeight; y++)
            for (int x = 0; x < Terrain.CoverWidth; x++)
                if (cover[y * Terrain.CoverWidth + x] == first[(coverTop + y * 3) * Terrain.Width + coverLeft + x * 3 + 2]) same++;
        if (same < cover.Length * 99 / 100) throw new Exception("Home page cover and banner show different terrain.");
        return Task.CompletedTask;
    }
}
