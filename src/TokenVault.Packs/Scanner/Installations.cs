namespace TokenVault.Packs;

public sealed record Installation(string Name, string Launcher, string ModsPath, int Mods);

// Mod folders of other launchers on this PC, so they can be checked too. Only folder names are listed and only .jar
// files are read later: never those launchers' settings or saved sign-ins, which sit next to these folders.
public static class Installations
{
    public static IReadOnlyList<Installation> Find() => Find(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));

    internal static IReadOnlyList<Installation> Find(string home, string roaming, string local)
    {
        var found = new List<Installation>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string launcher, string name, string mods)
        {
            try
            {
                if (!Directory.Exists(mods) || (File.GetAttributes(mods) & FileAttributes.ReparsePoint) != 0) return;
                string full = Path.GetFullPath(mods);
                if (full.StartsWith(Path.GetFullPath(TokenVault.Core.AppPaths.GameRoot), StringComparison.OrdinalIgnoreCase) || !seen.Add(full)) return;
                int count = Directory.EnumerateFiles(full).Take(5000).Count(f => PackImporter.IsModFile(f));
                if (count > 0) found.Add(new(name, launcher, full, count));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        void Instances(string launcher, string root, params string[] modsUnder)
        {
            try
            {
                if (!Directory.Exists(root)) return;
                foreach (string instance in Directory.EnumerateDirectories(root).Take(500).Order(StringComparer.OrdinalIgnoreCase))
                    foreach (string relative in modsUnder)
                        Add(launcher, $"{launcher}: {Path.GetFileName(instance)}", Path.Combine(instance, relative));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }

        // Windows
        Add("Minecraft Launcher", "Minecraft Launcher (.minecraft)", Path.Combine(roaming, ".minecraft", "mods"));
        Instances("Prism Launcher", Path.Combine(roaming, "PrismLauncher", "instances"), Path.Combine(".minecraft", "mods"), Path.Combine("minecraft", "mods"));
        Instances("PolyMC", Path.Combine(roaming, "PolyMC", "instances"), Path.Combine(".minecraft", "mods"), Path.Combine("minecraft", "mods"));
        Instances("MultiMC", Path.Combine(roaming, "MultiMC", "instances"), Path.Combine(".minecraft", "mods"), Path.Combine("minecraft", "mods"));
        Instances("Modrinth App", Path.Combine(roaming, "ModrinthApp", "profiles"), "mods");
        Instances("Modrinth App", Path.Combine(roaming, "com.modrinth.theseus", "profiles"), "mods");
        Instances("CurseForge", Path.Combine(home, "curseforge", "minecraft", "Instances"), "mods");
        Instances("ATLauncher", Path.Combine(roaming, "ATLauncher", "instances"), "mods");
        Instances("GDLauncher", Path.Combine(roaming, "gdlauncher_next", "instances"), "mods");
        Instances("GDLauncher", Path.Combine(roaming, "gdlauncher_carbon", "data", "instances"), Path.Combine("instance", "mods"));
        Instances("Technic", Path.Combine(roaming, ".technic", "modpacks"), "mods");
        Instances("FTB App", Path.Combine(local, ".ftba", "instances"), "mods");
        Instances("FTB App", Path.Combine(home, ".ftba", "instances"), "mods");
        try
        {
            string lunar = Path.Combine(home, ".lunarclient", "profiles");
            if (Directory.Exists(lunar))
                foreach (string profile in Directory.EnumerateDirectories(lunar).Take(50))
                    Instances("Lunar Client", profile, "mods");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        // macOS and Linux
        Add("Minecraft Launcher", "Minecraft Launcher (minecraft)", Path.Combine(home, "Library", "Application Support", "minecraft", "mods"));
        Add("Minecraft Launcher", "Minecraft Launcher (.minecraft)", Path.Combine(home, ".minecraft", "mods"));
        Instances("Prism Launcher", Path.Combine(home, "Library", "Application Support", "PrismLauncher", "instances"), Path.Combine(".minecraft", "mods"), Path.Combine("minecraft", "mods"));
        Instances("Prism Launcher", Path.Combine(home, ".local", "share", "PrismLauncher", "instances"), Path.Combine(".minecraft", "mods"), Path.Combine("minecraft", "mods"));
        Instances("Modrinth App", Path.Combine(home, "Library", "Application Support", "ModrinthApp", "profiles"), "mods");
        Instances("Modrinth App", Path.Combine(home, ".local", "share", "ModrinthApp", "profiles"), "mods");
        return found;
    }
}
