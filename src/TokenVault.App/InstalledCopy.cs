using System.IO;
using Microsoft.Win32;

namespace TokenVault.App;

// Token Vault replaces its own program file when it updates, so the version Windows lists under Installed apps would
// stay at whatever setup wrote. Copies that weren't installed with setup have no entry and are left alone.
internal static class InstalledCopy
{
    // AppId in installer/TokenVault.iss
    private const string Entry = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\{7E2B9C64-51D8-4B0E-9A37-C6F04D8B12A5}_is1";

    public static void SyncVersion(string executable, Version version)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(Entry, writable: true);
            if (key?.GetValue("InstallLocation") is not string { Length: > 0 } location ||
                !string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(location)), Path.GetDirectoryName(executable), StringComparison.OrdinalIgnoreCase) ||
                key.GetValue("DisplayVersion") as string == version.ToString()) return;
            key.SetValue("DisplayVersion", version.ToString());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException) { } // cosmetic
    }
}
