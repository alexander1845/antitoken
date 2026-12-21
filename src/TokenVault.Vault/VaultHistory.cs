using System.Globalization;

namespace TokenVault.Vault;

public sealed record VaultEvent(DateTimeOffset When, string Message);

// What the vault did in earlier sessions, read back from its own log. The log holds classifications only (no tokens,
// paths or account details), so nothing sensitive can come back out of it.
public static class VaultHistory
{
    // Requests that only a mod or another program makes, never the game by itself. The same rule decides what is
    // counted, shown in red and raised as an alert.
    public static bool IsBlocked(string message)
    {
        string[] part = message.Split(':', 3);
        return part.Length == 3 && (part[0], part[1]) switch
        {
            ("broker", "foreign" or "busy") => true,
            ("http", _) => part[2] == "unknown-or-forbidden" || part[2].StartsWith("denied", StringComparison.Ordinal),
            _ => false
        };
    }

    // Newest first. Routine requests are skipped; at most `keep` events are held in memory however long the log is.
    public static (int Sessions, int Blocked, List<VaultEvent> Recent) Read(string logPath, DateTimeOffset since, int keep = 100)
    {
        int sessions = 0, blocked = 0;
        var recent = new Queue<VaultEvent>();
        foreach (string path in new[] { logPath + ".previous", logPath })
        {
            if (!File.Exists(path)) continue;
            try
            {
                // The running session keeps the log open for writing.
                using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
                while (reader.ReadLine() is { } line)
                {
                    int space = line.IndexOf(' ');
                    if (space < 0) continue;
                    string message = line[(space + 1)..];
                    bool stopped = IsBlocked(message);
                    if (!stopped && !message.StartsWith("broker:", StringComparison.Ordinal) && !message.StartsWith("session:", StringComparison.Ordinal) &&
                        !message.EndsWith(":join-always-denied", StringComparison.Ordinal)) continue;
                    if (!DateTimeOffset.TryParse(line.AsSpan(0, space), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var when) || when < since) continue;
                    if (message == "session:started") sessions++;
                    if (stopped) blocked++;
                    recent.Enqueue(new(when, message));
                    if (recent.Count > keep) recent.Dequeue();
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return (sessions, blocked, recent.Reverse().ToList());
    }
}
