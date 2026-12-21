using System.Collections.Concurrent;
using TokenVault.Core;

namespace TokenVault.Packs;

// Watches instances' mods folders and reports files that change without Token Vault changing them: a mod rewriting
// other mods while the game runs, or another program dropping files in. Changes Token Vault makes itself happen inside
// Pause() and are recorded in the baseline straight after, so they never raise an alert.
public sealed class ModWatcher : IDisposable
{
    private sealed record Watch(Instance Instance, FileSystemWatcher Watcher, Timer Timer);

    private readonly ConcurrentDictionary<string, Watch> watches = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, int> paused = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> alerted = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim checking = new(1, 1);
    private readonly TimeSpan delay;
    private bool disposed;

    // Raised on a background thread with a quick scan of the instance that only inspects changed files.
    public event Action<Instance, ScanReport>? Changed;
    public Func<ScanOptions> Options { get; set; } = () => new ScanOptions();

    public ModWatcher(TimeSpan? delay = null) => this.delay = delay ?? TimeSpan.FromSeconds(2);

    public void Track(IEnumerable<Instance> instances)
    {
        if (disposed) return;
        var wanted = instances.Where(i => Directory.Exists(i.ModsDirectory)).ToDictionary(i => i.Id);
        foreach (var id in watches.Keys.Where(id => !wanted.ContainsKey(id)).ToList())
            if (watches.TryRemove(id, out var gone)) Stop(gone);
        foreach (var instance in wanted.Values)
        {
            if (watches.TryGetValue(instance.Id, out var existing))
            {
                if (existing.Instance.ModsDirectory == instance.ModsDirectory) continue;
                if (watches.TryRemove(instance.Id, out var moved)) Stop(moved);
            }
            try
            {
                var watcher = new FileSystemWatcher(instance.ModsDirectory) { IncludeSubdirectories = false, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size };
                var timer = new Timer(_ => _ = CheckAsync(instance.Id), null, Timeout.Infinite, Timeout.Infinite);
                var watch = new Watch(instance, watcher, timer);
                void Poke(object? sender, FileSystemEventArgs e)
                {
                    if (e.Name is { } name && (name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".jar" + ModInfo.DisabledSuffix, StringComparison.OrdinalIgnoreCase) ||
                                              e is RenamedEventArgs r && r.OldName?.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) == true))
                        timer.Change(delay, Timeout.InfiniteTimeSpan);
                }
                watcher.Created += Poke;
                watcher.Changed += Poke;
                watcher.Deleted += Poke;
                watcher.Renamed += (s, e) => Poke(s, e);
                watcher.EnableRaisingEvents = true;
                if (!watches.TryAdd(instance.Id, watch)) Stop(watch);
            }
            catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException or PlatformNotSupportedException) { }
        }
    }

    // While Token Vault itself adds, removes or renames mods in an instance.
    public IDisposable Pause(Instance instance)
    {
        paused.AddOrUpdate(instance.Id, 1, (_, n) => n + 1);
        return new Resume(this, instance.Id);
    }

    private sealed class Resume(ModWatcher owner, string id) : IDisposable
    {
        private int done;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref done, 1) == 0) owner.paused.AddOrUpdate(id, 0, (_, n) => Math.Max(0, n - 1));
        }
    }

    // Check an instance now (also used when one is selected, to catch changes made while Token Vault was closed).
    public async Task<ScanReport?> CheckAsync(string instanceId)
    {
        if (disposed || !watches.TryGetValue(instanceId, out var watch)) return null;
        if (paused.GetValueOrDefault(instanceId) > 0)
        {
            watch.Timer.Change(delay, Timeout.InfiniteTimeSpan); // try again once Token Vault is done
            return null;
        }
        await checking.WaitAsync();
        try
        {
            if (!ModBaseline.Exists(instanceId)) return null; // nothing to compare with yet
            var report = await ModScanner.ScanInstanceAsync(watch.Instance, Options(), quick: true, CancellationToken.None);
            if (report.Changed == 0) { alerted.TryRemove(instanceId, out _); return report; }
            string signature = string.Join("|", report.Files.Where(f => f.Change != FileChange.None).Select(f => f.Path + f.Sha512).Concat(report.Removed).Order(StringComparer.Ordinal));
            if (alerted.TryGetValue(instanceId, out var last) && last == signature) return report;
            alerted[instanceId] = signature;
            Changed?.Invoke(watch.Instance, report);
            return report;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or UserVisibleException or InvalidDataException) { return null; }
        finally { checking.Release(); }
    }

    // After the player has reviewed a change, the same change shouldn't alert again.
    public void Forget(string instanceId) => alerted.TryRemove(instanceId, out _);

    private static void Stop(Watch watch)
    {
        watch.Watcher.EnableRaisingEvents = false;
        watch.Watcher.Dispose();
        watch.Timer.Dispose();
    }

    public void Dispose()
    {
        disposed = true;
        foreach (var watch in watches.Values) Stop(watch);
        watches.Clear();
    }
}
