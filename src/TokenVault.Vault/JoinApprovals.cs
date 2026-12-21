using TokenVault.Core;

namespace TokenVault.Vault;

public enum JoinAnswer { Block, Join, JoinWithoutAsking }
// Approved: just now, in the prompt. Allowed: the player's earlier choice covers this join, so there was no prompt.
public enum JoinDecision { Blocked, Approved, Allowed }

// IsNew: the player hasn't approved this address before (or it now leads into their own network, which they weren't told).
public sealed record JoinRequest(ServerEntry Server, ServerPlace Place, bool IsNew, TimeSpan TimeLimit);

// Asks the player, in Token Vault's own window, which the sandboxed game cannot click.
public delegate Task<JoinAnswer> AskPlayer(JoinRequest request, CancellationToken ct);

// Decides whether the game may be signed in to an address, for one game session.
//
// Any mod can edit the game's server list or ask for any address, so neither counts as the player's wish. Only these do:
//   * pressing Join in Token Vault's prompt, which shows the full address Token Vault itself will connect to;
//   * pressing Join on a saved server in Token Vault, for the next join of that server only;
//   * for servers approved before, an earlier choice not to be asked again ("Don't ask again", or the setting for all).
// An address the player hasn't approved is always asked about, whatever the settings say.
public sealed class JoinApprovals
{
    // A big modpack can take minutes to start before it joins.
    private static readonly TimeSpan ChosenFor = TimeSpan.FromMinutes(15);
    // A mod could keep asking until the player gives in, so after a few refusals in a row it gets no more prompts for a while.
    public const int RefusalsBeforePause = 3;
    public static readonly TimeSpan Pause = TimeSpan.FromMinutes(1);

    private readonly object sync = new();
    private readonly List<ServerEntry> known;
    private readonly HashSet<string> askAgain = new(StringComparer.OrdinalIgnoreCase);
    private readonly bool askEveryTime;
    private readonly AskPlayer? ask;
    private readonly Action<ServerEntry>? save;
    private readonly Func<DateTimeOffset> now;
    private readonly DateTimeOffset chosenUntil;
    private ServerEntry? chosen;
    private int refusals;
    private DateTimeOffset pausedUntil;

    // ask: null refuses everything the player would have to be asked about. save: keeps an approved server for next time.
    // chosen: the server the player pressed Join on in Token Vault to start this game.
    public JoinApprovals(IEnumerable<ServerEntry> known, bool askEveryTime, AskPlayer? ask = null, Action<ServerEntry>? save = null,
        ServerEntry? chosen = null, Func<DateTimeOffset>? now = null)
    {
        this.known = known.ToList();
        this.askEveryTime = askEveryTime; this.ask = ask; this.save = save; this.chosen = chosen;
        this.now = now ?? (() => DateTimeOffset.UtcNow);
        chosenUntil = this.now() + ChosenFor;
    }

    public ServerEntry? Find(ServerEntry server) { lock (sync) return known.Find(server.SameAddress); }
    public List<ServerEntry> Known() { lock (sync) return [.. known]; }

    // Approved for the place it leads to now. A name that was approved as an internet server and later points into the
    // player's own network has to be approved again.
    private static bool Covers(ServerEntry entry, ServerPlace place) =>
        place == ServerPlace.Internet || entry.HomeNetwork || ServerRoute.SaysLocal(entry.Host);

    // The multiplayer screen shows each server's status before anyone joins. The game can reach any internet server by
    // itself, so passing that on gives a mod nothing. The player's own network is out of its reach and stays so until approved.
    public bool MayShowStatus(ServerRoute route) =>
        route.Place == ServerPlace.Internet || (Find(route.Server) is { } entry && Covers(entry, route.Place));

    public async Task<JoinDecision> ApproveAsync(ServerRoute route, TimeSpan timeLimit, CancellationToken ct)
    {
        ServerEntry? entry;
        bool isNew;
        lock (sync)
        {
            entry = known.Find(route.Server.SameAddress);
            isNew = entry is null || !Covers(entry, route.Place);
            if (!isNew && chosen is not null && chosen.SameAddress(entry!) && now() < chosenUntil)
            {
                chosen = null; // one join
                return JoinDecision.Allowed;
            }
            if (!isNew && (!askEveryTime || entry!.SkipAsking) && !askAgain.Contains(entry!.Address)) return JoinDecision.Allowed;
            if (now() < pausedUntil) return JoinDecision.Blocked;
        }
        var answer = JoinAnswer.Block;
        if (ask is not null)
            try { answer = await ask(new(entry ?? route.Server, route.Place, isNew, timeLimit), ct); }
            catch (OperationCanceledException) { }

        ServerEntry? changed = null;
        lock (sync)
        {
            if (answer == JoinAnswer.Block || ct.IsCancellationRequested)
            {
                if (++refusals >= RefusalsBeforePause) { pausedUntil = now() + Pause; refusals = 0; }
                return JoinDecision.Blocked;
            }
            refusals = 0;
            chosen = null;
            var approved = (entry ?? route.Server) with { SkipAsking = answer == JoinAnswer.JoinWithoutAsking };
            if (route.Place != ServerPlace.Internet) approved = approved with { HomeNetwork = true };
            askAgain.Remove(approved.Address);
            if (approved != entry) changed = Replace(approved);
        }
        if (changed is not null) save?.Invoke(changed);
        return JoinDecision.Approved;
    }

    public bool Paused { get { lock (sync) return now() < pausedUntil; } }

    // The player pressed Disconnect, so perhaps that join wasn't theirs: ask before the next one, whatever they chose earlier.
    public void AskAgain(ServerEntry server)
    {
        ServerEntry? changed = null;
        lock (sync)
        {
            askAgain.Add(server.Address);
            if (known.Find(server.SameAddress) is { SkipAsking: true } entry) changed = Replace(entry with { SkipAsking = false });
        }
        if (changed is not null) save?.Invoke(changed);
    }

    private ServerEntry Replace(ServerEntry entry)
    {
        known.RemoveAll(entry.SameAddress);
        known.Add(entry);
        return entry;
    }
}
