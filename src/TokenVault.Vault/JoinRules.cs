using TokenVault.Core;

namespace TokenVault.Vault;

// Where the game may be signed in, for one game session. Joining isn't confirmed by the player, so a mod can join a server
// as them while they play. What it can't do is get into the player's own PC or home network: the sandbox can't reach those
// by itself, and Token Vault only goes there for servers the player saved in Token Vault.
// save: keeps a server the player joined from Minecraft, so it's on Token Vault's list next time.
public sealed class JoinRules(IEnumerable<ServerEntry> known, Action<ServerEntry>? save = null)
{
    private readonly object sync = new();
    private readonly List<ServerEntry> known = known.ToList();

    public ServerEntry? Find(ServerEntry server) { lock (sync) return known.Find(server.SameAddress); }
    public List<ServerEntry> Known() { lock (sync) return [.. known]; }

    // Also decides whether the multiplayer screen may show the server's status.
    // JoinedInGame doesn't count: a mod can get a public name onto the list and then point it at the player's router.
    public bool Allows(ServerRoute route) => route.Place == ServerPlace.Internet || Find(route.Server) is { JoinedInGame: false };

    // Called once the server has accepted the sign-in.
    public void Joined(ServerEntry server)
    {
        lock (sync)
        {
            if (known.Exists(server.SameAddress)) return;
            server = server with { JoinedInGame = true };
            known.Add(server);
        }
        save?.Invoke(server);
    }
}
