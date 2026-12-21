using System.Net;
using System.Net.Sockets;
using TokenVault.Core;

namespace TokenVault.Vault;

public enum ServerPlace { Internet, HomeNetwork, ThisPc }

// Where a server address leads right now. It is looked up once per connection: the player approves, and Token Vault
// connects to, these same addresses, so a name can't point somewhere else in between.
public sealed record ServerRoute(ServerEntry Server, IReadOnlyList<ServerResolver.Endpoint> Endpoints, IPAddress[] Addresses, ServerPlace Place)
{
    public ServerResolver.Endpoint Endpoint => Endpoints[0];

    // The game looks up SRV records itself and then asks for the machine they name, so "play.example.net" arrives as
    // something like "node7.host.example:25611". True when that is this server.
    public bool LeadsTo(ServerEntry asked) =>
        Endpoints.Any(e => e.Port == asked.Port && e.Host.Equals(asked.Host, StringComparison.OrdinalIgnoreCase));

    public async Task<TcpClient> ConnectAsync(CancellationToken ct)
    {
        var remote = new TcpClient { NoDelay = true };
        try { await remote.ConnectAsync(Addresses, Endpoint.Port, ct); return remote; }
        catch { remote.Dispose(); throw; }
    }

    // The sandbox itself can only reach the internet. Token Vault can reach the player's own PC, router and other devices
    // too, so it must know when an address leads there instead of lending that reach to a mod.
    public static ServerPlace PlaceOf(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return ServerPlace.ThisPc;
        byte[] b = address.GetAddressBytes();
        if (b.Length == 16)
        {
            // Addresses that carry an IPv4 address inside: NAT64 (64:ff9b::/96) and 6to4 (2002::/16).
            if (b.AsSpan(0, 12).SequenceEqual(new byte[] { 0, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0 })) return PlaceOf(new IPAddress(b.AsSpan(12)));
            if (b[0] == 0x20 && b[1] == 0x02) return PlaceOf(new IPAddress(b.AsSpan(2, 4)));
            return (b[0] & 0xFE) == 0xFC || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal ? ServerPlace.HomeNetwork : ServerPlace.Internet;
        }
        return b[0] switch
        {
            10 => ServerPlace.HomeNetwork,
            172 when b[1] is >= 16 and <= 31 => ServerPlace.HomeNetwork,
            192 when b[1] == 168 => ServerPlace.HomeNetwork,
            169 when b[1] == 254 => ServerPlace.HomeNetwork,
            100 when b[1] is >= 64 and <= 127 => ServerPlace.HomeNetwork, // carrier NAT and private VPNs such as Tailscale
            _ => ServerPlace.Internet
        };
    }

    // "This network", multicast, reserved and broadcast addresses are never a server.
    public static bool IsUsable(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.AddressFamily == AddressFamily.InterNetworkV6) return !address.IsIPv6Multicast && !address.Equals(IPAddress.IPv6Any);
        return address.AddressFamily == AddressFamily.InterNetwork && address.GetAddressBytes()[0] is > 0 and < 224;
    }

    // The address itself already says it is local, so whoever typed or approved it saw that.
    public static bool SaysLocal(string host) => host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
        (IPAddress.TryParse(host, out var address) && PlaceOf(address) != ServerPlace.Internet);
}
