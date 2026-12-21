using System.Security.Cryptography.X509Certificates;
using TokenVault.Core;

namespace TokenVault.Vault;

// One game session: the HTTPS API boundary plus the connection broker, both inside this trusted process.
// The sandboxed game only ever receives Descriptor (fake token + public certificate + ports).
public sealed class VaultSession : IAsyncDisposable
{
    private readonly CancellationTokenSource lifetime;
    private readonly WebApplication app;
    private readonly Task networking;
    private readonly X509Certificate2 certificate;
    private readonly HttpClient http;
    private readonly AuditLog log;
    private readonly BrokerGate gate;
    private readonly JoinApprovals approvals;

    public SessionDescriptor Descriptor { get; }
    public Task Completion => networking;

    private VaultSession(CancellationTokenSource lifetime, WebApplication app, Task networking, X509Certificate2 certificate,
        HttpClient http, AuditLog log, BrokerGate gate, JoinApprovals approvals, SessionDescriptor descriptor)
    {
        this.lifetime = lifetime; this.app = app; this.networking = networking; this.certificate = certificate;
        this.http = http; this.log = log; this.gate = gate; this.approvals = approvals; Descriptor = descriptor;
    }

    // The player's "Disconnect" button: ends the live server connection, and asks before the next join there. False when
    // none is live.
    public bool DisconnectActive()
    {
        if (gate.DisconnectActive() is not { } server) return false;
        approvals.AskAgain(server);
        return true;
    }

    // observe receives the same sanitized classifications as the audit log (no tokens, bodies or hashes).
    // ask, save, chosen: see JoinApprovals.
    // origin: which loopback connections count as the game (null: any, for tests).
    // After `expires` the fake token stops working and no new server sign-in happens, but a connection that is already
    // playing keeps going: it holds no token, and cutting it would drop the player mid-game. Everything closes on stop.
    public static async Task<VaultSession> StartAsync(Configuration config, MinecraftIdentity identity, string auditPath, CancellationToken stop,
        Action<string>? observe = null, AskPlayer? ask = null, Action<ServerEntry>? save = null, ServerEntry? chosen = null, ConnectionOrigin? origin = null)
    {
        DateTimeOffset expires = new[] { identity.ExpiresAt.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(config.SessionMinutes) }.Min();
        if (expires <= DateTimeOffset.UtcNow) throw new UserVisibleException("Sign-in expires too soon. Sign out and sign in again.");
        var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var cert = LocalCertificate.Create();
        var log = new AuditLog(auditPath);
        var http = MinecraftApi.CreateHttp();
        WebApplication? app = null;
        try
        {
            string fake = FakeToken.Create(identity.Profile, expires);
            void Audit(string message) { log.Write(message); observe?.Invoke(message); }
            app = new HttpsVault(config, identity, fake, cert, http, Audit, expires).Create();
            await app.StartAsync(lifetime.Token);
            var authenticator = new MojangConnectionAuthenticator(http, identity);
            var gate = new BrokerGate();
            var approvals = new JoinApprovals(config.Servers, config.ConfirmJoins, ask, save, chosen);
            var listener = ConnectionBroker.Listen();
            int gateway = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            Task networking = new ConnectionBroker(approvals, identity.Profile, authenticator, Audit, gate, config.Protocol, origin, expires, config.HttpsPort)
                .RunAsync(listener, lifetime.Token);
            var descriptor = new SessionDescriptor(identity.Profile, fake, Convert.ToBase64String(cert.Export(X509ContentType.Cert)),
                config.HttpsPort, gateway, config.MinecraftVersion, expires);
            log.Write("session:started");
            return new VaultSession(lifetime, app, networking, cert, http, log, gate, approvals, descriptor);
        }
        catch
        {
            lifetime.Cancel();
            if (app is not null) await app.DisposeAsync();
            http.Dispose(); log.Dispose(); cert.Dispose(); lifetime.Dispose();
            throw;
        }
    }

    // Closes the API listener and every server connection. No authenticated connection outlives the session.
    public async ValueTask DisposeAsync()
    {
        lifetime.Cancel();
        await app.StopAsync(CancellationToken.None);
        try { await networking; } catch (OperationCanceledException) { } catch (System.Net.Sockets.SocketException) { }
        await app.DisposeAsync();
        log.Write("session:closed");
        http.Dispose(); log.Dispose(); certificate.Dispose(); lifetime.Dispose();
    }
}
