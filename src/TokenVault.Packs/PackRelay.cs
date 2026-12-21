using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using TokenVault.Core;

namespace TokenVault.Packs;

// What the sharing player sees. Fraction covers the transfers running now.
public sealed record ShareStatus(bool Online, int Sending, double Fraction, int Sent);

// Live sharing uses the public Piping Server protocol. No inbound ports, user-selected URLs,
// remote file storage API or sign-in. The relay sees random paths, sizes and network addresses.
//
// The code is a hash of the publisher's public signing key. That one value finds the relay path, unlocks the pack and
// pins the publisher: someone who has it can receive packs but can't sign one. The public key therefore has to stay
// secret from the relay. It and the signature (which would reveal the key) only travel encrypted.
//
// Packs travel in small pieces that the receiver asks for one by one, each on its own random path. A lost connection or
// a relay restart costs one piece instead of the download, and Cancel stops between pieces: closing a connection in the
// middle of one can take the public relay down for a moment, for everybody.
public sealed class PackRelay(HttpClient http)
{
    private const string Base = "https://ppng.io/tv1-";
    private const int KeySize = 91, SignatureSize = 64;      // P-256 SPKI and fixed-width P1363 signature
    private const int SealedHeader = 160;                    // both of them, AES-CBC with padding
    private const int Header = 16 + SealedHeader;            // IV first
    private const int MaxTransfer = PackSync.MaxArchive + PackSync.MaxManifest + 512;
    private const int MaxFriends = 8;                        // served at the same time
    private const int Lanes = 4;                             // pieces on the way at once, per friend
    private const int Prefix = 8;                            // each piece starts with the size of the whole transfer
    private static readonly TimeSpan Listen = TimeSpan.FromSeconds(50);   // one wait for a request, then ask again
    internal TimeSpan Patience = TimeSpan.FromSeconds(45); // for the friend to answer, or for a stalled transfer
    internal TimeSpan Meet = TimeSpan.FromSeconds(20);     // for both sides to reach the relay with one piece
    internal int PieceSize = 1024 * 1024;

    public static HttpClient CreateHttp()
    {
        var client = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false, UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(15)
        }) { Timeout = Timeout.InfiniteTimeSpan, MaxResponseContentBufferSize = 64 * 1024 };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("TokenVault/1.0 (live pack sharing)");
        return client;
    }

    public static FileStream Temporary(string root) =>
        new(Path.Combine(root, Guid.NewGuid().ToString("N") + ".tmp"), FileMode.CreateNew, FileAccess.ReadWrite,
            FileShare.None, 81920, FileOptions.Asynchronous | FileOptions.DeleteOnClose);

    // The instance's code. It stays the same for every update, so friends only enter it once.
    public static string CreateInvite(Instance owner)
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (owner.PublisherKey is { } existing) signer.ImportPkcs8PrivateKey(existing, out _);
        else owner.PublisherKey = signer.ExportPkcs8PrivateKey();
        return ShareCode.Format(CodeFor(signer.ExportSubjectPublicKeyInfo()));
    }

    private static byte[] CodeFor(byte[] publicKey) =>
        SHA256.HashData([.. "TokenVault share v1 code"u8, .. publicKey])[..ShareCode.Bytes];

    private static byte[] Derive(byte[] code, string purpose) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, code, 32, info: Encoding.UTF8.GetBytes("TokenVault share v1 " + purpose));

    private static string Channel(byte[] code) => Base + Convert.ToHexString(Derive(code, "channel"));

    private static Aes Cipher(byte[] code, string purpose)
    {
        var aes = Aes.Create();
        aes.Key = Derive(code, purpose);
        return aes;
    }

    // Fresh IVs for every publication. Sign the pack's IV and ciphertext together and verify
    // before any decryption or parsing of the pack. Recipients cannot sign updates for one another.
    public static async Task<SharedPack> SealAsync(Instance owner, IEnumerable<string> extras, Stream output, CancellationToken ct,
        ModrinthClient? modrinth = null, IProgress<double>? progress = null)
    {
        byte[] code = ShareCode.Decode(CreateInvite(owner));
        using var signer = ECDsa.Create();
        signer.ImportPkcs8PrivateKey(owner.PublisherKey!, out _);
        using var aes = Cipher(code, "pack");
        aes.GenerateIV();
        output.Position = Header;
        await output.WriteAsync(aes.IV, ct);
        SharedPack pack;
        await using (var encrypted = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true))
            pack = await PackSync.WriteAsync(owner, encrypted, extras, ct, modrinth, progress);
        output.Position = Header;
        byte[] digest = await SHA256.HashDataAsync(output, ct);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] signed = [.. signer.ExportSubjectPublicKeyInfo(), .. signer.SignHash(digest)];
        using var header = Cipher(code, "header");
        output.Position = 0;
        await output.WriteAsync(iv, ct);
        await output.WriteAsync(header.EncryptCbc(signed, iv), ct);
        output.Position = 0;
        return pack;
    }

    internal static async Task OpenAsync(string invite, Stream source, Stream destination, CancellationToken ct)
    {
        byte[] code = ShareCode.Decode(invite);
        byte[] headerIv = new byte[16], sealedHeader = new byte[SealedHeader], iv = new byte[16];
        try
        {
            await source.ReadExactlyAsync(headerIv, ct);
            await source.ReadExactlyAsync(sealedHeader, ct);
            using var header = Cipher(code, "header");
            byte[] opened = header.DecryptCbc(sealedHeader, headerIv);
            byte[] key = opened[..KeySize];
            if (opened.Length != KeySize + SignatureSize || !CodeFor(key).AsSpan().SequenceEqual(code)) throw Damaged();
            using var signer = ECDsa.Create();
            signer.ImportSubjectPublicKeyInfo(key, out _);
            if (!signer.VerifyHash(await SHA256.HashDataAsync(source, ct), opened.AsSpan(KeySize))) throw Damaged();
        }
        catch (Exception ex) when (ex is CryptographicException or EndOfStreamException or ArgumentException) { throw Damaged(); }
        source.Position = Header;
        await source.ReadExactlyAsync(iv, ct);
        using var aes = Cipher(code, "pack");
        aes.IV = iv;
        await using var plain = new CryptoStream(source, aes.CreateDecryptor(), CryptoStreamMode.Read, leaveOpen: true);
        await SafeFiles.CopyBoundedAsync(plain, destination, MaxTransfer, ct);
        destination.Position = 0;
    }

    private static UserVisibleException Damaged() => new("The download was cut short or changed on the way. Try again.");

    // ---------- Sharing

    // Runs until canceled: a failed transfer or a lost connection never ends sharing for everyone else.
    public async Task ServeAsync(string invite, Stream snapshot, IProgress<ShareStatus> progress, CancellationToken ct)
    {
        string channel = Channel(ShareCode.Decode(invite));
        long total = snapshot.Length;
        using var reading = new SemaphoreSlim(1, 1);
        using var slots = new SemaphoreSlim(MaxFriends, MaxFriends);
        var active = new ConcurrentDictionary<string, long>();
        var friends = new List<Task>();
        int sent = 0, failures = 0;
        bool online = true;
        void Report()
        {
            var bytes = active.Values.ToArray();
            progress.Report(new(online, bytes.Length, bytes.Length == 0 ? 0 : Math.Min(1, bytes.Average() / total), Volatile.Read(ref sent)));
        }

        // The snapshot is immutable and already signed. Friends read it side by side.
        async Task<byte[]?> ReadPieceAsync(long index)
        {
            long at = index * PieceSize;
            if (at >= total) return null;
            var piece = new byte[Prefix + (int)Math.Min(PieceSize, total - at)];
            BinaryPrimitives.WriteInt64BigEndian(piece, total);
            await reading.WaitAsync(ct);
            try
            {
                snapshot.Position = at;
                await snapshot.ReadExactlyAsync(piece.AsMemory(Prefix), ct);
                return piece;
            }
            finally { reading.Release(); }
        }

        async Task FriendAsync(string id)
        {
            string path = $"{channel}-{id}";
            var pieces = new ConcurrentBag<Task>();
            using var session = CancellationTokenSource.CreateLinkedTokenSource(ct);
            session.CancelAfter(Patience);

            // stale: canceled when the piece is no longer wanted. Failures don't matter: the receiver asks again.
            async Task SendAsync(string reply, long index, CancellationTokenSource stale)
            {
                int counted = 0;
                bool arrived = false;
                // When sharing stops, a piece that is already on its way may still arrive.
                using var ending = session.Token.Register(() => stale.CancelAfter(TimeSpan.FromSeconds(10)));
                void Count(int bytes)
                {
                    if (session.IsCancellationRequested) return;
                    counted += bytes;
                    active.AddOrUpdate(id, 0, (_, done) => done + bytes);
                    if (bytes < 0) return;
                    stale.CancelAfter(Patience);
                    session.CancelAfter(Patience);
                    Report();
                }
                try
                {
                    if (await ReadPieceAsync(index) is not { } piece) return;
                    using var body = new PieceContent(piece, Count);
                    using var result = await http.PutAsync(reply, body, stale.Token);
                    arrived = result.IsSuccessStatusCode;
                }
                catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException or ObjectDisposedException) { }
                if (!arrived) Count(-counted);
            }

            // The receiver asks for piece after piece: 4 bytes of index, 8 random bytes that name the reply path.
            async Task LaneAsync(int lane)
            {
                CancellationTokenSource? previous = null;
                while (true)
                {
                    if (await TryListenAsync($"{path}-{lane}", 12, session.Token) is not { } ask) continue;
                    // It has the last piece or gave up on it, so don't keep offering that one.
                    previous?.CancelAfter(TimeSpan.FromSeconds(3));
                    session.CancelAfter(Patience);
                    previous = new CancellationTokenSource(Patience);
                    pieces.Add(SendAsync($"{path}-{Convert.ToHexString(ask.AsSpan(4))}", BinaryPrimitives.ReadUInt32BigEndian(ask), previous));
                }
            }

            // Sent only once the friend has the whole pack and its signature checked out.
            async Task DoneAsync()
            {
                while (await TryListenAsync(path + "-done", 1, session.Token) is null) { }
                Interlocked.Increment(ref sent);
                session.Cancel();
            }

            try
            {
                pieces.Add(SendAsync(path, 0, new CancellationTokenSource(Patience)));
                await Task.WhenAll([DoneAsync(), .. total <= PieceSize ? [] : Enumerable.Range(0, Lanes).Select(LaneAsync)]);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException) { }
            finally
            {
                active.TryRemove(id, out _);
                Report();
                await Task.WhenAll(pieces);
                if (active.TryRemove(id, out _)) Report();
                slots.Release();
            }
        }

        try
        {
            Report();
            while (true)
            {
                await slots.WaitAsync(ct);
                byte[]? id;
                try
                {
                    id = await ListenAsync(channel, 16, Listen, ct);
                    failures = 0;
                    if (!online) { online = true; Report(); }
                }
                catch (Exception ex) when (ex is HttpRequestException or IOException && !ct.IsCancellationRequested)
                {
                    slots.Release();
                    if (++failures >= 2 && online) { online = false; Report(); }
                    await Task.Delay(TimeSpan.FromSeconds(Math.Min(15, 1 << Math.Min(failures - 1, 4))), ct);
                    continue;
                }
                string name = id is null ? "" : Convert.ToHexString(id);
                if (id is null || !active.TryAdd(name, 0)) { slots.Release(); continue; }
                Report();
                friends.RemoveAll(t => t.IsCompleted);
                friends.Add(FriendAsync(name));
            }
        }
        finally { await Task.WhenAll(friends); } // the snapshot is in use until these stop
    }

    // The next message on a path, or null when nothing came for a while.
    private async Task<byte[]?> ListenAsync(string path, int size, TimeSpan patience, CancellationToken ct)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        wait.CancelAfter(patience);
        try
        {
            using var response = await http.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, wait.Token);
            response.EnsureSuccessStatusCode();
            await using var body = await response.Content.ReadAsStreamAsync(wait.Token);
            byte[] message = new byte[size];
            await body.ReadExactlyAsync(message, wait.Token);
            return message;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
    }

    private async Task<byte[]?> TryListenAsync(string path, int size, CancellationToken ct)
    {
        try { return await ListenAsync(path, size, Listen, ct); }
        catch (Exception ex) when (ex is HttpRequestException or IOException && !ct.IsCancellationRequested)
        {
            await Task.Delay(700, ct);
            return null;
        }
    }

    private static bool IsNetwork(Exception ex, CancellationToken ct) =>
        ex is HttpRequestException or IOException || ex is OperationCanceledException && !ct.IsCancellationRequested;

    // ---------- Receiving

    // progress: null while waiting for the friend, then how much has arrived (0 to 1).
    // Canceling returns at once; a piece that is already on its way finishes in the background.
    public async Task<PackPreview> ReceiveAsync(string invite, CancellationToken ct, string? temporaryRoot = null, IProgress<double?>? progress = null)
    {
        ct.ThrowIfCancellationRequested();
        var work = ReceivePackAsync(invite, temporaryRoot ?? AppPaths.Data, progress, ct);
        try { return await work.WaitAsync(ct); }
        catch (OperationCanceledException) when (!work.IsCompleted)
        {
            _ = work.ContinueWith(t => { if (t.IsCompletedSuccessfully) t.Result.Dispose(); else _ = t.Exception; }, TaskScheduler.Default);
            throw;
        }
    }

    private async Task<PackPreview> ReceivePackAsync(string invite, string temporaryRoot, IProgress<double?>? progress, CancellationToken ct)
    {
        string channel = Channel(ShareCode.Decode(invite));
        progress?.Report(null);
        await using var encrypted = Temporary(temporaryRoot);
        string path = await DownloadAsync(channel, encrypted, progress, ct);
        encrypted.Position = 0;
        var plain = Temporary(temporaryRoot);
        try
        {
            await OpenAsync(invite, encrypted, plain, ct);
            var preview = await PackPreview.ReadAsync(plain, invite, ct);
            await ThankAsync(path);
            return preview;
        }
        catch { await plain.DisposeAsync(); throw; }
    }

    // Tells the sharing player it worked. Nothing depends on it.
    private async Task ThankAsync(string path)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        using var body = new ByteArrayContent([1]);
        try { using var _ = await http.PutAsync(path + "-done", body, limit.Token); }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException) { }
    }

    private async Task<string> DownloadAsync(string channel, FileStream target, IProgress<double?>? progress, CancellationToken ct)
    {
        long total = 0, arrived = 0, moved = Environment.TickCount64;
        var showing = new object();
        double shown = -1;

        // The body of one piece. Reads it to the end even when the player cancels.
        async Task<byte[]> ReadAsync(string path, long index)
        {
            using var limit = new CancellationTokenSource(Meet);
            using var response = await http.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, limit.Token);
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength is not { } length || length <= Prefix || length > Prefix + PieceSize)
                throw new IOException("Unexpected piece size.");
            var piece = new byte[length];
            await using var body = await response.Content.ReadAsStreamAsync(limit.Token);
            int at = 0;
            try
            {
                while (at < piece.Length)
                {
                    limit.CancelAfter(Meet);
                    int read = await body.ReadAsync(piece.AsMemory(at), limit.Token);
                    if (read == 0) throw new IOException("A piece ended early.");
                    at += read;
                    Interlocked.Exchange(ref moved, Environment.TickCount64);
                    if (at >= Prefix) Interlocked.CompareExchange(ref total, BinaryPrimitives.ReadInt64BigEndian(piece), 0);
                    Show(Interlocked.Add(ref arrived, read));
                }
                long all = Interlocked.Read(ref total);
                if (BinaryPrimitives.ReadInt64BigEndian(piece) != all || length - Prefix != Math.Min(PieceSize, all - index * PieceSize))
                    throw new IOException("Unexpected piece size.");
                return piece;
            }
            catch { Interlocked.Add(ref arrived, -at); throw; }
        }

        void Show(long bytes)
        {
            long all = Interlocked.Read(ref total);
            if (all <= 0 || ct.IsCancellationRequested) return;
            double fraction = Math.Clamp((double)bytes / all, 0, 1);
            lock (showing)
            {
                if (fraction < 1 && fraction - shown < 0.005 || fraction <= shown) return;
                progress?.Report(shown = fraction);
            }
        }

        ValueTask SaveAsync(byte[] piece, long index) =>
            RandomAccess.WriteAsync(target.SafeFileHandle, piece.AsMemory(Prefix), index * PieceSize, ct);

        // Ask for the pack; the friend answers with the first piece.
        string path = "";
        byte[]? first = null;
        using (var waiting = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            waiting.CancelAfter(Patience);
            try
            {
                while (first is null)
                {
                    byte[] id = RandomNumberGenerator.GetBytes(16);
                    using var request = new ByteArrayContent(id);
                    using var ack = await http.PutAsync(channel, request, waiting.Token);
                    path = $"{channel}-{Convert.ToHexString(id)}";
                    if (ack.IsSuccessStatusCode)
                        try { first = await ReadAsync(path, 0); }
                        catch (Exception ex) when (IsNetwork(ex, waiting.Token)) { }
                    // The relay refuses a request while another friend's is being delivered.
                    if (first is null) await Task.Delay(Random.Shared.Next(300, 1000), waiting.Token);
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new UserVisibleException("Your friend isn't sharing right now. Ask them to open Token Vault and press Share, then try again.");
            }
        }
        if (total <= 0 || total > MaxTransfer) throw new UserVisibleException("This pack is larger than Token Vault allows.");
        await SaveAsync(first, 0);

        long next = 0, count = (total + PieceSize - 1) / PieceSize;
        using var failed = CancellationTokenSource.CreateLinkedTokenSource(ct);
        async Task LaneAsync(int lane)
        {
            for (long index; (index = Interlocked.Increment(ref next)) < count;)
            {
                for (int attempt = 1; ; attempt++)
                {
                    failed.Token.ThrowIfCancellationRequested();
                    var ask = new byte[12];
                    BinaryPrimitives.WriteUInt32BigEndian(ask, (uint)index);
                    RandomNumberGenerator.Fill(ask.AsSpan(4));
                    try
                    {
                        using var limit = CancellationTokenSource.CreateLinkedTokenSource(failed.Token);
                        limit.CancelAfter(Meet);
                        using var body = new ByteArrayContent(ask);
                        using var ack = await http.PutAsync($"{path}-{lane}", body, limit.Token);
                        ack.EnsureSuccessStatusCode();
                        await SaveAsync(await ReadAsync($"{path}-{Convert.ToHexString(ask.AsSpan(4))}", index), index);
                        break;
                    }
                    catch (Exception ex) when (IsNetwork(ex, failed.Token))
                    {
                        if (Environment.TickCount64 - Interlocked.Read(ref moved) > Patience.TotalMilliseconds || attempt == 30)
                            throw new UserVisibleException("The connection to your friend dropped. Make sure they're still sharing, then try again.");
                        await Task.Delay(Random.Shared.Next(400, 1200), failed.Token);
                    }
                }
            }
        }
        await Task.WhenAll(Enumerable.Range(0, Lanes).Select(async lane =>
        {
            try { await LaneAsync(lane); }
            catch { failed.Cancel(); throw; }
        }));
        return path;
    }

    // Sends one piece from memory and tells how much of it has left.
    private sealed class PieceContent(byte[] piece, Action<int> written) : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            for (int at = 0; at < piece.Length;)
            {
                int count = Math.Min(65536, piece.Length - at);
                await stream.WriteAsync(piece.AsMemory(at, count));
                at += count;
                written(count);
            }
        }
        protected override bool TryComputeLength(out long length) { length = piece.Length; return true; }
    }
}
