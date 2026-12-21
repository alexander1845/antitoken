using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using TokenVault.Core;

namespace TokenVault.Vault;

// Unauthenticated status handshake shared by the game broker and launcher. The caller chooses the destination (the broker
// checks it first, see ConnectionBroker). The server's reply never influences any outgoing connection.
internal sealed class StatusConnection(TcpClient client, byte[] response, string json) : IDisposable
{
    public Stream Stream { get; } = client.GetStream();
    public byte[] Response { get; } = response;
    public string Json { get; } = json;
    public void Dispose() => client.Dispose();

    public static async Task<StatusConnection?> OpenAsync(ServerRoute route, int protocol, string marker, CancellationToken lifetime)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        TcpClient? remote = null;
        try
        {
            var (target, endpoint) = (route.Server, route.Endpoint);
            remote = await route.ConnectAsync(deadline.Token);
            var upstream = remote.GetStream();
            var (host, port) = protocol is -1 or >= 755 ? (target.Host, target.Port) : (endpoint.Host, endpoint.Port);
            await PacketIO.WriteAsync(upstream, PacketIO.Handshake(host + marker, port, 1, protocol), -1, deadline.Token);
            await PacketIO.WriteAsync(upstream, [0], -1, deadline.Token);
            byte[] response = await PacketIO.ReadAsync(upstream, -1, deadline.Token);
            int offset = 0;
            if (PacketIO.ReadVarInt(response, ref offset) != 0) throw new InvalidDataException("Invalid status packet.");
            string json = PacketIO.ReadString(response, ref offset);
            PacketIO.RequireEnd(response, offset);
            return new StatusConnection(remote, response, json);
        }
        catch (Exception ex) when (ex is IOException or SocketException or InvalidDataException or OperationCanceledException or ArgumentException)
        {
            remote?.Dispose();
            lifetime.ThrowIfCancellationRequested();
            return null;
        }
    }
}

// Display data only. The status endpoint is public and may be disabled independently of game logins.
public sealed record ServerStatus(string Description, string Version, int? Online, int? Maximum, byte[]? Icon, long? PingMs)
{
    public static async Task<ServerStatus?> QueryAsync(ServerEntry target, CancellationToken ct)
    {
        target.Validate();
        ct.ThrowIfCancellationRequested();
        // Protocol -1 asks for status without claiming a particular client version (including before installation).
        ServerRoute route;
        using (var lookup = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            lookup.CancelAfter(TimeSpan.FromSeconds(6));
            try { route = await ServerResolver.ResolveAsync(target, lookup.Token); }
            catch (Exception ex) when (ex is SocketException or ArgumentException || (ex is OperationCanceledException && !ct.IsCancellationRequested)) { return null; }
        }
        using var connection = await StatusConnection.OpenAsync(route, -1, "", ct);
        if (connection is null) return null;
        ServerStatus status;
        try
        {
            using var json = JsonDocument.Parse(connection.Json, new JsonDocumentOptions { MaxDepth = 24 });
            var root = json.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            var players = Field(root, "players");
            string description = PlainText(Field(root, "description"), 180);
            string version = PlainText(Field(Field(root, "version"), "name"), 40);
            int? online = Count(Field(players, "online")), maximum = Count(Field(players, "max"));
            if (description.Length == 0 && version.Length == 0 && online is null) return null;
            var icon = Field(root, "favicon");
            status = new(description, version, online, maximum, icon.ValueKind == JsonValueKind.String ? ReadPng(icon.GetString()) : null, null);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) { return null; }

        // Time the echo, excluding DNS and server-list generation. A missing or wrong pong leaves latency unknown.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(3));
        try
        {
            byte[] ping = PacketIO.Packet(1, s => s.Write(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8)));
            var watch = Stopwatch.StartNew();
            await PacketIO.WriteAsync(connection.Stream, ping, -1, deadline.Token);
            byte[] pong = await PacketIO.ReadAsync(connection.Stream, -1, deadline.Token);
            if (pong.AsSpan().SequenceEqual(ping)) return status with { PingMs = watch.ElapsedMilliseconds };
        }
        catch (Exception ex) when (ex is IOException or SocketException or InvalidDataException or OperationCanceledException)
        { ct.ThrowIfCancellationRequested(); }
        return status;
    }

    private static JsonElement Field(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) ? value : default;

    private static int? Count(JsonElement number) =>
        number.ValueKind == JsonValueKind.Number && number.TryGetInt32(out int n) && n >= 0 ? n : null;

    // Text components can be strings, arrays or objects with extra children. Ignore events, styles and formatting.
    private static string PlainText(JsonElement element, int limit)
    {
        var text = new StringBuilder();
        void Append(JsonElement part)
        {
            if (text.Length >= limit) return;
            switch (part.ValueKind)
            {
                case JsonValueKind.Array:
                    foreach (var child in part.EnumerateArray()) Append(child);
                    break;
                case JsonValueKind.Object:
                    Append(Field(part, "text"));
                    Append(Field(part, "extra"));
                    break;
                case JsonValueKind.String:
                    bool format = false;
                    foreach (var rune in part.GetString()!.EnumerateRunes())
                    {
                        if (text.Length + rune.Utf16SequenceLength > limit) break;
                        if (format) { format = false; continue; }
                        if (rune.Value == '§') { format = true; continue; }
                        if (Rune.IsWhiteSpace(rune)) text.Append(' ');
                        else if (!Rune.IsControl(rune) && Rune.GetUnicodeCategory(rune) != UnicodeCategory.Format)
                            text.Append(rune.ToString());
                    }
                    break;
            }
        }
        Append(element);
        return text.ToString().Trim();
    }

    // Limit the decoder to the expected 64x64 PNG. Copy only pixel and palette chunks, leaving out compressed
    // text, colour profiles, animation and other metadata. The protocol already caps the entire JSON at 32K chars.
    private static byte[]? ReadPng(string? source)
    {
        const string prefix = "data:image/png;base64,";
        if (source is null || !source.StartsWith(prefix, StringComparison.Ordinal)) return null;
        byte[] data;
        try { data = Convert.FromBase64String(source[prefix.Length..]); }
        catch (FormatException) { return null; }
        ReadOnlySpan<byte> signature = [137, 80, 78, 71, 13, 10, 26, 10];
        if (data.Length < 33 || !data.AsSpan().StartsWith(signature) ||
            !data.AsSpan(8, 8).SequenceEqual("\0\0\0\rIHDR"u8) ||
            BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(16)) != 64 ||
            BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(20)) != 64) return null;

        using var png = new MemoryStream();
        png.Write(data, 0, 33);
        bool pixels = false;
        for (int at = 33; at <= data.Length - 12;)
        {
            int size = BinaryPrimitives.ReadInt32BigEndian(data.AsSpan(at));
            if (size < 0 || size > data.Length - at - 12) return null;
            var type = data.AsSpan(at + 4, 4);
            if (type.SequenceEqual("IEND"u8))
            {
                if (size != 0 || !pixels) return null;
                png.Write(data, at, 12);
                return png.ToArray();
            }
            if (type.SequenceEqual("IDAT"u8)) pixels = true;
            if (type.SequenceEqual("IDAT"u8) || type.SequenceEqual("PLTE"u8) || type.SequenceEqual("tRNS"u8))
                png.Write(data, at, size + 12);
            else if ((type[0] & 32) == 0) return null; // Unrecognized critical chunk or second header.
            at += size + 12;
        }
        return null;
    }
}
