using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace TokenVault.Launcher;

// Makes every server connection the game opens go to Token Vault's gateway instead, whatever address the player typed. So a
// server added inside Minecraft works, and the game's own files (servers.dat) can hold real addresses.
//
// Minecraft 1.8 and later open server connections with Netty's Bootstrap.connect(InetAddress, int). The copy of Netty the
// game loads for one launch gets a new body for that one method, which always connects to 127.0.0.1:<gateway>. The game
// still says which server it wants in its first packet. Netty's other connect methods, which mods use, are left alone, and
// so are the installed files.
//
// This is plumbing, not protection. A mod can undo it, and then its connection reaches a server without any way to sign in,
// because the game only holds a stand-in token. What protects the sign-in is in ConnectionBroker and JoinApprovals.
public static class GameRoute
{
    private const string Bootstrap = "io/netty/bootstrap/Bootstrap.class";
    private const string ConnectAddress = "(Ljava/net/InetAddress;I)Lio/netty/channel/ChannelFuture;";
    private const string ConnectSocket = "(Ljava/net/SocketAddress;)Lio/netty/channel/ChannelFuture;";

    // Returns the path of the changed copy, or null when this library isn't the one with Netty's Bootstrap.
    // It keeps its file name, which Forge and NeoForge go by.
    public static string? Apply(string jar, string directory, int gatewayPort)
    {
        if (!Path.GetFileName(jar).StartsWith("netty-", StringComparison.OrdinalIgnoreCase)) return null;
        byte[] changed;
        using (var zip = ZipFile.OpenRead(jar))
        {
            if (zip.GetEntry(Bootstrap) is not { } entry) return null;
            using var original = new MemoryStream();
            using (var content = entry.Open()) content.CopyTo(original);
            changed = Patch(original.ToArray(), gatewayPort);
        }
        string copy = Path.Combine(directory, Path.GetFileName(jar));
        File.Copy(jar, copy);
        File.SetAttributes(copy, FileAttributes.Normal);
        using (var zip = ZipFile.Open(copy, ZipArchiveMode.Update))
        {
            zip.GetEntry(Bootstrap)!.Delete();
            using var content = zip.CreateEntry(Bootstrap).Open();
            content.Write(changed);
        }
        return copy;
    }

    // Replaces the body of connect(InetAddress, int) with: return connect(new InetSocketAddress("127.0.0.1", port));
    public static byte[] Patch(byte[] source, int port)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        int at = 0;
        int U2() { int v = BinaryPrimitives.ReadUInt16BigEndian(source.AsSpan(at)); at += 2; return v; }
        int U4() { int v = checked((int)BinaryPrimitives.ReadUInt32BigEndian(source.AsSpan(at))); at += 4; return v; }
        try
        {
            if (BinaryPrimitives.ReadUInt32BigEndian(source) != 0xCAFEBABE) throw Unexpected();
            at = 8;
            int count = U2();
            var text = new string?[count];
            for (int i = 1; i < count; i++)
            {
                switch (source[at++])
                {
                    case 1: int length = U2(); text[i] = Encoding.UTF8.GetString(source, at, length); at += length; break;
                    case 3 or 4 or 9 or 10 or 11 or 12 or 17 or 18: at += 4; break;
                    case 5 or 6: at += 8; i++; break;
                    case 7 or 8 or 16 or 19 or 20: at += 2; break;
                    case 15: at += 3; break;
                    default: throw Unexpected();
                }
            }
            int poolEnd = at;
            at += 2; // access flags
            int self = U2();
            at += 2; // superclass
            int interfaces = U2(); at += interfaces * 2;
            void SkipAttributes() { for (int n = U2(); n > 0; n--) { at += 2; int size = U4(); at += size; } }
            for (int n = U2(); n > 0; n--) { at += 6; SkipAttributes(); }

            int codeStart = -1, codeEnd = -1; // the method's Code attribute, after its name
            for (int n = U2(); n > 0; n--)
            {
                at += 2;
                bool wanted = text[U2()] == "connect" & text[U2()] == ConnectAddress;
                for (int a = U2(); a > 0; a--)
                {
                    bool code = text[U2()] == "Code";
                    int start = at, size = U4();
                    at += size;
                    if (wanted && code) (codeStart, codeEnd) = (start, at);
                }
            }
            if (codeStart < 0 || at > source.Length) throw Unexpected();

            using var pool = new MemoryStream();
            int next = count;
            int Add(byte tag, params int[] parts)
            {
                pool.WriteByte(tag);
                foreach (int part in parts) Write2(pool, part);
                return next++;
            }
            int Text(string value) { byte[] bytes = Encoding.ASCII.GetBytes(value); int index = Add(1, bytes.Length); pool.Write(bytes); return index; }
            int address = Add(7, Text("java/net/InetSocketAddress"));
            int create = Add(10, address, Add(12, Text("<init>"), Text("(Ljava/lang/String;I)V")));
            int connect = Add(10, self, Add(12, Text("connect"), Text(ConnectSocket)));
            int host = Add(8, Text("127.0.0.1"));
            int number = Add(3, port >> 16, port & 0xFFFF);
            if (next > 65535) throw Unexpected();

            using var body = new MemoryStream();
            Write2(body, 5); Write2(body, 3);      // operand stack, local variables (this, address, port)
            Write2(body, 0); Write2(body, 18);     // length of the code
            body.WriteByte(0x2A);                  // aload_0
            body.WriteByte(0xBB); Write2(body, address);
            body.WriteByte(0x59);                  // dup
            body.WriteByte(0x13); Write2(body, host);   // ldc_w
            body.WriteByte(0x13); Write2(body, number);
            body.WriteByte(0xB7); Write2(body, create); // invokespecial
            body.WriteByte(0xB6); Write2(body, connect); // invokevirtual
            body.WriteByte(0xB0);                  // areturn
            Write2(body, 0); Write2(body, 0);      // no exception handlers, no attributes

            using var result = new MemoryStream();
            result.Write(source, 0, 8);
            Write2(result, next);
            result.Write(source, 10, poolEnd - 10);
            pool.WriteTo(result);
            result.Write(source, poolEnd, codeStart - poolEnd);
            Write2(result, 0); Write2(result, (int)body.Length);
            body.WriteTo(result);
            result.Write(source, codeEnd, source.Length - codeEnd);
            return result.ToArray();
        }
        catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException or OverflowException) { throw Unexpected(); }
    }

    private static void Write2(Stream stream, int value) { stream.WriteByte((byte)(value >> 8)); stream.WriteByte((byte)value); }
    private static InvalidDataException Unexpected() => new("Netty's Bootstrap class isn't what Token Vault expects.");
}
