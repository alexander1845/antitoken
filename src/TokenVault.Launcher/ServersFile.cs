using System.Buffers.Binary;
using System.Text;
using TokenVault.Core;

namespace TokenVault.Launcher;

// Keeps the servers saved in Token Vault and the instance's own multiplayer list (servers.dat, uncompressed NBT) together.
// The list belongs to the player: servers added in Minecraft stay in it, with their names, icons and order. Being on it
// means nothing for signing in, since any mod can edit the file; JoinApprovals decides that.
//
// Only touched while no game is running. The file is written by the sandbox, so it is read as hostile input: never through
// a link, with a size limit, and only if every byte of it makes sense.
public static class ServersFile
{
    private const int MaxBytes = 8 * 1024 * 1024, MaxEntries = 2000, MaxDepth = 16;

    // Raw: the entry exactly as the game wrote it. Address: normalised, or null when it isn't one Token Vault can use.
    public sealed record Entry(string? Name, string? Address, bool Hidden, byte[] Raw);

    // For 1.20 and later, Quick Play; older versions have --server. The game connects through Token Vault either way.
    public static string[] QuickPlayArguments(ServerEntry server, int protocol) =>
        protocol >= 763 ? ["--quickPlayMultiplayer", $"{server.Host}:{server.Port}"]
            : ["--server", server.Host, "--port", server.Port.ToString(System.Globalization.CultureInfo.InvariantCulture)];

    // shared: the addresses Token Vault and this list had in common after the last launch (null: never launched), so that
    // a server deleted in one place is told apart from one added in the other. Returns the new value.
    public static List<string> Sync(string path, IReadOnlyList<ServerEntry> saved, IReadOnlyCollection<string>? shared)
    {
        var addresses = saved.Select(s => s.Address).ToList();
        var current = Load(path);
        if (current is null) shared = null; // no list (any more): start with everything saved
        var entries = current ?? [];

        bool Listed(string address) => addresses.Contains(address, StringComparer.OrdinalIgnoreCase);
        bool Shared(string address) => shared?.Contains(address, StringComparer.OrdinalIgnoreCase) == true;
        // Removed from Token Vault since the last launch. Earlier versions pointed this list at temporary local ports.
        int before = entries.Count;
        entries.RemoveAll(e => e.Address is { } a && !e.Hidden && ((Shared(a) && !Listed(a)) || (shared is null && IsOldLocalPort(a))));
        bool changed = current is null || entries.Count != before;
        foreach (var server in saved)
        {
            // Already there, or the player deleted it in Minecraft.
            if (entries.Exists(e => !e.Hidden && server.Address.Equals(e.Address, StringComparison.OrdinalIgnoreCase)) || Shared(server.Address)) continue;
            entries.RemoveAll(e => server.Address.Equals(e.Address, StringComparison.OrdinalIgnoreCase)); // hidden: only joined directly
            entries.Add(new(server.Name, server.Address, false, Compound(server)));
            changed = true;
        }
        if (changed) Write(path, entries);
        return addresses;
    }

    private static bool IsOldLocalPort(string address) =>
        address.StartsWith("127.0.0.1:", StringComparison.Ordinal) && int.TryParse(address.AsSpan(10), out int port) && port >= 49152;

    // null: there is no usable list. Whatever else was there is out of the way afterwards; a damaged file is kept under
    // another name.
    private static List<Entry>? Load(string path)
    {
        if (Directory.Exists(path))
        {
            Directory.Delete(path, recursive: true); // a folder or folder link has no business here; links aren't followed
            return null;
        }
        var info = new FileInfo(path);
        if (info.LinkTarget is not null || (info.Exists && (info.Attributes & FileAttributes.ReparsePoint) != 0)) { File.Delete(path); return null; }
        if (!info.Exists) return null;
        using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (file.Length <= MaxBytes)
            {
                byte[] data = new byte[file.Length];
                file.ReadExactly(data);
                try { return Parse(data); }
                catch (InvalidDataException) { }
            }
        }
        string aside = path + "_unreadable";
        if (Directory.Exists(aside)) Directory.Delete(aside, recursive: true);
        File.Move(path, aside, overwrite: true);
        return null;
    }

    public static List<Entry> Parse(byte[] data)
    {
        if (data.Length > MaxBytes) throw Bad();
        var reader = new Reader(data);
        List<Entry>? entries = null;
        if (reader.Byte() != 10) throw Bad();
        reader.Text();
        for (byte tag; (tag = reader.Byte()) != 0;)
        {
            if (reader.Text() != "servers" || tag != 9 || entries is not null) { reader.Skip(tag, 1); continue; }
            byte type = reader.Byte();
            int count = reader.Int();
            if (count < 0 || count > MaxEntries || (type != 10 && count > 0)) throw Bad();
            entries = [];
            for (int i = 0; i < count; i++) entries.Add(ReadEntry(ref reader));
        }
        if (!reader.AtEnd) throw Bad();
        return entries ?? [];
    }

    private static Entry ReadEntry(ref Reader reader)
    {
        int start = reader.Position;
        string? name = null, address = null;
        bool hidden = false;
        for (byte tag; (tag = reader.Byte()) != 0;)
        {
            string key = reader.Text();
            if (tag == 8 && key == "name") name = reader.Text();
            else if (tag == 8 && key == "ip") address = reader.Text();
            else if (tag == 1 && key == "hidden") hidden = reader.Byte() != 0;
            else reader.Skip(tag, 2);
        }
        try { address = address is null ? null : ServerEntry.Parse(address).Address; }
        catch (InvalidDataException) { address = null; } // stays in the player's list as it is
        return new(name, address, hidden, reader.Since(start));
    }

    public static byte[] Create(IEnumerable<ServerEntry> servers) =>
        Create(servers.Select(s => new Entry(s.Name, s.Address, false, Compound(s))).ToList());

    private static byte[] Create(List<Entry> entries)
    {
        using var nbt = new MemoryStream();
        nbt.WriteByte(10); Text(nbt, "");                // root compound
        nbt.WriteByte(9); Text(nbt, "servers");          // list of compounds
        nbt.WriteByte(10); Int(nbt, entries.Count);
        foreach (var entry in entries) nbt.Write(entry.Raw);
        nbt.WriteByte(0);
        return nbt.ToArray();
    }

    private static byte[] Compound(ServerEntry server)
    {
        using var nbt = new MemoryStream();
        nbt.WriteByte(8); Text(nbt, "name"); Text(nbt, server.Name);
        nbt.WriteByte(8); Text(nbt, "ip"); Text(nbt, server.Address);
        nbt.WriteByte(0);
        return nbt.ToArray();
    }

    // The old file is deleted first (Load already took care of links) and a brand-new one is created, so the write can
    // never land outside the folder.
    private static void Write(string path, List<Entry> entries)
    {
        byte[] data = Create(entries);
        File.Delete(path);
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        file.Write(data);
    }

    private static InvalidDataException Bad() => new("Unreadable server list.");

    private static void Int(Stream s, int value) { Span<byte> b = stackalloc byte[4]; BinaryPrimitives.WriteInt32BigEndian(b, value); s.Write(b); }

    // NBT strings: unsigned 16-bit length + Java "modified UTF-8".
    private static void Text(Stream s, string value)
    {
        using var bytes = new MemoryStream();
        foreach (char ch in value)
        {
            if (ch is >= '\u0001' and <= '\u007f') bytes.WriteByte((byte)ch);
            else if (ch <= '\u07ff') { bytes.WriteByte((byte)(0xC0 | (ch >> 6))); bytes.WriteByte((byte)(0x80 | (ch & 0x3F))); }
            else
            {
                bytes.WriteByte((byte)(0xE0 | (ch >> 12)));
                bytes.WriteByte((byte)(0x80 | ((ch >> 6) & 0x3F)));
                bytes.WriteByte((byte)(0x80 | (ch & 0x3F)));
            }
        }
        Span<byte> length = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)bytes.Length));
        s.Write(length); bytes.WriteTo(s);
    }

    // Reads NBT without trusting any length in it.
    private ref struct Reader(ReadOnlySpan<byte> data)
    {
        private readonly ReadOnlySpan<byte> data = data;
        public int Position { get; private set; }
        public readonly bool AtEnd => Position == data.Length;
        public readonly byte[] Since(int start) => data[start..Position].ToArray();

        private ReadOnlySpan<byte> Take(long count)
        {
            if (count < 0 || count > data.Length - Position) throw Bad();
            var part = data.Slice(Position, (int)count);
            Position += (int)count;
            return part;
        }

        public byte Byte() => Take(1)[0];
        public int Int() => BinaryPrimitives.ReadInt32BigEndian(Take(4));

        public string Text()
        {
            var bytes = Take(BinaryPrimitives.ReadUInt16BigEndian(Take(2)));
            var text = new StringBuilder(bytes.Length);
            for (int i = 0; i < bytes.Length; i++)
            {
                int b = bytes[i], extra = b < 0x80 ? 0 : (b & 0xE0) == 0xC0 ? 1 : (b & 0xF0) == 0xE0 ? 2 : throw Bad();
                if (i + extra >= bytes.Length) throw Bad();
                int value = extra switch { 0 => b, 1 => b & 0x1F, _ => b & 0x0F };
                for (; extra > 0; extra--)
                {
                    int next = bytes[++i];
                    if ((next & 0xC0) != 0x80) throw Bad();
                    value = (value << 6) | (next & 0x3F);
                }
                text.Append((char)value);
            }
            return text.ToString();
        }

        public void Skip(byte tag, int depth)
        {
            if (depth > MaxDepth) throw Bad();
            switch (tag)
            {
                case 1: Take(1); break;
                case 2: Take(2); break;
                case 3 or 5: Take(4); break;
                case 4 or 6: Take(8); break;
                case 7: Take(Int()); break;
                case 8: Text(); break;
                case 9:
                    byte type = Byte();
                    int count = Int();
                    if (count > 0 && type == 0) throw Bad(); // would loop without reading anything
                    for (int i = 0; i < count; i++) Skip(type, depth + 1);
                    break;
                case 10:
                    for (byte inner; (inner = Byte()) != 0;) { Text(); Skip(inner, depth + 1); }
                    break;
                case 11: Take(4L * Int()); break;
                case 12: Take(8L * Int()); break;
                default: throw Bad();
            }
        }
    }
}
