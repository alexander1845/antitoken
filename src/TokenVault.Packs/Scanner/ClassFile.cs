using System.Buffers.Binary;
using System.Text;

namespace TokenVault.Packs;

// What a compiled Java class says it uses, read straight from the class file's constant pool. Nothing is loaded or run.
// Constant pool references are what javac emits for the calls, fields and literals a class actually uses, so this is far
// more precise than searching raw bytes, and much harder to trip over by accident (a word in a comment, a translation).
// A class file is untrusted input: every index and length is checked, and a malformed file throws InvalidDataException.
internal sealed class ClassFile
{
    public const uint Magic = 0xCAFEBABE;

    public string Name { get; private set; } = "";
    public string? Super { get; private set; }
    public int Major { get; private set; }
    public IReadOnlySet<string> Classes => classes;
    // "owner.name" for every method the class calls and every field it reads or writes.
    public IReadOnlySet<string> Methods => methods;
    public IReadOnlySet<string> Fields => fields;
    public IReadOnlyList<string> Strings => strings;
    public IReadOnlyList<string> MemberNames => members;
    public bool HasSourceFile { get; private set; }
    // Size of the static initializer, where encrypted string tables and embedded payloads usually live.
    public int StaticInitializerBytes { get; private set; }
    public int LargestMethodBytes { get; private set; }
    // invokedynamic call sites whose bootstrap method isn't one of Java's own (lambdas, string concatenation, records,
    // switch patterns). Obfuscators route calls through their own bootstrap to hide what is called.
    public int CustomBootstraps { get; private set; }
    public IReadOnlySet<string> BootstrapOwners => bootstrapOwners;

    private readonly HashSet<string> classes = new(StringComparer.Ordinal);
    private readonly HashSet<string> methods = new(StringComparer.Ordinal);
    private readonly HashSet<string> fields = new(StringComparer.Ordinal);
    private readonly HashSet<string> bootstrapOwners = new(StringComparer.Ordinal);
    private readonly List<string> strings = [];
    private readonly List<string> members = [];

    public static bool LooksLikeClass(ReadOnlySpan<byte> data) => data.Length >= 4 && BinaryPrimitives.ReadUInt32BigEndian(data) == Magic;

    public static ClassFile Parse(ReadOnlySpan<byte> data)
    {
        var reader = new Reader(data);
        if (reader.U4() != Magic) throw new InvalidDataException("Not a class file.");
        var file = new ClassFile();
        reader.U2(); // minor
        file.Major = reader.U2();
        int count = reader.U2();
        if (count == 0) throw new InvalidDataException("Empty constant pool.");
        var tags = new byte[count];
        var a = new int[count];
        var b = new int[count];
        var utf8 = new string?[count];
        for (int i = 1; i < count; i++)
        {
            byte tag = reader.U1();
            tags[i] = tag;
            switch (tag)
            {
                case 1: utf8[i] = ModifiedUtf8(reader.Bytes(reader.U2())); break;
                case 3 or 4: reader.Skip(4); break;
                case 5 or 6:
                    reader.Skip(8);
                    if (++i >= count) throw new InvalidDataException("Truncated constant pool.");
                    break;
                case 7 or 8 or 16 or 19 or 20: a[i] = reader.U2(); break;
                case 9 or 10 or 11 or 12 or 17 or 18: a[i] = reader.U2(); b[i] = reader.U2(); break;
                case 15: a[i] = reader.U1(); b[i] = reader.U2(); break;
                default: throw new InvalidDataException("Unknown constant pool entry.");
            }
        }

        string? Utf(int index) => index > 0 && index < count && tags[index] == 1 ? utf8[index] : null;
        string? ClassName(int index) => index > 0 && index < count && tags[index] == 7 ? Utf(a[index]) : null;
        (string? Name, string? Descriptor) NameAndType(int index) =>
            index > 0 && index < count && tags[index] == 12 ? (Utf(a[index]), Utf(b[index])) : (null, null);
        string? MemberOwner(int index) => index > 0 && index < count && tags[index] is 9 or 10 or 11 ? ClassName(a[index]) : null;

        for (int i = 1; i < count; i++)
        {
            switch (tags[i])
            {
                case 7 when ClassName(i) is { } name:
                    file.classes.Add(ElementType(name));
                    break;
                case 8 when Utf(a[i]) is { } text:
                    file.strings.Add(text);
                    break;
                case 9 or 10 or 11 when ClassName(a[i]) is { } owner && NameAndType(b[i]).Name is { } member:
                    (tags[i] == 9 ? file.fields : file.methods).Add(ElementType(owner) + "." + member);
                    break;
            }
        }

        reader.U2(); // access flags
        file.Name = ClassName(reader.U2()) ?? throw new InvalidDataException("Missing class name.");
        int super = reader.U2();
        file.Super = super == 0 ? null : ClassName(super);
        int interfaces = reader.U2();
        reader.Skip(interfaces * 2);
        for (int kind = 0; kind < 2; kind++) // fields, then methods
        {
            int members = reader.U2();
            for (int m = 0; m < members; m++)
            {
                reader.U2(); // access
                string? name = Utf(reader.U2());
                reader.U2(); // descriptor
                if (name is not null) file.members.Add(name);
                int attributes = reader.U2();
                for (int n = 0; n < attributes; n++)
                {
                    string? attribute = Utf(reader.U2());
                    int length = checked((int)reader.U4());
                    var body = reader.Bytes(length);
                    if (kind == 1 && attribute == "Code" && body.Length >= 8)
                    {
                        int code = checked((int)BinaryPrimitives.ReadUInt32BigEndian(body[4..]));
                        file.LargestMethodBytes = Math.Max(file.LargestMethodBytes, code);
                        if (name == "<clinit>") file.StaticInitializerBytes = code;
                    }
                }
            }
        }
        int classAttributes = reader.U2();
        for (int n = 0; n < classAttributes; n++)
        {
            string? attribute = Utf(reader.U2());
            int length = checked((int)reader.U4());
            var body = new Reader(reader.Bytes(length));
            if (attribute == "SourceFile") file.HasSourceFile = true;
            else if (attribute == "BootstrapMethods")
            {
                int bootstraps = body.U2();
                for (int i = 0; i < bootstraps; i++)
                {
                    int handle = body.U2();
                    body.Skip(body.U2() * 2);
                    if (handle <= 0 || handle >= count || tags[handle] != 15) continue;
                    string? owner = MemberOwner(b[handle]);
                    if (owner is null) continue;
                    file.bootstrapOwners.Add(owner);
                    if (!owner.StartsWith("java/lang/invoke/", StringComparison.Ordinal) &&
                        !owner.StartsWith("java/lang/runtime/", StringComparison.Ordinal))
                        file.CustomBootstraps++;
                }
            }
        }
        return file;
    }

    // "[Ljava/lang/String;" → "java/lang/String"
    private static string ElementType(string name)
    {
        string trimmed = name.TrimStart('[');
        return trimmed.Length > 2 && trimmed[0] == 'L' && trimmed[^1] == ';' ? trimmed[1..^1] : trimmed;
    }

    // Java's "modified UTF-8": NUL as two bytes, characters outside the BMP as two encoded surrogates.
    private static string ModifiedUtf8(ReadOnlySpan<byte> bytes)
    {
        var text = new StringBuilder(bytes.Length);
        for (int i = 0; i < bytes.Length;)
        {
            int c = bytes[i];
            if (c < 0x80) { text.Append((char)c); i++; }
            else if ((c & 0xE0) == 0xC0 && i + 1 < bytes.Length)
            {
                text.Append((char)(((c & 0x1F) << 6) | (bytes[i + 1] & 0x3F)));
                i += 2;
            }
            else if ((c & 0xF0) == 0xE0 && i + 2 < bytes.Length)
            {
                text.Append((char)(((c & 0x0F) << 12) | ((bytes[i + 1] & 0x3F) << 6) | (bytes[i + 2] & 0x3F)));
                i += 3;
            }
            else { text.Append('\uFFFD'); i++; }
        }
        return text.ToString();
    }

    private ref struct Reader(ReadOnlySpan<byte> data)
    {
        private readonly ReadOnlySpan<byte> data = data;
        private int position;

        public byte U1() => Bytes(1)[0];
        public int U2() => BinaryPrimitives.ReadUInt16BigEndian(Bytes(2));
        public uint U4() => BinaryPrimitives.ReadUInt32BigEndian(Bytes(4));
        public void Skip(int length) => Bytes(length);

        public ReadOnlySpan<byte> Bytes(int length)
        {
            if (length < 0 || length > data.Length - position) throw new InvalidDataException("Truncated class file.");
            var slice = data.Slice(position, length);
            position += length;
            return slice;
        }
    }
}
