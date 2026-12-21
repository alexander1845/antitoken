using System.Security.Cryptography;
using System.Text.RegularExpressions;
using TokenVault.Core;

namespace TokenVault.Packs;

// The code a player sends to a friend: TV1- and 25 letters and digits in groups of five. It holds 120 secret bits and
// one check character, so a typo is caught before connecting. No I, L, O or U: they are easy to misread.
public static class ShareCode
{
    internal const int Bytes = 15;
    private const string Prefix = "TV1";
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    private const string Gap = @"[\s\-\u2010-\u2015\u200B-\u200D\u2060\uFEFF]*";
    private const string Body = "((?:[0-9A-Z]" + Gap + "){24}[0-9A-Z])(?![0-9A-Z])";
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private static readonly Regex InText = new("(?<![0-9A-Z])TV[1IL]" + Gap + Body, Options, TimeSpan.FromSeconds(1));
    private static readonly Regex Alone = new("^" + Gap + Body + Gap + "$", Options, TimeSpan.FromSeconds(1));

    // Finds a code anywhere in pasted text, such as a whole chat message, and returns it in its standard form.
    // null: no complete, correctly typed code.
    public static string? Find(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        if (text.Length > 4000) text = text[..4000];
        try
        {
            // Overlapping: a "TV1" earlier in the message can swallow the start of the real code.
            for (var match = InText.Match(text); match.Success; match = InText.Match(text, match.Index + 1))
                if (Read(match.Groups[1].Value) is { } found) return Format(found);
            return Alone.Match(text) is { Success: true } alone && Read(alone.Groups[1].Value) is { } bytes ? Format(bytes) : null;
        }
        catch (RegexMatchTimeoutException) { return null; }
    }

    internal static string Format(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Bytes) throw new ArgumentException("Invalid code length.");
        var letters = new char[25];
        int buffer = 0, bits = 0, at = 0;
        foreach (byte b in bytes)
        {
            buffer = (buffer << 8) | b;
            for (bits += 8; bits >= 5; bits -= 5) letters[at++] = Alphabet[(buffer >> (bits - 5)) & 31];
            buffer &= (1 << bits) - 1;
        }
        letters[at] = Check(bytes);
        return Prefix + "-" + string.Join('-', letters.Chunk(5).Select(c => new string(c)));
    }

    internal static byte[] Decode(string code) => Find(code) is { } found && Read(found[(Prefix.Length + 1)..]) is { } bytes
        ? bytes : throw new UserVisibleException("That code isn't complete. Copy the whole code, starting with TV1.");

    private static byte[]? Read(string text)
    {
        var bytes = new byte[Bytes];
        int buffer = 0, bits = 0, at = 0, seen = 0;
        char check = '\0';
        foreach (char raw in text)
        {
            char c = char.ToUpperInvariant(raw) switch { 'I' or 'L' => '1', 'O' => '0', var other => other };
            if (!char.IsAsciiLetterOrDigit(c)) continue; // separators; the pattern allows nothing else
            int value = Alphabet.IndexOf(c);
            if (value < 0) return null;
            if (++seen == 25) { check = c; break; }
            buffer = (buffer << 5) | value;
            if ((bits += 5) < 8) continue;
            bits -= 8;
            bytes[at++] = (byte)(buffer >> bits);
            buffer &= (1 << bits) - 1;
        }
        return seen == 25 && check == Check(bytes) ? bytes : null;
    }

    private static char Check(ReadOnlySpan<byte> bytes) => Alphabet[SHA256.HashData(bytes)[0] & 31];
}
