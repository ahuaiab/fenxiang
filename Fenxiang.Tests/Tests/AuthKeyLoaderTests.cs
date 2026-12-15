using System.Text;
using Fenxiang.Core.Auth;

namespace Fenxiang.Tests;

/// <summary>
/// Tests for <see cref="AuthKeyLoader"/> and the near-field derivation. Every
/// value here is a purely synthetic 16-byte test vector; no real vendor key
/// material is used, supplied or embedded. The golden key/IV values were
/// derived independently from the documented Seed1/Seed2 rotation + Auth3 XOR +
/// HMAC-SHA256 definition over these synthetic blocks.
/// </summary>
internal sealed class AuthKeyLoaderTests
{
    // Four distinct, non-zero synthetic 16-byte blocks.
    private const string Auth3Hex = "0102030405060708090a0b0c0d0e0f10";
    private const string Seed1Hex = "1112131415161718191a1b1c1d1e1f20";
    private const string Seed2Hex = "2122232425262728292a2b2c2d2e2f30";
    private const string BaseKeyHex = "3132333435363738393a3b3c3d3e3f40";

    private const string Sender8Hex = "0011223344556677";
    private const string MacHex = "aabbccddeeff";

    // Independently computed golden derive results for the synthetic blocks.
    private const string GoldenKeyHex = "4d2bbaf459ecbeb69f83386d3a263aa4";
    private const string GoldenIvHex = "c72134cfa7800701f0dc4cc8e2935700";
    private const string GoldenKey8Hex = "d3449d3ae6b4bcbd11171e82c54b8097";
    private const string GoldenIv8Hex = "d8566d109bcff1b4276f59bf2db4df8c";
    private const string GoldenSummaryHex = "1e8abe676d04";

    private static byte[] Auth3() => Convert.FromHexString(Auth3Hex);
    private static byte[] Seed1() => Convert.FromHexString(Seed1Hex);
    private static byte[] Seed2() => Convert.FromHexString(Seed2Hex);
    private static byte[] BaseKey() => Convert.FromHexString(BaseKeyHex);

    private static AuthKeyBundle Keys() => new(Auth3(), Seed1(), Seed2(), BaseKey());

    /// <summary>Builds a full <c>[Nearby]</c> body, optionally omitting named blocks.</summary>
    private static string BuildIni(params string[] excluded)
    {
        var builder = new StringBuilder("[Nearby]\r\n");

        if (Array.IndexOf(excluded, "Auth3") < 0)
        {
            var asciiHex = Convert.ToHexString(Auth3()).ToLowerInvariant();
            var container = Convert.ToHexString(Encoding.ASCII.GetBytes(asciiHex)).ToLowerInvariant();
            builder.Append("Auth3=").Append(container).Append("\r\n");
        }

        void AppendBlock(string name, byte[] value)
        {
            if (Array.IndexOf(excluded, name) >= 0)
                return;
            builder.Append(name).Append('=').Append(Convert.ToHexString(value)).Append("\r\n");
        }

        AppendBlock("Seed1", Seed1());
        AppendBlock("Seed2", Seed2());
        AppendBlock("BaseKey", BaseKey());
        return builder.ToString();
    }

    private static string WriteTempKey(TempDir temp, string content, string fileName = "share.key")
    {
        var path = temp.Combine(fileName);
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return path;
    }

    [Test]
    public static void LoadKeyBundle_RoundTripsSyntheticBlocks()
    {
        using var temp = new TempDir();
        var path = WriteTempKey(temp, BuildIni());

        var bundle = AuthKeyLoader.LoadKeyBundle(path);

        Check.BytesEqual(Auth3(), bundle.Auth3, "Auth3 seed");
        Check.BytesEqual(Seed1(), bundle.Seed1, "Seed1");
        Check.BytesEqual(Seed2(), bundle.Seed2, "Seed2");
        Check.BytesEqual(BaseKey(), bundle.BaseKey, "BaseKey");
    }

    [Test]
    public static void LoadKeyBundle_HandlesUtf8Bom()
    {
        using var temp = new TempDir();
        var path = WriteTempKey(temp, "\uFEFF" + BuildIni());

        var bundle = AuthKeyLoader.LoadKeyBundle(path);

        Check.BytesEqual(Auth3(), bundle.Auth3, "BOM-prefixed key file must still load");
        Check.BytesEqual(BaseKey(), bundle.BaseKey, "BOM-prefixed BaseKey must still load");
    }

    [Test]
    public static void LoadKeyBundle_MissingSeed1_ThrowsFormatException()
    {
        using var temp = new TempDir();
        var path = WriteTempKey(temp, BuildIni("Seed1"));

        Check.Throws<FormatException>(
            () => AuthKeyLoader.LoadKeyBundle(path),
            "missing Seed1 must throw FormatException");
    }

    [Test]
    public static void LoadKeyBundle_MissingSeed2_ThrowsFormatException()
    {
        using var temp = new TempDir();
        var path = WriteTempKey(temp, BuildIni("Seed2"));

        Check.Throws<FormatException>(
            () => AuthKeyLoader.LoadKeyBundle(path),
            "missing Seed2 must throw FormatException");
    }

    [Test]
    public static void LoadKeyBundle_MissingBaseKey_ThrowsFormatException()
    {
        using var temp = new TempDir();
        var path = WriteTempKey(temp, BuildIni("BaseKey"));

        Check.Throws<FormatException>(
            () => AuthKeyLoader.LoadKeyBundle(path),
            "missing BaseKey must throw FormatException");
    }

    [Test]
    public static void LoadKeyBundle_InvalidAuth3Hex_ThrowsFormatException()
    {
        using var temp = new TempDir();
        var ini = "[Nearby]\r\n"
            + "Auth3=zzzz-not-hex\r\n"
            + "Seed1=" + Convert.ToHexString(Seed1()) + "\r\n"
            + "Seed2=" + Convert.ToHexString(Seed2()) + "\r\n"
            + "BaseKey=" + Convert.ToHexString(BaseKey()) + "\r\n";
        var path = WriteTempKey(temp, ini);

        Check.Throws<FormatException>(
            () => AuthKeyLoader.LoadKeyBundle(path),
            "non-hex Auth3 must be rejected with FormatException");
    }

    [Test]
    public static void LoadKeyBundle_MissingSection_ThrowsFormatException()
    {
        using var temp = new TempDir();
        var path = WriteTempKey(temp, "[Other]\r\nAuth3=00\r\n");

        Check.Throws<FormatException>(
            () => AuthKeyLoader.LoadKeyBundle(path),
            "missing [Nearby] section must throw FormatException");
    }

    [Test]
    public static void DeriveStream_MatchesGoldenVector_DefaultBaseKey()
    {
        var (key, iv) = AuthKeyLoader.DeriveStream(Keys());

        Check.Hex(GoldenKeyHex, key, "DeriveStream key");
        Check.Hex(GoldenIvHex, iv, "DeriveStream iv");
        Check.Equal(16, key.Length, "derived key length");
        Check.Equal(16, iv.Length, "derived iv length");
    }

    [Test]
    public static void DeriveStream_EightByteSender_MatchesGoldenVector()
    {
        var (key, iv) = AuthKeyLoader.DeriveStream(Keys(), Convert.FromHexString(Sender8Hex));

        Check.Hex(GoldenKey8Hex, key, "8-byte sender key");
        Check.Hex(GoldenIv8Hex, iv, "8-byte sender iv");
    }

    [Test]
    public static void DeriveStream_IsDeterministic()
    {
        var (key1, iv1) = AuthKeyLoader.DeriveStream(Keys());
        var (key2, iv2) = AuthKeyLoader.DeriveStream(Keys());

        Check.BytesEqual(key1, key2, "DeriveStream key must be deterministic");
        Check.BytesEqual(iv1, iv2, "DeriveStream iv must be deterministic");
    }

    [Test]
    public static void DeriveStream_RejectsBadSenderLength()
    {
        Check.Throws<ArgumentException>(
            () => AuthKeyLoader.DeriveStream(Keys(), new byte[7]),
            "seven-byte sender must be rejected");
    }

    [Test]
    public static void TransformSummary_MatchesGoldenVector()
    {
        var summary = AuthKeyLoader.TransformSummary(
            Convert.FromHexString(MacHex), Keys());

        Check.Hex(GoldenSummaryHex, summary, "TransformSummary summary6");
        Check.Equal(6, summary.Length, "summary length");
    }

    [Test]
    public static void TransformSummary_IsDeterministic()
    {
        var first = AuthKeyLoader.TransformSummary(Convert.FromHexString(MacHex), Keys());
        var second = AuthKeyLoader.TransformSummary(Convert.FromHexString(MacHex), Keys());

        Check.BytesEqual(first, second, "TransformSummary must be deterministic");
    }

    [Test]
    public static void TransformSummary_RejectsWrongMacLength()
    {
        Check.Throws<ArgumentException>(
            () => AuthKeyLoader.TransformSummary(new byte[5], Keys()),
            "five-byte MAC must be rejected");
        Check.Throws<ArgumentException>(
            () => AuthKeyLoader.TransformSummary(new byte[7], Keys()),
            "seven-byte MAC must be rejected");
    }

    [Test]
    public static void ImportKeyFile_ValidatesThenCopies()
    {
        using var temp = new TempDir();
        var source = WriteTempKey(temp, BuildIni(), "import-source.key");
        var appData = temp.Combine("appdata");

        var target = AuthKeyLoader.ImportKeyFile(source, appData);

        Check.True(File.Exists(target), "imported share.key must exist");
        Check.Equal(
            Path.Combine(appData, "auth", "share.key"), target,
            "import target path");
        Check.BytesEqual(
            Auth3(), AuthKeyLoader.LoadKeyBundle(target).Auth3,
            "imported key must re-validate to the same Auth3 seed");
    }

    [Test]
    public static void ImportKeyFile_RejectsInvalidAndWritesNothing()
    {
        using var temp = new TempDir();
        var source = WriteTempKey(temp, "[Nearby]\r\nAuth3=not-valid\r\n", "bad.key");
        var appData = temp.Combine("appdata");

        Check.Throws<FormatException>(
            () => AuthKeyLoader.ImportKeyFile(source, appData),
            "invalid key file rejected");
        Check.False(
            File.Exists(Path.Combine(appData, "auth", "share.key")),
            "no target must be written for an invalid key file");
    }
}
