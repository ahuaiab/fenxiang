using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using Fenxiang.Core.Auth;

namespace Fenxiang.Tests;

/// <summary>
/// Unit tests for <see cref="LocalKeyExtractor"/> using purely synthetic
/// in-memory PE64 images and temporary directories. No real vendor binaries or
/// key constants appear anywhere in this test fixture.
/// </summary>
internal sealed class LocalKeyExtractorTests
{
    private const string Auth3Hex = "0102030405060708090a0b0c0d0e0f10";
    private const string Seed1Hex = "1112131415161718191a1b1c1d1e1f20";
    private const string Seed2Hex = "2122232425262728292a2b2c2d2e2f30";
    private const string BaseKeyHex = "3132333435363738393a3b3c3d3e3f40";

    private static byte[] Auth3() => Convert.FromHexString(Auth3Hex);
    private static byte[] Seed1() => Convert.FromHexString(Seed1Hex);
    private static byte[] Seed2() => Convert.FromHexString(Seed2Hex);
    private static byte[] BaseKey() => Convert.FromHexString(BaseKeyHex);

    /// <summary>
    /// Builds a minimal valid PE64 binary in memory containing <c>.text</c>,
    /// <c>.rdata</c> and <c>.data</c>. Intentionally places <paramref name="seed2"/>
    /// BEFORE <paramref name="seed1"/> in <c>.data</c> while emitting
    /// <c>0F 10 05 &lt;disp32&gt;</c> loads in <c>.text</c> that load
    /// <paramref name="seed1"/> first and <paramref name="seed2"/> second.
    /// </summary>
    private static byte[] BuildSyntheticPe64(
        byte[] seed1,
        byte[] seed2,
        byte[] baseKey,
        bool includeDuplicateBaseKey = false)
    {
        const int peOffset = 0x80;
        const int coffHeaderSize = 20;
        const int optionalHeaderSize = 0xF0; // PE32+ standard optional header
        const int sectionCount = 3;

        const uint textVa = 0x1000;
        const uint textRaw = 0x400;
        const uint textSize = 0x200;

        const uint rdataVa = 0x2000;
        const uint rdataRaw = 0x600;
        const uint rdataSize = 0x200;

        const uint dataVa = 0x3000;
        const uint dataRaw = 0x800;
        const uint dataSize = 0x200;

        var image = new byte[0xA00];

        // DOS header: "MZ" and e_lfanew.
        image[0] = (byte)'M';
        image[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(image.AsSpan(0x3C, 4), peOffset);

        // PE signature.
        image[peOffset + 0] = (byte)'P';
        image[peOffset + 1] = (byte)'E';
        image[peOffset + 2] = 0;
        image[peOffset + 3] = 0;

        // COFF header.
        var coff = peOffset + 4;
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(coff + 0, 2), 0x8664); // AMD64
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(coff + 2, 2), sectionCount);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(coff + 16, 2), optionalHeaderSize);

        // Optional header magic = PE32+ (0x20B).
        var opt = coff + coffHeaderSize;
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(opt, 2), 0x20B);

        // Section headers.
        var secTable = opt + optionalHeaderSize;
        WriteSectionHeader(image, secTable + 0 * 40, ".text", textSize, textVa, textSize, textRaw);
        WriteSectionHeader(image, secTable + 1 * 40, ".rdata", rdataSize, rdataVa, rdataSize, rdataRaw);
        WriteSectionHeader(image, secTable + 2 * 40, ".data", dataSize, dataVa, dataSize, dataRaw);

        // .rdata: NUL-terminated 24-char Base64 BaseKey.
        var base64Bytes = Encoding.ASCII.GetBytes(Convert.ToBase64String(baseKey));
        base64Bytes.CopyTo(image, (int)rdataRaw + 0x10);
        if (includeDuplicateBaseKey)
        {
            var other = new byte[16];
            Array.Fill(other, (byte)0x55);
            Encoding.ASCII.GetBytes(Convert.ToBase64String(other))
                .CopyTo(image, (int)rdataRaw + 0x40);
        }

        // .data: intentionally place Seed2 FIRST (offset 0x10) and Seed1 SECOND (offset 0x50).
        const uint seed2DataOffset = 0x10;
        const uint seed1DataOffset = 0x50;
        Encoding.ASCII.GetBytes(Convert.ToHexString(seed2)).CopyTo(image, (int)(dataRaw + seed2DataOffset));
        Encoding.ASCII.GetBytes(Convert.ToHexString(seed1)).CopyTo(image, (int)(dataRaw + seed1DataOffset));

        var seed1Rva = dataVa + seed1DataOffset;
        var seed2Rva = dataVa + seed2DataOffset;

        // .text: two RIP-relative movups xmm0, [rip+disp32] instructions (0F 10 05 <disp32>)
        // loading Seed1 first (at text+0x20) and Seed2 second (at text+0x38).
        EmitMovupsRipRel(image, (int)textRaw + 0x20, textVa + 0x20, seed1Rva);
        EmitMovupsRipRel(image, (int)textRaw + 0x38, textVa + 0x38, seed2Rva);

        return image;
    }

    private static void WriteSectionHeader(
        byte[] image,
        int offset,
        string name,
        uint virtualSize,
        uint virtualAddress,
        uint rawSize,
        uint rawPointer)
    {
        Encoding.ASCII.GetBytes(name).CopyTo(image, offset);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(offset + 8, 4), virtualSize);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(offset + 12, 4), virtualAddress);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(offset + 16, 4), rawSize);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(offset + 20, 4), rawPointer);
    }

    private static void EmitMovupsRipRel(byte[] image, int rawPos, uint instRva, uint targetRva)
    {
        image[rawPos + 0] = 0x0F;
        image[rawPos + 1] = 0x10;
        image[rawPos + 2] = 0x05;
        var disp = unchecked((int)(targetRva - (instRva + 7)));
        BinaryPrimitives.WriteInt32LittleEndian(image.AsSpan(rawPos + 3, 4), disp);
    }

    private static string BuildAuth3OnlyIni(byte[] auth3)
    {
        var asciiHex = Convert.ToHexString(auth3).ToLowerInvariant();
        var outerHex = Convert.ToHexString(Encoding.ASCII.GetBytes(asciiHex)).ToLowerInvariant();
        return $"[Nearby]\r\nAuth3={outerHex}\r\n";
    }

    [Test]
    public static void LocalKeyExtractor_SyntheticPe64_ExtractsAndOrdersSeedsByTextLoads()
    {
        var pe = BuildSyntheticPe64(Seed1(), Seed2(), BaseKey());
        var (seed1, seed2, baseKey) = LocalKeyExtractor.ExtractDerivationFromPe64(pe);

        Check.BytesEqual(Seed1(), seed1, "Seed1 must follow .text load order rather than .data offset");
        Check.BytesEqual(Seed2(), seed2, "Seed2 must follow .text load order rather than .data offset");
        Check.BytesEqual(BaseKey(), baseKey, "BaseKey must decode from .rdata Base64");
    }

    [Test]
    public static void LocalKeyExtractor_ImportFromDirectory_RoundTripsWithAuthKeyLoader()
    {
        using var temp = new TempDir();
        var clientRoot = temp.Combine("client");
        var pluginsDir = Path.Combine(clientRoot, "plugins");
        var keySubDir = Path.Combine(clientRoot, "res", "key");
        Directory.CreateDirectory(pluginsDir);
        Directory.CreateDirectory(keySubDir);

        File.WriteAllText(Path.Combine(keySubDir, "auth.key"), BuildAuth3OnlyIni(Auth3()), Encoding.UTF8);
        File.WriteAllBytes(
            Path.Combine(pluginsDir, "Nearby" + ".dll"),
            BuildSyntheticPe64(Seed1(), Seed2(), BaseKey()));

        var appData = temp.Combine("appdata");
        var writtenPath = LocalKeyExtractor.ImportFromDirectory(clientRoot, appData);

        Check.True(File.Exists(writtenPath), "written share.key must exist");
        Check.Equal(Path.Combine(appData, "auth", "share.key"), writtenPath, "written share.key path");

        var loaded = AuthKeyLoader.LoadKeyBundle(writtenPath);
        Check.BytesEqual(Auth3(), loaded.Auth3, "round-tripped Auth3");
        Check.BytesEqual(Seed1(), loaded.Seed1, "round-tripped Seed1");
        Check.BytesEqual(Seed2(), loaded.Seed2, "round-tripped Seed2");
        Check.BytesEqual(BaseKey(), loaded.BaseKey, "round-tripped BaseKey");
    }

    [Test]
    public static void LocalKeyExtractor_InvalidInputs_ThrowFormatException()
    {
        Check.Throws<FormatException>(
            () => LocalKeyExtractor.ExtractDerivationFromPe64(new byte[64]),
            "non-PE buffer rejected");

        var duplicateBaseKeyPe = BuildSyntheticPe64(Seed1(), Seed2(), BaseKey(), includeDuplicateBaseKey: true);
        Check.Throws<FormatException>(
            () => LocalKeyExtractor.ExtractDerivationFromPe64(duplicateBaseKeyPe),
            "ambiguous BaseKey rejected");

        using var temp = new TempDir();
        Check.Throws<FormatException>(
            () => LocalKeyExtractor.ExtractFromDirectory(temp.Combine("missing")),
            "missing directory rejected");
    }

    [Test]
    public static void LocalKeyExtractor_ImportFromZipArchive_ExtractsAndRoundTrips()
    {
        using var temp = new TempDir();
        var staging = temp.Combine("staging");
        var pluginsDir = Path.Combine(staging, "plugins");
        Directory.CreateDirectory(pluginsDir);

        File.WriteAllText(Path.Combine(staging, "auth.key"), BuildAuth3OnlyIni(Auth3()), Encoding.UTF8);
        File.WriteAllBytes(
            Path.Combine(pluginsDir, "Nearby" + ".dll"),
            BuildSyntheticPe64(Seed1(), Seed2(), BaseKey()));

        var zipPath = temp.Combine("installer.zip");
        ZipFile.CreateFromDirectory(staging, zipPath);

        var appData = temp.Combine("appdata");
        var writtenPath = LocalKeyExtractor.ImportFromArchiveOrInstaller(zipPath, appData);

        Check.True(File.Exists(writtenPath), "written share.key from zip must exist");
        var loaded = AuthKeyLoader.LoadKeyBundle(writtenPath);
        Check.BytesEqual(Auth3(), loaded.Auth3, "zip Auth3");
        Check.BytesEqual(Seed1(), loaded.Seed1, "zip Seed1");
        Check.BytesEqual(Seed2(), loaded.Seed2, "zip Seed2");
        Check.BytesEqual(BaseKey(), loaded.BaseKey, "zip BaseKey");
    }
}
