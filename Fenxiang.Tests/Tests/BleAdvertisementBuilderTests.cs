using System.Security.Cryptography;
using System.Text;
using Fenxiang.Core.Protocol;

namespace Fenxiang.Tests;

internal sealed class BleAdvertisementBuilderTests
{
    private static byte[] Summary() => Convert.FromHexString("010203040506");
    private static byte[] SyntheticPublic() => Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

    // Golden frames recorded once with python -B -c from the reference mirror.
    private const string PassiveFrameHex = "0e50f800000001000106010203040506";
    private const string PassiveRawHex = "13ff7d020e50f800000001000106010203040506";
    private const string ActiveFrameHex = "0e900001000100000006010203040506";
    private const string ActiveRawHex = "13ff7d020e900001000100000006010203040506";
    private const string SecureFrameHex = "1ef41341af864f792990bbee1f036c20ff7224b44ff6";
    private const string SecureRawHex = "191635fe1ef41341af864f792990bbee1f036c20ff7224b44ff6";
    private const string NameFrameHex = "0f52e58d8ee4b8bae6b58be8af95536861726558";
    private const string NameRawHex = "171635fe0f52e58d8ee4b8bae6b58be8af95536861726558";

    [Test]
    public static void Adv_PassiveFrame_ByteExact()
    {
        var frame = BleAdvertisementBuilder.BuildPassiveAdvFrame(Summary());
        Check.Hex(PassiveFrameHex, frame, "passive 0x0E inner frame");

        var raw = BleAdvertisementBuilder.BuildPassiveAdvRawSection(Summary());
        Check.Hex(PassiveRawHex, raw, "passive 0x0E raw AD section");
    }

    [Test]
    public static void Adv_ActiveWakeFrame_ByteExact()
    {
        var frame = BleAdvertisementBuilder.BuildActiveWakeAdvFrame(Summary());
        Check.Hex(ActiveFrameHex, frame, "active wake 0x0E inner frame");

        var raw = BleAdvertisementBuilder.BuildActiveWakeAdvRawSection(Summary());
        Check.Hex(ActiveRawHex, raw, "active wake 0x0E raw AD section");
    }

    [Test]
    public static void Adv_NameFrame_ByteExact()
    {
        var frame = BleAdvertisementBuilder.BuildNameScanResponseFrame("\u534e\u4e3a\u6d4b\u8bd5ShareX");
        Check.Hex(NameFrameHex, frame, "0x0F name frame");

        var raw = BleAdvertisementBuilder.BuildNameRawSection("\u534e\u4e3a\u6d4b\u8bd5ShareX");
        Check.Hex(NameRawHex, raw, "0x0F name raw AD section");
    }

    [Test]
    public static void Adv_SecureFrame_ByteExact()
    {
        var frame = BleAdvertisementBuilder.BuildSecureFrame(SyntheticPublic());
        Check.Hex(SecureFrameHex, frame, "0x1E secure frame");

        var raw = BleAdvertisementBuilder.BuildSecureRawSection(SyntheticPublic());
        Check.Hex(SecureRawHex, raw, "0x1E secure raw AD section");
    }

    [Test]
    public static void Adv_NameFrame_LongAscii_TruncatesToBleLimit()
    {
        var raw = BleAdvertisementBuilder.BuildNameRawSection(new string('A', 200));
        Check.True(raw.Length <= BleAdvertisementBuilder.BleLegacyMaxPayload,
            "long ASCII name raw section must fit the 31-byte BLE limit");
        Check.Equal(31, raw.Length, "name section is packed to exactly the limit at max name length");

        var frame = BleAdvertisementBuilder.BuildNameScanResponseFrame(new string('A', 200));
        Check.Equal(BleAdvertisementBuilder.MaxNameUtf8Bytes, frame[1] & 0x1f,
            "record data length equals the truncated name length");
        Check.Equal(0x0F, frame[0], "name frame marker");
    }

    [Test]
    public static void Adv_NameFrame_Utf8Boundary_IsValidUtf8()
    {
        var raw = BleAdvertisementBuilder.BuildNameRawSection(new string('汉', 50));
        Check.True(raw.Length <= BleAdvertisementBuilder.BleLegacyMaxPayload,
            "CJK name raw section must fit the BLE limit");

        // Use the inner frame directly: [0x0F marker][recordHeader][name bytes...].
        var frame = BleAdvertisementBuilder.BuildNameScanResponseFrame(new string('汉', 50));
        var nameLen = frame[1] & 0x1f;
        var nameBytes = frame.AsSpan(2, nameLen).ToArray();
        Check.True(nameLen <= BleAdvertisementBuilder.MaxNameUtf8Bytes, "name length within limit");

        var decoded = Encoding.UTF8.GetString(nameBytes);
        Check.False(decoded.Contains('\uFFFD'), "truncation must not split a character (no replacement char)");
        Check.Equal(decoded, Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(decoded)),
            "truncated CJK name must be valid UTF-8");

        // '汉' is 3 UTF-8 bytes; a 25-byte budget keeps floor(25/3)=8 whole characters (24 bytes).
        Check.Equal(24, nameLen, "CJK truncation stops on a whole-character boundary");
    }

    [Test]
    public static void Adv_Config_TwoInstances_WiredCorrectly()
    {
        var summary = Summary();
        var publicKey = SyntheticPublic();

        var config = BleAdvertisementBuilder.BuildConfig(summary, "ShareLab", publicKey, activeWake: false);

        Check.Equal(2, config.Instances.Count, "config has two instances");
        Check.False(config.ActiveWake, "active wake flag false");

        var inst1 = config.Instances[0];
        Check.Equal(1, inst1.InstanceId, "instance 1 id");
        Check.Hex(PassiveRawHex, inst1.Advertising, "instance 1 advertising is passive 0x0E");
        Check.BytesEqual(BleAdvertisementBuilder.BuildNameRawSection("ShareLab"), inst1.ScanResponse,
            "instance 1 scan response is 0x0F name");

        var inst2 = config.Instances[1];
        Check.Equal(2, inst2.InstanceId, "instance 2 id");
        Check.Hex(SecureRawHex, inst2.Advertising, "instance 2 advertising is 0x1E");
        Check.Equal(10, inst2.ScanResponse.Length, "instance 2 scan response length");
        Check.True(inst2.ScanResponse.All(b => b == 0), "instance 2 scan response is zero-filled");

        Check.BytesEqual(summary, config.Summary6, "config summary6 preserved");
        Check.Equal(Convert.ToHexString(SHA256.HashData(publicKey)).ToLowerInvariant(), config.PublicKeySha256Hex,
            "config public key fingerprint");
        Check.Equal("ShareLab", config.DeviceName, "config device name");
    }

    [Test]
    public static void Adv_Config_ActiveWake_SwitchesInstance1Advertising()
    {
        var config = BleAdvertisementBuilder.BuildConfig(Summary(), "ShareLab", SyntheticPublic(), activeWake: true);

        Check.True(config.ActiveWake, "active wake flag true");
        Check.Hex(ActiveRawHex, config.Instances[0].Advertising, "instance 1 advertising is active wake 0x0E");
    }

    [Test]
    public static void Adv_Config_AllSectionsWithinBleLimit()
    {
        var config = BleAdvertisementBuilder.BuildConfig(
            Summary(), new string('Z', 100), SyntheticPublic(), activeWake: false);

        foreach (var instance in config.Instances)
        {
            Check.True(instance.Advertising.Length <= BleAdvertisementBuilder.BleLegacyMaxPayload,
                $"instance {instance.InstanceId} advertising within 31 bytes");
            Check.True(instance.ScanResponse.Length <= BleAdvertisementBuilder.BleLegacyMaxPayload,
                $"instance {instance.InstanceId} scan response within 31 bytes");
        }
    }

    [Test]
    public static void Adv_BadInputs_AreRejected()
    {
        Check.Throws<ArgumentException>(
            () => BleAdvertisementBuilder.BuildPassiveAdvFrame(new byte[5]), "5-byte summary rejected");
        Check.Throws<ArgumentException>(
            () => BleAdvertisementBuilder.BuildSecureRawSection(new byte[15]), "short public key rejected");
    }
}
