using Fenxiang.Core.Auth;
using Fenxiang.Core.Protocol;

namespace Fenxiang.Tests;

internal sealed class CcmpControlCryptoTests
{
    // Synthetic, NON-REAL vectors only. No real key material, MAC, or vendor
    // constant is used; every value below is an obvious synthetic pattern.
    private const string SyntheticSeedHex = "0102030405060708090a0b0c0d0e0f10";
    private const string SyntheticSeed1Hex = "1112131415161718191a1b1c1d1e1f20";
    private const string SyntheticSeed2Hex = "2122232425262728292a2b2c2d2e2f30";
    private const string SyntheticBaseKeyHex = "3132333435363738393a3b3c3d3e3f40";
    private const string SyntheticSender8Hex = "0011223344556677";
    private const string SyntheticContext32Hex =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private const string SyntheticSeed16Hex = "202122232425262728292a2b2c2d2e2f";
    private const string PlaintextHex = "68656c6c6f";

    private static AuthKeyBundle Keys() => new(
        Convert.FromHexString(SyntheticSeedHex),
        Convert.FromHexString(SyntheticSeed1Hex),
        Convert.FromHexString(SyntheticSeed2Hex),
        Convert.FromHexString(SyntheticBaseKeyHex));
    private static byte[] Sender8() => Convert.FromHexString(SyntheticSender8Hex);
    private static byte[] Context32() => Convert.FromHexString(SyntheticContext32Hex);
    private static byte[] Seed16() => Convert.FromHexString(SyntheticSeed16Hex);
    private static byte[] Plaintext() => Convert.FromHexString(PlaintextHex);

    [Test]
    public static void Ccmp_EncodeEa_MatchesPythonGoldenVectors()
    {
        Check.Hex("80", CcmpCodec.EncodeEa(0), "EA 0");
        Check.Hex("81", CcmpCodec.EncodeEa(1), "EA 1");
        Check.Hex("ff", CcmpCodec.EncodeEa(0x7f), "EA 0x7f");
        Check.Hex("0081", CcmpCodec.EncodeEa(0x80), "EA 0x80");
        Check.Hex("7fff", CcmpCodec.EncodeEa(0x3fff), "EA 0x3fff");
        Check.Hex("000081", CcmpCodec.EncodeEa(0x4000), "EA 0x4000");
        Check.Hex("7f7f7fff", CcmpCodec.EncodeEa(0x0fffffff), "EA max");
    }

    [Test]
    public static void Ccmp_EncodeFrame_And_ControlFrame_MatchPythonGoldenVectors()
    {
        var frame = CcmpCodec.EncodeFrame(
            new CcmpFrame(3, System.Text.Encoding.ASCII.GetBytes("abc")));
        Check.Hex("8383616263", frame, "plain frame");

        var decoded = CcmpCodec.DecodeFrame(frame);
        Check.Equal(3, decoded.Type, "decoded kind");
        Check.BytesEqual(System.Text.Encoding.ASCII.GetBytes("abc"), decoded.Body,
            "decoded payload");

        var control = CcmpCodec.EncodeControlFrame(new CcmpControlFrame(
            0, new CcmpFrame(0, Array.Empty<byte>()),
            System.Text.Encoding.ASCII.GetBytes("abc")));
        Check.Hex("7f80808083616263c9a1", control, "control frame");

        var decodedControl = CcmpCodec.DecodeControlFrame(control);
        Check.Equal(0, decodedControl.Header, "control header");
        Check.Equal(0, decodedControl.Metadata.Type, "control metadata kind");
        Check.Equal(0, decodedControl.Metadata.Body.Length, "control metadata length");
        Check.BytesEqual(System.Text.Encoding.ASCII.GetBytes("abc"),
            decodedControl.Payload, "control payload");
    }

    [Test]
    public static void Ccmp_Crc16Ibm_MatchesPythonGoldenVector()
    {
        var crc = CcmpCodec.Crc16Ibm(System.Text.Encoding.ASCII.GetBytes("abc"));
        Check.Hex("3897", new[]
        {
            (byte)(crc & 0xff), (byte)(crc >> 8),
        }, "CRC-16/IBM reflected over abc");
    }

    [Test]
    public static void Ccmp_DecodeControlFrame_RejectsTamperedCrc()
    {
        var bytes = Convert.FromHexString("7f80808083616263c9a1");
        bytes[^1] ^= 0x01;
        Check.Throws<CcmpException>(
            () => CcmpCodec.DecodeControlFrame(bytes),
            "tampered control CRC must fail closed");
    }

    [Test]
    public static void Control_ModeOneControl_RoundTripsWithSyntheticBundle()
    {
        var wire = ControlCrypto.EncodeModeOneControl(
            Plaintext(), Keys(), Sender8(), headerValue: 0);
        Check.Equal(0, CcmpCodec.DecodeControlFrame(wire).Header,
            "mode-1 control header 0");

        var again = ControlCrypto.EncodeModeOneControl(
            Plaintext(), Keys(), Sender8(), headerValue: 0);
        Check.BytesEqual(wire, again, "mode-1 encoding must be deterministic");

        var decrypted = ControlCrypto.DecryptControlPayload(
            CcmpCodec.DecodeControlFrame(wire), Keys());
        Check.BytesEqual(Plaintext(), decrypted, "mode-1 plaintext round trip");

        var header4 = ControlCrypto.EncodeModeOneControl(
            Plaintext(), Keys(), Sender8(), headerValue: 4);
        Check.Equal(4, CcmpCodec.DecodeControlFrame(header4).Header,
            "mode-1 control header 4");
    }

    [Test]
    public static void Control_ModeTwoControl_MatchesPythonGoldenVector()
    {
        var wire = ControlCrypto.EncodeModeTwoControl(
            Plaintext(), Context32(), Seed16(), headerValue: 33);
        Check.Hex(
            "7fa182928190202122232425262728292a2b2c2d2e2f85bf366f07f9d12b",
            wire, "mode-2 control header 33");

        var header0 = ControlCrypto.EncodeModeTwoControl(
            Plaintext(), Context32(), Seed16(), headerValue: 0);
        Check.Hex(
            "7f8082928190202122232425262728292a2b2c2d2e2f85bf366f07f9d0b6",
            header0, "mode-2 control header 0");

        var decrypted = ControlCrypto.DecryptControlPayload(
            CcmpCodec.DecodeControlFrame(wire), Keys(), Context32());
        Check.BytesEqual(Plaintext(), decrypted, "mode-2 plaintext round trip");
    }

    [Test]
    public static void Control_ControlFrameDecoder_SplitsConcatenatedFrames()
    {
        var frame = ControlCrypto.EncodeModeOneControl(
            Plaintext(), Keys(), Sender8(), headerValue: 0);
        var batch = frame.Concat(frame).ToArray();

        var decoder = new CcmpCodec.ControlFrameDecoder();
        var first = decoder.Feed(batch[..5]);
        Check.Equal(0, first.Count, "first partial feed yields no frame");
        var rest = decoder.Feed(batch[5..]);
        Check.Equal(2, rest.Count, "two complete frames");
        decoder.Finish();
        Check.BytesEqual(Plaintext(), ControlCrypto.DecryptControlPayload(rest[1], Keys()),
            "second streamed frame decrypts");
    }
}
