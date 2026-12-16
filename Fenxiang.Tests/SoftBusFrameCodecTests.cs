using System.Buffers.Binary;
using System.IO;
using System.Text;
using Fenxiang.Core.Lan;

namespace Fenxiang.Tests;

internal sealed class SoftBusFrameCodecTests
{
    [Test]
    public static void EncodeDecode_RoundTrip()
    {
        byte[] payload = { 0x01, 0x02, 0x03, 0xFE, 0xFF };
        byte[] encoded = SoftBusFrameCodec.Encode(
            SoftBusFrameCodec.ModuleDeviceInfo,
            0x1122334455667788,
            0x1234,
            payload);

        Check.Equal((byte)0xCE, encoded[0], "magic byte 0");
        Check.Equal((byte)0xFA, encoded[1], "magic byte 1");
        Check.Equal((byte)0xBE, encoded[2], "magic byte 2");
        Check.Equal((byte)0xBA, encoded[3], "magic byte 3");

        Check.Equal(
            SoftBusFrameCodec.ModuleDeviceInfo,
            BinaryPrimitives.ReadInt32LittleEndian(encoded.AsSpan(4, 4)),
            "module is little-endian");
        Check.Equal(
            0x1122334455667788L,
            BinaryPrimitives.ReadInt64LittleEndian(encoded.AsSpan(8, 8)),
            "seq is little-endian");
        Check.Equal(
            0x1234,
            BinaryPrimitives.ReadInt32LittleEndian(encoded.AsSpan(16, 4)),
            "flag is little-endian");
        Check.Equal(
            (uint)payload.Length,
            BinaryPrimitives.ReadUInt32LittleEndian(encoded.AsSpan(20, 4)),
            "data length is little-endian");

        Check.True(
            SoftBusFrameCodec.TryDecode(encoded, out SoftBusFrame? frame, out int consumed),
            "encoded frame should decode");
        Check.NotNull(frame, "decoded frame");
        Check.Equal(SoftBusFrameCodec.HeaderSize + payload.Length, consumed, "consumed bytes");
        if (frame is null)
            return;

        Check.Equal(SoftBusFrameCodec.ModuleDeviceInfo, frame.Module, "module");
        Check.Equal(0x1122334455667788L, frame.Seq, "seq");
        Check.Equal(0x1234, frame.Flag, "flag");
        Check.BytesEqual(payload, frame.Payload, "payload");
    }

    [Test]
    public static void EncodeJson_AppendsNul()
    {
        const string json = "{\"deviceId\":\"abc\"}";
        byte[] encoded = SoftBusFrameCodec.EncodeJson(
            SoftBusFrameCodec.ModuleTrustEngine,
            9,
            0,
            json);

        Check.True(
            SoftBusFrameCodec.TryDecode(encoded, out SoftBusFrame? frame, out _),
            "JSON frame should decode");
        Check.NotNull(frame, "JSON frame");
        if (frame is null)
            return;

        Check.Equal(Encoding.UTF8.GetByteCount(json) + 1, frame.Payload.Length, "JSON payload includes NUL");
        Check.Equal((byte)0x00, frame.Payload[^1], "NUL terminator");
        Check.Equal(
            json,
            Encoding.UTF8.GetString(frame.Payload, 0, frame.Payload.Length - 1),
            "JSON body");
    }

    [Test]
    public static void ReadWrite_MultipleFrames_AndEof()
    {
        using var stream = new MemoryStream();
        byte[] firstPayload = { 0x10, 0x20 };
        byte[] secondPayload = { 0x30, 0x40, 0x50 };

        SoftBusFrameCodec
            .WriteFrameAsync(stream, SoftBusFrameCodec.ModuleAuthSdk, 42, 1, firstPayload, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        SoftBusFrameCodec
            .WriteFrameAsync(stream, SoftBusFrameCodec.ModuleAuthConnection, -7, 2, secondPayload, CancellationToken.None)
            .GetAwaiter()
            .GetResult();

        stream.Position = 0;

        SoftBusFrame? first = SoftBusFrameCodec
            .ReadFrameAsync(stream, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        Check.NotNull(first, "first frame");
        if (first is not null)
        {
            Check.Equal(SoftBusFrameCodec.ModuleAuthSdk, first.Module, "first module");
            Check.Equal(42L, first.Seq, "first seq");
            Check.Equal(1, first.Flag, "first flag");
            Check.BytesEqual(firstPayload, first.Payload, "first payload");
        }

        SoftBusFrame? second = SoftBusFrameCodec
            .ReadFrameAsync(stream, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        Check.NotNull(second, "second frame");
        if (second is not null)
        {
            Check.Equal(SoftBusFrameCodec.ModuleAuthConnection, second.Module, "second module");
            Check.Equal(-7L, second.Seq, "second seq");
            Check.Equal(2, second.Flag, "second flag");
            Check.BytesEqual(secondPayload, second.Payload, "second payload");
        }

        SoftBusFrame? eof = SoftBusFrameCodec
            .ReadFrameAsync(stream, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        Check.Null(eof, "EOF returns null");
    }

    [Test]
    public static void TryDecode_InvalidMagic_Throws()
    {
        byte[] header = BuildHeader(0);
        BinaryPrimitives.WriteUInt32LittleEndian(header, 0xDEADBEEFu);

        Check.Throws<InvalidDataException>(
            () => SoftBusFrameCodec.TryDecode(header, out _, out _),
            "invalid magic");
    }

    [Test]
    public static void TryDecode_OversizedDataLength_Throws()
    {
        byte[] header = BuildHeader((uint)SoftBusFrameCodec.MaxPayloadBytes + 1);

        Check.Throws<InvalidDataException>(
            () => SoftBusFrameCodec.TryDecode(header, out _, out _),
            "oversized data length");
    }

    private static byte[] BuildHeader(uint dataLength)
    {
        var header = new byte[SoftBusFrameCodec.HeaderSize];
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(0, 4), SoftBusFrameCodec.Magic);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(20, 4), dataLength);
        return header;
    }
}
