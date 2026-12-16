// SPDX-License-Identifier: MIT
// Clean-room implementation, BCL only.

using System.Buffers.Binary;
using System.Text;

namespace Fenxiang.Core.Lan;

/// <summary>A decoded OpenHarmony SoftBus length-prefixed frame.</summary>
public sealed record SoftBusFrame(int Module, long Seq, int Flag, byte[] Payload);

/// <summary>
/// Encodes and decodes the 24-byte little-endian SoftBus frame header used by
/// OpenHarmony <c>communication_dsoftbus</c>.
/// </summary>
public static class SoftBusFrameCodec
{
    /// <summary>Frame magic, stored little-endian as <c>CE FA BE BA</c>.</summary>
    public const uint Magic = 0xBABEFACEu;

    /// <summary>Size of the fixed frame header in bytes.</summary>
    public const int HeaderSize = 24;

    /// <summary>Maximum accepted payload size (4 MiB).</summary>
    public const int MaxPayloadBytes = 4 * 1024 * 1024;

    /// <summary>TrustEngine module id.</summary>
    public const int ModuleTrustEngine = 1;

    /// <summary>AuthSDK module id.</summary>
    public const int ModuleAuthSdk = 3;

    /// <summary>AuthConnection module id.</summary>
    public const int ModuleAuthConnection = 5;

    /// <summary>DeviceInfo module id.</summary>
    public const int ModuleDeviceInfo = 6;

    /// <summary>CloseAck module id.</summary>
    public const int ModuleCloseAck = 7;

    /// <summary>
    /// Encodes a frame as a 24-byte little-endian header followed by the raw
    /// payload bytes.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="payload"/> exceeds <see cref="MaxPayloadBytes"/>.
    /// </exception>
    public static byte[] Encode(int module, long seq, int flag, ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MaxPayloadBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(payload),
                payload.Length,
                "The SoftBus payload exceeds the 4 MiB limit.");
        }

        var frame = new byte[HeaderSize + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), Magic);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(4, 4), module);
        BinaryPrimitives.WriteInt64LittleEndian(frame.AsSpan(8, 8), seq);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(16, 4), flag);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(20, 4), (uint)payload.Length);
        payload.CopyTo(frame.AsSpan(HeaderSize));
        return frame;
    }

    /// <summary>
    /// Encodes a UTF-8 JSON frame. NStackX-style callers terminate JSON with a
    /// NUL byte, matching observed device traffic.
    /// </summary>
    public static byte[] EncodeJson(int module, long seq, int flag, string json, bool appendNul = true)
    {
        ArgumentNullException.ThrowIfNull(json);

        byte[] jsonBytes = Encoding.UTF8.GetBytes(json);
        if (!appendNul)
        {
            return Encode(module, seq, flag, jsonBytes);
        }

        var payload = new byte[jsonBytes.Length + 1];
        jsonBytes.CopyTo(payload, 0);
        return Encode(module, seq, flag, payload);
    }

    /// <summary>
    /// Tries to decode one frame from <paramref name="buffer"/>.
    /// </summary>
    /// <param name="buffer">Bytes that may contain a frame and trailing data.</param>
    /// <param name="frame">The decoded frame when the method returns <see langword="true"/>.</param>
    /// <param name="consumedBytes">Header plus payload bytes consumed on success, otherwise 0.</param>
    /// <returns>
    /// <see langword="false"/> when fewer than a complete header/frame are
    /// available; <see langword="true"/> when a frame was decoded.
    /// </returns>
    /// <exception cref="InvalidDataException">
    /// The magic is invalid or the declared payload length exceeds
    /// <see cref="MaxPayloadBytes"/>.
    /// </exception>
    public static bool TryDecode(
        ReadOnlySpan<byte> buffer,
        out SoftBusFrame? frame,
        out int consumedBytes)
    {
        frame = null;
        consumedBytes = 0;

        if (buffer.Length < HeaderSize)
        {
            return false;
        }

        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(buffer);
        if (magic != Magic)
        {
            throw new InvalidDataException(
                $"Invalid SoftBus frame magic 0x{magic:X8}.");
        }

        uint dataLength = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(20, 4));
        if (dataLength > (uint)MaxPayloadBytes)
        {
            throw new InvalidDataException(
                $"SoftBus payload length {dataLength} exceeds the 4 MiB limit.");
        }

        int totalLength = HeaderSize + (int)dataLength;
        if (buffer.Length < totalLength)
        {
            return false;
        }

        frame = new SoftBusFrame(
            BinaryPrimitives.ReadInt32LittleEndian(buffer.Slice(4, 4)),
            BinaryPrimitives.ReadInt64LittleEndian(buffer.Slice(8, 8)),
            BinaryPrimitives.ReadInt32LittleEndian(buffer.Slice(16, 4)),
            buffer.Slice(HeaderSize, (int)dataLength).ToArray());

        consumedBytes = totalLength;
        return true;
    }

    /// <summary>
    /// Reads exactly one frame from <paramref name="stream"/>. A clean EOF at
    /// the start of a header yields <see langword="null"/>.
    /// </summary>
    /// <exception cref="InvalidDataException">
    /// The magic is invalid or the declared payload length exceeds
    /// <see cref="MaxPayloadBytes"/>.
    /// </exception>
    /// <exception cref="EndOfStreamException">
    /// The stream ends in the middle of a header or payload.
    /// </exception>
    public static async Task<SoftBusFrame?> ReadFrameAsync(Stream stream, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var header = new byte[HeaderSize];
        int headerRead = 0;
        while (headerRead < HeaderSize)
        {
            int read = await stream
                .ReadAsync(header.AsMemory(headerRead, HeaderSize - headerRead), ct)
                .ConfigureAwait(false);

            if (read == 0)
            {
                if (headerRead == 0)
                {
                    return null;
                }

                throw new EndOfStreamException("Truncated SoftBus frame header.");
            }

            headerRead += read;
        }

        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (magic != Magic)
        {
            throw new InvalidDataException($"Invalid SoftBus frame magic 0x{magic:X8}.");
        }

        uint dataLength = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(20, 4));
        if (dataLength > (uint)MaxPayloadBytes)
        {
            throw new InvalidDataException(
                $"SoftBus payload length {dataLength} exceeds the 4 MiB limit.");
        }

        var payload = new byte[(int)dataLength];
        int payloadRead = 0;
        while (payloadRead < payload.Length)
        {
            int read = await stream
                .ReadAsync(payload.AsMemory(payloadRead, payload.Length - payloadRead), ct)
                .ConfigureAwait(false);

            if (read == 0)
            {
                throw new EndOfStreamException("Truncated SoftBus frame payload.");
            }

            payloadRead += read;
        }

        return new SoftBusFrame(
            BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(4, 4)),
            BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(8, 8)),
            BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(16, 4)),
            payload);
    }

    /// <summary>Encodes and writes exactly one frame to <paramref name="stream"/>.</summary>
    public static Task WriteFrameAsync(
        Stream stream,
        int module,
        long seq,
        int flag,
        ReadOnlySpan<byte> payload,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(stream);

        byte[] frame = Encode(module, seq, flag, payload);
        return stream.WriteAsync(frame.AsMemory(), ct).AsTask();
    }
}
