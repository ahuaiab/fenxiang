namespace Fenxiang.Core.Protocol;

/// <summary>
/// Nearby EA/TLV and CCMP control envelopes; authentication stays opaque.
///
/// Ported 1:1 from the reference Python mirror's ccmp module. Native AddEA uses up to
/// four little-endian 7-bit groups, with bit 7 SET on the final byte. This is
/// not LEB128 continuation encoding. Decoders reject unterminated integers.
/// </summary>
public static class CcmpCodec
{
    /// <summary>Maximum value representable by one EA integer (28 bits).</summary>
    public const int MaxEa = 0x0fffffff;

    /// <summary>Local plaintext input cap, in bytes.</summary>
    public const int MaxInput = 1024 * 1024;

    /// <summary>Local control payload cap, in bytes.</summary>
    public const int MaxControlPayload = 65536;

    /// <summary>Local control metadata cap, in bytes.</summary>
    public const int MaxControlMetadata = 4096;

    /// <summary>
    /// Encodes one integer as an EA sequence: low seven bits per byte, bit 7
    /// set on the final byte.
    /// </summary>
    public static byte[] EncodeEa(int value)
    {
        if (value < 0 || value > MaxEa)
            throw new CcmpException("EA value must fit in 28 bits");

        var result = new List<byte>(4);
        while (true)
        {
            var group = value & 0x7f;
            value >>= 7;
            result.Add((byte)(group | (value == 0 ? 0x80 : 0)));
            if (value == 0)
                return result.ToArray();
        }
    }

    /// <summary>
    /// Decodes one EA integer at <paramref name="offset"/>. Returns
    /// <see langword="null"/> when more input bytes are required, and throws
    /// when no terminator appears within four bytes.
    /// </summary>
    public static int? DecodeEa(ReadOnlySpan<byte> data, int offset, out int nextOffset)
    {
        var value = 0;
        for (var index = 0; index < 4; index++)
        {
            if (offset + index >= data.Length)
            {
                nextOffset = offset;
                return null;
            }

            var b = data[offset + index];
            value |= (b & 0x7f) << (7 * index);
            if ((b & 0x80) != 0)
            {
                nextOffset = offset + index + 1;
                return value;
            }
        }

        throw new CcmpException("EA integer has no terminator within four bytes");
    }

    /// <summary>Encodes one complete plain EA/TLV frame.</summary>
    public static byte[] EncodeFrame(CcmpFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        ArgumentNullException.ThrowIfNull(frame.Body);
        if (frame.Body.Length > MaxInput)
            throw new CcmpException("CCMP payload exceeds local limit");

        var result = new byte[EncodeEa(frame.Type).Length
                              + EncodeEa(frame.Body.Length).Length
                              + frame.Body.Length];
        var cursor = 0;
        EncodeEa(frame.Type).CopyTo(result, cursor);
        cursor += EncodeEa(frame.Type).Length;
        EncodeEa(frame.Body.Length).CopyTo(result, cursor);
        cursor += EncodeEa(frame.Body.Length).Length;
        frame.Body.CopyTo(result, cursor);
        return result;
    }

    /// <summary>Decodes exactly one complete plain EA/TLV frame.</summary>
    public static CcmpFrame DecodeFrame(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var kind = DecodeEa(data, 0, out var cursor)
                   ?? throw new CcmpIncompleteFrameException("Truncated CCMP frame kind");
        var length = DecodeEa(data, cursor, out cursor)
                     ?? throw new CcmpIncompleteFrameException("Truncated CCMP frame length");
        if (length > MaxInput)
            throw new CcmpException("Declared CCMP payload exceeds local limit");
        if (cursor + length > data.Length)
            throw new CcmpIncompleteFrameException("Truncated CCMP frame payload");
        if (cursor + length != data.Length)
            throw new CcmpException("Trailing bytes after CCMP payload");
        return new CcmpFrame(kind, data[cursor..(cursor + length)]);
    }

    /// <summary>
    /// Reflected CRC-16/IBM: polynomial 0xa001, initial zero, no final XOR.
    /// Independently checked against the native Nearby table and phone frame.
    /// </summary>
    public static ushort Crc16Ibm(ReadOnlySpan<byte> data)
    {
        var value = 0;
        foreach (var b in data)
        {
            value ^= b;
            for (var i = 0; i < 8; i++)
                value = (value >> 1) ^ ((value & 1) == 1 ? 0xa001 : 0);
        }
        return (ushort)value;
    }

    /// <summary>Encodes one complete 0x7f control envelope including its CRC.</summary>
    public static byte[] EncodeControlFrame(CcmpControlFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        ArgumentNullException.ThrowIfNull(frame.Payload);
        ArgumentNullException.ThrowIfNull(frame.Metadata);
        ArgumentNullException.ThrowIfNull(frame.Metadata.Body);
        if (frame.Payload.Length > MaxControlPayload)
            throw new CcmpException("Control payload exceeds local limit");
        if (frame.Metadata.Body.Length > MaxControlMetadata)
            throw new CcmpException("Control metadata exceeds local limit");

        var header = EncodeEa(frame.Header);
        var metadata = EncodeFrame(frame.Metadata);
        var payloadLength = EncodeEa(frame.Payload.Length);
        var prefix = new byte[1 + header.Length + metadata.Length
                              + payloadLength.Length + frame.Payload.Length];
        var cursor = 0;
        prefix[cursor++] = 0x7f;
        header.CopyTo(prefix, cursor);
        cursor += header.Length;
        metadata.CopyTo(prefix, cursor);
        cursor += metadata.Length;
        payloadLength.CopyTo(prefix, cursor);
        cursor += payloadLength.Length;
        frame.Payload.CopyTo(prefix, cursor);

        var crc = Crc16Ibm(prefix);
        var result = new byte[prefix.Length + 2];
        prefix.CopyTo(result, 0);
        result[^2] = (byte)(crc & 0xff);
        result[^1] = (byte)(crc >> 8);
        return result;
    }

    /// <summary>Decodes exactly one complete 0x7f control envelope, including CRC.</summary>
    public static CcmpControlFrame DecodeControlFrame(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length < 7)
            throw new CcmpIncompleteFrameException("Truncated control envelope");
        if (data.Length > MaxControlPayload + MaxControlMetadata + 20)
            throw new CcmpException("Control frame exceeds local limit");
        if (data[0] != 0x7f)
            throw new CcmpException("Invalid control magic");

        var prefix = data.AsSpan(0, data.Length - 2);
        var cursor = 1;

        var header = DecodeEa(prefix, cursor, out cursor)
                     ?? throw new CcmpIncompleteFrameException("Truncated control header");
        var mode = DecodeEa(prefix, cursor, out cursor)
                   ?? throw new CcmpIncompleteFrameException("Truncated control metadata kind");
        var metadataSize = DecodeEa(prefix, cursor, out cursor)
                           ?? throw new CcmpIncompleteFrameException("Truncated control metadata length");
        if (metadataSize > MaxControlMetadata)
            throw new CcmpException("Control metadata exceeds local limit");

        var endMetadata = cursor + metadataSize;
        if (endMetadata > prefix.Length)
            throw new CcmpIncompleteFrameException("Truncated control metadata");
        var metadata = prefix[cursor..endMetadata].ToArray();
        cursor = endMetadata;

        var payloadSize = DecodeEa(prefix, cursor, out cursor)
                          ?? throw new CcmpIncompleteFrameException("Truncated control payload length");
        if (payloadSize > MaxControlPayload)
            throw new CcmpException("Control payload exceeds local limit");

        var endPayload = cursor + payloadSize;
        if (endPayload > prefix.Length)
            throw new CcmpIncompleteFrameException("Truncated control payload");
        if (endPayload != prefix.Length)
            throw new CcmpException("Trailing bytes after control payload");

        var expectedCrc = (ushort)(data[^2] | (data[^1] << 8));
        if (Crc16Ibm(prefix) != expectedCrc)
            throw new CcmpException("Control CRC mismatch");

        return new CcmpControlFrame(
            header,
            new CcmpFrame(mode, metadata),
            prefix[cursor..endPayload].ToArray());
    }

    /// <summary>
    /// Strict incremental decoder for fragmented control envelopes. A decoder
    /// belongs to one connection; malformed data fails closed instead of
    /// searching for another magic byte.
    /// </summary>
    public sealed class ControlFrameDecoder
    {
        private readonly int _maxPayload;
        private readonly int _maxFrames;
        private readonly List<byte> _buffer = new();
        private int _count;
        private bool _failed;

        public ControlFrameDecoder(int maxPayload = 65536, int maxFrames = 128)
        {
            if (maxPayload < 0 || maxPayload > 65536)
                throw new CcmpException("Invalid local control payload limit");
            if (maxFrames < 1 || maxFrames > 65536)
                throw new CcmpException("Invalid local control frame count limit");
            _maxPayload = maxPayload;
            _maxFrames = maxFrames;
        }

        public IReadOnlyList<CcmpControlFrame> Feed(byte[] chunk)
        {
            ArgumentNullException.ThrowIfNull(chunk);
            if (_failed)
                throw new CcmpException("Control stream previously failed");
            try
            {
                if (chunk.Length + _buffer.Count > MaxInput)
                    throw new CcmpException("Control input batch exceeds local limit");
                _buffer.AddRange(chunk);

                var data = _buffer.ToArray();
                var frames = new List<CcmpControlFrame>();
                var cursor = 0;
                while (cursor < data.Length)
                {
                    var start = cursor;
                    if (data[start] != 0x7f)
                        throw new CcmpException("Invalid control magic");

                    var header = DecodeEa(data, start + 1, out var headerEnd);
                    if (header is null)
                        break;
                    var mode = DecodeEa(data, headerEnd, out var modeEnd);
                    if (mode is null)
                        break;
                    var metadataSize = DecodeEa(data, modeEnd, out var metadataSizeEnd);
                    if (metadataSize is null)
                        break;
                    if (metadataSize > MaxControlMetadata)
                        throw new CcmpException("Control metadata exceeds local limit");
                    var metadataEnd = metadataSizeEnd + metadataSize.Value;
                    if (metadataEnd > data.Length)
                        break;

                    var payloadSize = DecodeEa(data, metadataEnd, out var payloadSizeEnd);
                    if (payloadSize is null)
                        break;
                    if (payloadSize > _maxPayload)
                        throw new CcmpException("Control payload exceeds local limit");

                    var end = payloadSizeEnd + payloadSize.Value + 2;
                    if (end > data.Length)
                        break;
                    if (_count + frames.Count >= _maxFrames)
                        throw new CcmpException("Control frame count exceeds local limit");

                    frames.Add(DecodeControlFrame(data[start..end]));
                    cursor = end;
                }

                if (cursor > 0)
                    _buffer.RemoveRange(0, cursor);
                _count += frames.Count;
                return frames;
            }
            catch (CcmpException)
            {
                _failed = true;
                _buffer.Clear();
                throw;
            }
        }

        public void Finish()
        {
            if (_failed)
                throw new CcmpException("Control stream previously failed");
            if (_buffer.Count > 0)
            {
                _failed = true;
                _buffer.Clear();
                throw new CcmpIncompleteFrameException(
                    "Control stream ended inside an envelope");
            }
        }
    }

    /// <summary>
    /// Strict incremental decoder for plain EA/TLV frames (one connection).
    /// </summary>
    public sealed class FrameDecoder
    {
        private readonly int _maxPayload;
        private readonly int _maxFrames;
        private readonly List<byte> _buffer = new();

        public FrameDecoder(int maxPayload = 65536, int maxFrames = 1024)
        {
            if (maxPayload < 0 || maxPayload > MaxInput)
                throw new CcmpException("Invalid local payload limit");
            if (maxFrames < 1 || maxFrames > 65536)
                throw new CcmpException("Invalid local frame count limit");
            _maxPayload = maxPayload;
            _maxFrames = maxFrames;
        }

        public IReadOnlyList<CcmpFrame> Feed(byte[] chunk)
        {
            ArgumentNullException.ThrowIfNull(chunk);
            if (chunk.Length + _buffer.Count > MaxInput + 8)
                throw new CcmpException("CCMP input batch exceeds local limit");
            _buffer.AddRange(chunk);

            var data = _buffer.ToArray();
            var frames = new List<CcmpFrame>();
            var cursor = 0;
            while (cursor < data.Length)
            {
                var kind = DecodeEa(data, cursor, out var kindEnd);
                if (kind is null)
                    break;
                var length = DecodeEa(data, kindEnd, out var body);
                if (length is null)
                    break;
                if (length > _maxPayload)
                    throw new CcmpException("Declared CCMP payload exceeds local limit");
                var end = body + length.Value;
                if (end > data.Length)
                    break;
                if (frames.Count >= _maxFrames)
                    throw new CcmpException("CCMP frame count exceeds local limit");
                frames.Add(new CcmpFrame(kind.Value, data[body..end]));
                cursor = end;
            }

            if (cursor > 0)
                _buffer.RemoveRange(0, cursor);
            return frames;
        }

        public void Finish()
        {
            if (_buffer.Count > 0)
                throw new CcmpIncompleteFrameException(
                    "CCMP stream ended inside a header or payload");
        }
    }
}

/// <summary>One plain EA/TLV frame: kind plus raw payload bytes.</summary>
public sealed record CcmpFrame(int Type, byte[] Body);

/// <summary>One 0x7f control envelope: header value, metadata frame, payload.</summary>
public sealed record CcmpControlFrame(int Header, CcmpFrame Metadata, byte[] Payload);

/// <summary>A rejected CCMP/EA value. Mirrors Python <c>CcmpError</c>.</summary>
public class CcmpException : ArgumentException
{
    public CcmpException(string message) : base(message)
    {
    }

    public CcmpException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>Input ended before a complete frame, envelope, or integer.</summary>
public sealed class CcmpIncompleteFrameException : CcmpException
{
    public CcmpIncompleteFrameException(string message) : base(message)
    {
    }
}
