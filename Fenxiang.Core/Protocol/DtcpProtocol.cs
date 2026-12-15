using System.Buffers.Binary;
using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace Fenxiang.Core.Protocol;

/// <summary>
/// DTCP business-channel constants and line tokens.
///
/// None of this proves peer identity, authentication or pairing; the exchange
/// senders/receivers below are transport-only helpers and every credential is
/// caller-supplied.
/// </summary>
public static class DtcpProtocol
{
    /// <summary>Captured DTCP-600 version line (the live Mate 80 answered with it).</summary>
    public const string DtcpVersion600Line = "Hua" + "wei.DTCP.Version:600\n";

    /// <summary>Captured DTCP-900 version line (default initiator reply).</summary>
    public const string DtcpVersion900Line = "Hua" + "wei.DTCP.Version:900\n";

    /// <summary>
    /// Host-order 0xf697 = 63127: the fixed UDP DFile port used by DTCP-600 when
    /// the <c>Negotiate#&lt;port&gt;</c> step is skipped.
    /// </summary>
    public const int Dtcp600FixedDfilePort = 63127;

    /// <summary>Receiver acknowledgment that the DTCP preview was accepted.</summary>
    public const string PreviewOkLine = "previewOK";

    /// <summary>Receiver explicit confirm (auto-sent; never a manual prompt).</summary>
    public const string ConfirmLine = "confirm";

    /// <summary>Initiator request to open the DFile server socket.</summary>
    public const string DfileRequestLine = "dfileCreateSocketServerReq";

    /// <summary>Receiver reply that the DFile server socket is open.</summary>
    public const string DfileStartOkLine = "DfileStartServerOk";

    /// <summary>Receiver transfer-complete marker (100%).</summary>
    public const string DfilePercent100Line = "DfilePercent#100";

    /// <summary>Receiver DFile completion marker expected by HarmonyOS 4.x peers.</summary>
    public const string DfileFinishOkLine = "DfileFinishOk";

    /// <summary>Initiator session-finish marker.</summary>
    public const string FinishLine = "finish";

    /// <summary>Receiver acknowledgement for the initiator's finish marker.</summary>
    public const string FinishOkLine = "finishOK";

    internal const int MaxCommandLine = 128;
    internal const int SessionBytes = 4;
    internal const int MaxSessionBytes = 16;
    internal const int ReadChunk = 4096;

    internal static readonly byte[] Newline = { 0x0a };
    internal static readonly string[] PeerVersionTokens =
    {
        "Hua" + "wei.DTCP.Version:600",
        "Hua" + "wei.DTCP.Version:800",
        "Hua" + "wei.DTCP.Version:900",
    };
    internal static readonly string[] RejectLines = { "reject", "rejectOK", "cancel" };
}

/// <summary>Base class for local DTCP failures; all paths fail closed.</summary>
public class DtcpException : Exception
{
    public DtcpException(string message) : base(message)
    {
    }

    public DtcpException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>The DTCP preview payload or frame is outside the captured layout.</summary>
public sealed class DtcpCodecException : DtcpException
{
    public DtcpCodecException(string message) : base(message)
    {
    }

    public DtcpCodecException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>A peer line or frame is outside the captured mirror.</summary>
public class DtcpProtocolException : DtcpException
{
    public DtcpProtocolException(string message) : base(message)
    {
    }

    public DtcpProtocolException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>The caller asked for a step outside the current sender phase.</summary>
public sealed class DtcpStateException : DtcpException
{
    public DtcpStateException(string message) : base(message)
    {
    }
}

/// <summary>The peer closed the channel before the expected line/frame.</summary>
public sealed class DtcpEofException : DtcpProtocolException
{
    public DtcpEofException(string message) : base(message)
    {
    }
}

/// <summary>The explicit diagnostic timeout elapsed; never a product short limit.</summary>
public sealed class DtcpTimeoutException : DtcpException
{
    public DtcpTimeoutException(string message) : base(message)
    {
    }

    public DtcpTimeoutException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>The peer answered reject / rejectOK / cancel.</summary>
public sealed class DtcpPeerRejectedException : DtcpProtocolException
{
    public DtcpPeerRejectedException(string message) : base(message)
    {
    }
}

/// <summary>One local file in a DTCP preview batch (file_id must be 1..N).</summary>
public sealed record PreviewFile(int FileId, byte[] Name, byte[] SourcePath, long Size);

/// <summary>One decoded preview file entry (name, source path, tail, size).</summary>
public sealed record DtcpPreviewEntry(byte[][] Fields, long ValueU64, byte[] Tail)
{
    public byte[] Name => Fields[0];
    public byte[] SourcePath => Fields[1];
    public byte[] Third => Fields[2];
    public long Size => ValueU64;
}

/// <summary>Strictly decoded DTCP preview payload; not authentication.</summary>
public sealed record DtcpPreview(
    ulong PrefixU64,
    uint PrefixU32,
    int Kind,
    byte[][] RecordFields,
    byte[] Extra,
    ulong RecordValueU64,
    uint RecordValueU32,
    byte[] Blob,
    IReadOnlyList<DtcpPreviewEntry> Entries)
{
    public byte[] DeviceName => RecordFields.Length > 0 ? RecordFields[0] : Array.Empty<byte>();
    public long TotalSize => (long)PrefixU64;
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;
}

/// <summary>
/// DTCP preview codec (encode/decode) and preview builder. Big-endian integers,
/// uint16-length strings, the captured kind=2 record layout. Opaque bytes only.
/// </summary>
public static class DtcpPreviewCodec
{
    public const int MaxFiles = 500;
    public const int MaxString = 65535;
    public const int MaxBlob = 16 * 1024 * 1024;
    public const int MaxPreview = 64 * 1024 * 1024;
    public const long MaxDfileFileSize = 0x7FFFFFFFFF;

    /// <summary>Captured (unverified) prefix_u32 value.</summary>
    public const uint PrefixU32Captured = 6;

    /// <summary>Captured record value_u32.</summary>
    public const uint RecordValueU32Captured = 1;

    private static readonly byte[] FileInfoField = Encoding.ASCII.GetBytes("FileInfo");
    private static readonly byte[] ContentField = Encoding.ASCII.GetBytes("{content:content}");
    private static readonly byte[] SourceField = Encoding.ASCII.GetBytes("source");
    private static readonly byte[] TailField = Encoding.ASCII.GetBytes("general.file");

    /// <summary>
    /// Builds the captured kind=2 preview for an explicit local batch. Mirrors
    /// <c>send_dtcp.build_preview</c>: prefix_u64 = total size, prefix_u32 =
    /// captured constant, four base strings (device name, FileInfo,
    /// {content:content}, source), extra (single-file default = file name),
    /// record value_u64 = total size, value_u32 = captured 1, then one entry per
    /// file with three strings (name, source path, name), entry value_u64 = size
    /// and tail <c>general.file</c>.
    /// </summary>
    public static byte[] BuildPreview(
        byte[] deviceName,
        IReadOnlyList<PreviewFile> files,
        byte[]? extra = null,
        uint prefixU32 = PrefixU32Captured,
        uint recordValueU32 = RecordValueU32Captured)
    {
        ArgumentNullException.ThrowIfNull(deviceName);
        ArgumentNullException.ThrowIfNull(files);
        CheckString(deviceName, "DTCP preview device name");
        if (files.Count == 0)
            throw new ArgumentException("DTCP preview requires at least one file", nameof(files));
        if (files.Count > MaxFiles)
            throw new ArgumentException("DTCP preview supports at most 500 files", nameof(files));

        long totalSize = 0;
        var prepared = new PreviewFile[files.Count];
        for (var index = 0; index < files.Count; index++)
        {
            var item = files[index]
                       ?? throw new ArgumentNullException(nameof(files));
            if (item.FileId != index + 1)
                throw new ArgumentException(
                    "DTCP preview file order must match the DFile file_id order 1..N",
                    nameof(files));
            ArgumentNullException.ThrowIfNull(item.Name);
            ArgumentNullException.ThrowIfNull(item.SourcePath);
            CheckString(item.Name, "DTCP preview file name");
            CheckString(item.SourcePath, "DTCP preview source path");
            if (item.Size < 0 || item.Size > MaxDfileFileSize)
                throw new ArgumentException(
                    "DTCP preview file size is outside the DFile range", nameof(files));
            totalSize += item.Size;
            if (totalSize > MaxDfileFileSize)
                throw new ArgumentException(
                    "DTCP preview total size is outside the DFile range", nameof(files));
            prepared[index] = item;
        }

        byte[] extraValue;
        if (extra is null)
        {
            if (prepared.Length != 1)
                throw new ArgumentException(
                    "Multi-file DTCP preview extra field semantics are unverified; pass extra explicitly",
                    nameof(extra));
            extraValue = prepared[0].Name;
        }
        else
        {
            CheckString(extra, "DTCP preview extra value");
            extraValue = extra;
        }

        var buffer = new List<byte>(256);
        WriteU64(buffer, (ulong)totalSize);
        WriteU32(buffer, prefixU32);
        WriteU32(buffer, 2u);
        WriteString(buffer, deviceName);
        WriteString(buffer, FileInfoField);
        WriteString(buffer, ContentField);
        WriteString(buffer, SourceField);
        WriteString(buffer, extraValue);
        WriteU64(buffer, (ulong)totalSize);
        WriteU32(buffer, recordValueU32);
        WriteU32(buffer, (uint)prepared.Length);
        foreach (var item in prepared)
        {
            WriteString(buffer, item.Name);
            WriteString(buffer, item.SourcePath);
            WriteString(buffer, item.Name);
            WriteU64(buffer, (ulong)item.Size);
            WriteString(buffer, TailField);
        }

        var wire = buffer.ToArray();
        try
        {
            _ = ParsePreview(wire);
        }
        catch (DtcpCodecException error)
        {
            // Defensive: never emit a preview we cannot decode.
            throw new DtcpProtocolException(
                "Built DTCP preview is not a complete captured preview", error);
        }
        return wire;
    }

    /// <summary>
    /// Strictly decodes a complete preview payload with the captured big-endian
    /// layout. Rejects truncation and trailing bytes (mirrors <c>decode_preview</c>).
    /// </summary>
    public static DtcpPreview ParsePreview(byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        if (payload.Length > MaxPreview)
            throw new DtcpCodecException("DTCP preview exceeds the local size limit");

        DtcpPreview preview;
        PreviewReader reader;
        try
        {
            reader = new PreviewReader(payload);
            preview = reader.ReadAll();
        }
        catch (DtcpIncompleteException)
        {
            throw new DtcpCodecException("truncated DTCP preview payload");
        }

        if (reader.Pos != payload.Length)
            throw new DtcpCodecException(
                "trailing bytes in DTCP preview at offset 0x" + reader.Pos.ToString("x"));

        return preview;
    }

    /// <summary>
    /// Returns the exact byte count of a complete preview at the start of
    /// <paramref name="data"/>, or false while the payload is still incomplete.
    /// Used by the streaming data receiver to know when a frame is fully read.
    /// </summary>
    internal static bool TryMeasurePreview(ReadOnlySpan<byte> data, out int length)
    {
        try
        {
            var reader = new PreviewReader(data.ToArray());
            _ = reader.ReadAll();
            length = reader.Pos;
            return true;
        }
        catch (DtcpIncompleteException)
        {
            length = 0;
            return false;
        }
    }

    private static void CheckString(byte[] value, string name)
    {
        if (value.Length is < 1 or > MaxString)
            throw new ArgumentException(name + " must contain 1..65535 bytes", name);
    }

    private static void WriteU16(List<byte> buffer, int value)
    {
        buffer.Add((byte)(value >> 8));
        buffer.Add((byte)value);
    }

    private static void WriteU32(List<byte> buffer, uint value)
    {
        Span<byte> scratch = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(scratch, value);
        buffer.AddRange(scratch.ToArray());
    }

    private static void WriteU64(List<byte> buffer, ulong value)
    {
        Span<byte> scratch = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(scratch, value);
        buffer.AddRange(scratch.ToArray());
    }

    private static void WriteString(List<byte> buffer, byte[] value)
    {
        WriteU16(buffer, value.Length);
        buffer.AddRange(value);
    }

    /// <summary>Marker thrown when the buffer is too short; not a wire error.</summary>
    private sealed class DtcpIncompleteException : Exception
    {
    }

    /// <summary>Big-endian cursor over a complete preview payload.</summary>
    private sealed class PreviewReader
    {
        private readonly byte[] _data;
        private int _pos;

        public PreviewReader(byte[] data)
        {
            _data = data;
        }

        public int Pos => _pos;

        private void Need(int size)
        {
            if (size < 0 || _pos + size > _data.Length)
                throw new DtcpIncompleteException();
        }

        private ushort U16()
        {
            Need(2);
            var value = (ushort)((_data[_pos] << 8) | _data[_pos + 1]);
            _pos += 2;
            return value;
        }

        private uint U32()
        {
            Need(4);
            var value = (uint)((_data[_pos] << 24) | (_data[_pos + 1] << 16)
                               | (_data[_pos + 2] << 8) | _data[_pos + 3]);
            _pos += 4;
            return value;
        }

        private ulong U64()
        {
            Need(8);
            ulong value = 0;
            for (var index = 0; index < 8; index++)
                value = (value << 8) | _data[_pos + index];
            _pos += 8;
            return value;
        }

        private byte[] Bytes(int size)
        {
            Need(size);
            var result = new byte[size];
            Array.Copy(_data, _pos, result, 0, size);
            _pos += size;
            return result;
        }

        private byte[] Str()
        {
            var size = U16();
            return Bytes(size);
        }

        public DtcpPreview ReadAll()
        {
            var prefixU64 = U64();
            var prefixU32 = U32();
            var kind = (int)U32();

            var fields = new byte[4][];
            for (var index = 0; index < 4; index++)
                fields[index] = Str();

            var extra = Array.Empty<byte>();
            ulong recordU64 = 0;
            uint recordU32 = 0;
            var blob = Array.Empty<byte>();

            if (kind is 1 or 2)
            {
                extra = Str();
                recordU64 = U64();
                recordU32 = U32();
                if (kind == 1)
                {
                    var blobSize = U32();
                    if (blobSize > MaxBlob)
                        throw new DtcpCodecException("DTCP preview blob exceeds the local size limit");
                    blob = Bytes((int)blobSize);
                }
            }
            else if (kind == 3)
            {
                extra = Str();
            }

            var count = U32();
            if (count > MaxFiles)
                throw new DtcpCodecException("DTCP preview entry count exceeds 500");

            var entries = new DtcpPreviewEntry[count];
            for (var index = 0; index < count; index++)
            {
                var entryFields = new byte[3][];
                for (var field = 0; field < 3; field++)
                    entryFields[field] = Str();
                var entryU64 = U64();
                var tail = Str();
                entries[index] = new DtcpPreviewEntry(
                    entryFields, (long)entryU64, tail);
            }

            return new DtcpPreview(
                prefixU64, prefixU32, kind, fields, extra, recordU64, recordU32,
                blob, entries);
        }
    }
}

/// <summary>Peer version line observed during the version exchange; not authentication.</summary>
public sealed record DtcpPeerVersion(string ObservedLine, string Order, bool Accepted)
{
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;
}

/// <summary>Decoded DTCP data-port preview frame; not authentication.</summary>
public sealed record DtcpDataFrameData(byte[] Session, DtcpPreview Preview)
{
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;
}

/// <summary>Session-token validation shared by the DTCP channels.</summary>
internal static class DtcpSession
{
    /// <summary>Four ASCII digits, or an optional-sign decimal fitting int32.</summary>
    public static bool IsValid(ReadOnlySpan<byte> session)
    {
        if (session.Length == 0)
            return false;
        if (session.Length == DtcpProtocol.SessionBytes && AllDigits(session))
            return true;
        return IsSignedSession(session);
    }

    private static bool AllDigits(ReadOnlySpan<byte> value)
    {
        foreach (var b in value)
        {
            if (b is < (byte)'0' or > (byte)'9')
                return false;
        }
        return true;
    }

    private static bool IsSignedSession(ReadOnlySpan<byte> session)
    {
        var cursor = 0;
        var negative = false;
        if (session[0] == (byte)'-')
        {
            negative = true;
            cursor = 1;
            if (session.Length == 1)
                return false;
        }

        var digits = session.Length - cursor;
        if (digits is < 1 or > 11)
            return false;

        long magnitude = 0;
        for (var index = cursor; index < session.Length; index++)
        {
            var b = session[index];
            if (b is < (byte)'0' or > (byte)'9')
                return false;
            magnitude = (magnitude * 10) + (b - '0');
        }

        var value = negative ? -magnitude : magnitude;
        return value is >= int.MinValue and <= int.MaxValue;
    }
}

/// <summary>Shared IO error mapping so timeouts fail closed with a clear type.</summary>
internal static class DtcpWireUtil
{
    public static Exception MapIo(IOException error)
    {
        if (error.InnerException is SocketException socket &&
            socket.SocketErrorCode == SocketError.TimedOut)
        {
            return new DtcpTimeoutException(
                "DTCP channel read exceeded the explicit diagnostic timeout", error);
        }
        return new DtcpProtocolException(
            "DTCP channel transport failed: " + error.Message, error);
    }

    public static bool IsReject(string line)
    {
        foreach (var reject in DtcpProtocol.RejectLines)
        {
            if (string.Equals(line, reject, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private static readonly string PeerVersionPrefix = "Hua" + "wei.DTCP.Version:";

    public static bool IsPeerVersionToken(string line)
    {
        if (string.IsNullOrEmpty(line) ||
            !line.StartsWith(PeerVersionPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        var suffix = line.AsSpan(PeerVersionPrefix.Length);
        if (suffix.Length is < 3 or > 4)
            return false;

        foreach (var ch in suffix)
        {
            if (ch is < '0' or > '9')
                return false;
        }

        return true;
    }

    public static void CheckNotRejected(string line)
    {
        if (IsReject(line))
            throw new DtcpPeerRejectedException("DTCP peer answered " + line);
    }
}

/// <summary>
/// Buffered newline-delimited line reader/writer. The stream is supplied per
/// call so this helper owns no disposable resource.
/// </summary>
internal sealed class DtcpLineBuffer
{
    private readonly byte[] _buffer = new byte[512];
    private int _start;
    private int _end;

    public string ReadLine(Stream stream, int maxLine)
    {
        while (true)
        {
            for (var index = _start; index < _end; index++)
            {
                if (_buffer[index] != (byte)'\n')
                    continue;
                var length = index - _start;
                if (length + 1 > maxLine)
                    throw new DtcpProtocolException("DTCP command line exceeds the local bound");
                var line = Encoding.ASCII.GetString(_buffer, _start, length);
                _start = index + 1;
                return line;
            }

            if (_end - _start > maxLine)
                throw new DtcpProtocolException(
                    "DTCP command line exceeds the local bound without a newline");
            if (_start > 0)
            {
                Array.Copy(_buffer, _start, _buffer, 0, _end - _start);
                _end -= _start;
                _start = 0;
            }
            if (_end >= _buffer.Length)
                throw new DtcpProtocolException("DTCP command line exceeds the local buffer");

            int read;
            try
            {
                read = stream.Read(_buffer, _end, _buffer.Length - _end);
            }
            catch (IOException error)
            {
                throw DtcpWireUtil.MapIo(error);
            }

            if (read <= 0)
                throw new DtcpEofException("DTCP channel closed before the expected line");
            _end += read;
        }
    }

    public void Write(Stream stream, byte[] data)
    {
        try
        {
            stream.Write(data, 0, data.Length);
            stream.Flush();
        }
        catch (IOException error)
        {
            throw DtcpWireUtil.MapIo(error);
        }
    }

    public void WriteToken(Stream stream, string token)
    {
        // One write keeps the token and its newline in one TCP segment; the
        // peer reads command lines by packet and would drop a split line.
        Write(stream, Encoding.ASCII.GetBytes(token + "\n"));
    }
}

/// <summary>
/// Initiator-side DTCP command channel over a TCP <see cref="Socket"/>.
///
/// Mirrors <c>send_dtcp.CommandChannelSender</c>: version line exchange,
/// session read, previewOK/confirm reads, the DFile server request, and the
/// DfileStartServerOk reply (DTCP-600 pins port 63127). Never authenticates,
/// binds identity, pairs, or opens a socket.
/// </summary>
public sealed class DtcpCommandSender : IDisposable
{
    private readonly NetworkStream _stream;
    private readonly DtcpLineBuffer _buffer = new();
    private readonly bool _peerVersionFirst;
    private readonly string _replyVersionLine;
    private readonly bool _allowSignedSession;
    private readonly bool _dtcp600FixedPort;

    private string _phase = "initial";
    private string? _peerVersionLine;
    private byte[]? _session;
    private int _dfilePort = -1;
    private bool _dfilePercent100;

    public DtcpCommandSender(
        Socket socket,
        bool peerVersionFirst = true,
        string replyVersionLine = DtcpProtocol.DtcpVersion600Line,
        bool allowSignedSession = false,
        bool dtcp600FixedPort = false,
        int readTimeoutMs = 0)
    {
        ArgumentNullException.ThrowIfNull(socket);
        if (replyVersionLine is not (DtcpProtocol.DtcpVersion600Line
            or DtcpProtocol.DtcpVersion900Line))
        {
            throw new ArgumentException(
                "replyVersionLine must be DtcpVersion600Line or DtcpVersion900Line",
                nameof(replyVersionLine));
        }

        _peerVersionFirst = peerVersionFirst;
        _replyVersionLine = replyVersionLine;
        _allowSignedSession = allowSignedSession;
        _dtcp600FixedPort = dtcp600FixedPort;
        _stream = new NetworkStream(socket, ownsSocket: false);
        if (readTimeoutMs > 0)
            _stream.ReadTimeout = readTimeoutMs;
    }

    public string Phase => _phase;
    public byte[]? Session => _session;
    public int DfilePort => _dfilePort;
    public string? PeerVersionLine => _peerVersionLine;
    public bool DfilePercent100Received => _dfilePercent100;
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;

    /// <summary>Network stream, exposed only to let callers tune read timeouts.</summary>
    public NetworkStream Stream => _stream;

    public DtcpPeerVersion ExchangeVersion()
    {
        RequirePhase("initial", "DTCP version exchange");
        try
        {
            string line;
            string order;
            if (_peerVersionFirst)
            {
                line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
                DtcpWireUtil.CheckNotRejected(line);
                if (!DtcpWireUtil.IsPeerVersionToken(line))
                    throw new DtcpProtocolException(
                        "Peer DTCP version line is outside the mirrored allowlist");
                _buffer.Write(_stream, Encoding.ASCII.GetBytes(_replyVersionLine));
                order = "read_then_reply";
            }
            else
            {
                _buffer.Write(_stream, Encoding.ASCII.GetBytes(_replyVersionLine));
                line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
                DtcpWireUtil.CheckNotRejected(line);
                if (!DtcpWireUtil.IsPeerVersionToken(line))
                    throw new DtcpProtocolException(
                        "Peer DTCP version line is outside the mirrored allowlist");
                order = "reply_then_read";
            }

            _peerVersionLine = line;
            _phase = "version";
            return new DtcpPeerVersion(line, order, true);
        }
        catch (DtcpException)
        {
            _phase = "failed";
            throw;
        }
    }

    public byte[] ReceiveSession()
    {
        RequirePhase("version", "DTCP session read");
        try
        {
            var line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
            DtcpWireUtil.CheckNotRejected(line);

            byte[] token;
            if (_allowSignedSession)
            {
                token = ValidateSignedSessionLine(line);
            }
            else
            {
                if (line.Length != DtcpProtocol.SessionBytes || !IsAsciiDigits(line))
                    throw new DtcpProtocolException(
                        "DTCP session line must be exactly four ASCII digits and a newline");
                token = Encoding.ASCII.GetBytes(line);
            }

            _session = token;
            _phase = "session";
            return _session;
        }
        catch (DtcpException)
        {
            _phase = "failed";
            throw;
        }
    }

    public void ReceivePreviewOk()
    {
        RequirePhase("session", "DTCP previewOK read");
        try
        {
            var line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
            DtcpWireUtil.CheckNotRejected(line);
            if (!string.Equals(line, DtcpProtocol.PreviewOkLine, StringComparison.Ordinal))
                throw new DtcpProtocolException("Expected the captured previewOK line");
            _phase = "preview_ok";
        }
        catch (DtcpException)
        {
            _phase = "failed";
            throw;
        }
    }

    public void ReceiveConfirm()
    {
        RequirePhase("preview_ok", "DTCP confirm read");
        try
        {
            var line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
            DtcpWireUtil.CheckNotRejected(line);
            if (!string.Equals(line, DtcpProtocol.ConfirmLine, StringComparison.Ordinal))
                throw new DtcpProtocolException("Expected the captured confirm line");
            _phase = "confirmed";
        }
        catch (DtcpException)
        {
            _phase = "failed";
            throw;
        }
    }

    public byte[] SendDfileRequest()
    {
        RequirePhase("confirmed", "DTCP dfile server request");
        try
        {
            _buffer.WriteToken(_stream, DtcpProtocol.DfileRequestLine);
        }
        catch (DtcpException)
        {
            _phase = "failed";
            throw;
        }
        _phase = "dfile_requested";
        return Encoding.ASCII.GetBytes(DtcpProtocol.DfileRequestLine + "\n");
    }

    /// <summary>Reads <c>Negotiate#&lt;port&gt;</c> (the DTCP-600 flow skips it).</summary>
    public int ReceiveNegotiate()
    {
        RequirePhase("dfile_requested", "DTCP Negotiate port read");
        try
        {
            var line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
            DtcpWireUtil.CheckNotRejected(line);
            const string prefix = "Negotiate#";
            if (!line.StartsWith(prefix, StringComparison.Ordinal))
                throw new DtcpProtocolException(
                    "DTCP Negotiate line must be exactly Negotiate#<port>");
            var digits = line[prefix.Length..];
            if (digits.Length is < 1 or > 5 || !IsAsciiDigits(digits))
                throw new DtcpProtocolException(
                    "DTCP Negotiate port must be 1..5 ASCII digits");
            var port = int.Parse(digits, System.Globalization.CultureInfo.InvariantCulture);
            if (port is < 1 or > 65535)
                throw new DtcpProtocolException("DTCP Negotiate port must be 1..65535");
            if (!string.Equals(port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    digits, StringComparison.Ordinal))
                throw new DtcpProtocolException(
                    "DTCP Negotiate port must use canonical decimal digits");
            _dfilePort = port;
            _phase = "negotiated";
            return port;
        }
        catch (DtcpException)
        {
            _phase = "failed";
            throw;
        }
    }

    /// <summary>
    /// Reads <c>DfileStartServerOk</c> and returns the DFile port. With
    /// <c>dtcp600FixedPort</c> it may be called right after the request and pins
    /// the port to <see cref="DtcpProtocol.Dtcp600FixedDfilePort"/> (63127).
    /// </summary>
    public int ReceiveStartOk()
    {
        if (_dtcp600FixedPort)
            RequirePhase("dfile_requested", "DTCP DfileStartServerOk read");
        else
            RequirePhase("negotiated", "DTCP DfileStartServerOk read");

        try
        {
            var line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
            DtcpWireUtil.CheckNotRejected(line);
            if (!string.Equals(line, DtcpProtocol.DfileStartOkLine, StringComparison.Ordinal))
                throw new DtcpProtocolException(
                    "Expected the captured DfileStartServerOk line");
        }
        catch (DtcpException)
        {
            _phase = "failed";
            throw;
        }

        if (_dtcp600FixedPort)
            _dfilePort = DtcpProtocol.Dtcp600FixedDfilePort;
        _phase = "started";
        return _dfilePort;
    }

    /// <summary>
    /// Blocks (bounded by <paramref name="timeout"/>) until the receiver sends
    /// <c>DfilePercent#100</c>. Intermediate <c>DfilePercent#&lt;n&gt;</c>
    /// progress lines are skipped; reject/cancel and EOF fail closed.
    /// </summary>
    public void WaitForDfilePercent100(TimeSpan timeout)
    {
        RequirePhase("started", "DTCP DfilePercent#100 wait");
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(
                nameof(timeout), "DTCP wait timeout must be a positive duration");

        var milliseconds = (int)Math.Min(int.MaxValue, Math.Ceiling(timeout.TotalMilliseconds));
        var previous = _stream.ReadTimeout;
        _stream.ReadTimeout = milliseconds;
        try
        {
            while (true)
            {
                var line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
                DtcpWireUtil.CheckNotRejected(line);
                if (string.Equals(line, DtcpProtocol.DfilePercent100Line,
                        StringComparison.Ordinal))
                {
                    _dfilePercent100 = true;
                    return;
                }
                if (line.StartsWith("DfilePercent#", StringComparison.Ordinal))
                    continue; // intermediate progress line
                throw new DtcpProtocolException(
                    "Unexpected line while waiting for DfilePercent#100: " + line);
            }
        }
        finally
        {
            _stream.ReadTimeout = previous;
        }
    }

    public void Dispose()
    {
        _stream.Dispose();
        GC.SuppressFinalize(this);
    }

    private static byte[] ValidateSignedSessionLine(string line)
    {
        // allowSignedSession accepts a plain four-digit token or a live signed
        // 32-bit decimal token (e.g. "-881978883"), matching the mirror.
        var token = Encoding.ASCII.GetBytes(line);
        if (!DtcpSession.IsValid(token) || token.Length > 12)
            throw new DtcpProtocolException(
                "DTCP signed session line must be an optional-sign decimal integer");
        return token;
    }

    private static bool IsAsciiDigits(string value)
    {
        foreach (var c in value)
        {
            if (c is < '0' or > '9')
                return false;
        }
        return true;
    }

    private void RequirePhase(string allowed, string action)
    {
        if (_phase == "failed")
            throw new DtcpStateException(
                "DTCP command channel already failed; construct a new exchange");
        if (!string.Equals(_phase, allowed, StringComparison.Ordinal))
            throw new DtcpStateException(
                action + " is not allowed in DTCP command phase " + _phase);
    }
}

/// <summary>
/// Initiator-side DTCP data channel over a TCP <see cref="Socket"/>. Writes one
/// frame: two-byte big-endian session length + session token + preview payload.
/// </summary>
public sealed class DtcpDataSender : IDisposable
{
    private readonly NetworkStream _stream;
    private readonly byte[] _session;
    private bool _used;

    public DtcpDataSender(Socket socket, byte[] session, int writeTimeoutMs = 0)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(session);
        if (!DtcpSession.IsValid(session))
            throw new ArgumentException(
                "DTCP data sender session must be a valid session token", nameof(session));
        _session = (byte[])session.Clone();
        _stream = new NetworkStream(socket, ownsSocket: false);
        if (writeTimeoutMs > 0)
            _stream.WriteTimeout = writeTimeoutMs;
    }

    public byte[] Session => _session;

    /// <summary>Writes exactly one preview frame; the permit is one-shot.</summary>
    public void SendPreview(byte[] preview)
    {
        ArgumentNullException.ThrowIfNull(preview);
        if (preview.Length == 0)
            throw new ArgumentException("DTCP preview must not be empty", nameof(preview));
        if (preview.Length > DtcpPreviewCodec.MaxPreview)
            throw new ArgumentException(
                "DTCP preview exceeds the local size limit", nameof(preview));
        if (_used)
            throw new DtcpStateException(
                "DTCP data sender already wrote its one preview frame");

        var decoded = DtcpPreviewCodec.ParsePreview(preview);
        if (decoded.Kind != 2)
            throw new DtcpProtocolException(
                "DTCP preview record kind must be the captured 2");

        var wire = EncodeDataFrame(_session, preview);
        _used = true;
        try
        {
            _stream.Write(wire, 0, wire.Length);
            _stream.Flush();
        }
        catch (IOException error)
        {
            throw DtcpWireUtil.MapIo(error);
        }
    }

    /// <summary>Builds the data-port frame (session length + session + preview).</summary>
    public static byte[] EncodeDataFrame(byte[] session, byte[] preview)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(preview);
        if (!DtcpSession.IsValid(session) || session.Length > DtcpProtocol.MaxSessionBytes)
            throw new ArgumentException(
                "DTCP data frame session token is invalid", nameof(session));
        if (preview.Length == 0)
            throw new ArgumentException("DTCP preview must not be empty", nameof(preview));

        var wire = new byte[2 + session.Length + preview.Length];
        BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(0, 2), (ushort)session.Length);
        session.CopyTo(wire, 2);
        preview.CopyTo(wire, 2 + session.Length);
        return wire;
    }

    public void Dispose()
    {
        _stream.Dispose();
        GC.SuppressFinalize(this);
    }
}

/// <summary>
/// Responder-side DTCP command channel over a TCP <see cref="Socket"/>. Sends
/// the version and session lines, and <b>always auto-sends</b> previewOK and
/// confirm (never a manual prompt) before answering the DFile request, the
/// DfileStartServerOk reply and the final DfilePercent#100. Not authentication.
/// </summary>
public sealed class DtcpCommandReceiver : IDisposable
{
    private readonly NetworkStream _stream;
    private readonly DtcpLineBuffer _buffer = new();

    public DtcpCommandReceiver(Socket socket, int readTimeoutMs = 0)
    {
        ArgumentNullException.ThrowIfNull(socket);
        _stream = new NetworkStream(socket, ownsSocket: false);
        if (readTimeoutMs > 0)
            _stream.ReadTimeout = readTimeoutMs;
    }

    /// <summary>Sends our version line first, then reads and validates the peer reply.</summary>
    public string RespondVersion(string versionLine = DtcpProtocol.DtcpVersion900Line)
    {
        ArgumentNullException.ThrowIfNull(versionLine);
        if (versionLine is not (DtcpProtocol.DtcpVersion600Line
            or DtcpProtocol.DtcpVersion900Line))
        {
            throw new ArgumentException(
                "versionLine must be DtcpVersion600Line or DtcpVersion900Line",
                nameof(versionLine));
        }

        _buffer.Write(_stream, Encoding.ASCII.GetBytes(versionLine));
        var line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
        DtcpWireUtil.CheckNotRejected(line);
        if (!DtcpWireUtil.IsPeerVersionToken(line))
            throw new DtcpProtocolException(
                "Peer DTCP version line is outside the mirrored allowlist");
        return line;
    }

    /// <summary>Sends the four-digit (default <c>1234</c>) session line.</summary>
    public byte[] SendSession(byte[]? session = null)
    {
        session ??= Encoding.ASCII.GetBytes("1234");
        if (!DtcpSession.IsValid(session) || session.Length > DtcpProtocol.MaxSessionBytes)
            throw new ArgumentException(
                "DTCP session token is invalid", nameof(session));
        var wire = new byte[session.Length + 1];
        session.CopyTo(wire, 0);
        wire[^1] = (byte)'\n';
        // One write keeps the four-digit token and its newline in one TCP
        // segment, exactly like the verified command_listener.sendall(session).
        _buffer.Write(_stream, wire);
        return session;
    }

    public void SendPreviewOk() => _buffer.WriteToken(_stream, DtcpProtocol.PreviewOkLine);

    public void SendConfirm() => _buffer.WriteToken(_stream, DtcpProtocol.ConfirmLine);

    /// <summary>Automatic previewOK + confirm; there is no manual confirmation path.</summary>
    public void AcknowledgePreview()
    {
        SendPreviewOk();
        // A short gap keeps previewOK and confirm as two independent command
        // messages on the peer, never coalesced into one recv().
        Thread.Sleep(20);
        SendConfirm();
    }

    /// <summary>Reads <c>dfileCreateSocketServerReq</c>.</summary>
    public string ReceiveDfileRequest()
    {
        var line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
        DtcpWireUtil.CheckNotRejected(line);
        if (!string.Equals(line, DtcpProtocol.DfileRequestLine, StringComparison.Ordinal))
            throw new DtcpProtocolException(
                "Expected the captured dfileCreateSocketServerReq line");
        return line;
    }

    public void SendDfileStartOk() => _buffer.WriteToken(_stream, DtcpProtocol.DfileStartOkLine);

    /// <summary>
    /// Writes the captured <c>Negotiate#&lt;port&gt;\n</c> line in one send.
    /// The negotiated port is the actually bound DFile UDP port.
    /// </summary>
    public void SendDfileNegotiate(int port)
    {
        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port), "DFile port is invalid");
        var line = "Negotiate#" + port.ToString(CultureInfo.InvariantCulture) + "\n";
        _buffer.Write(_stream, Encoding.ASCII.GetBytes(line));
    }

    public void SendDfilePercent100()
        => _buffer.WriteToken(_stream, DtcpProtocol.DfilePercent100Line);

    public void SendDfileFinishOk()
        => _buffer.WriteToken(_stream, DtcpProtocol.DfileFinishOkLine);

    public void SendFinishOk()
        => _buffer.WriteToken(_stream, DtcpProtocol.FinishOkLine);

    /// <summary>
    /// Best-effort completion handshake for peers that send <c>finish</c>
    /// after <c>DfilePercent#100</c>/<c>DfileFinishOk</c> and wait for
    /// <c>finishOK</c> before reporting success on the phone UI.
    /// </summary>
    public void TryRespondToPeerFinish(int timeoutMs = 1500)
    {
        try
        {
            _stream.ReadTimeout = timeoutMs;
            var line = _buffer.ReadLine(_stream, DtcpProtocol.MaxCommandLine);
            if (string.Equals(line, DtcpProtocol.FinishLine, StringComparison.Ordinal))
            {
                SendFinishOk();
            }
        }
        catch
        {
            // Peer already closed after DfilePercent#100 or timed out; batch is already saved.
        }
    }

    public void Dispose()
    {
        _stream.Dispose();
        GC.SuppressFinalize(this);
    }
}

/// <summary>
/// Responder-side DTCP data channel over a TCP <see cref="Socket"/>. Reads one
/// frame (session length + session + preview) and strictly parses the preview.
/// </summary>
public sealed class DtcpDataReceiver : IDisposable
{
    private readonly NetworkStream _stream;

    public DtcpDataReceiver(Socket socket, int readTimeoutMs = 0)
    {
        ArgumentNullException.ThrowIfNull(socket);
        _stream = new NetworkStream(socket, ownsSocket: false);
        if (readTimeoutMs > 0)
            _stream.ReadTimeout = readTimeoutMs;
    }

    /// <summary>Reads and parses one preview frame, verifying the session token.</summary>
    public DtcpDataFrameData ReceivePreview(byte[]? expectedSession = null)
    {
        Span<byte> header = stackalloc byte[2];
        ReadExactly(header);
        var sessionLength = (header[0] << 8) | header[1];
        if (sessionLength is < 1 or > DtcpProtocol.MaxSessionBytes)
            throw new DtcpProtocolException(
                "DTCP data frame session-length field is outside the local bound");

        var session = new byte[sessionLength];
        ReadExactly(session);

        // The peer may append a newline to the four-digit token; compare only
        // the token bytes.
        var trimmedLength = sessionLength;
        while (trimmedLength > 0 &&
               (session[trimmedLength - 1] is (byte)'\r' or (byte)'\n'))
        {
            trimmedLength--;
        }

        if (trimmedLength != sessionLength)
        {
            var trimmed = new byte[trimmedLength];
            Array.Copy(session, trimmed, trimmedLength);
            session = trimmed;
        }

        if (!DtcpSession.IsValid(session))
            throw new DtcpProtocolException("DTCP data frame session token is invalid");
        if (expectedSession is not null && !session.AsSpan().SequenceEqual(expectedSession))
            throw new DtcpProtocolException(
                "DTCP data frame session token does not match the command session"
                + " (gotLen=" + session.Length.ToString(CultureInfo.InvariantCulture)
                + " expLen=" + expectedSession.Length.ToString(CultureInfo.InvariantCulture)
                + ")");

        var accumulated = new List<byte>(256);
        var previewLength = 0;
        while (true)
        {
            // Fast path: the captured PreviewReader layout is fully present.
            // TryMeasurePreview can raise DtcpCodecException for a structurally
            // recognised but out-of-bound payload; treat that as "not measured"
            // so it falls through to the idle/fallback path instead of aborting
            // an otherwise valid inbound share.
            bool measured;
            try
            {
                measured = DtcpPreviewCodec.TryMeasurePreview(
                        accumulated.ToArray(), out previewLength)
                    && accumulated.Count >= previewLength;
            }
            catch (DtcpCodecException)
            {
                measured = false;
            }

            if (measured)
            {
                // The live Mate 80 appends trailing metadata after the preview
                // structure; decode only the measured prefix.
                break;
            }

            if (accumulated.Count > DtcpPreviewCodec.MaxPreview)
                throw new DtcpProtocolException(
                    "DTCP data-frame preview exceeds the local size limit");

            // Once at least one preview byte has arrived but the captured layout
            // does not measure, the peer may have sent a preview variant whose
            // layout differs from PreviewReader and is now idle waiting for our
            // previewOK. Never block for the full diagnostic timeout: a 500 ms
            // idle poll on the same socket detects that state.
            if (accumulated.Count > 0
                && !_stream.Socket.Poll(500_000, SelectMode.SelectRead))
            {
                return UnrecognizedPreviewFallback(session);
            }

            var chunk = new byte[1024];
            var read = ReadUpTo(chunk);
            if (read <= 0)
            {
                // The peer closed the data channel after sending a preview we
                // could not measure under the captured layout. Fall back cleanly
                // when some preview bytes already arrived; otherwise fail EOF.
                if (accumulated.Count > 0)
                    return UnrecognizedPreviewFallback(session);
                throw new DtcpEofException(
                    "DTCP data channel closed before a complete preview");
            }
            for (var index = 0; index < read; index++)
                accumulated.Add(chunk[index]);
        }

        var previewBytes = new byte[previewLength];
        for (var index = 0; index < previewLength; index++)
            previewBytes[index] = accumulated[index];
        try
        {
            var preview = DtcpPreviewCodec.ParsePreview(previewBytes);
            if (preview.Kind is not (1 or 2 or 3))
                throw new DtcpProtocolException(
                    "DTCP data-frame preview record kind must be one of the captured 1/2/3");
            return new DtcpDataFrameData(session, preview);
        }
        catch (DtcpCodecException)
        {
            // An unrecognised HarmonyOS preview variant: the bytes were fully
            // received, so fall back instead of aborting the inbound share.
            return UnrecognizedPreviewFallback(session);
        }
    }

    /// <summary>
    /// Fallback frame for a preview whose layout differs from the captured
    /// PreviewReader mirror (e.g. a newer Mate 80 preview variant). The real file
    /// names and sizes arrive later in the DFile KindHeader, and ShareReceiveEngine
    /// auto-accepts ALL inbound shares without reading parsed preview fields
    /// (D-001), so an empty kind=2 placeholder lets the caller reply
    /// previewOK + confirm immediately instead of hanging for the timeout. Not
    /// authentication; carries no peer identity.
    /// </summary>
    private static DtcpDataFrameData UnrecognizedPreviewFallback(byte[] session) =>
        new(
            session,
            new DtcpPreview(
                PrefixU64: 0,
                PrefixU32: 0,
                Kind: 2,
                RecordFields: Array.Empty<byte[]>(),
                Extra: Array.Empty<byte>(),
                RecordValueU64: 0,
                RecordValueU32: 0,
                Blob: Array.Empty<byte>(),
                Entries: Array.Empty<DtcpPreviewEntry>()));

    private int ReadUpTo(Span<byte> destination)
    {
        // Span-sized reads never over-read past a frame boundary, so no
        // separate buffering is needed here.
        int read;
        try
        {
            read = _stream.Read(destination);
        }
        catch (IOException error)
        {
            throw DtcpWireUtil.MapIo(error);
        }
        return read < 0 ? 0 : read;
    }

    private void ReadExactly(Span<byte> destination)
    {
        var offset = 0;
        while (offset < destination.Length)
        {
            var read = ReadUpTo(destination[offset..]);
            if (read == 0)
                throw new DtcpEofException("DTCP data channel closed before the frame header");
            offset += read;
        }
    }

    public void Dispose()
    {
        _stream.Dispose();
        GC.SuppressFinalize(this);
    }
}
