using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Fenxiang.Core.Protocol;

/// <summary>
/// DFile wire constants and frame codec, mirrored 1:1 from the reference Python
/// mirror's DFile send, receive and probe modules.
///
/// <para>
/// The DFile frame header is the packed upstream <c>DFileFrameHeader</c>:
/// <c>uint8 type; uint8 flag; uint16 sessionId; uint16 transId; uint16 length</c>
/// (see <c>nstackx_dfile_frame.h</c>, <c>#pragma pack(push, 1)</c>), i.e. 8 bytes
/// big-endian and identical to the Python <c>!BBHHH</c> struct. The "file info"
/// record (<c>uint16 fileId; uint64 fileSize; uint16 fileNameLength</c>,
/// <c>!HQH</c>) is separately 12 bytes; it is NOT the frame header.
/// </para>
///
/// <para>
/// None of this authenticates a peer, proves pairing, or completes identity
/// binding. The senders/receivers move frames only; every credential is
/// caller-supplied and all results carry <c>ProtocolComplete</c> alone.
/// </para>
/// </summary>
public static class DfileProtocol
{
    // ----- Frame header -----

    /// <summary>
    /// Size of the packed <c>DFileFrameHeader</c> (<c>!BBHHH</c> = 8 bytes:
    /// type u8, flag u8, sessionId u16, transId u16, payloadLength u16).
    /// </summary>
    public const int FrameHeaderSize = 8;

    /// <summary>Fixed part of one file record (<c>!HQH</c> = 12 bytes).</summary>
    public const int FileInfoSize = 12;

    /// <summary>Data block sub-header (<c>!HI</c> = 6 bytes: fileId u16, sequence u32).</summary>
    public const int FileDataHeaderSize = 6;

    // ----- Frame kinds (upstream DFileFrameType) -----

    public const byte KindHeader = 1;
    public const byte KindHeaderAck = 2;
    public const byte KindData = 4;
    public const byte KindDataAck = 5;
    public const byte KindDone = 6;
    public const byte KindFinish = 7;
    public const byte KindSetting = 8;
    public const byte KindRst = 9;
    public const byte KindFlowControl = 10;
    public const byte KindControl = 11;
    public const byte KindPeerDown = 12;
    public const byte KindBackPressure = 13;

    // ----- Setting negotiation -----

    /// <summary>Frozen 108-byte setting envelope (8-byte header + 100-byte payload).</summary>
    public const int SettingFrameSize = 108;

    /// <summary>Bounded extended setting envelope upper bound (live Mate 80 was 111 B).</summary>
    public const int MaxExtendedSettingFrameSize = 256;

    public const int ConnTypeUdp = 1;
    public const int ConnTypeTcp = 0;
    public const int SettingDeclared = 100;
    public const int SettingVersion = 1;

    // ----- Transfer bounds (mirror dfile_send.py / dfile_receive.py) -----

    public const int MinMtu = 64;
    public const int MaxMtu = 14720;
    public const int MaxFileCount = 500;
    public const long MaxFileSize = 0x7FFFFFFFFF;
    public const int MaxNameBytes = 256;

    /// <summary>Single-path DFile frames use session ID zero.</summary>
    public const uint SessionId = 0;

    /// <summary>Maximum UDP datagram this codec will read (matches a u16 length + header).</summary>
    internal const int MaxDatagram = 65535;

    /// <summary>Maps a DFile setting <c>conn_type</c> to an explicit transport name.</summary>
    public static string TransportNameForConnType(int connType) => connType switch
    {
        ConnTypeUdp => "udp",
        ConnTypeTcp => "tcp",
        _ => throw new DfileSettingException(
            $"Unsupported DFile conn_type {connType}; refusing a silent transport fallback"),
    };
}

/// <summary>Base class for every local DFile failure; all paths fail closed.</summary>
public class DfileException : Exception
{
    public DfileException(string message) : base(message)
    {
    }

    public DfileException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>A frame or file listing is outside the mirrored DFile layout.</summary>
public sealed class DfileProtocolException : DfileException
{
    public DfileProtocolException(string message) : base(message)
    {
    }

    public DfileProtocolException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>The setting request/reply is outside the mirrored 108-byte layout.</summary>
public class DfileSettingException : DfileException
{
    public DfileSettingException(string message) : base(message)
    {
    }

    public DfileSettingException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>A caller asked for a step outside the current sender/receiver phase.</summary>
public sealed class DfileStateException : DfileException
{
    public DfileStateException(string message) : base(message)
    {
    }
}

/// <summary>An explicit diagnostic timeout elapsed; never a product short limit.</summary>
public sealed class DfileTimeoutException : DfileException
{
    public DfileTimeoutException(string message) : base(message)
    {
    }

    public DfileTimeoutException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>The UDP transport failed while moving frames.</summary>
public sealed class DfileTransportException : DfileException
{
    public DfileTransportException(string message) : base(message)
    {
    }

    public DfileTransportException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>An incoming file name could not be reduced to a safe name.</summary>
public sealed class DfileSecurityException : DfileException
{
    public DfileSecurityException(string message) : base(message)
    {
    }
}

/// <summary>Decoded setting reply: negotiated MTU, conn_type and transport name.</summary>
public sealed record DfileSettingReply(int Mtu, int ConnType, string Transport, int Version);

/// <summary>One decoded DFile frame (payload excludes the 8-byte header).</summary>
public readonly record struct DfileFrame(byte Kind, byte Flag, uint SessionId, ushort TransId, byte[] Payload);

/// <summary>Per-file result returned by <see cref="DfileUdpSender"/>.</summary>
public sealed record DfileSendFile(int FileId, string Name, long Size, string Sha256Hex);

/// <summary>Batch result returned by <see cref="DfileUdpSender"/>; not authentication.</summary>
public sealed record DfileSendResult(
    ushort TransId, int Mtu, IReadOnlyList<DfileSendFile> Files, bool ProtocolComplete);

/// <summary>Per-file result returned by <see cref="DfileUdpReceiver"/>.</summary>
public sealed record DfileReceivedFile(string FinalPath, string FileName, long Size, string Sha256Hex);

/// <summary>Batch result returned by <see cref="DfileUdpReceiver"/>; not authentication.</summary>
public sealed record DfileReceiveResult(
    ushort TransId, IReadOnlyList<DfileReceivedFile> Files, bool ProtocolComplete);

/// <summary>
/// Stateless codec for the DFile setting envelope and frame header. It mirrors
/// <c>dfile_send.setting_request_frame</c>, <c>dfile_send.parse_setting_reply</c>
/// and <c>dfile_send._frame</c> byte for byte.
/// </summary>
public static class DfileFrameCodec
{
    /// <summary>Builds the 108-byte DFile setting request (mirrors dfile_send.py).</summary>
    public static byte[] BuildSettingRequest(int mtu = 1472, int connType = DfileProtocol.ConnTypeUdp)
        => BuildSetting(mtu, connType);

    /// <summary>Builds the 108-byte DFile setting reply (same layout as the request).</summary>
    public static byte[] BuildSettingReply(int mtu = 1472, int connType = DfileProtocol.ConnTypeUdp)
        => BuildSetting(mtu, connType);

    private static byte[] BuildSetting(int mtu, int connType)
    {
        if (mtu is < DfileProtocol.MinMtu or > DfileProtocol.MaxMtu)
        {
            throw new DfileSettingException(
                $"DFile setting MTU must be in {DfileProtocol.MinMtu}..{DfileProtocol.MaxMtu}");
        }

        _ = DfileProtocol.TransportNameForConnType(connType);

        // 8-byte packed frame header (type=8, flag=0, session=0, trans=0, len=100)
        // followed by a 100-byte payload, exactly like dfile_send.setting_request_frame.
        var frame = new byte[DfileProtocol.SettingFrameSize];
        frame[0] = DfileProtocol.KindSetting; // 0x08
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(6, 2), DfileProtocol.SettingDeclared);
        // Payload: !HHIIIII(mtu, conn_type, version, 0, 0, 0, 4) + 64 zero + 4 zero + !II(0,0)
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(8, 2), (ushort)mtu);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(10, 2), (ushort)connType);
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(12, 4), DfileProtocol.SettingVersion);
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(28, 4), 4u);
        return frame;
    }

    /// <summary>
    /// Strictly validates a setting reply and returns the negotiated
    /// <c>(mtu, conn_type, transport)</c>. Mirrors
    /// <c>dfile_send.parse_setting_reply</c>. With <paramref name="allowExtendedSetting"/>
    /// a bounded 108..256-byte live reply (Mate 80: 111 B, declared 103) is accepted;
    /// the declared length must still match the frame.
    /// </summary>
    public static DfileSettingReply ParseSettingReply(byte[] reply, bool allowExtendedSetting = true)
    {
        ArgumentNullException.ThrowIfNull(reply);

        if (allowExtendedSetting)
        {
            const int minSettingFrameSize = 16; // 8-byte header + mtu(2) + connType(2) + version(4)
            if (reply.Length is < minSettingFrameSize
                or > DfileProtocol.MaxExtendedSettingFrameSize)
            {
                throw new DfileSettingException(
                    $"DFile setting reply length {reply.Length} is outside the extended "
                    + $"{minSettingFrameSize}..{DfileProtocol.MaxExtendedSettingFrameSize}-byte envelope");
            }
        }
        else if (reply.Length != DfileProtocol.SettingFrameSize)
        {
            throw new DfileSettingException(
                $"DFile setting reply must be the mirrored {DfileProtocol.SettingFrameSize}-byte frame");
        }

        // Header must be 08 00 00 00 00 00 (type=8, flag=0, session=0, transId=0).
        if (reply[0] != 0x08
            || reply[1] != 0
            || reply[2] != 0
            || reply[3] != 0
            || reply[4] != 0
            || reply[5] != 0)
        {
            throw new DfileSettingException(
                "DFile setting reply header is not the mirrored 08 00 header");
        }

        var declared = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6, 2));
        if (allowExtendedSetting)
        {
            if (declared != reply.Length - DfileProtocol.FrameHeaderSize)
            {
                throw new DfileSettingException(
                    "DFile setting reply declared length does not match the extended frame");
            }
        }
        else if (declared != DfileProtocol.SettingDeclared
                 || declared != reply.Length - DfileProtocol.FrameHeaderSize)
        {
            throw new DfileSettingException(
                "DFile setting reply declared length is not the mirrored 100");
        }

        var mtu = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(8, 2));
        var connType = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(10, 2));
        var version = BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(12, 4));

        if (mtu is < DfileProtocol.MinMtu or > DfileProtocol.MaxMtu)
        {
            throw new DfileSettingException(
                $"DFile setting MTU {mtu} is outside {DfileProtocol.MinMtu}..{DfileProtocol.MaxMtu}");
        }

        if (version is < 1 or > 4)
        {
            throw new DfileSettingException($"Unsupported DFile setting version: {version}");
        }

        var transport = DfileProtocol.TransportNameForConnType(connType);
        return new DfileSettingReply(mtu, connType, transport, (int)version);
    }

    /// <summary>
    /// Encodes one complete DFile frame: 8-byte header + payload, big-endian.
    /// Mirrors <c>dfile_send._frame</c> (which pins session ID to zero).
    /// </summary>
    public static byte[] EncodeFrame(
        byte kind, byte flag, uint sessionId, ushort transId, ReadOnlySpan<byte> payload)
    {
        if (sessionId > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(sessionId), "DFile session ID must fit 16 bits");
        if (payload.Length > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(payload), "DFile payload length must fit 16 bits");

        var frame = new byte[DfileProtocol.FrameHeaderSize + payload.Length];
        frame[0] = kind;
        frame[1] = flag;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(2, 2), (ushort)sessionId);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(4, 2), transId);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(6, 2), (ushort)payload.Length);
        payload.CopyTo(frame.AsSpan(DfileProtocol.FrameHeaderSize));
        return frame;
    }

    /// <summary>
    /// Decodes one complete DFile datagram. The length field must agree with the
    /// datagram size; the session (and, when supplied, transaction) must match.
    /// Mirrors <c>dfile_send._read_frame</c> / <c>DfileTransport._parse_received</c>.
    /// </summary>
    public static DfileFrame DecodeFrame(
        ReadOnlySpan<byte> datagram, ushort? expectedTransId = null,
        uint expectedSessionId = DfileProtocol.SessionId)
    {
        if (datagram.Length < DfileProtocol.FrameHeaderSize)
            throw new DfileProtocolException("DFile frame is truncated");

        var kind = datagram[0];
        var flag = datagram[1];
        var sessionId = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(2, 2));
        var transId = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(4, 2));
        var length = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(6, 2));

        if (datagram.Length != DfileProtocol.FrameHeaderSize + length)
            throw new DfileProtocolException("DFile frame length field disagrees with its datagram");
        if (sessionId != expectedSessionId)
            throw new DfileProtocolException("DFile peer returned a different session");
        if (expectedTransId is { } expected && transId != expected)
            throw new DfileProtocolException("DFile peer returned a different transaction");

        return new DfileFrame(kind, flag, sessionId, transId, datagram[DfileProtocol.FrameHeaderSize..].ToArray());
    }

    /// <summary>
    /// Splits a batch into DFile header pages sized to the negotiated MTU.
    /// Mirrors <c>dfile_send._header_pages</c>: each page carries the repeated
    /// node count followed by as many 12-byte file records as fit.
    /// </summary>
    internal static List<byte[]> BuildHeaderPages(
        IReadOnlyList<(int FileId, long Size, byte[] NameBytes)> files, ushort transId, int mtu)
    {
        var payloadCapacity = mtu - DfileProtocol.FrameHeaderSize;
        var pageCapacity = payloadCapacity - 2; // nodeNumber repeats on every page
        if (pageCapacity <= 0)
            throw new DfileProtocolException("DFile MTU is too small for a header page");

        var pages = new List<byte[]>();
        var current = new List<byte>();
        foreach (var file in files)
        {
            var record = new byte[DfileProtocol.FileInfoSize + file.NameBytes.Length];
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(0, 2), (ushort)file.FileId);
            BinaryPrimitives.WriteUInt64BigEndian(record.AsSpan(2, 8), (ulong)file.Size);
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(10, 2), (ushort)file.NameBytes.Length);
            file.NameBytes.CopyTo(record.AsSpan(DfileProtocol.FileInfoSize));

            if (record.Length > pageCapacity)
                throw new DfileProtocolException(
                    $"File name cannot fit in the negotiated DFile MTU: {file.FileId}");

            if (current.Count > 0 && current.Count + record.Length > pageCapacity)
            {
                pages.Add(EncodeHeaderPage(files.Count, current, transId));
                current = new List<byte>();
            }

            current.AddRange(record);
        }

        if (current.Count > 0)
            pages.Add(EncodeHeaderPage(files.Count, current, transId));

        return pages;
    }

    private static byte[] EncodeHeaderPage(int nodeCount, List<byte> records, ushort transId)
    {
        var payload = new byte[2 + records.Count];
        BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(0, 2), (ushort)nodeCount);
        records.CopyTo(payload, 2);
        return EncodeFrame(DfileProtocol.KindHeader, 0, DfileProtocol.SessionId, transId, payload);
    }
}

/// <summary>
/// Initiator-side DFile batch sender over an already-connected UDP socket.
///
/// Mirrors the frame sequence of <c>dfile_send.send_files_over_transport</c>
/// for the UDP transport: setting negotiation (skipping up to 8 kind-11 control
/// frames), type-1 header pages, type-2 per-file confirmations (skipping up to
/// 32 kind-5/11 control frames), streaming type-4 data blocks with a running
/// SHA-256, type-6 completion (skipping late type-2 confirmations and control
/// frames), then type-7. Every result is <c>ProtocolComplete</c> only; the
/// sender never authenticates, pairs, or publishes.
/// </summary>
public sealed class DfileUdpSender
{
    private readonly Socket _socket;
    private readonly Action<string>? _onTrace;
    private readonly byte[] _recvBuffer = new byte[DfileProtocol.MaxDatagram];
    private byte[]? _earlyDoneDatagram;

    [DllImport("winmm.dll", ExactSpelling = true)]
    private static extern uint timeBeginPeriod(uint uPeriod);

    [DllImport("winmm.dll", ExactSpelling = true)]
    private static extern uint timeEndPeriod(uint uPeriod);

    /// <param name="socket">A UDP socket already <c>Connect</c>ed to the peer.</param>
    /// <param name="peerIp">The exact expected IPv4 peer address.</param>
    /// <param name="timeoutMs">Explicit diagnostic receive timeout (0 = no timeout).</param>
    /// <param name="onTrace">Optional telemetry sink for periodic transfer statistics.</param>
    public DfileUdpSender(Socket socket, string peerIp, int timeoutMs = 20000, Action<string>? onTrace = null)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(peerIp);

        if (socket.SocketType != SocketType.Dgram)
            throw new ArgumentException("DfileUdpSender requires a UDP datagram socket", nameof(socket));

        if (!IPAddress.TryParse(peerIp, out var address)
            || address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("An explicit IPv4 DFile peer address is required", nameof(peerIp));
        }

        var octets = address.GetAddressBytes();
        var multicast = octets[0] is >= 224 and <= 239;
        var broadcast = octets[0] == 255 && octets[1] == 255 && octets[2] == 255 && octets[3] == 255;
        if (address.Equals(IPAddress.Any) || multicast || broadcast)
            throw new ArgumentException(
                "DFile peer must be an explicit unicast IPv4 address", nameof(peerIp));

        IPEndPoint? remote;
        try
        {
            remote = socket.RemoteEndPoint as IPEndPoint;
        }
        catch (SocketException)
        {
            remote = null;
        }

        if (remote is null || !remote.Address.Equals(address))
            throw new ArgumentException(
                "The UDP socket must already be connected to the selected DFile peer", nameof(socket));

        _socket = socket;
        _onTrace = onTrace;
        try
        {
            _socket.SendBufferSize = 8 * 1024 * 1024;
            _socket.ReceiveBufferSize = 8 * 1024 * 1024;
        }
        catch
        {
            // Best effort: the OS may cap the requested socket buffers.
        }

        if (timeoutMs > 0)
            _socket.ReceiveTimeout = timeoutMs;
    }

    /// <summary>Sends one complete multi-file batch and returns per-file SHA-256.</summary>
    public DfileSendResult SendFiles(IReadOnlyList<string> paths, ushort transId)
    {
        ArgumentNullException.ThrowIfNull(paths);
        if (transId == 0)
            throw new ArgumentException("DFile transaction ID must come from the active session", nameof(transId));

        var files = PrepareFiles(paths);
        _earlyDoneDatagram = null;

        // 1) Setting negotiation. Non-setting probes/controls are skipped without a
        // count cap; the socket ReceiveTimeout bounds the wait.
        SendDatagram(DfileFrameCodec.BuildSettingRequest());
        byte[]? settingReply = null;
        while (settingReply is null)
        {
            var datagram = ReceiveDatagram();
            if (datagram.Length < DfileProtocol.FrameHeaderSize)
                continue;

            var kind = datagram[0];
            if (kind == DfileProtocol.KindRst)
                throw new DfileProtocolException("DFile peer sent RST");
            if (kind != DfileProtocol.KindSetting)
                continue;

            settingReply = datagram;
        }

        var setting = DfileFrameCodec.ParseSettingReply(settingReply, allowExtendedSetting: true);
        if (setting.ConnType != DfileProtocol.ConnTypeUdp)
        {
            throw new DfileSettingException(
                $"DfileUdpSender requires conn_type={DfileProtocol.ConnTypeUdp}, peer selected {setting.ConnType}");
        }

        var mtu = setting.Mtu;

        // 2) Header pages, then wait for the full per-file confirmation set.
        var pages = DfileFrameCodec.BuildHeaderPages(
            files.Select(f => (f.FileId, f.Size, f.NameBytes)).ToList(), transId, mtu);
        foreach (var page in pages)
            SendDatagram(page);

        var expectedIds = new HashSet<int>(files.Select(f => f.FileId));
        var confirmedIds = new HashSet<int>();
        while (!confirmedIds.SetEquals(expectedIds))
        {
            var frame = ReceiveFrame(transId, DfileProtocol.KindHeaderAck);
            var received = ParseIdList(frame);
            if (received.Count == 0 || !received.All(expectedIds.Contains))
                throw new DfileProtocolException("DFile header confirmation contains an unknown file ID");
            confirmedIds.UnionWith(received);
        }

        // 3) Stream type-4 data blocks with a running SHA-256 per file.
        var blockSize = mtu - DfileProtocol.FrameHeaderSize - DfileProtocol.FileDataHeaderSize;
        if (blockSize <= 0)
            throw new DfileProtocolException("DFile MTU is too small for a data block");

        // Indexed by file ID so a type-5 DataAck can be validated and answered
        // with byte-exact retransmissions for as long as SendFiles runs.
        var filesById = files.ToDictionary(f => f.FileId);
        var digestById = new Dictionary<int, string>();

        // Adaptive AIMD pacing with a smooth token bucket. Request 1 ms timer
        // resolution for the duration of SendFiles so Thread.Sleep does not
        // oversleep by ~15 ms per tick on Windows' default 15.6 ms clock.
        var highResTimer = false;
        if (OperatingSystem.IsWindows())
        {
            try
            {
                highResTimer = timeBeginPeriod(1) == 0;
            }
            catch
            {
                highResTimer = false;
            }
        }

        try
        {
            double rateBytesPerSec = 16.0 * 1024 * 1024;
            const double MinRateBytesPerSec = 1.5 * 1024 * 1024;
            const double MaxRateBytesPerSec = 65.0 * 1024 * 1024;
            long lastBackoffTick = 0;
            const int PaceCheckBlocks = 32;
            var paceWatch = Stopwatch.StartNew();
            var lastRefillSec = 0.0;
            double tokenBytes = 256.0 * 1024.0;
            var cleanWatch = Stopwatch.StartNew();
            var sentBlocks = 0;
            long totalSentBytes = 0;
            long ackCount = 0;
            long retryBlocks = 0;
            long otherKinds = 0;
            var traceWatch = Stopwatch.StartNew();

            // One reusable frame for every data block: the 8-byte DFile header,
            // the 6-byte (fileId, sequence) sub-header and the block payload are
            // written in place, then the exact span is sent. No per-packet arrays.
            const int dataOffset = DfileProtocol.FrameHeaderSize + DfileProtocol.FileDataHeaderSize;
            var frameBuffer = new byte[dataOffset + blockSize];

            foreach (var file in files)
            {
                CheckIdentity(file);
                using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                using (var source = new FileStream(
                           file.Path, FileMode.Open, FileAccess.Read, FileShare.Read,
                           bufferSize: 1024 * 1024, FileOptions.SequentialScan))
                {
                    long remaining = file.Size;
                    uint sequence = 0;
                    while (remaining > 0)
                    {
                        var take = (int)Math.Min(blockSize, remaining);
                        ReadExactly(source, frameBuffer.AsSpan(dataOffset, take));
                        var last = take == remaining;
                        var flag = last ? (byte)3 : (sequence == 0 ? (byte)0 : (byte)1);

                        WriteDataFrameHeader(
                            frameBuffer, flag, transId, file.FileId, sequence,
                            DfileProtocol.FileDataHeaderSize + take);
                        SendDatagram(frameBuffer.AsSpan(0, dataOffset + take));
                        hasher.AppendData(frameBuffer.AsSpan(dataOffset, take));
                        tokenBytes -= take;
                        totalSentBytes += take;
                        remaining -= take;
                        sequence++;
                        sentBlocks++;

                        // Every ~46 KB: consume the phone's DataAcks so mid-transfer
                        // drops on a multi-GB file are retransmitted immediately,
                        // then apply smooth token-bucket pacing.
                        if (sentBlocks % PaceCheckBlocks == 0)
                        {
                            DrainAvailableAcks(
                                transId, filesById, blockSize,
                                ref rateBytesPerSec, MinRateBytesPerSec, cleanWatch,
                                ref lastBackoffTick,
                                ref ackCount, ref retryBlocks, ref otherKinds);

                            // Every clean 0.5 s: ramp up smoothly toward link capacity.
                            if (cleanWatch.Elapsed.TotalSeconds >= 0.5
                                && rateBytesPerSec < MaxRateBytesPerSec)
                            {
                                rateBytesPerSec = Math.Min(
                                    MaxRateBytesPerSec, rateBytesPerSec + (3.0 * 1024 * 1024));
                                cleanWatch.Restart();
                            }

                            var nowSec = paceWatch.Elapsed.TotalSeconds;
                            var deltaSec = nowSec - lastRefillSec;
                            lastRefillSec = nowSec;
                            var maxBurst = Math.Max(256.0 * 1024.0, rateBytesPerSec * 0.05);
                            tokenBytes = Math.Min(maxBurst, tokenBytes + (deltaSec * rateBytesPerSec));

                            if (tokenBytes < 0.0)
                            {
                                var waitMs = (-tokenBytes) * 1000.0 / rateBytesPerSec;
                                if (waitMs >= 2.0)
                                {
                                    Thread.Sleep((int)Math.Min(waitMs - 1.0, 100.0));
                                    var afterSec = paceWatch.Elapsed.TotalSeconds;
                                    tokenBytes = Math.Min(
                                        maxBurst,
                                        tokenBytes + ((afterSec - lastRefillSec) * rateBytesPerSec));
                                    lastRefillSec = afterSec;
                                }
                            }

                            if (traceWatch.Elapsed.TotalSeconds >= 10.0)
                            {
                                _onTrace?.Invoke($"tx_dfile_stat:mb={totalSentBytes / (1024 * 1024)},rate_mb={rateBytesPerSec / (1024 * 1024):F1},acks={ackCount},retries={retryBlocks},other={otherKinds}");
                                traceWatch.Restart();
                            }
                        }
                    }
                }

                CheckIdentity(file);
                digestById[file.FileId] = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
            }

            // 4) Wait for the full type-6 completion list.
            DrainAvailableAcks(
                transId, filesById, blockSize, ref rateBytesPerSec, MinRateBytesPerSec, cleanWatch,
                ref lastBackoffTick, ref ackCount, ref retryBlocks, ref otherKinds);
            while (true)
            {
                DfileFrame frame;
                if (_earlyDoneDatagram is not null)
                {
                    frame = DfileFrameCodec.DecodeFrame(_earlyDoneDatagram, transId);
                    _earlyDoneDatagram = null;
                }
                else
                {
                    frame = ReceiveFrame(
                        transId, DfileProtocol.KindDone, filesById, blockSize);
                }

                var doneIds = ParseIdList(frame);
                if (!doneIds.ToHashSet().SetEquals(expectedIds))
                    throw new DfileProtocolException("Phone did not confirm every file in the DFile batch");
                break;
            }
        }
        finally
        {
            if (highResTimer)
            {
                try
                {
                    _ = timeEndPeriod(1);
                }
                catch
                {
                    // Best effort.
                }
            }
        }

        // 5) Finish.
        SendDatagram(DfileFrameCodec.EncodeFrame(
            DfileProtocol.KindFinish, 0, DfileProtocol.SessionId, transId, ReadOnlySpan<byte>.Empty));

        var result = files
            .Select(f => new DfileSendFile(f.FileId, f.Name, f.Size, digestById[f.FileId]))
            .ToList();
        return new DfileSendResult(transId, mtu, result, ProtocolComplete: true);
    }

    private DfileFrame ReceiveFrame(
        ushort transId, byte expectedKind,
        Dictionary<int, PreparedFile>? filesById = null, int blockSize = 0)
    {
        while (true)
        {
            var datagram = ReceiveDatagram();
            if (datagram.Length < DfileProtocol.FrameHeaderSize)
                continue;

            var kind = datagram[0];
            if (kind == DfileProtocol.KindRst)
                throw new DfileProtocolException("DFile peer sent RST");

            // A type-5 DataAck names the blocks the phone did not receive.
            // Retransmit them immediately and keep waiting for type 6; there
            // is deliberately no fixed ignore/retry count cap, so the socket
            // ReceiveTimeout (or an explicit stop) is the only bound.
            if (kind == DfileProtocol.KindDataAck && filesById is not null)
            {
                var retries = TryParseDataAckRetries(
                    datagram, transId, filesById, blockSize);
                if (retries.Count > 0)
                    RetransmitBlocks(retries, filesById, blockSize, transId);
                continue;
            }

            // Probes, retransmitted settings, keepalives and any other
            // non-target frames are skipped without a count cap; the socket
            // ReceiveTimeout is the only bound.
            if (kind != expectedKind)
                continue;

            return DfileFrameCodec.DecodeFrame(datagram, transId);
        }
    }

    private void DrainAvailableAcks(
        ushort transId, Dictionary<int, PreparedFile> filesById, int blockSize,
        ref double rateBytesPerSec, double minRateBytesPerSec, Stopwatch cleanWatch,
        ref long lastBackoffTick, ref long ackCount, ref long retryBlocks, ref long otherKinds)
    {
        // Drain at most this many datagrams per call so a flooded UDP buffer
        // can never starve the main send loop; any acks beyond the bound stay
        // queued and are consumed on a later window.
        const int maxDatagramsPerDrain = 64;
        var retryOrder = new List<(int FileId, uint Sequence)>();
        var retrySeen = new HashSet<(int FileId, uint Sequence)>();

        for (var drained = 0; drained < maxDatagramsPerDrain; drained++)
        {
            int available;
            try
            {
                available = _socket.Available;
            }
            catch (SocketException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            if (available <= 0)
                break;

            byte[] datagram;
            try
            {
                datagram = ReceiveDatagram();
            }
            catch (DfileTimeoutException)
            {
                break;
            }

            if (datagram.Length < DfileProtocol.FrameHeaderSize)
                continue;

            var kind = datagram[0];

            // The phone aborted mid-transfer: stop at once instead of blindly
            // streaming for minutes.
            if (kind == DfileProtocol.KindRst || kind == DfileProtocol.KindPeerDown)
                throw new DfileProtocolException($"DFile peer aborted (kind={kind})");

            // Live telemetry: kind 10 (flow control) and kind 13 (back-pressure)
            // both arrive every 200 ms as normal periodic frames even at full
            // rate with zero drops, so neither indicates congestion. Treat them
            // identically as benign noise: count and move on, no backoff/sleep.
            if (kind == DfileProtocol.KindFlowControl || kind == DfileProtocol.KindBackPressure)
            {
                otherKinds++;
                continue;
            }

            if (kind == DfileProtocol.KindDataAck)
            {
                ackCount++;

                // Accumulate every queued ack's missing units into one
                // deduplicated batch, so a burst of acks cannot trigger a
                // duplicate retransmit storm or repeated multiplicative drops.
                foreach (var unit in TryParseDataAckRetries(
                             datagram, transId, filesById, blockSize))
                {
                    if (retrySeen.Add(unit))
                        retryOrder.Add(unit);
                }

                continue;
            }

            if (kind is 0 or DfileProtocol.KindControl)
                continue;

            // The phone may complete early while we are still draining acks.
            if (kind == DfileProtocol.KindDone)
                _earlyDoneDatagram ??= datagram;

            otherKinds++;
        }

        if (retryOrder.Count > 0)
        {
            // A real drop: multiplicative decrease at most once per 250 ms, so
            // a single burst backs off once instead of instantly crushing the
            // rate to the floor; restart the clean-sending clock so the ramp
            // only rewards clean time, then retransmit the batch exactly once.
            var now = Environment.TickCount64;
            if (now - lastBackoffTick >= 250)
            {
                rateBytesPerSec = Math.Max(minRateBytesPerSec, rateBytesPerSec * 0.80);
                lastBackoffTick = now;
            }

            cleanWatch.Restart();
        }

        if (retryOrder.Count > 0)
        {
            retryBlocks += retryOrder.Count;
            RetransmitBlocks(retryOrder, filesById, blockSize, transId, rateBytesPerSec);
        }
    }

    /// <summary>
    /// Best-effort decode of a type-5 <c>KindDataAck</c> feedback frame. The
    /// payload is either a 6-byte <c>DataRetryFeedback</c> (v1) or a 12-byte
    /// <c>DataRetryFeedbackV2</c> followed by 6-byte
    /// <c>DataRetryUnit(fileId u16, sequence u32)</c> records. Any malformed,
    /// foreign-transaction or out-of-range feedback yields an empty list; it
    /// never throws at the send loop.
    /// </summary>
    private static List<(int FileId, uint Sequence)> TryParseDataAckRetries(
        byte[] datagram, ushort expectedTransId,
        Dictionary<int, PreparedFile> filesById, int blockSize)
    {
        var listed = new List<(int FileId, uint Sequence)>();
        if (datagram.Length < DfileProtocol.FrameHeaderSize
            || datagram[0] != DfileProtocol.KindDataAck)
        {
            return listed;
        }

        var transId = BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(4, 2));
        var declared = BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(6, 2));
        if (transId != expectedTransId
            || declared != datagram.Length - DfileProtocol.FrameHeaderSize)
        {
            return listed;
        }

        if (declared < 6 || declared % 6 != 0)
            return listed;

        // A feedback-only heartbeat carries no missing blocks.
        if (declared <= 6)
            return listed;

        // v1: 6-byte feedback header, units start at payload offset 6.
        if (TryCollectDataRetryUnits(
                datagram.AsSpan(DfileProtocol.FrameHeaderSize + 6),
                filesById, blockSize, listed))
        {
            return listed;
        }

        // v2: 12-byte feedback header, units start at payload offset 12.
        // Only attempted when the v1 interpretation was not wholly valid.
        listed.Clear();
        if (declared >= 12 && TryCollectDataRetryUnits(
                datagram.AsSpan(DfileProtocol.FrameHeaderSize + 12),
                filesById, blockSize, listed))
        {
            return listed;
        }

        listed.Clear();
        return listed;
    }

    private static bool TryCollectDataRetryUnits(
        ReadOnlySpan<byte> units, Dictionary<int, PreparedFile> filesById,
        int blockSize, List<(int FileId, uint Sequence)> listed)
    {
        if (units.Length % DfileProtocol.FileDataHeaderSize != 0)
            return false;

        var pending = new List<(int FileId, uint Sequence)>();
        var seen = new HashSet<(int FileId, uint Sequence)>();
        for (var offset = 0; offset < units.Length; offset += DfileProtocol.FileDataHeaderSize)
        {
            var fileId = BinaryPrimitives.ReadUInt16BigEndian(units.Slice(offset, 2));
            var sequence = BinaryPrimitives.ReadUInt32BigEndian(units.Slice(offset + 2, 4));
            if (!filesById.TryGetValue(fileId, out var file) || file.Size <= 0)
                return false;

            var totalBlocks = (file.Size + blockSize - 1) / blockSize;
            if ((long)sequence >= totalBlocks)
                return false;

            var unit = (fileId, sequence);
            if (seen.Add(unit))
                pending.Add(unit);
        }

        listed.AddRange(pending);
        return true;
    }

    /// <summary>
    /// Re-encodes and resends the requested data blocks with exactly the same
    /// block size, sequence, payload and flag rule as the first pass (tail=3,
    /// first=0, middle=1). The running SHA-256 is never touched and no fixed
    /// retry count is imposed. Read-only streams stay open per file for the
    /// whole call (a retry burst on a multi-GB file must not reopen the file
    /// per block) and all of them are disposed in <c>finally</c>.
    /// </summary>
    private void RetransmitBlocks(
        IReadOnlyList<(int FileId, uint Sequence)> retries,
        Dictionary<int, PreparedFile> filesById, int blockSize, ushort transId,
        double rateBytesPerSec = 0)
    {
        const int dataOffset = DfileProtocol.FrameHeaderSize + DfileProtocol.FileDataHeaderSize;
        var retransmitFrame = new byte[dataOffset + blockSize];
        var streams = new Dictionary<int, FileStream>();
        var paceWatch = Stopwatch.StartNew();
        long pacedBytes = 0;
        var pacedBlocks = 0;
        try
        {
            foreach (var (fileId, sequence) in retries)
            {
                if (!filesById.TryGetValue(fileId, out var file))
                    continue;

                var offset = (long)sequence * blockSize;
                var remaining = file.Size - offset;
                if (remaining <= 0)
                    continue;

                if (!streams.TryGetValue(fileId, out var source))
                {
                    source = new FileStream(
                        file.Path, FileMode.Open, FileAccess.Read, FileShare.Read,
                        bufferSize: 64 * 1024, FileOptions.RandomAccess);
                    streams[fileId] = source;
                }

                var take = (int)Math.Min(blockSize, remaining);
                source.Seek(offset, SeekOrigin.Begin);
                ReadExactly(source, retransmitFrame.AsSpan(dataOffset, take));

                var last = offset + take == file.Size;
                var flag = last ? (byte)3 : (sequence == 0 ? (byte)0 : (byte)1);

                WriteDataFrameHeader(
                    retransmitFrame, flag, transId, fileId, sequence,
                    DfileProtocol.FileDataHeaderSize + take);
                SendDatagram(retransmitFrame.AsSpan(0, dataOffset + take));

                // Pace retransmissions at the current adaptive rate so a
                // retry burst cannot overshoot the link and provoke yet more
                // drops. Check every 64 blocks (one main-loop window).
                pacedBytes += take;
                pacedBlocks++;
                if (rateBytesPerSec > 0 && pacedBlocks % 64 == 0)
                {
                    var targetMs = pacedBytes * 1000.0 / rateBytesPerSec;
                    var elapsedMs = paceWatch.Elapsed.TotalMilliseconds;
                    if (targetMs > elapsedMs + 1.0)
                        Thread.Sleep((int)Math.Min(targetMs - elapsedMs, 200.0));
                }
            }
        }
        finally
        {
            foreach (var stream in streams.Values)
                stream.Dispose();
        }
    }

    private static List<int> ParseIdList(DfileFrame frame)
    {
        if (frame.Payload.Length == 0 || frame.Payload.Length % 2 != 0)
            throw new DfileProtocolException("DFile file-ID list has invalid dimensions");
        var ids = new List<int>(frame.Payload.Length / 2);
        for (var offset = 0; offset < frame.Payload.Length; offset += 2)
            ids.Add(BinaryPrimitives.ReadUInt16BigEndian(frame.Payload.AsSpan(offset, 2)));
        return ids;
    }

    private static List<PreparedFile> PrepareFiles(IReadOnlyList<string> paths)
    {
        if (paths.Count == 0)
            throw new ArgumentException("At least one file is required", nameof(paths));
        if (paths.Count > DfileProtocol.MaxFileCount)
            throw new ArgumentException(
                $"DFile supports at most {DfileProtocol.MaxFileCount} files per batch", nameof(paths));

        var utf8 = new UTF8Encoding(false);
        var prepared = new List<PreparedFile>(paths.Count);
        for (var index = 0; index < paths.Count; index++)
        {
            var raw = paths[index]
                      ?? throw new ArgumentException("DFile file path must not be null", nameof(paths));
            var info = new FileInfo(raw);
            if (!info.Exists)
                throw new FileNotFoundException("DFile source file not found", raw);
            if ((info.Attributes & FileAttributes.Directory) != 0)
                throw new ArgumentException($"Not a regular file: {raw}", nameof(paths));
            if (info.Length > DfileProtocol.MaxFileSize)
                throw new ArgumentException(
                    $"File exceeds the native DFile size range: {raw}", nameof(paths));

            var name = info.Name;
            var nameBytes = utf8.GetBytes(name);
            if (!IsValidSendName(name, nameBytes))
                throw new ArgumentException($"File name is not valid for DFile: {name}", nameof(paths));

            prepared.Add(new PreparedFile
            {
                FileId = index + 1,
                Path = Path.GetFullPath(raw),
                Name = name,
                Size = info.Length,
                NameBytes = nameBytes,
                LastWriteTicks = info.LastWriteTimeUtc.Ticks,
            });
        }

        return prepared;
    }

    private static bool IsValidSendName(string name, byte[] nameBytes)
    {
        if (nameBytes.Length is 0 or > DfileProtocol.MaxNameBytes)
            return false;
        if (name is "." or "..")
            return false;
        var last = name[^1];
        if (last is ' ' or '.')
            return false;
        foreach (var c in name)
        {
            if (c < 32 || c is '/' or '\\' or ':' or '\0')
                return false;
        }

        return true;
    }

    private static void CheckIdentity(PreparedFile file)
    {
        var info = new FileInfo(file.Path);
        if (!info.Exists || info.Length != file.Size || info.LastWriteTimeUtc.Ticks != file.LastWriteTicks)
            throw new DfileProtocolException($"File changed during DFile transfer: {file.Path}");
    }

    private static void ReadExactly(Stream stream, Span<byte> buffer)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = stream.Read(buffer[offset..]);
            if (read <= 0)
                throw new DfileProtocolException("File ended before its advertised DFile size");
            offset += read;
        }
    }

    /// <summary>
    /// Writes the 8-byte DFile header and the 6-byte
    /// <c>DataRetryUnit(fileId u16, sequence u32)</c> sub-header in place, so
    /// the payload can be read directly into the reusable frame buffer.
    /// </summary>
    private static void WriteDataFrameHeader(
        Span<byte> frame, byte flag, ushort transId, int fileId, uint sequence, int payloadLength)
    {
        frame[0] = DfileProtocol.KindData;
        frame[1] = flag;
        BinaryPrimitives.WriteUInt16BigEndian(frame.Slice(2, 2), (ushort)DfileProtocol.SessionId);
        BinaryPrimitives.WriteUInt16BigEndian(frame.Slice(4, 2), transId);
        BinaryPrimitives.WriteUInt16BigEndian(frame.Slice(6, 2), (ushort)payloadLength);

        var dataOffset = DfileProtocol.FrameHeaderSize;
        BinaryPrimitives.WriteUInt16BigEndian(frame.Slice(dataOffset, 2), (ushort)fileId);
        BinaryPrimitives.WriteUInt32BigEndian(frame.Slice(dataOffset + 2, 4), sequence);
    }

    private byte[] ReceiveDatagram()
    {
        int length;
        try
        {
            length = _socket.Receive(_recvBuffer);
        }
        catch (SocketException error) when (error.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
        {
            throw new DfileTimeoutException("DFile UDP receive timed out", error);
        }
        catch (SocketException error)
        {
            throw new DfileTransportException("DFile UDP receive failed: " + error.Message, error);
        }

        if (length <= 0)
            throw new DfileProtocolException("DFile UDP datagram is empty");
        var data = new byte[length];
        Buffer.BlockCopy(_recvBuffer, 0, data, 0, length);
        return data;
    }

    private void SendDatagram(ReadOnlySpan<byte> datagram)
    {
        int sent;
        try
        {
            sent = _socket.Send(datagram);
        }
        catch (SocketException error) when (error.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
        {
            throw new DfileTimeoutException("DFile UDP send timed out", error);
        }
        catch (SocketException error)
        {
            throw new DfileTransportException("DFile UDP send failed: " + error.Message, error);
        }

        if (sent != datagram.Length)
            throw new DfileTransportException("DFile UDP datagram was sent incompletely");
    }

    private sealed class PreparedFile
    {
        public int FileId { get; init; }
        public string Path { get; init; } = string.Empty;
        public string Name { get; init; } = string.Empty;
        public long Size { get; init; }
        public byte[] NameBytes { get; init; } = Array.Empty<byte>();
        public long LastWriteTicks { get; init; }
    }
}

/// <summary>
/// Responder-side DFile receiver over a bound UDP socket. Answers the setting
/// request with a 108-byte reply, acknowledges every file header, streams
/// incoming data blocks into <b>strictly sanitized</b> files in the target
/// directory (temp file then atomic move; traversal names cleaned or rejected;
/// collisions suffixed <c>name (1).ext</c>), sends type-6 completion once every
/// file is fully assembled, and tolerates a bounded wait for type-7.
///
/// It never authenticates a peer; the result carries hashes and paths only.
/// </summary>
public sealed class DfileUdpReceiver
{
    private readonly Socket _socket;
    private readonly string _targetDirectory;
    private readonly int _timeoutMs;
    private readonly int _finishTimeoutMs;
    private readonly byte[] _recvBuffer = new byte[DfileProtocol.MaxDatagram];
    private IPEndPoint? _peer;

    /// <param name="socket">A UDP socket already bound to the local DFile port.</param>
    /// <param name="targetDirectory">Directory the sanitized files are written into.</param>
    /// <param name="timeoutMs">Explicit diagnostic receive timeout (0 = no timeout).</param>
    /// <param name="finishTimeoutMs">Bounded tolerance while waiting for type-7.</param>
    public DfileUdpReceiver(
        Socket socket, string targetDirectory, int timeoutMs = 20000, int finishTimeoutMs = 3000)
    {
        ArgumentNullException.ThrowIfNull(socket);
        if (socket.SocketType != SocketType.Dgram)
            throw new ArgumentException("DfileUdpReceiver requires a UDP datagram socket", nameof(socket));
        if (socket.LocalEndPoint is null)
            throw new ArgumentException("The UDP socket must be bound before receiving", nameof(socket));
        if (string.IsNullOrWhiteSpace(targetDirectory))
            throw new ArgumentException("A target directory is required", nameof(targetDirectory));

        _socket = socket;
        _targetDirectory = Path.GetFullPath(targetDirectory);
        Directory.CreateDirectory(_targetDirectory);
        _timeoutMs = timeoutMs;
        _finishTimeoutMs = finishTimeoutMs > 0 ? finishTimeoutMs : 3000;

        // Match DfileUdpSender: multi-MB batches otherwise overflow the default
        // 64 KB receive window during a burst and silently lose datagrams.
        try
        {
            _socket.ReceiveBufferSize = 8 * 1024 * 1024;
            _socket.SendBufferSize = 8 * 1024 * 1024;
        }
        catch
        {
            // Best effort: the OS may cap the requested socket buffers.
        }

        if (timeoutMs > 0)
            _socket.ReceiveTimeout = timeoutMs;
    }

    /// <summary>Receives one complete DFile batch and persists it to the target directory.</summary>
    public DfileReceiveResult ReceiveFiles()
    {
        var states = new Dictionary<int, ReceiveFileState>();
        try
        {
            return ReceiveFilesCore(states);
        }
        catch
        {
            // A failed transfer must not leave open streams or .part files.
            CleanupPartialFiles(states.Values);
            throw;
        }
    }

    private DfileReceiveResult ReceiveFilesCore(Dictionary<int, ReceiveFileState> states)
    {
        // 1) Setting request -> 108-byte reply. Stale/early control frames are
        // skipped without a count cap; ReceiveTimeout is the only bound.
        IPEndPoint peer = new(IPAddress.Any, 0);
        var mtu = 0;
        var blockSize = 0;
        while (true)
        {
            var requestBytes = ReceiveFrom(out peer);
            if (requestBytes.Length < DfileProtocol.FrameHeaderSize)
                continue;

            var kind = requestBytes[0];
            if (IsIgnoredReceiveKind(kind))
                continue;
            if (kind == DfileProtocol.KindRst)
                throw new DfileProtocolException("DFile peer sent RST");
            if (kind != DfileProtocol.KindSetting)
                continue;

            var request = DfileFrameCodec.ParseSettingReply(requestBytes, allowExtendedSetting: true);
            _peer = peer;
            mtu = request.Mtu;
            blockSize = mtu - DfileProtocol.FrameHeaderSize - DfileProtocol.FileDataHeaderSize;
            if (blockSize <= 0)
                throw new DfileProtocolException("DFile MTU is too small for a data block");

            SendTo(DfileFrameCodec.BuildSettingReply(mtu, DfileProtocol.ConnTypeUdp), peer);
            break;
        }

        // 2) Header pages -> per-page acknowledgements.
        int? nodeCount = null;
        ushort transId = 0;
        var transKnown = false;
        while (true)
        {
            var datagram = ReceiveFrom(out peer);
            EnsurePeer(peer);
            if (datagram.Length < DfileProtocol.FrameHeaderSize)
                throw new DfileProtocolException("DFile datagram is truncated");

            var kind = datagram[0];
            if (IsIgnoredReceiveKind(kind))
                continue;
            if (kind == DfileProtocol.KindSetting)
            {
                // Retransmitted setting request: answer again with the
                // negotiated 108-byte reply and keep waiting for headers.
                SendTo(DfileFrameCodec.BuildSettingReply(mtu, DfileProtocol.ConnTypeUdp), peer);
                continue;
            }

            if (kind != DfileProtocol.KindHeader)
            {
                throw new DfileProtocolException(
                    $"Expected a DFile file header (gotKind={kind} len={datagram.Length})");
            }

            var frame = DfileFrameCodec.DecodeFrame(datagram, transKnown ? transId : null);
            if (!transKnown)
            {
                transId = frame.TransId;
                transKnown = true;
            }

            var page = ParseHeaderPage(frame.Payload);
            nodeCount ??= page.NodeCount;
            if (nodeCount != page.NodeCount)
                throw new DfileProtocolException("DFile file-header node count changed between pages");

            foreach (var record in page.Files)
            {
                if (states.TryGetValue(record.FileId, out var existing))
                {
                    if (existing.Size != record.Size || existing.Name != record.Name)
                        throw new DfileProtocolException("DFile file metadata changed between header pages");
                    continue;
                }

                states[record.FileId] = new ReceiveFileState(
                    record.FileId, record.Size, record.Name, blockSize, _targetDirectory);
            }

            var pageIds = page.Files.Select(f => f.FileId).OrderBy(id => id).ToArray();
            SendTo(DfileFrameCodec.EncodeFrame(
                DfileProtocol.KindHeaderAck, 0, DfileProtocol.SessionId, transId, BuildIdList(pageIds)), peer);

            if (states.Count == nodeCount)
                break;
        }

        // 3) Data blocks into per-file temp streams.
        foreach (var state in states.Values)
            state.Open();

        var all = states.Values.ToList();
        var dataPhaseStarted = Environment.TickCount64;
        var inactivityDeadline = _timeoutMs > 0
            ? dataPhaseStarted + _timeoutMs
            : long.MaxValue;
        var receivedAnyData = false;
        var lastMissingAckMs = 0L;
        var lastGapCheckMs = dataPhaseStarted;
        while (!all.All(state => state.Complete))
        {
            // Poll in 50 ms slices so a silent gap can be filled with a
            // type-5 missing-block request instead of waiting for the phone.
            if (!_socket.Poll(50_000, SelectMode.SelectRead))
            {
                var now = Environment.TickCount64;
                if (now >= inactivityDeadline)
                    throw new DfileTimeoutException("DFile UDP receive timed out");

                if ((receivedAnyData || now - dataPhaseStarted > 400)
                    && now - lastMissingAckMs >= 50)
                {
                    SendMissingDataAck(transId, all, mtu, peer);
                    lastMissingAckMs = now;
                }
                continue;
            }

            var datagram = ReceiveFromSpan(out peer);
            EnsurePeer(peer);
            if (datagram.Length < DfileProtocol.FrameHeaderSize)
                throw new DfileProtocolException("DFile data datagram is truncated");

            // Any valid datagram from the selected peer proves liveness.
            if (_timeoutMs > 0)
                inactivityDeadline = Environment.TickCount64 + _timeoutMs;

            var kind = datagram[0];
            if (IsIgnoredReceiveKind(kind))
                continue;
            if (kind == DfileProtocol.KindSetting)
            {
                // Retransmitted setting request during the data phase.
                SendTo(DfileFrameCodec.BuildSettingReply(mtu, DfileProtocol.ConnTypeUdp), peer);
                continue;
            }

            if (kind == DfileProtocol.KindHeader)
            {
                // Retransmitted header page after our acknowledgement was lost.
                var headerFrame = DfileFrameCodec.DecodeFrame(datagram, transId);
                var headerPage = ParseHeaderPage(headerFrame.Payload);
                var headerIds = headerPage.Files
                    .Select(f => f.FileId)
                    .OrderBy(id => id)
                    .ToArray();
                SendTo(DfileFrameCodec.EncodeFrame(
                    DfileProtocol.KindHeaderAck, 0, DfileProtocol.SessionId,
                    transId, BuildIdList(headerIds)), peer);
                continue;
            }

            if (kind != DfileProtocol.KindData)
            {
                throw new DfileProtocolException(
                    $"Expected a DFile data frame (gotKind={kind} len={datagram.Length})");
            }

            var flag = datagram[1];
            var sessionId = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(2, 2));
            var frameTransId = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(4, 2));
            var payloadLen = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(6, 2));
            if (datagram.Length != DfileProtocol.FrameHeaderSize + payloadLen)
                throw new DfileProtocolException("DFile frame length field disagrees with its datagram");
            if (sessionId != DfileProtocol.SessionId)
                throw new DfileProtocolException("DFile peer returned a different session");
            if (frameTransId != transId)
                throw new DfileProtocolException("DFile peer returned a different transaction");

            StoreDataBlock(datagram[DfileProtocol.FrameHeaderSize..], states, blockSize);
            receivedAnyData = true;

            // Request missing blocks in parallel instead of waiting for
            // silence. A tail packet (end flag) arriving while earlier blocks
            // are still outstanding is a strong signal of a drop, so ask for
            // the gaps immediately; rate-limit to one feedback per 50 ms so a
            // burst of tail packets cannot flood the phone.
            var nowMs = Environment.TickCount64;
            if ((flag & 3) == 3
                && !all.All(state => state.Complete)
                && nowMs - lastMissingAckMs >= 50)
            {
                SendMissingDataAck(transId, all, mtu, peer);
                lastMissingAckMs = nowMs;
                lastGapCheckMs = nowMs;
            }

            // While traffic keeps flowing, periodically re-request gaps that
            // sit below the highest received sequence in any file so the phone
            // retransmits drops in parallel and keeps its congestion window
            // open instead of stalling until the link goes silent.
            if (nowMs - lastGapCheckMs >= 150)
            {
                lastGapCheckMs = nowMs;
                if (nowMs - lastMissingAckMs >= 50
                    && HasGapsBelowHighestReceived(all))
                {
                    SendMissingDataAck(transId, all, mtu, peer);
                    lastMissingAckMs = nowMs;
                }
            }
        }

        // 4) Finalize each file (temp -> atomic move) and compute SHA-256.
        var results = new List<DfileReceivedFile>(all.Count);
        var reserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var state in all.OrderBy(s => s.FileId))
        {
            results.Add(FinalizeFile(state, reserved));
        }

        // 5) Completion list, then tolerant type-7 wait.
        var doneIds = all.OrderBy(s => s.FileId).Select(s => s.FileId).ToArray();
        var donePayload = BuildIdList(doneIds);
        if (donePayload.Length + DfileProtocol.FrameHeaderSize > mtu)
            throw new DfileProtocolException("File ID list exceeds the negotiated MTU");
        SendTo(DfileFrameCodec.EncodeFrame(
            DfileProtocol.KindDone, 0, DfileProtocol.SessionId, transId, donePayload), peer);

        WaitForFinish(transId);

        return new DfileReceiveResult(transId, results, ProtocolComplete: true);
    }

    /// <summary>
    /// Reduces an incoming name to a single safe file name within the target
    /// directory. Directory components are stripped (so <c>../../evil.txt</c>
    /// becomes <c>evil.txt</c>); control/illegal characters, empty names and
    /// <c>.</c>/<c>..</c> are rejected. Returns false when nothing safe remains.
    /// </summary>
    public static bool TrySanitizeFileName(string raw, out string safe)
    {
        safe = string.Empty;
        if (string.IsNullOrEmpty(raw))
            return false;

        var name = raw.Replace('\\', '/');
        var slash = name.LastIndexOf('/');
        if (slash >= 0)
            name = name[(slash + 1)..];

        // Trailing dots/spaces are Windows path canonicalisation tricks.
        name = name.TrimEnd(' ', '.');
        if (name.Length == 0 || name is "." or "..")
            return false;

        foreach (var c in name)
        {
            if (c < 32 || c is ':' or '*' or '?' or '"' or '<' or '>' or '|' or '\0')
                return false;
        }

        if (IsReservedDeviceName(name))
            return false;

        safe = name;
        return true;
    }

    private static bool IsReservedDeviceName(string name)
    {
        var stem = name.Split('.')[0].TrimEnd(' ');
        if (stem.Length == 0)
            return false;
        switch (stem.ToUpperInvariant())
        {
            case "CON":
            case "PRN":
            case "AUX":
            case "NUL":
                return true;
        }

        if (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase)
                                 || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)))
        {
            return stem[3] is >= '1' and <= '9';
        }

        return false;
    }

    private static DfileReceivedFile FinalizeFile(ReceiveFileState state, HashSet<string> reserved)
    {
        var digest = ComputeSha256(state.Stream, state.Size);
        state.Close();

        if (!TrySanitizeFileName(state.Name, out var safeName))
            throw new DfileSecurityException($"Unsafe DFile file name rejected: {state.Name}");

        var finalPath = ResolveUniquePath(state.Directory, safeName, reserved);
        File.Move(state.TempPath, finalPath, overwrite: false);
        return new DfileReceivedFile(finalPath, Path.GetFileName(finalPath), state.Size, digest);
    }

    private static string ResolveUniquePath(string directory, string safeName, HashSet<string> reserved)
    {
        var baseName = Path.GetFileNameWithoutExtension(safeName);
        var extension = Path.GetExtension(safeName);
        var candidate = safeName;
        var suffix = 1;
        while (reserved.Contains(candidate) || File.Exists(Path.Combine(directory, candidate)))
        {
            candidate = $"{baseName} ({suffix}){extension}";
            suffix++;
        }

        // Defense in depth: the resolved path must stay directly inside directory.
        var full = Path.GetFullPath(Path.Combine(directory, candidate));
        var root = Path.GetFullPath(directory);
        var rootWithSeparator = root.EndsWith(Path.DirectorySeparatorChar)
            ? root
            : root + Path.DirectorySeparatorChar;
        if (!full.StartsWith(rootWithSeparator, StringComparison.Ordinal)
            && !string.Equals(full, root, StringComparison.Ordinal))
        {
            throw new DfileSecurityException("Resolved DFile path escaped the target directory");
        }

        reserved.Add(candidate);
        return full;
    }

    private static void StoreDataBlock(ReadOnlySpan<byte> payload, Dictionary<int, ReceiveFileState> states, int blockSize)
    {
        if (payload.Length < DfileProtocol.FileDataHeaderSize)
            throw new DfileProtocolException("DFile data frame is truncated");

        var fileId = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(0, 2));
        var sequence = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(2, 4));
        if (!states.TryGetValue(fileId, out var state))
            throw new DfileProtocolException("DFile data frame has an unknown file ID");
        if (sequence < (uint)state.ExpectedBlocks && state.Received[(int)sequence])
        {
            // A retransmitted block is accepted silently; do not rewrite it or
            // double count it.
            return;
        }

        if (sequence >= (uint)state.ExpectedBlocks)
            throw new DfileProtocolException("DFile data frame sequence is out of range");

        // The block position and exact byte length are already validated above.
        // Real devices set the flag bits differently on retransmitted blocks and
        // multi-file batches (e.g. flag=2 for end-of-file vs 3 for end-of-batch,
        // or flag=1 on a retransmitted first block), so the flag must not be
        // treated as an authoritative end-of-file marker.
        var last = sequence == (uint)(state.ExpectedBlocks - 1);

        var offset = (long)sequence * blockSize;
        var expectedLength = (int)Math.Min(blockSize, state.Size - offset);
        var data = payload[DfileProtocol.FileDataHeaderSize..];
        if (data.Length != expectedLength)
            throw new DfileProtocolException("DFile data length disagrees with the file size");

        // Only seek when the logical position actually differs. Sequential
        // packets land exactly at the current position, so skipping the seek
        // avoids flushing the 1 MB buffer (and its pending OS writes) on every
        // packet; we only seek to fill out-of-order gaps.
        if (state.Stream.Position != offset)
            state.Stream.Seek(offset, SeekOrigin.Begin);
        state.Stream.Write(data);
        if (!state.Received[(int)sequence])
        {
            state.Received[(int)sequence] = true;
            state.ReceivedCount++;
            if ((int)sequence > state.HighestReceived)
                state.HighestReceived = (int)sequence;
        }

        if (last)
            state.EndSeen = true;
    }

    private static HeaderPage ParseHeaderPage(byte[] payload)
    {
        if (payload.Length < 2)
            throw new DfileProtocolException("DFile file header is truncated");

        var nodeCount = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(0, 2));
        if (nodeCount is < 1 or > DfileProtocol.MaxFileCount)
            throw new DfileProtocolException("DFile file header node count is out of range");

        var utf8 = new UTF8Encoding(false, throwOnInvalidBytes: true);
        var files = new List<HeaderFile>();
        var used = new HashSet<int>();
        var offset = 2;
        while (offset < payload.Length)
        {
            if (payload.Length - offset < DfileProtocol.FileInfoSize)
                throw new DfileProtocolException("DFile file metadata is truncated");

            var fileId = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(offset, 2));
            var size = (long)BinaryPrimitives.ReadUInt64BigEndian(payload.AsSpan(offset + 2, 8));
            var nameLength = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(offset + 10, 2));
            offset += DfileProtocol.FileInfoSize;

            if (fileId == 0 || fileId > nodeCount || used.Contains(fileId)
                || nameLength == 0 || nameLength > DfileProtocol.MaxNameBytes
                || nameLength > payload.Length - offset)
            {
                throw new DfileProtocolException("DFile file metadata has invalid dimensions");
            }

            if (size < 0 || size > DfileProtocol.MaxFileSize)
                throw new DfileProtocolException("DFile file size is out of range");

            string name;
            try
            {
                name = utf8.GetString(payload, offset, nameLength);
            }
            catch (DecoderFallbackException error)
            {
                throw new DfileProtocolException("DFile file name is not valid UTF-8", error);
            }

            offset += nameLength;
            used.Add(fileId);
            files.Add(new HeaderFile(fileId, size, name));
        }

        if (files.Count == 0)
            throw new DfileProtocolException("DFile file header has no file records");

        return new HeaderPage(nodeCount, files);
    }

    private void WaitForFinish(ushort transId)
    {
        var previous = _socket.ReceiveTimeout;
        try
        {
            _socket.ReceiveTimeout = _finishTimeoutMs;
            while (true)
            {
                var datagram = ReceiveFrom(out var peer);
                if (_peer is not null && !peer.Equals(_peer))
                    continue;
                if (datagram.Length < DfileProtocol.FrameHeaderSize)
                    continue;
                if (IsIgnoredReceiveKind(datagram[0]))
                    continue;

                if (datagram[0] != DfileProtocol.KindFinish)
                    continue;
                _ = DfileFrameCodec.DecodeFrame(datagram, transId);
                return;
            }
        }
        catch (DfileTimeoutException)
        {
            // Bounded tolerance: the data is already complete and done was sent.
        }
        finally
        {
            _socket.ReceiveTimeout = previous >= 0 ? previous : _timeoutMs;
        }
    }

    private static bool IsIgnoredReceiveKind(byte kind)
        => kind is 0 or DfileProtocol.KindDataAck or DfileProtocol.KindControl;

    private static void CleanupPartialFiles(IEnumerable<ReceiveFileState> states)
    {
        foreach (var state in states)
        {
            try
            {
                state.Close();
            }
            catch
            {
                // Best effort: a cleanup failure must not mask the original error.
            }

            try
            {
                if (File.Exists(state.TempPath))
                    File.Delete(state.TempPath);
            }
            catch
            {
                // Best effort: a stale .part file must not mask the original error.
            }
        }
    }

    private void SendMissingDataAck(
        ushort transId, IReadOnlyList<ReceiveFileState> states, int mtu, IPEndPoint peer)
    {
        var maxUnits = Math.Max(
            1,
            (mtu - DfileProtocol.FrameHeaderSize - 6) / DfileProtocol.FileDataHeaderSize);
        var missing = new List<(ushort FileId, uint Sequence)>();
        foreach (var state in states.OrderBy(s => s.FileId))
        {
            if (state.Complete)
                continue;

            for (var sequence = 0; sequence < state.ExpectedBlocks; sequence++)
            {
                if (state.Received[sequence])
                    continue;

                missing.Add(((ushort)state.FileId, (uint)sequence));
                if (missing.Count == maxUnits)
                    break;
            }

            if (missing.Count == maxUnits)
                break;
        }

        // v1 DataRetryFeedback: a 6-byte zero header followed by 6-byte
        // DataRetryUnit(fileId u16 BE, sequence u32 BE) records.
        var payload = new byte[6 + missing.Count * DfileProtocol.FileDataHeaderSize];
        for (var index = 0; index < missing.Count; index++)
        {
            var at = 6 + index * DfileProtocol.FileDataHeaderSize;
            BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(at, 2), missing[index].FileId);
            BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(at + 2, 4), missing[index].Sequence);
        }

        SendTo(DfileFrameCodec.EncodeFrame(
            DfileProtocol.KindDataAck, 0, DfileProtocol.SessionId, transId, payload), peer);
    }

    /// <summary>
    /// True when any incomplete file has a missing block below its highest
    /// received sequence, i.e. a real gap the sender can retransmit now rather
    /// than a tail that simply has not been sent yet.
    /// </summary>
    private static bool HasGapsBelowHighestReceived(IReadOnlyList<ReceiveFileState> states)
    {
        foreach (var state in states)
        {
            if (state.Complete)
                continue;

            if (state.HighestReceived >= 0 && state.ReceivedCount < state.HighestReceived + 1)
                return true;
        }

        return false;
    }

    private void EnsurePeer(IPEndPoint peer)
    {
        if (_peer is not null && !peer.Equals(_peer))
            throw new DfileProtocolException("DFile datagram came from an unexpected peer");
    }

    private static byte[] BuildIdList(IReadOnlyList<int> ids)
    {
        var payload = new byte[ids.Count * 2];
        for (var index = 0; index < ids.Count; index++)
            BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(index * 2, 2), (ushort)ids[index]);
        return payload;
    }

    private static string ComputeSha256(FileStream stream, long size)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[81920];
        stream.Seek(0, SeekOrigin.Begin);
        long remaining = size;
        while (remaining > 0)
        {
            var take = (int)Math.Min(buffer.Length, remaining);
            var read = stream.Read(buffer, 0, take);
            if (read <= 0)
                throw new DfileProtocolException("DFile temporary file is incomplete");
            hasher.AppendData(buffer, 0, read);
            remaining -= read;
        }

        return Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
    }

    private ReadOnlySpan<byte> ReceiveFromSpan(out IPEndPoint peer)
    {
        EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
        int length;
        try
        {
            length = _socket.ReceiveFrom(_recvBuffer, ref remote);
        }
        catch (SocketException error) when (error.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
        {
            throw new DfileTimeoutException("DFile UDP receive timed out", error);
        }
        catch (SocketException error)
        {
            throw new DfileTransportException("DFile UDP receive failed: " + error.Message, error);
        }

        peer = (IPEndPoint)remote;
        if (length <= 0)
            throw new DfileProtocolException("DFile UDP datagram is empty");
        return _recvBuffer.AsSpan(0, length);
    }

    private byte[] ReceiveFrom(out IPEndPoint peer)
    {
        var span = ReceiveFromSpan(out peer);
        return span.ToArray();
    }

    private void SendTo(byte[] datagram, IPEndPoint peer)
    {
        int sent;
        try
        {
            sent = _socket.SendTo(datagram, peer);
        }
        catch (SocketException error) when (error.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
        {
            throw new DfileTimeoutException("DFile UDP send timed out", error);
        }
        catch (SocketException error)
        {
            throw new DfileTransportException("DFile UDP send failed: " + error.Message, error);
        }

        if (sent != datagram.Length)
            throw new DfileTransportException("DFile UDP datagram was sent incompletely");
    }

    private sealed record HeaderFile(int FileId, long Size, string Name);

    private sealed record HeaderPage(int NodeCount, IReadOnlyList<HeaderFile> Files);

    private sealed class ReceiveFileState
    {
        public ReceiveFileState(int fileId, long size, string name, int blockSize, string directory)
        {
            FileId = fileId;
            Size = size;
            Name = name;
            Directory = directory;
            ExpectedBlocks = (int)((size + blockSize - 1) / blockSize);
            Received = new bool[ExpectedBlocks];
            EndSeen = ExpectedBlocks == 0;
            TempPath = Path.Combine(directory, "." + Guid.NewGuid().ToString("N") + ".part");
        }

        public int FileId { get; }
        public long Size { get; }
        public string Name { get; }
        public string Directory { get; }
        public int ExpectedBlocks { get; }
        public bool[] Received { get; }
        public string TempPath { get; }
        public FileStream Stream { get; private set; } = null!;
        public int ReceivedCount { get; set; }
        public int HighestReceived { get; set; } = -1;
        public bool EndSeen { get; set; }
        public bool Complete => ReceivedCount == ExpectedBlocks && EndSeen;

        public void Open()
        {
            // A 1 MB buffer keeps sequential block writes coalesced in user
            // space instead of issuing a syscall for every ~1.4 KB packet.
            Stream = new FileStream(
                TempPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
                bufferSize: 1024 * 1024);
        }

        public void Close()
        {
            Stream?.Dispose();
        }
    }
}
