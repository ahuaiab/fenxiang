// Native HarmonyOS 5/6/7 & iPad StarRiver (TCP 5684 + DFile) Bidirectional Transfer Engine
// Protocol reference: SoulLinkIly/HiShare (PolyForm Noncommercial License 1.0.0)
// Required Notice: Copyright (c) 2026 LCH (https://github.com/SoulLinkIly/HiShare)

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Fenxiang.Core.StarRiver;

public sealed record StarRiverIncomingOffer(
    string SessionId,
    string PeerIp,
    string PeerName,
    int FileCount,
    int FolderCount,
    long TotalBytes,
    bool PeerApple);

public sealed record StarRiverTransferProgress(
    string Direction, // "recv" | "send"
    string PeerName,
    string PeerIp,
    string CurrentFile,
    long BytesTransferred,
    long TotalBytes,
    double SpeedMBps,
    bool Completed,
    bool Success,
    string StatusMessage);

public sealed record StarRiverReceiveResult(
    List<string> SavedFiles,
    long TotalBytes,
    string? ClipboardText,
    long ElapsedMs = 0,
    long TransferMs = 0,
    string Cipher = "");

public sealed record StarRiverSendResult(
    List<string> SentFiles,
    long TotalBytes,
    long ElapsedMs = 0);

internal sealed class BufferedTcpChannel : IDisposable
{
    private readonly TcpClient _client;
    private readonly NetworkStream _stream;
    private byte[] _buf = new byte[2 * 1024 * 1024];
    private int _head;
    private int _tail;
    private int PendingCount => _tail - _head;
    public string PeerIp { get; }
    public string LocalIp { get; }
    public bool IsEof { get; private set; }
    internal Socket RawSocket => _client.Client;

    private static string ExtractIpv4(EndPoint? ep)
    {
        if (ep is IPEndPoint ipEp)
        {
            var addr = ipEp.Address;
            if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
            return addr.ToString();
        }
        return "0.0.0.0";
    }

    private BufferedTcpChannel(TcpClient client, string peerIp)
    {
        _client = client;
        TuneSocket(client);
        _stream = client.GetStream();
        PeerIp = peerIp;
        LocalIp = ExtractIpv4(client.Client.LocalEndPoint);
    }

    private static void TuneSocket(TcpClient c)
    {
        try
        {
            c.NoDelay = true;
            c.ReceiveBufferSize = 4 * 1024 * 1024;
            c.SendBufferSize = 4 * 1024 * 1024;
            c.SendTimeout = 30000;
            c.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
        }
        catch { }
    }

    public static BufferedTcpChannel FromAccepted(TcpClient client)
    {
        string peer = ExtractIpv4(client.Client.RemoteEndPoint);
        return new BufferedTcpChannel(client, peer);
    }

    public static async Task<BufferedTcpChannel> ConnectAsync(string ip, int port, int timeoutMs, CancellationToken ct)
    {
        var client = new TcpClient(AddressFamily.InterNetwork);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        try
        {
            TuneSocket(client);
            await client.ConnectAsync(IPAddress.Parse(ip), port, cts.Token);
            return new BufferedTcpChannel(client, ip);
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    public async Task WriteAsync(byte[] data, CancellationToken ct)
    {
        await _stream.WriteAsync(data, ct);
    }

    public Task WriteMemoryAsync(ReadOnlyMemory<byte> data, CancellationToken ct) => _stream.WriteAsync(data, ct).AsTask();

    public bool HasQueuedOrSocketData
    {
        get
        {
            if (PendingCount > 0) return true;
            try { return _client.Client.Available > 0; }
            catch { return false; }
        }
    }

    internal static void WaitAnyReadable(List<Socket> readSockets, int timeoutUs)
    {
        if (readSockets.Count == 0)
            return;
        try
        {
            Socket.Select(readSockets, null, null, timeoutUs);
        }
        catch
        {
            // A socket may have closed concurrently; the caller re-checks IsEof.
        }
    }

    private void EnsureWritable(int minFree)
    {
        if (_head == _tail)
        {
            _head = _tail = 0;
            return;
        }
        if (_buf.Length - _tail < minFree)
        {
            int count = PendingCount;
            Buffer.BlockCopy(_buf, _head, _buf, 0, count);
            _head = 0;
            _tail = count;
            if (_buf.Length - _tail < minFree)
            {
                int newSize = Math.Max(_buf.Length * 2, _tail + minFree);
                byte[] newBuf = new byte[newSize];
                Buffer.BlockCopy(_buf, 0, newBuf, 0, _tail);
                _buf = newBuf;
            }
        }
    }

    private Task<int> FillPendingAsync(int timeoutMs, CancellationToken ct)
    {
        if (IsEof) return Task.FromResult(0);
        EnsureWritable(65536);
        bool immediate = false;
        try { immediate = _stream.DataAvailable || _client.Client.Available > 0; }
        catch { IsEof = true; return Task.FromResult(0); }
        if (immediate)
        {
            int n = _client.Client.Receive(_buf, _tail, _buf.Length - _tail, SocketFlags.None);
            if (n == 0) { IsEof = true; return Task.FromResult(0); }
            _tail += n;
            return Task.FromResult(n);
        }
        if (timeoutMs <= 0) return Task.FromResult(0);

        // Use Poll on socket for clean zero-exception non-blocking wait (avoids cancelling NetworkStream!)
        int waitUs = Math.Min(timeoutMs, 250) * 1000;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs && !ct.IsCancellationRequested)
        {
            int remUs = (int)Math.Min(waitUs, Math.Max(1000, (timeoutMs - sw.ElapsedMilliseconds) * 1000));
            bool ready;
            try { ready = _client.Client.Poll(remUs, SelectMode.SelectRead); }
            catch { IsEof = true; return Task.FromResult(0); }

            if (ready)
            {
                EnsureWritable(65536);
                int n = _client.Client.Receive(_buf, _tail, _buf.Length - _tail, SocketFlags.None);
                if (n == 0) { IsEof = true; return Task.FromResult(0); }
                _tail += n;
                return Task.FromResult(n);
            }
        }
        return Task.FromResult(0);
    }

    public async Task<byte[]?> TryReadFrameAsync(int timeoutMs, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            if (PendingCount >= StarRiverCrypto.FrameHeaderSize)
            {
                var (_, _, _, _, len) = StarRiverCrypto.FrameDecode(_buf.AsSpan(_head, StarRiverCrypto.FrameHeaderSize));
                int total = StarRiverCrypto.FrameHeaderSize + (int)len;
                if (PendingCount >= total)
                {
                    byte[] frame = new byte[total];
                    Buffer.BlockCopy(_buf, _head, frame, 0, total);
                    _head += total;
                    return frame;
                }
            }
            int rem = timeoutMs - (int)sw.ElapsedMilliseconds;
            if (rem <= 0 || IsEof) return null;
            int got = await FillPendingAsync(rem, ct);
            if (got == 0) return null;
        }
    }

    public async Task<byte[]> ReadFrameAsync(int timeoutMs, CancellationToken ct)
    {
        var f = await TryReadFrameAsync(timeoutMs, ct);
        if (f == null) throw new TimeoutException(IsEof ? "连接被对端关闭" : "等待协议帧超时");
        return f;
    }

    public async Task<byte[]?> TryReadDFileAsync(int timeoutMs, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            if (PendingCount >= 8)
            {
                int size = (_buf[_head + 6] << 8) | _buf[_head + 7];
                int total = 8 + size;
                if (PendingCount >= total)
                {
                    byte[] frame = new byte[total];
                    Buffer.BlockCopy(_buf, _head, frame, 0, total);
                    _head += total;
                    return frame;
                }
            }
            int rem = timeoutMs - (int)sw.ElapsedMilliseconds;
            if (rem <= 0 || IsEof) return null;
            int got = await FillPendingAsync(rem, ct);
            if (got == 0) return null;
        }
    }

    public async Task<int> TryReadDFileIntoAsync(byte[] destination, int timeoutMs, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            if (PendingCount >= 8)
            {
                int total = 8 + ((_buf[_head + 6] << 8) | _buf[_head + 7]);
                if (PendingCount >= total)
                {
                    if (destination.Length < total)
                        throw new InvalidDataException($"DFile frame too large: {total}");
                    Buffer.BlockCopy(_buf, _head, destination, 0, total);
                    _head += total;
                    return total;
                }
            }
            if (IsEof) return 0;

            bool hasPartialFrame = PendingCount > 0;

            if (timeoutMs <= 0)
            {
                if (HasQueuedOrSocketData)
                {
                    int gotImmediate = await FillPendingAsync(0, ct);
                    if (gotImmediate == 0) return 0;
                    continue;
                }
                return 0;
            }

            if (hasPartialFrame)
            {
                int effectiveBudget = Math.Max(timeoutMs, 100);
                var idleSw = System.Diagnostics.Stopwatch.StartNew();
                while (true)
                {
                    if (PendingCount >= 8)
                    {
                        int total = 8 + ((_buf[_head + 6] << 8) | _buf[_head + 7]);
                        if (PendingCount >= total)
                        {
                            if (destination.Length < total)
                                throw new InvalidDataException($"DFile frame too large: {total}");
                            Buffer.BlockCopy(_buf, _head, destination, 0, total);
                            _head += total;
                            return total;
                        }
                    }
                    if (IsEof) return 0;
                    int idleRem = timeoutMs - (int)idleSw.ElapsedMilliseconds;
                    int budgetRem = effectiveBudget - (int)sw.ElapsedMilliseconds;
                    if (idleRem <= 0 || budgetRem <= 0) return 0;
                    int gotPartial = await FillPendingAsync(Math.Min(idleRem, budgetRem), ct);
                    if (gotPartial == 0) return 0;
                    idleSw.Restart();
                }
            }

            int rem = timeoutMs - (int)sw.ElapsedMilliseconds;
            if (rem <= 0) return 0;
            int got = await FillPendingAsync(rem, ct);
            if (got == 0) return 0;
        }
    }

    public async Task<(uint Seq, byte[] Plain)?> TryReadBytesFrameAsync(byte[] byteKey, int timeoutMs, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            if (TryPopBytesFrame(byteKey, out var item)) return item;
            int rem = timeoutMs - (int)sw.ElapsedMilliseconds;
            if (rem <= 0 || IsEof) return null;
            int got = await FillPendingAsync(rem, ct);
            if (got == 0) return null;
        }
    }

    private bool TryPopBytesFrame(byte[] byteKey, out (uint Seq, byte[] Plain) result)
    {
        const int Prefix = 16;
        const int MaxSize = 8 * 1024 * 1024;
        result = default;
        if (PendingCount < Prefix) return false;
        var head = _buf.AsSpan(_head, Prefix);
        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(head.Slice(0, 4));
        uint seq = BinaryPrimitives.ReadUInt32LittleEndian(head.Slice(4, 4));
        int size = (int)BinaryPrimitives.ReadUInt32LittleEndian(head.Slice(12, 4));
        if (magic != StarRiverCrypto.FrameMagicWord || size < 13 || size > MaxSize)
            throw new InvalidDataException($"Bad byte channel frame magic=0x{magic:X8} size={size}");
        if (PendingCount < Prefix + size) return false;
        byte[] plain = StarRiverCrypto.Aes256GcmDecrypt12(byteKey, _buf.AsSpan(_head + Prefix, 12), _buf.AsSpan(_head + Prefix + 12, size - 12));
        _head += Prefix + size;
        result = (seq, plain);
        return true;
    }

    public void GracefulClose(int drainMs = 200)
    {
        try { _client.Client.Shutdown(SocketShutdown.Send); } catch { }
        try
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            byte[] dump = new byte[4096];
            while (sw.ElapsedMilliseconds < drainMs)
            {
                if (!_client.Client.Poll(30_000, SelectMode.SelectRead)) break;
                int n = _client.Client.Receive(dump);
                if (n <= 0) break;
            }
        }
        catch { }
        Dispose();
    }

    public void Dispose()
    {
        try { _stream.Dispose(); } catch { }
        try { _client.Dispose(); } catch { }
    }
}

public sealed class StarRiverEngine : IDisposable
{
    public const string PkgName = "ohos.InterConnection.iShare";
    public const string AuthBusName = "IShareEcologyAuthSession";
    private const uint ChannelBytes = 0xFFFF_0004;
    private const uint PeerMetaFrame = 0xFFFF_0002;
    private const uint PeerMetaAckFrame = 0xFFFF_0008;
    private static readonly byte[] PeerMetaAckBytes = "META_DEVICE_INFO_ACK\0"u8.ToArray();
    private const uint DeviceTypePc = 12;

    private static readonly HashSet<string> GalleryExts = new(StringComparer.OrdinalIgnoreCase)
    {
        "jpg", "jpeg", "png", "gif", "webp", "bmp", "heic", "heif", "dng", "tif", "tiff", "avif",
        "mp4", "mov", "mkv", "avi", "3gp", "m4v", "webm", "flv", "wmv", "mpg", "mpeg", "ts"
    };

    private static readonly HashSet<string> ReservedWinNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    private readonly StarRiverIdentity _identity;
    private readonly string _displayName;
    private readonly Func<string> _getReceiveDir;
    private readonly Func<string, string?> _resolvePeerName;
    private readonly Action<string> _onClipboardReceived;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptTask;

    public int ListenPort { get; private set; }
    public Func<StarRiverIncomingOffer, CancellationToken, Task<bool>>? OnIncomingOfferAsync { get; set; }
    public event Action<StarRiverTransferProgress>? ProgressChanged;
    public event Action<string, string, StarRiverReceiveResult>? ReceiveCompleted;
    public event Action<string>? LogMessage;
    public event Action<string, string>? ReceiveFailed;

    public StarRiverEngine(
        StarRiverIdentity identity,
        string displayName,
        Func<string> getReceiveDir,
        Func<string, string?> resolvePeerName,
        Action<string> onClipboardReceived)
    {
        _identity = identity;
        _displayName = string.IsNullOrWhiteSpace(displayName) ? Environment.MachineName : displayName.Trim();
        _getReceiveDir = getReceiveDir;
        _resolvePeerName = resolvePeerName;
        _onClipboardReceived = onClipboardReceived;
    }

    public int StartServer(int preferredPort = 5684)
    {
        if (_listener != null) return ListenPort;
        int port = preferredPort;
        try
        {
            _listener = new TcpListener(IPAddress.Any, port);
            _listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _listener.Start(32);
        }
        catch (SocketException)
        {
            _listener = new TcpListener(IPAddress.Any, 0);
            _listener.Start(32);
        }
        ListenPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _cts = new CancellationTokenSource();
        _acceptTask = Task.Run(() => AcceptLoopAsync(_cts.Token));
        LogMessage?.Invoke($"[5684服务] TCP 监听 0.0.0.0:{ListenPort} 已就绪");
        return ListenPort;
    }

    public void StopServer()
    {
        try { _cts?.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        _listener = null;
    }

    public void Dispose() => StopServer();

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener != null)
        {
            TcpClient client;
            try { client = await _listener.AcceptTcpClientAsync(ct); }
            catch { break; }

            var remoteEp = client.Client.RemoteEndPoint as IPEndPoint;
            if (remoteEp == null) { client.Dispose(); continue; }
            var subnets = NetworkFilter.GetActivePhysicalSubnets();
            if (!IPAddress.IsLoopback(remoteEp.Address) && !NetworkFilter.IsFromLocalSubnet(remoteEp.Address, subnets))
            {
                LogMessage?.Invoke($"[5684服务] 拒绝非局域网连接: {remoteEp.Address}");
                client.Dispose();
                continue;
            }

            _ = Task.Run(() => HandleIncomingClientAsync(client, ct), ct);
        }
    }

    // =========================================================================
    // PHONE -> PC RECEIVE (Native HarmonyOS 5/6/7 + iPad 5684)
    // =========================================================================

    private sealed class ReceiveSession
    {
        public int FileCount;
        public int FolderCount;
        public long TotalBytes;
        public byte[] SessionKey = Array.Empty<byte>();
        public string PeerIp = "";
        public string PeerName = "";
        public bool PeerApple;
        public bool Accepted;
        public bool DataChannelConnected;
    }

    private async Task HandleIncomingClientAsync(TcpClient client, CancellationToken ct)
    {
        using var channel = BufferedTcpChannel.FromAccepted(client);
        string peerIp = channel.PeerIp;
        string peerName = _resolvePeerName(peerIp) ?? peerIp;
        bool handshakeDone = false;
        ReceiveSession? session = null;
        try
        {
            LogMessage?.Invoke($"[5684接收] 收到连接: {peerName} ({peerIp})");
            session = await AcceptHandshakeAsync(channel, peerName, ct);
            handshakeDone = true;
            peerName = session.PeerName;

            var offer = new StarRiverIncomingOffer(
                Guid.NewGuid().ToString("N")[..8],
                peerIp,
                peerName,
                session.FileCount,
                session.FolderCount,
                session.TotalBytes,
                session.PeerApple);

            bool accepted = OnIncomingOfferAsync != null
                ? await OnIncomingOfferAsync(offer, ct)
                : true;
            session.Accepted = accepted;

            var result = await RunReceiveSessionAsync(channel, session, ct);
            if (!accepted)
            {
                LogMessage?.Invoke($"[5684接收] 已拒绝来自 {peerName} 的分享");
                return;
            }

            string summary = result.SavedFiles.Count > 0
                ? $"已接收 {result.SavedFiles.Count} 个文件 ({FormatBytes(result.TotalBytes)}) · 来自 {peerName}"
                : result.ClipboardText != null
                    ? $"已同步剪贴板 ({result.ClipboardText.Length} 字) · 来自 {peerName}"
                    : $"接收完成 · 来自 {peerName}";
            LogMessage?.Invoke($"[5684接收] {summary}");
            ProgressChanged?.Invoke(new StarRiverTransferProgress("recv", peerName, peerIp,
                result.SavedFiles.FirstOrDefault() ?? "", result.TotalBytes, result.TotalBytes, 0, true, true, summary));
            try { ReceiveCompleted?.Invoke(peerName, peerIp, result); } catch { }
        }
        catch (Exception ex)
        {
            if (handshakeDone)
            {
                LogMessage?.Invoke($"[5684接收] 失败 ({peerName}): {ex.Message}");
                ProgressChanged?.Invoke(new StarRiverTransferProgress("recv", peerName, peerIp, "", 0, 0, 0, true, false, $"接收失败: {ex.Message}"));
                try { ReceiveFailed?.Invoke(session?.DataChannelConnected == true ? "transfer" : "data_connect", ex.GetType().Name); } catch { }
            }
            else
            {
                LogMessage?.Invoke($"[5684探针] 连接结束 ({peerName}): {ex.Message}");
                if (!(channel.IsEof && ex is TimeoutException))
                {
                    try { ReceiveFailed?.Invoke("handshake", ex.GetType().Name); } catch { }
                }
            }
        }
    }

    private async Task<ReceiveSession> AcceptHandshakeAsync(BufferedTcpChannel channel, string fallbackName, CancellationToken ct)
    {
        // Stage 1: Opening frame (CODE=4), discarding up to 6 Huawei Account AUTH_START_STATE (mod=1) frames
        bool peerApple = false;
        int authRounds = 0;
        while (true)
        {
            byte[] opening = await channel.ReadFrameAsync(25000, ct);
            var (_, mod, _, _, _) = StarRiverCrypto.FrameDecode(opening);
            int bodyLen = opening.Length - StarRiverCrypto.FrameHeaderSize;
            if (bodyLen > 0 && opening[^1] == 0) bodyLen--;
            byte[] bodyBytes = new byte[bodyLen];
            Buffer.BlockCopy(opening, StarRiverCrypto.FrameHeaderSize, bodyBytes, 0, bodyLen);
            using var doc = JsonDocument.Parse(bodyBytes);
            var root = doc.RootElement;
            if (root.TryGetProperty("CODE", out var codeEl) && codeEl.ValueKind == JsonValueKind.Number && codeEl.GetInt32() == 4)
            {
                if (root.TryGetProperty("PKG_NAME", out var pkgEl) && pkgEl.GetString() == "com.huawei.nearby")
                    peerApple = true;
                break;
            }
            if (root.TryGetProperty("AUTH_START_STATE", out _) || mod == 1)
            {
                LogMessage?.Invoke($"[5684探针] 忽略华为账号认证帧 #{authRounds + 1} (mod={mod})");
                if (++authRounds > 6) throw new InvalidOperationException("认证帧轮次过多");
                continue;
            }
            throw new InvalidOperationException($"不支持的开场请求 (mod={mod})");
        }

        // Send Opening ACK (mod=8, seq=0, flags=1)
        string idLower = _identity.IdentityV2.ToLowerInvariant();
        string ackJson = $"{{\"CODE\":4,\"DEVICE_ID\":\"{idLower}\",\"PEER_NETWORK_ID\":\"{idLower}\",\"API_VERSION\":2,\"PKG_NAME\":\"{PkgName}\",\"SRC_BUS_NAME\":\"{PkgName}\",\"DST_BUS_NAME\":\"{AuthBusName}\",\"REQ_ID\":\"0\",\"MTU_SIZE\":39968,\"ROUTE_TYPE\":2}}\0";
        await channel.WriteAsync(StarRiverCrypto.FrameEncode(8, 0, 1, Encoding.UTF8.GetBytes(ackJson)), ct);

        // Stage 2: Capability Request -> Reply Tag 3 -> Tag 1 = ""
        byte[] capFrame = await channel.ReadFrameAsync(15000, ct);
        var (capMode, _, capBody) = StarRiverCrypto.OpenEnvelopeWithMeta(capFrame);
        if (capMode != 0) throw new InvalidDataException("Bad capability mode");
        _ = StarRiverCrypto.RequireTlv(capBody, 2);
        byte[] capReply = StarRiverCrypto.TlvEncode(3, StarRiverCrypto.TlvEncode(1, Array.Empty<byte>()));
        await channel.WriteAsync(StarRiverCrypto.SealHandshakeEnvelope(_identity.DeviceHashBytes, capReply, 0), ct);

        // Stage 3: Public Key Exchange (Peer Tag 6->1, Reply Tag 6->2)
        byte[] pubFrame = await channel.ReadFrameAsync(15000, ct);
        var (pubMode, _, pubBody) = StarRiverCrypto.OpenEnvelopeWithMeta(pubFrame);
        if (pubMode != 0) throw new InvalidDataException("Bad pubkey mode");
        byte[] peerDer = StarRiverCrypto.RequireTlv(StarRiverCrypto.RequireTlv(pubBody, 6), 1);
        using var peerRsa = RSA.Create();
        peerRsa.ImportSubjectPublicKeyInfo(peerDer, out _);

        byte[] myPubTlv = StarRiverCrypto.TlvEncode(6, StarRiverCrypto.TlvEncode(2, _identity.PublicDer));
        await channel.WriteAsync(StarRiverCrypto.SealHandshakeEnvelope(_identity.DeviceHashBytes, myPubTlv, 0), ct);

        // Stage 4: RSA-OAEP Challenge (48B = nonce16 || key32) -> Encrypt random 32B sessionKey with AES-256-GCM(16)
        byte[] chalFrame = await channel.ReadFrameAsync(15000, ct);
        var (chalMode, _, chalCt) = StarRiverCrypto.OpenEnvelopeWithMeta(chalFrame);
        if (chalMode != 3) throw new InvalidDataException("Bad challenge mode");
        byte[] chalPlain = StarRiverCrypto.RsaOaepDecrypt(_identity.Rsa, chalCt, mgfSha1: false);
        byte[] chal48 = StarRiverCrypto.RequireTlv(StarRiverCrypto.RequireTlv(chalPlain, 6), 3);
        if (chal48.Length != 48) throw new InvalidDataException($"Challenge length {chal48.Length} != 48");

        byte[] sessionKey = RandomNumberGenerator.GetBytes(32);
        byte[] encSession = StarRiverCrypto.Aes256GcmEncrypt16(chal48.AsSpan(16, 32), chal48.AsSpan(0, 16), sessionKey);
        byte[] chalReplyPlain = StarRiverCrypto.TlvEncode(6, StarRiverCrypto.TlvEncode(4, encSession));
        byte[] chalReplyCt = StarRiverCrypto.RsaOaepEncrypt(peerRsa, chalReplyPlain, mgfSha1: false);
        await channel.WriteAsync(StarRiverCrypto.SealRsaEnvelope(_identity.DeviceHashBytes, chalReplyCt, 0), ct);

        // Stage 5: Encrypted Offer (Tag 7)
        byte[] offerFrame = await channel.ReadFrameAsync(24000, ct);
        byte[] offerPlain = StarRiverCrypto.OpenEncryptedChannelFrame(offerFrame, sessionKey);
        byte[] offerTlv = StarRiverCrypto.RequireTlv(offerPlain, 7);

        int tag3 = 0, tag6 = 0, folders = 0;
        long totalBytes = 0;
        string senderName = fallbackName;
        foreach (var (t, v) in StarRiverCrypto.TlvList(offerTlv))
        {
            string s = Encoding.UTF8.GetString(v);
            switch (t)
            {
                case 2 when !string.IsNullOrWhiteSpace(s): senderName = s; break;
                case 3: int.TryParse(s, out tag3); break;
                case 4: long.TryParse(s, out totalBytes); break;
                case 5: int.TryParse(s, out folders); break;
                case 6: int.TryParse(s, out tag6); break;
            }
        }
        int fileCount = Math.Max(tag3, tag6);
        LogMessage?.Invoke($"[5684接收] 握手成功! 来自={senderName} 文件数={fileCount} 大小={FormatBytes(totalBytes)}");

        return new ReceiveSession
        {
            FileCount = fileCount,
            FolderCount = folders,
            TotalBytes = totalBytes,
            SessionKey = sessionKey,
            PeerIp = channel.PeerIp,
            PeerName = senderName,
            PeerApple = peerApple,
            Accepted = true
        };
    }

    private async Task<StarRiverReceiveResult> RunReceiveSessionAsync(BufferedTcpChannel control, ReceiveSession session, CancellationToken ct)
    {
        byte[] key = session.SessionKey;
        string localIp = control.LocalIp;
        string verdict = session.Accepted ? "user_confirm" : "user_reject";
        byte[] verdictFrame = StarRiverCrypto.SealEncryptedFrame(
            _identity.DeviceHashBytes, key,
            StarRiverCrypto.TlvEncode(1, StarRiverCrypto.TlvEncode(1, Encoding.ASCII.GetBytes(verdict))), 6);

        if (!session.Accepted)
        {
            try { await control.WriteAsync(verdictFrame, ct); } catch { }
            return new StarRiverReceiveResult([], 0, null);
        }

        await control.WriteAsync(verdictFrame, ct);

        string destDir = _getReceiveDir();
        Directory.CreateDirectory(destDir);

        TcpListener? byteListener = null;
        TcpListener? fileListener = null;
        BufferedTcpChannel? byteChan = null;
        BufferedTcpChannel? fileChan = null;
        int filePort = 0;
        byte[]? byteKey = null;
        byte[]? fileKey = null;
        byte[] dfileFrameBuf = new byte[70000];
        byte[] plainChunkBuf = new byte[70000];
        AesGcm? sessionAesGcm = null;
        DFileCipher? cachedCipher = null;
        bool metaSent = false;
        bool tag10Replied = false;
        ulong? myMetaSeq = null;
        ulong? peerMetaSeq = null;
        bool previewAcked = false;
        uint ecoByteSeq = 1;
        var lastEcoSend = DateTime.UtcNow.AddSeconds(-2);

        DFileCipher cipher = session.PeerApple ? DFileCipher.ChaCha20Poly1305 : DFileCipher.Aes128Gcm;
        StarRiverPeerKind peerKind = session.PeerApple ? StarRiverPeerKind.Apple : StarRiverPeerKind.Harmony;

        var expectedFiles = new List<(ushort Id, long Size, string Name)>();
        var emptyFiles = new List<(ushort Id, string Name)>();
        var doneIds = new List<ushort>();
        var saved = new List<string>();
        string? clipText = null;

        int totalExpected = session.FileCount;
        int baseDone = 0;
        int doneCount = 0;
        int manifestCount = 0;
        bool pendingMore = false;
        bool settingsSeen = false;
        bool headerSeen = false;
        ushort? activeTrans = null;
        ushort? activeFileId = null;
        FileStream? activeFs = null;
        MemoryStream? activeClipMs = null;
        string activeFinalPath = "";
        string activePartPath = "";
        string activeName = "";
        long activeDeclared = 0;
        long activeWritten = 0;
        bool doneSent = false;
        DateTime? doneAtUtc = null;
        bool doneAcked = false;
        long totalReceived = 0;
        var swTotal = System.Diagnostics.Stopwatch.StartNew();
        System.Diagnostics.Stopwatch? swTransfer = null;
        long transferElapsedMs = 0;
        var lastProgressEmit = DateTime.MinValue;
        var lastActivity = DateTime.UtcNow;

        void CleanupActivePart()
        {
            try { activeFs?.Dispose(); } catch { }
            activeFs = null;
            try { activeClipMs?.Dispose(); } catch { }
            activeClipMs = null;
            if (!string.IsNullOrEmpty(activePartPath) && File.Exists(activePartPath))
            {
                try { File.Delete(activePartPath); } catch { }
            }
            activePartPath = "";
        }

        void MaterializeEmptyFiles()
        {
            foreach (var (eid, ename) in emptyFiles)
            {
                if (IsClipboardFileName(ename))
                {
                    doneIds.Add(eid);
                    doneCount++;
                    continue;
                }
                string target = ResolveSafeDestination(destDir, ename);
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.WriteAllBytes(target, Array.Empty<byte>());
                saved.Add(target);
                doneIds.Add(eid);
                doneCount++;
            }
            emptyFiles.Clear();
        }

        async Task FinishTransactionAsync(ushort tr)
        {
            byte[] pl = new byte[doneIds.Count * 2];
            for (int i = 0; i < doneIds.Count; i++)
                BinaryPrimitives.WriteUInt16BigEndian(pl.AsSpan(i * 2, 2), doneIds[i]);
            byte[] donePkt = StarRiverCrypto.AssembleDFilePacket(6, 0, 0, tr, pl);
            await fileChan!.WriteAsync(StarRiverCrypto.DFileSealControl(cipher, peerKind, fileKey!, donePkt), ct);
            doneSent = true;
            doneAtUtc = DateTime.UtcNow;

            bool more = totalExpected == 0
                ? (session.TotalBytes > 0 && totalReceived < session.TotalBytes)
                : (doneCount < totalExpected);
            if (more)
            {
                pendingMore = true;
                expectedFiles.Clear();
                emptyFiles.Clear();
                doneIds.Clear();
                headerSeen = false;
                activeTrans = null;
                doneSent = false;
                doneAtUtc = null;
                doneAcked = false;
                baseDone = doneCount;
            }
        }

        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (doneAcked && !pendingMore && expectedFiles.Count > 0 && (doneCount - baseDone) >= expectedFiles.Count)
                    break;
                if ((DateTime.UtcNow - lastActivity).TotalSeconds > 20)
                    throw new TimeoutException($"传输中断（空闲超时，已收 {FormatBytes(totalReceived)}）");

                bool progressed = false;
                int drained = 0;

                // Accept pending byte/file channel sockets
                if (byteChan == null && byteListener != null && byteListener.Pending())
                {
                    byteChan = BufferedTcpChannel.FromAccepted(await byteListener.AcceptTcpClientAsync(ct));
                    byteListener.Stop(); byteListener = null;
                    progressed = true;
                    lastActivity = DateTime.UtcNow;
                }
                if (fileChan == null && fileListener != null && fileListener.Pending())
                {
                    fileChan = BufferedTcpChannel.FromAccepted(await fileListener.AcceptTcpClientAsync(ct));
                    session.DataChannelConnected = true;
                    fileListener.Stop(); fileListener = null;
                    progressed = true;
                    lastActivity = DateTime.UtcNow;
                }

                // 1. Drain DFile data channel
                if (fileChan != null && fileKey != null)
                {
                    var drainSw = System.Diagnostics.Stopwatch.StartNew();
                    while (drained < 2048 && drainSw.ElapsedMilliseconds < 150)
                    {
                        int dfLen = await fileChan.TryReadDFileIntoAsync(dfileFrameBuf, drained == 0 ? 15 : 0, ct);
                        if (dfLen == 0)
                        {
                            if (fileChan.IsEof)
                            {
                                bool doneNow = !pendingMore && expectedFiles.Count > 0 && (doneCount - baseDone) >= expectedFiles.Count;
                                if (!doneNow) throw new IOException("对端关闭了文件通道");
                            }
                            break;
                        }
                        drained++;
                        progressed = true;
                        lastActivity = DateTime.UtcNow;

                        var (kind, flags, sess, trans, size) = StarRiverCrypto.ParseDFileHeader(dfileFrameBuf.AsSpan(0, dfLen));

                        if (kind == 8 && !settingsSeen)
                        {
                            var caps = StarRiverCrypto.SettingsCipherCaps(dfileFrameBuf.AsSpan(8, size));
                            (cipher, peerKind) = StarRiverCrypto.NegotiateCipher(caps, peerKind, dfileFrameBuf.AsSpan(8, size));
                            await fileChan.WriteAsync(StarRiverCrypto.BuildReceiverSettings(65485, true), ct);
                            await fileChan.WriteAsync(StarRiverCrypto.BuildCongestFrame(), ct);
                            settingsSeen = true;
                        }
                        else if (kind == 11) { /* CONGEST */ }
                        else if (kind == 1 && settingsSeen)
                        {
                            byte[] inner = StarRiverCrypto.DFileOpenControl(cipher, fileKey, (kind, flags, sess, trans), dfileFrameBuf.AsSpan(8, size));
                            byte[] mdata = inner.AsSpan(8).ToArray();
                            if (!headerSeen)
                            {
                                pendingMore = false; doneAcked = false; doneSent = false; doneAtUtc = null; baseDone = doneCount;
                                manifestCount = mdata.Length >= 2 ? BinaryPrimitives.ReadUInt16BigEndian(mdata.AsSpan(0, 2)) : 0;
                                activeTrans = trans;
                                headerSeen = true;
                            }
                            MergeManifest(expectedFiles, emptyFiles, mdata);
                            int got = expectedFiles.Count + emptyFiles.Count;
                            if (manifestCount == 0 || got >= manifestCount)
                            {
                                byte[] idBuf = new byte[got * 2];
                                int idx = 0;
                                foreach (var e in expectedFiles) { BinaryPrimitives.WriteUInt16BigEndian(idBuf.AsSpan(idx, 2), e.Id); idx += 2; }
                                foreach (var e in emptyFiles) { BinaryPrimitives.WriteUInt16BigEndian(idBuf.AsSpan(idx, 2), e.Id); idx += 2; }
                                byte[] ackPkt = StarRiverCrypto.AssembleDFilePacket(2, 0, 0, trans, idBuf);
                                await fileChan.WriteAsync(StarRiverCrypto.DFileSealControl(cipher, peerKind, fileKey, ackPkt), ct);

                                if (expectedFiles.Count == 0 && emptyFiles.Count > 0)
                                {
                                    MaterializeEmptyFiles();
                                    await FinishTransactionAsync(trans);
                                }
                            }
                        }
                        else if (kind == 4 && headerSeen && activeTrans == trans)
                        {
                            swTransfer ??= System.Diagnostics.Stopwatch.StartNew();
                            if (cipher == DFileCipher.Aes128Gcm && fileKey != null && fileKey.Length >= 16
                                && (sessionAesGcm == null || cachedCipher != cipher))
                            {
                                sessionAesGcm?.Dispose();
                                sessionAesGcm = new AesGcm(fileKey.AsSpan(0, 16), 16);
                                cachedCipher = cipher;
                            }
                            var (fid, _, contentLen) = StarRiverCrypto.DFileParseChunkInto(cipher, fileKey, dfileFrameBuf.AsSpan(8, size), plainChunkBuf, sessionAesGcm);
                            if (activeFileId != fid)
                            {
                                CleanupActivePart();
                                activeFileId = fid;
                                var entry = expectedFiles.FirstOrDefault(e => e.Id == fid);
                                activeDeclared = entry.Size;
                                activeName = string.IsNullOrEmpty(entry.Name) ? $"file-{fid}.bin" : entry.Name;
                                activeWritten = 0;

                                if (IsClipboardFileName(activeName))
                                {
                                    activeClipMs = new MemoryStream();
                                }
                                else
                                {
                                    activeFinalPath = ResolveSafeDestination(destDir, activeName);
                                    Directory.CreateDirectory(Path.GetDirectoryName(activeFinalPath)!);
                                    activePartPath = activeFinalPath + ".part";
                                    activeFs = new FileStream(activePartPath, FileMode.Create, FileAccess.Write, FileShare.None, 1024 * 1024, FileOptions.SequentialScan);
                                }
                            }

                            if (activeClipMs != null)
                            {
                                if (activeClipMs.Length + contentLen <= 4 * 1024 * 1024)
                                    activeClipMs.Write(plainChunkBuf, 0, contentLen);
                            }
                            else if (activeFs != null)
                            {
                                activeFs.Write(plainChunkBuf, 0, contentLen);
                            }
                            activeWritten += contentLen;
                            totalReceived += contentLen;

                            if ((DateTime.UtcNow - lastProgressEmit).TotalMilliseconds >= 200)
                            {
                                lastProgressEmit = DateTime.UtcNow;
                                double mbps = totalReceived / 1048576.0 / Math.Max(0.05, swTotal.Elapsed.TotalSeconds);
                                ProgressChanged?.Invoke(new StarRiverTransferProgress(
                                    "recv", session.PeerName, session.PeerIp, activeName,
                                    totalReceived, Math.Max(session.TotalBytes, totalReceived), mbps,
                                    false, true, $"正在接收 {activeName}"));
                            }

                            bool complete = activeDeclared > 0 && activeWritten >= activeDeclared;
                            if (flags == 3 || complete)
                            {
                                ushort finId = activeFileId ?? 1;
                                if (activeClipMs != null)
                                {
                                    byte[] rawText = activeClipMs.ToArray();
                                    activeClipMs.Dispose(); activeClipMs = null;
                                    string decoded = DecodeClipboardBytes(rawText);
                                    if (!string.IsNullOrWhiteSpace(decoded))
                                    {
                                        clipText = decoded;
                                        _onClipboardReceived(decoded);
                                    }
                                    doneCount++;
                                }
                                else if (activeFs != null)
                                {
                                    activeFs.Flush();
                                    activeFs.Dispose();
                                    activeFs = null;
                                    string target = File.Exists(activeFinalPath) ? EnsureUniquePath(activeFinalPath) : activeFinalPath;
                                    File.Move(activePartPath, target, overwrite: false);
                                    activePartPath = "";
                                    saved.Add(target);
                                    doneCount++;
                                }
                                doneIds.Add(finId);
                                activeFileId = null;
                                activeName = "";
                                activeDeclared = 0;

                                if ((doneCount - baseDone) >= Math.Max(1, expectedFiles.Count))
                                {
                                    MaterializeEmptyFiles();
                                    if (swTransfer != null) transferElapsedMs = Math.Max(1L, swTransfer.ElapsedMilliseconds);
                                    await FinishTransactionAsync(trans);
                                }
                            }
                        }
                        else if (kind == 9)
                        {
                            throw new OperationCanceledException("对端中止了传输");
                        }
                        else if (kind == 7 && doneSent)
                        {
                            _ = StarRiverCrypto.DFileOpenControl(cipher, fileKey, (kind, flags, sess, trans), dfileFrameBuf.AsSpan(8, size));
                            doneAcked = true;
                        }
                    }
                }

                // 2. Poll Byte channel (handshake, previewOK, dfileRecvPercent)
                if (byteChan != null)
                {
                    if (previewAcked && byteKey != null && (DateTime.UtcNow - lastEcoSend).TotalMilliseconds >= 1000)
                    {
                        lastEcoSend = DateTime.UtcNow;
                        double pct = totalReceived * 100.0 / Math.Max(1, session.TotalBytes);
                        string pctText = $"dfileRecvPercent#{pct:F6}";
                        byte[] plain = StarRiverCrypto.TlvEncode(1, StarRiverCrypto.TlvEncode(9, Encoding.ASCII.GetBytes(pctText)));
                        byte[] env = StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, key, plain, ecoByteSeq);
                        byte[] bf = StarRiverCrypto.BytesFrame(byteKey, env.AsSpan(StarRiverCrypto.FrameHeaderSize), ecoByteSeq++);
                        try { await byteChan.WriteAsync(bf, ct); } catch { }
                    }

                    bool byteHasData = byteChan.HasQueuedOrSocketData;
                    if (drained > 0 && !byteHasData)
                    {
                        // drained file data this pass: only touch the byte channel when data is actually queued
                    }
                    else if (byteKey == null)
                    {
                        byte[]? raw = await byteChan.TryReadFrameAsync(drained > 0 ? 0 : (byteHasData ? 2 : 0), ct);
                        if (raw != null)
                        {
                            progressed = true;
                            lastActivity = DateTime.UtcNow;
                            byte[] wrapped = StarRiverCrypto.FrameEncode(21, 0, 0, raw);
                            var (hdr, plain) = StarRiverCrypto.ParseChannelFrame(wrapped, key);
                            byte[] txtBytes = plain.Length > 0 && plain[^1] == 0 ? plain[..^1] : plain;
                            using var doc = JsonDocument.Parse(txtBytes);
                            var root = doc.RootElement;
                            if (root.GetProperty("CODE").GetInt32() != 1 || root.GetProperty("BUS_NAME").GetString() != "IShareReceiverBytesSession")
                                throw new InvalidDataException("不支持的 byte 通道请求");
                            byteKey = Convert.FromBase64String(root.GetProperty("SESSION_KEY").GetString()!);

                            string respJson = session.PeerApple
                                ? $"{{\"API_VERSION\":2,\"CODE\":1,\"DEVICE_ID\":\"\",\"MTU_SIZE\":4194304,\"PKG_NAME\":\"{PkgName}\",\"TRANS_CAPABILITY\":0}}\0"
                                : $"{{\"CODE\":1,\"API_VERSION\":2,\"MTU_SIZE\":1048576,\"DEVICE_ID\":\"{_identity.DeviceHashSha256Hex}\",\"PKG_NAME\":\"{PkgName}\",\"TRANS_CAPABILITY\":0,\"AUTH_STATE\":\"\"}}\0";
                            byte[] ackWire = StarRiverCrypto.SealChannelFrame(key, (hdr.F0, 6, hdr.F2, hdr.F3 | 1, 0), Encoding.UTF8.GetBytes(respJson), 0);
                            await byteChan.WriteAsync(ackWire.AsSpan(StarRiverCrypto.FrameHeaderSize).ToArray(), ct);
                        }
                    }
                    else
                    {
                        try
                        {
                            var bframe = await byteChan.TryReadBytesFrameAsync(byteKey, drained > 0 ? 0 : (byteHasData ? 2 : 0), ct);
                            if (bframe.HasValue)
                            {
                                progressed = true;
                                lastActivity = DateTime.UtcNow;
                                bool handledAsList = false;
                                try
                                {
                                    byte[] rawEnv = StarRiverCrypto.FrameEncode(9, 0, 0, bframe.Value.Plain, lenient: true);
                                    byte[] dec = StarRiverCrypto.OpenEncryptedChannelFrame(rawEnv, key);
                                    if (dec.Length >= 1000)
                                    {
                                        var tlvs = StarRiverCrypto.TlvList(dec);
                                        if (tlvs.Count == 1 && tlvs[0].Tag == 8 && tlvs[0].Value.Length > 500)
                                        {
                                            handledAsList = true;
                                            previewAcked = true;
                                            byte[] okFrame = StarRiverCrypto.SealEncryptedFrame(
                                                _identity.DeviceHashBytes, key,
                                                StarRiverCrypto.TlvEncode(1, StarRiverCrypto.TlvEncode(8, "previewOK"u8)), 0);
                                            await control.WriteAsync(okFrame, ct);
                                        }
                                    }
                                }
                                catch { }

                                if (!handledAsList && !previewAcked)
                                {
                                    byte[] okFrame = StarRiverCrypto.SealEncryptedFrame(
                                        _identity.DeviceHashBytes, key,
                                        StarRiverCrypto.TlvEncode(1, StarRiverCrypto.TlvEncode(8, "previewOK"u8)), 0);
                                    await byteChan.WriteAsync(StarRiverCrypto.BytesFrame(byteKey, okFrame.AsSpan(StarRiverCrypto.FrameHeaderSize), 0), ct);
                                    previewAcked = true;
                                }
                            }
                        }
                        catch { }
                    }
                }

                if (doneAcked && !pendingMore && expectedFiles.Count > 0 && (doneCount - baseDone) >= expectedFiles.Count)
                    break;

                // 3. Poll Control channel
                bool ctlHasData = control.HasQueuedOrSocketData;
                byte[]? ctlFrame = (drained == 0 || ctlHasData)
                    ? await control.TryReadFrameAsync(drained > 0 ? 0 : (ctlHasData ? 2 : 0), ct)
                    : null;
                if (ctlFrame == null && control.IsEof)
                {
                    bool doneNow = !pendingMore && expectedFiles.Count > 0 && (doneCount - baseDone) >= expectedFiles.Count;
                    if (!doneNow) throw new IOException("对端关闭了控制通道");
                    break;
                }
                if (ctlFrame != null)
                {
                    progressed = true;
                    lastActivity = DateTime.UtcNow;
                    uint mod = BinaryPrimitives.ReadUInt32LittleEndian(ctlFrame.AsSpan(4, 4));
                    if (mod == 9)
                    {
                        byte[] body = StarRiverCrypto.OpenEncryptedChannelFrame(ctlFrame, key);
                        foreach (var (tag, val) in StarRiverCrypto.TlvList(body))
                        {
                            if (tag == 4)
                            {
                                byte[] reply = BuildTag5Reply(localIp);
                                await control.WriteAsync(StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, key, reply, 0), ct);
                            }
                            else if (tag == 10 && !tag10Replied)
                            {
                                tag10Replied = true;
                                byte[] addr = StarRiverCrypto.TlvGet(val, 1) ?? Array.Empty<byte>();
                                byte[] reply = StarRiverCrypto.TlvEncode(10, StarRiverCrypto.TlvEncode(1, addr));
                                await control.WriteAsync(StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, key, reply, 0), ct);
                                if (!metaSent && session.PeerApple)
                                {
                                    metaSent = true;
                                    ulong mseq = RandU64();
                                    myMetaSeq = mseq;
                                    string info = BuildMetaInfoJson(_displayName, _identity.DeviceHashSha256Hex, apple: true);
                                    await control.WriteAsync(StarRiverCrypto.SealChannelFrame(key, (PeerMetaFrame, 5, mseq, 0, 0), Encoding.UTF8.GetBytes(info), 0), ct);
                                    await control.WriteAsync(StarRiverCrypto.SealChannelFrame(key, (PeerMetaAckFrame, 5, mseq, 0, 0), PeerMetaAckBytes, 0), ct);
                                }
                            }
                            else if (tag == 1)
                            {
                                foreach (var (_, cmdBytes) in StarRiverCrypto.TlvList(val))
                                {
                                    string cmd = Encoding.ASCII.GetString(cmdBytes);
                                    if (cmd == "senderCancel" && byteChan != null && byteKey != null)
                                    {
                                        byte[] ackP = StarRiverCrypto.TlvEncode(1, StarRiverCrypto.TlvEncode(3, "senderCancelACK"u8));
                                        byte[] env = StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, key, ackP, ecoByteSeq);
                                        try { await byteChan.WriteAsync(StarRiverCrypto.BytesFrame(byteKey, env.AsSpan(StarRiverCrypto.FrameHeaderSize), ecoByteSeq++), ct); } catch { }
                                    }
                                    if (cmd is "senderCancel" or "receiverCancel" or "user_reject")
                                        throw new OperationCanceledException("对方取消了本次传输");
                                }
                            }
                        }
                        continue;
                    }

                    if (ctlFrame.Length == StarRiverCrypto.FrameHeaderSize) continue;
                    ((uint F0, uint F1, ulong F2, uint F3, uint F4) hdr, byte[] plain) parsed;
                    try { parsed = StarRiverCrypto.ParseChannelFrame(ctlFrame, key); }
                    catch { continue; }

                    if (parsed.hdr.F0 == PeerMetaFrame)
                    {
                        bool repeated = peerMetaSeq == parsed.hdr.F2;
                        peerMetaSeq = parsed.hdr.F2;
                        if (myMetaSeq.HasValue)
                        {
                            if (repeated)
                                await control.WriteAsync(StarRiverCrypto.SealChannelFrame(key, (PeerMetaAckFrame, 5, myMetaSeq.Value, 0, 0), PeerMetaAckBytes, 0), ct);
                        }
                        else
                        {
                            ulong mseq = RandU64();
                            myMetaSeq = mseq;
                            metaSent = true;
                            string info = BuildMetaInfoJson(_displayName, _identity.DeviceHashSha256Hex, apple: true);
                            await control.WriteAsync(StarRiverCrypto.SealChannelFrame(key, (PeerMetaFrame, 5, mseq, 0, 0), Encoding.UTF8.GetBytes(info), 0), ct);
                            await control.WriteAsync(StarRiverCrypto.SealChannelFrame(key, (PeerMetaAckFrame, 5, mseq, 0, 0), PeerMetaAckBytes, 0), ct);
                        }
                        continue;
                    }
                    if (parsed.hdr.F0 == PeerMetaAckFrame) continue;

                    byte[] jbytes = parsed.plain.Length > 0 && parsed.plain[^1] == 0 ? parsed.plain[..^1] : parsed.plain;
                    JsonDocument? jdoc = null;
                    try { jdoc = JsonDocument.Parse(jbytes); } catch { continue; }
                    using (jdoc)
                    {
                        var root = jdoc.RootElement;
                        if (parsed.hdr.F0 == ChannelBytes && parsed.hdr.F1 == 16 && parsed.hdr.F3 == 0 && root.GetProperty("CODE").GetInt32() == 3)
                        {
                            byteListener = new TcpListener(IPAddress.Parse(localIp), 0);
                            try
                            {
                                byteListener.Server.ReceiveBufferSize = 4 * 1024 * 1024;
                                byteListener.Server.SendBufferSize = 4 * 1024 * 1024;
                            }
                            catch { }
                            byteListener.Start(4);
                            int bport = ((IPEndPoint)byteListener.LocalEndpoint).Port;
                            string p2pReply = $"{{\"CODE\":3,\"P2P_IP\":\"{localIp}\",\"P2P_PORT\":{bport},\"PROTOCOL_TYPE\":4}}\0";
                            await control.WriteAsync(StarRiverCrypto.SealChannelFrame(key, (parsed.hdr.F0, 16, parsed.hdr.F2, 1, 0), Encoding.UTF8.GetBytes(p2pReply), 0), ct);
                        }
                        else if (parsed.hdr.F0 == ChannelBytes && parsed.hdr.F1 == 17 && parsed.hdr.F3 == 0 && root.GetProperty("CODE").GetInt32() == 1538)
                        {
                            if (fileChan != null || fileListener != null)
                            {
                                ulong peerCh = root.TryGetProperty("MY_CHANNEL_ID", out var pcEl) ? pcEl.GetUInt64() : 0;
                                string rep = $"{{\"MY_CHANNEL_ID\":1,\"PEER_CHANNEL_ID\":{peerCh},\"P2P_PORT\":{filePort},\"MY_IP\":\"{localIp}\",\"CODE\":1538,\"STREAM_TYPE\":255,\"PKG_NAME\":\"{PkgName}\",\"BUSINESS_TYPE\":3,\"API_VERSION\":0,\"TRANS_CAPABILITY\":0,\"UDP_CHANNEL_CAPABILITY\":0}}\0";
                                await control.WriteAsync(StarRiverCrypto.SealChannelFrame(key, (parsed.hdr.F0, 17, parsed.hdr.F2, 1, 0), Encoding.UTF8.GetBytes(rep), 0), ct);
                            }
                            else
                            {
                                fileKey = Convert.FromBase64String(root.GetProperty("SESSION_KEY").GetString()!);
                                fileListener = new TcpListener(IPAddress.Parse(localIp), 0);
                                try
                                {
                                    fileListener.Server.ReceiveBufferSize = 4 * 1024 * 1024;
                                    fileListener.Server.SendBufferSize = 4 * 1024 * 1024;
                                }
                                catch { }
                                fileListener.Start(4);
                                filePort = ((IPEndPoint)fileListener.LocalEndpoint).Port;
                                string rep = $"{{\"MY_CHANNEL_ID\":1,\"P2P_PORT\":{filePort},\"MY_IP\":\"{localIp}\",\"CODE\":1538,\"STREAM_TYPE\":255,\"PKG_NAME\":\"{PkgName}\",\"BUSINESS_TYPE\":3,\"API_VERSION\":0,\"TRANS_CAPABILITY\":0,\"UDP_CHANNEL_CAPABILITY\":0}}\0";
                                await control.WriteAsync(StarRiverCrypto.SealChannelFrame(key, (parsed.hdr.F0, 17, parsed.hdr.F2, 1, 0), Encoding.UTF8.GetBytes(rep), 0), ct);
                            }
                        }
                    }
                }

                if (!pendingMore && doneCount > 0 && (doneCount - baseDone) >= Math.Max(1, expectedFiles.Count) && activeFileId == null)
                {
                    if (doneAcked || !doneAtUtc.HasValue || (DateTime.UtcNow - doneAtUtc.Value).TotalMilliseconds >= 600)
                        break;
                }

                if (!progressed)
                {
                    var readSockets = new List<Socket>(5);
                    if (fileChan != null && !fileChan.IsEof) readSockets.Add(fileChan.RawSocket);
                    if (byteChan != null && !byteChan.IsEof) readSockets.Add(byteChan.RawSocket);
                    if (!control.IsEof) readSockets.Add(control.RawSocket);
                    if (byteListener != null) readSockets.Add(byteListener.Server);
                    if (fileListener != null) readSockets.Add(fileListener.Server);
                    if (readSockets.Count > 0)
                        BufferedTcpChannel.WaitAnyReadable(readSockets, 15_000);
                    else
                        await Task.Delay(1, ct);
                }
            }

            if (doneCount == 0)
                throw new InvalidOperationException("未接收到任何文件");

            int closeDrain = doneAcked ? 20 : 400;
            fileChan?.GracefulClose(closeDrain);
            byteChan?.GracefulClose(20);
            control.GracefulClose(20);
            return new StarRiverReceiveResult(saved, totalReceived, clipText, Math.Max(1L, swTotal.ElapsedMilliseconds), transferElapsedMs, cipher.ToString());
        }
        finally
        {
            CleanupActivePart();
            try { byteListener?.Stop(); } catch { }
            try { fileListener?.Stop(); } catch { }
            byteChan?.Dispose();
            fileChan?.Dispose();
            sessionAesGcm?.Dispose();
        }
    }

    // =========================================================================
    // PC -> PHONE SEND (Native HarmonyOS 5/6/7 + iPad 5684)
    // =========================================================================

    private sealed class OutgoingItem
    {
        public ushort Id;
        public string Name = "";
        public string RelPath = "";
        public string FullPath = "";
        public long Size;
    }

    public async Task<StarRiverSendResult> SendFilesAsync(
        string peerIp,
        int peerPort,
        string peerName,
        IReadOnlyList<string> paths,
        CancellationToken ct)
    {
        var (files, topDirs) = CollectOutgoingFiles(paths);
        if (files.Count == 0) throw new InvalidOperationException("没有可发送的文件");
        long totalBytes = files.Sum(f => f.Size);
        var names = files.Select(f => f.Name).ToList();

        LogMessage?.Invoke($"[5684发送] 连接 {peerName} ({peerIp}:{peerPort})，{files.Count} 个文件 ({FormatBytes(totalBytes)})");
        ProgressChanged?.Invoke(new StarRiverTransferProgress("send", peerName, peerIp, files[0].Name, 0, totalBytes, 0, false, true, $"正在连接 {peerName}..."));

        using var control = await BufferedTcpChannel.ConnectAsync(peerIp, peerPort, 8000, ct);
        string localIp = control.LocalIp;

        // 1. Opening Payload (CODE=4)
        string openJson = $"{{\"CODE\":4,\"DEVICE_ID\":\"{_identity.IdentityV2}\",\"PEER_NETWORK_ID\":\"{_identity.IdentityV2}\",\"PKG_NAME\":\"{PkgName}\",\"SRC_BUS_NAME\":\"{AuthBusName}\",\"DST_BUS_NAME\":\"{AuthBusName}\",\"REQ_ID\":\"0\",\"API_VERSION\":2,\"MTU_SIZE\":39968,\"ROUTE_TYPE\":2}}\0";
        await control.WriteAsync(StarRiverCrypto.FrameEncode(8, 1, 0, Encoding.UTF8.GetBytes(openJson)), ct);

        byte[] openAck = await control.ReadFrameAsync(10000, ct);
        var (_, ackMod, _, ackFlags, _) = StarRiverCrypto.FrameDecode(openAck);
        if (ackMod != 8 || ackFlags != 1) throw new InvalidOperationException("对方拒绝建立认证通道（可能正忙）");

        string ackText = Encoding.UTF8.GetString(openAck, StarRiverCrypto.FrameHeaderSize, openAck.Length - StarRiverCrypto.FrameHeaderSize).TrimEnd('\0');
        int peerRouteType = 0;
        try
        {
            using var ackDoc = JsonDocument.Parse(ackText);
            if (ackDoc.RootElement.TryGetProperty("ROUTE_TYPE", out var rtEl)) peerRouteType = rtEl.GetInt32();
        }
        catch { }
        bool isApple = peerRouteType == 2;
        StarRiverPeerKind peerKind = isApple ? StarRiverPeerKind.Apple : StarRiverPeerKind.Harmony;

        // 2. Capability Frame
        byte[] capFields;
        if (isApple)
        {
            capFields = ConcatBytes(
                StarRiverCrypto.TlvEncode(1, Array.Empty<byte>()),
                StarRiverCrypto.TlvEncode(5, "TRUE"u8),
                StarRiverCrypto.TlvEncode(6, "ENABLE"u8));
        }
        else
        {
            capFields = ConcatBytes(
                StarRiverCrypto.TlvEncode(1, "1"u8),
                StarRiverCrypto.TlvEncode(2, "1.0.0"u8),
                StarRiverCrypto.TlvEncode(3, "10.0"u8),
                StarRiverCrypto.TlvEncode(4, "AMD64"u8));
        }
        await control.WriteAsync(StarRiverCrypto.SealHandshakeEnvelope(_identity.DeviceHashBytes, StarRiverCrypto.TlvEncode(2, capFields), 2), ct);

        byte[] capResp = await control.ReadFrameAsync(12000, ct);
        bool capIsProbe = StarRiverCrypto.EnvelopeMode(capResp) == 2;
        if (!capIsProbe)
        {
            var (cm, _, cb) = StarRiverCrypto.OpenEnvelopeWithMeta(capResp);
            var ctlvs = StarRiverCrypto.TlvList(cb);
            bool hasTag3 = ctlvs.Any(x => x.Tag == 3);
            bool isNextRecv = ctlvs.Any(x => x.Tag == 1 && Encoding.ASCII.GetString(x.Value).Contains("next_recv"));
            if (cm != 0 || (!hasTag3 && !isNextRecv)) throw new InvalidOperationException("对方未回应能力协商");
            if (isNextRecv)
            {
                var pSw = System.Diagnostics.Stopwatch.StartNew();
                bool gotProbe = false;
                while (pSw.ElapsedMilliseconds < 8000)
                {
                    byte[]? pf = await control.TryReadFrameAsync(200, ct);
                    if (pf != null && StarRiverCrypto.EnvelopeMode(pf) == 2) { capResp = pf; gotProbe = true; break; }
                }
                if (!gotProbe) throw new InvalidOperationException("对方正忙，请稍后重试");
            }
        }

        // 3. Public Key Exchange
        await control.WriteAsync(StarRiverCrypto.SealHandshakeEnvelope(_identity.DeviceHashBytes, StarRiverCrypto.TlvEncode(6, StarRiverCrypto.TlvEncode(1, _identity.PublicDer)), 3), ct);
        byte[] peerPubResp;
        while (true)
        {
            byte[] f = await control.ReadFrameAsync(15000, ct);
            if (StarRiverCrypto.EnvelopeMode(f) == 2) continue;
            peerPubResp = f;
            break;
        }
        var (pm, _, pb) = StarRiverCrypto.OpenEnvelopeWithMeta(peerPubResp);
        if (pm != 0) throw new InvalidDataException("Bad peer pubkey envelope");
        byte[] peerDer = StarRiverCrypto.RequireTlv(StarRiverCrypto.RequireTlv(pb, 6), 2);
        using var peerRsa = RSA.Create();
        peerRsa.ImportSubjectPublicKeyInfo(peerDer, out _);

        // 4. RSA-OAEP Challenge (dynamic MGF1-SHA1 vs SHA-256)
        bool mgfSha1 = !isApple && ParseSecureVersion(capResp) == 1;
        byte[] nonce16 = RandomNumberGenerator.GetBytes(16);
        byte[] chalKey32 = RandomNumberGenerator.GetBytes(32);
        byte[] chal48 = ConcatBytes(nonce16, chalKey32);
        byte[] chalPlain = StarRiverCrypto.TlvEncode(6, StarRiverCrypto.TlvEncode(3, chal48));
        byte[] chalCt = StarRiverCrypto.RsaOaepEncrypt(peerRsa, chalPlain, mgfSha1);
        await control.WriteAsync(StarRiverCrypto.SealRsaEnvelope(_identity.DeviceHashBytes, chalCt, 4), ct);

        byte[] chalResp = await control.ReadFrameAsync(10000, ct);
        var (rm, _, rb) = StarRiverCrypto.OpenEnvelopeWithMeta(chalResp);
        if (rm != 3) throw new InvalidDataException("期望 RSA 挑战回应");
        byte[] chalRespDec = StarRiverCrypto.RsaOaepDecrypt(_identity.Rsa, rb, mgfSha1);
        byte[] encSession = StarRiverCrypto.RequireTlv(StarRiverCrypto.RequireTlv(chalRespDec, 6), 4);
        byte[] sessionKey = StarRiverCrypto.Aes256GcmDecrypt16(chalKey32, nonce16, encSession);
        if (sessionKey.Length != 32) throw new InvalidDataException("会话密钥长度异常");
        LogMessage?.Invoke($"[5684发送-S4] 握手完成 routeType={peerRouteType} isApple={isApple} mgfSha1={mgfSha1}");

        // 5. Send Tag 7 Offer
        byte[] offerTlv = BuildOfferTlv(names, totalBytes, _displayName, isApple, topDirs);
        await control.WriteAsync(StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, sessionKey, offerTlv, 5), ct);
        LogMessage?.Invoke($"[5684发送-S5] Offer 已发 ({files.Count} files, {totalBytes}B)");
        ProgressChanged?.Invoke(new StarRiverTransferProgress("send", peerName, peerIp, files[0].Name, 0, totalBytes, 0, false, true, $"等待 {peerName} 接受..."));

        // 6. Wait for user_confirm & negotiate byte + file channels
        ulong seq = 6;
        bool exchangeSent = false;
        bool metaSent = false;
        bool previewSentEarly = false;
        bool code3Sent = false;
        bool fileReqSent = false;
        BufferedTcpChannel? byteChan = null;
        byte[]? byteKey = null;
        byte[]? fileKey = null;
        TcpListener? dummyP2pListener = null;

        try
        {
            var waitSw = System.Diagnostics.Stopwatch.StartNew();
            while (waitSw.ElapsedMilliseconds < 120_000 && !ct.IsCancellationRequested)
            {
                byte[]? wf = await control.TryReadFrameAsync(200, ct);
                if (wf == null)
                {
                    if (control.IsEof) throw new IOException("对端关闭了连接");
                    continue;
                }
                uint mod = BinaryPrimitives.ReadUInt32LittleEndian(wf.AsSpan(4, 4));
                if (mod == 9)
                {
                    byte[] body;
                    try { body = StarRiverCrypto.OpenEncryptedChannelFrame(wf, sessionKey); }
                    catch (Exception ex) { LogMessage?.Invoke($"[5684发送-RX9-ERR] len={wf.Length}: {ex.Message}"); continue; }
                    var tlvs9 = StarRiverCrypto.TlvList(body);
                    LogMessage?.Invoke($"[5684发送-RX9] tags=[{string.Join(',', tlvs9.Select(x => x.Tag))}]");
                    foreach (var (tag, val) in tlvs9)
                    {
                        if (tag == 1)
                        {
                            foreach (var (_, cmdBytes) in StarRiverCrypto.TlvList(val))
                            {
                                string cmd = Encoding.ASCII.GetString(cmdBytes);
                                if (cmd is "user_reject" or "receiverCancel")
                                    throw new OperationCanceledException("对方拒绝了本次分享");
                                if (cmd == "user_confirm")
                                {
                                    LogMessage?.Invoke($"[5684发送-S6] 对方已点击接收 (user_confirm)");
                                    ProgressChanged?.Invoke(new StarRiverTransferProgress("send", peerName, peerIp, files[0].Name, 0, totalBytes, 0, false, true, "正在发送..."));
                                    if (!exchangeSent)
                                    {
                                        await control.WriteAsync(StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, sessionKey, BuildTag4Offer(localIp), seq++), ct);
                                        await control.WriteAsync(StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, sessionKey, BuildTag10Addr(localIp), seq++), ct);
                                        exchangeSent = true;
                                    }
                                    if (isApple && !metaSent)
                                    {
                                        await SendMetaAsync(control, sessionKey, _displayName, _identity.NodeId, peerKind, null, () => seq++, ct);
                                        metaSent = true;
                                    }
                                }
                            }
                        }
                        else if (tag == 4)
                        {
                            await control.WriteAsync(StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, sessionKey, BuildTag5Reply(localIp), seq++), ct);
                        }
                        else if (tag == 10)
                        {
                            await control.WriteAsync(StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, sessionKey, BuildTag10Addr(localIp), seq++), ct);
                        }
                    }
                    continue;
                }

                ((uint F0, uint F1, ulong F2, uint F3, uint F4) hdr, byte[] plain) parsed;
                try
                {
                    parsed = StarRiverCrypto.ParseChannelFrame(wf, sessionKey);
                }
                catch (Exception ex)
                {
                    if (mod == 21 && wf.Length >= StarRiverCrypto.FrameHeaderSize + 29)
                    {
                        try
                        {
                            byte[] pFallback = StarRiverCrypto.Aes256GcmDecrypt12(
                                sessionKey,
                                wf.AsSpan(StarRiverCrypto.FrameHeaderSize, 12),
                                wf.AsSpan(StarRiverCrypto.FrameHeaderSize + 12));
                            parsed = ((ChannelBytes, 16u, 0UL, 1u, (uint)pFallback.Length), pFallback);
                            LogMessage?.Invoke($"[5684发送-RX21-HDRLESS] 解密无内层头帧 len={pFallback.Length}");
                        }
                        catch
                        {
                            LogMessage?.Invoke($"[5684发送-RX21-ERR] mod={mod} len={wf.Length}: {ex.Message}");
                            continue;
                        }
                    }
                    else
                    {
                        LogMessage?.Invoke($"[5684发送-RX21-ERR] mod={mod} len={wf.Length}: {ex.Message}");
                        continue;
                    }
                }
                string pPreview = Encoding.UTF8.GetString(parsed.plain, 0, Math.Min(120, parsed.plain.Length)).Replace('\0', ' ');
                LogMessage?.Invoke($"[5684发送-RX21] hdr=(0x{parsed.hdr.F0:X8},{parsed.hdr.F1},{parsed.hdr.F2},0x{parsed.hdr.F3:X}) plain={pPreview}");

                if (parsed.hdr.F0 == PeerMetaFrame)
                {
                    if (!isApple || !metaSent)
                    {
                        await SendMetaAsync(control, sessionKey, _displayName, _identity.NodeId, peerKind, parsed.hdr, () => seq++, ct);
                        metaSent = true;
                        LogMessage?.Invoke("[5684发送-S6b] 已回复 META_INFO + META_ACK");
                    }
                    continue;
                }
                if (parsed.hdr.F0 == PeerMetaAckFrame && !code3Sent)
                {
                    dummyP2pListener = new TcpListener(IPAddress.Parse(localIp), 0);
                    dummyP2pListener.Start(4);
                    int dummyPort = ((IPEndPoint)dummyP2pListener.LocalEndpoint).Port;
                    var dummyCopy = dummyP2pListener;
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            while (!ct.IsCancellationRequested)
                            {
                                var c = await dummyCopy.AcceptTcpClientAsync(ct);
                                c.Dispose();
                            }
                        }
                        catch { }
                    });
                    string c3 = $"{{\"CODE\":3,\"P2P_IP\":\"{localIp}\",\"P2P_PORT\":{dummyPort},\"PROTOCOL_TYPE\":4}}\0";
                    await control.WriteAsync(StarRiverCrypto.SealChannelFrame(sessionKey, (ChannelBytes, 16, RandU64(), 0, 0), Encoding.UTF8.GetBytes(c3), seq++), ct);
                    code3Sent = true;
                    LogMessage?.Invoke($"[5684发送-S6c] 已发 CODE=3 (P2P={localIp}:{dummyPort})");
                    continue;
                }

                byte[] jbytes = parsed.plain.Length > 0 && parsed.plain[^1] == 0 ? parsed.plain[..^1] : parsed.plain;
                JsonDocument? jdoc = null;
                try { jdoc = JsonDocument.Parse(jbytes); } catch (Exception ex) { LogMessage?.Invoke($"[5684发送-JSON-ERR] {ex.Message}"); continue; }
                using (jdoc)
                {
                    var root = jdoc.RootElement;
                    if (parsed.hdr.F0 == ChannelBytes && parsed.hdr.F1 == 16 && parsed.hdr.F3 == 1)
                    {
                        string bip = root.GetProperty("P2P_IP").GetString() ?? "";
                        int bport = root.GetProperty("P2P_PORT").GetInt32();
                        LogMessage?.Invoke($"[5684发送-S6d] 连接预览通道 {bip}:{bport}");
                        byteChan = await BufferedTcpChannel.ConnectAsync(bip, bport, 8000, ct);
                        byteKey = RandomNumberGenerator.GetBytes(32);

                        byte[] bhs = BuildByteHandshake(sessionKey, _identity.IdentityV2, _identity.NodeId, byteKey, peerKind);
                        await byteChan.WriteAsync(bhs, ct);
                        byte[] rawAck = await byteChan.ReadFrameAsync(8000, ct);
                        byte[] wrappedAck = StarRiverCrypto.FrameEncode(21, 0, 0, rawAck);
                        var (bhdr, _) = StarRiverCrypto.ParseChannelFrame(wrappedAck, sessionKey);
                        if (bhdr.F1 != 6) throw new InvalidOperationException("byte 通道握手被拒绝");
                        LogMessage?.Invoke($"[5684发送-S6e] 预览通道握手成功 (flags=0x{bhdr.F3:X})，发送 CODE=1538");

                        if (isApple && !previewSentEarly)
                        {
                            byte[] pvBody = BuildPreviewPayload(files);
                            byte[] pvInner = StarRiverCrypto.EncryptedEnvelope(_identity.DeviceHashBytes, sessionKey, pvBody);
                            await byteChan.WriteAsync(StarRiverCrypto.BytesFrame(byteKey, pvInner, 0), ct);
                            previewSentEarly = true;
                        }

                        fileKey = RandomNumberGenerator.GetBytes(32);
                        byte[] fReq = BuildFileChannelRequest(localIp, _identity.IdentityV2, _identity.NodeId, fileKey, peerKind);
                        await control.WriteAsync(StarRiverCrypto.SealChannelFrame(sessionKey, (ChannelBytes, 17, RandU64(), 0, 0), fReq, seq++), ct);
                        fileReqSent = true;
                        continue;
                    }

                    if (parsed.hdr.F0 == ChannelBytes && parsed.hdr.F1 == 17 && parsed.hdr.F3 == 1 && fileReqSent)
                    {
                        string fip = root.GetProperty("MY_IP").GetString() ?? "";
                        int fport = root.GetProperty("P2P_PORT").GetInt32();
                        LogMessage?.Invoke($"[5684发送-S7] 连接文件通道 {fip}:{fport}");
                        using var fileChan = await BufferedTcpChannel.ConnectAsync(fip, fport, 8000, ct);

                        const int ChunkSize = StarRiverCrypto.DFileMaxContent;
                        ushort frameSize = (ushort)Math.Min((int)ushort.MaxValue, ChunkSize + StarRiverCrypto.DFrameOverhead);
                        await fileChan.WriteAsync(StarRiverCrypto.BuildSenderSettings(peerKind, frameSize), ct);

                        byte[]? setResp = await fileChan.TryReadDFileAsync(10000, ct);
                        if (setResp == null) throw new TimeoutException("对端未回应 DFile settings");
                        var (sk, _, _, _, ssz) = StarRiverCrypto.ParseDFileHeader(setResp);
                        if (sk != 8) throw new InvalidDataException($"DFile settings 异常 kind={sk}");
                        byte[] spl = setResp.AsSpan(8, ssz).ToArray();
                        var peerCaps = StarRiverCrypto.SettingsCipherCaps(spl);
                        var (cipher, negotiatedKind) = StarRiverCrypto.NegotiateCipher(peerCaps, peerKind, spl);
                        LogMessage?.Invoke($"[5684发送-S8] DFile settings len={spl.Length} encHdr={(spl.Length >= 92 ? spl[91] : -1)} caps=0x{(peerCaps ?? 0):X} -> cipher={cipher} kind={negotiatedKind}");

                        // Background control watch (replies 24B empty ACK to 0xFFFF0004, handles Tag4/10, previewOK, cancel)
                        using var watchCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        var previewOkFlag = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                        var peerDone100 = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                        var peerClosedFlag = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                        bool peerCancelled = false;
                        ulong ctlSeq = seq;

                        var controlWatch = Task.Run(async () =>
                        {
                            while (!watchCts.Token.IsCancellationRequested)
                            {
                                byte[]? cf;
                                try { cf = await control.TryReadFrameAsync(100, watchCts.Token); }
                                catch { peerClosedFlag.TrySetResult(true); break; }
                                if (cf == null)
                                {
                                    if (control.IsEof) { peerClosedFlag.TrySetResult(true); break; }
                                    continue;
                                }
                                uint cmod = BinaryPrimitives.ReadUInt32LittleEndian(cf.AsSpan(4, 4));
                                if (cmod == 0x15)
                                {
                                    if (cf.Length >= 28 && BinaryPrimitives.ReadUInt32LittleEndian(cf.AsSpan(24, 4)) == ChannelBytes)
                                    {
                                        try { await control.WriteAsync(StarRiverCrypto.FrameEncode(0x15, ctlSeq++, 0, Array.Empty<byte>()), watchCts.Token); } catch { }
                                    }
                                    continue;
                                }
                                if (cmod != 9) continue;
                                try
                                {
                                    byte[] cb = StarRiverCrypto.OpenEncryptedChannelFrame(cf, sessionKey);
                                    foreach (var (t, v) in StarRiverCrypto.TlvList(cb))
                                    {
                                        if (t == 4)
                                            await control.WriteAsync(StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, sessionKey, BuildTag5Reply(localIp), ctlSeq++), watchCts.Token);
                                        else if (t == 10)
                                            await control.WriteAsync(StarRiverCrypto.SealEncryptedFrame(_identity.DeviceHashBytes, sessionKey, BuildTag10Addr(localIp), ctlSeq++), watchCts.Token);
                                        else if (t == 1)
                                        {
                                            foreach (var (_, cv) in StarRiverCrypto.TlvList(v))
                                            {
                                                string cs = Encoding.ASCII.GetString(cv);
                                                if (cs == "previewOK") previewOkFlag.TrySetResult(true);
                                                else if (cs is "user_reject" or "receiverCancel" or "senderCancel")
                                                {
                                                    peerCancelled = true;
                                                    watchCts.Cancel();
                                                }
                                            }
                                        }
                                    }
                                }
                                catch { }
                            }
                        });

                        // Preview exchange on byte channel (also checks controlWatch's previewOkFlag)
                        if (!previewSentEarly)
                        {
                            byte[] pvBody = BuildPreviewPayload(files);
                            byte[] pvInner = StarRiverCrypto.EncryptedEnvelope(_identity.DeviceHashBytes, sessionKey, pvBody);
                            await byteChan!.WriteAsync(StarRiverCrypto.BytesFrame(byteKey!, pvInner, 0), ct);
                        }
                        await WaitForPreviewOkWithFlagAsync(byteChan!, byteKey!, sessionKey, previewOkFlag, isApple ? 1000 : 12000, watchCts.Token);
                        LogMessage?.Invoke($"[5684发送-S9] 预览已确认，开始 DFile 传输 ({cipher})");

                        // Background byte watch (absorbs dfileRecvPercent#100 & peer error notices)
                        var byteWatch = Task.Run(async () =>
                        {
                            while (!watchCts.Token.IsCancellationRequested)
                            {
                                (uint Seq, byte[] Plain)? bf;
                                try { bf = await byteChan!.TryReadBytesFrameAsync(byteKey!, 150, watchCts.Token); }
                                catch { break; }
                                if (!bf.HasValue)
                                {
                                    if (byteChan!.IsEof) break;
                                    continue;
                                }
                                try
                                {
                                    byte[] raw = StarRiverCrypto.FrameEncode(9, 0, 0, bf.Value.Plain, lenient: true);
                                    byte[] body = StarRiverCrypto.OpenEncryptedChannelFrame(raw, sessionKey);
                                    foreach (var (t, v) in StarRiverCrypto.TlvList(body))
                                    {
                                        if (t != 1) continue;
                                        foreach (var (ft, fv) in StarRiverCrypto.TlvList(v))
                                        {
                                            string s = Encoding.UTF8.GetString(fv);
                                            if (ft == 9)
                                            {
                                                string? rest = s.StartsWith("dfileRecvPercent#") ? s[17..]
                                                    : s.StartsWith("fileRecvPercent#") ? s[16..] : null;
                                                if (rest != null && double.TryParse(rest.Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double pct) && pct >= 100.0)
                                                    peerDone100.TrySetResult(true);
                                            }
                                            else if (ft == 10)
                                            {
                                                LogMessage?.Invoke($"[5684发送-对端报错] {s}");
                                            }
                                        }
                                    }
                                }
                                catch { }
                            }
                        });

                        // Stream files in batches of up to 100
                        long totalSent = 0;
                        var sendSw = System.Diagnostics.Stopwatch.StartNew();
                        try
                        {
                            ushort transNo = 0;
                            for (int offset = 0; offset < files.Count; offset += 100)
                            {
                                if (transNo > 0) await Task.Delay(400, watchCts.Token);
                                transNo++;
                                var batch = files.Skip(offset).Take(100).ToList();
                                for (int i = 0; i < batch.Count; i++) batch[i].Id = (ushort)(i + 1);

                                totalSent += await SendDFileBatchAsync(
                                    fileChan, fileKey!, cipher, negotiatedKind, transNo, batch,
                                    peerName, peerIp, totalSent, totalBytes, sendSw, watchCts.Token);
                            }
                            if (peerCancelled) throw new OperationCanceledException("对方取消了接收");

                            fileChan.GracefulClose(1000);
                            // Wait cleanly for phone's 100% confirmation or peer close before tearing down control channel
                            await Task.WhenAny(peerDone100.Task, peerClosedFlag.Task, Task.Delay(isApple ? 1500 : 8000, ct));
                        }
                        finally
                        {
                            watchCts.Cancel();
                            try { await Task.WhenAll(controlWatch, byteWatch).WaitAsync(TimeSpan.FromMilliseconds(500)); } catch { }
                        }

                        byteChan?.GracefulClose(200);
                        control.GracefulClose(300);

                        string doneMsg = $"已发送 {files.Count} 个文件 ({FormatBytes(totalSent)}) -> {peerName}";
                        LogMessage?.Invoke($"[5684发送-S10] {doneMsg}");
                        ProgressChanged?.Invoke(new StarRiverTransferProgress("send", peerName, peerIp, files[^1].Name, totalSent, totalBytes,
                            totalSent / 1048576.0 / Math.Max(0.05, sendSw.Elapsed.TotalSeconds), true, true, doneMsg));
                        return new StarRiverSendResult(names, totalSent, Math.Max(1L, sendSw.ElapsedMilliseconds));
                    }
                }
            }
            throw new TimeoutException("等待对方接受超时");
        }
        finally
        {
            try { dummyP2pListener?.Stop(); } catch { }
            byteChan?.Dispose();
        }
    }

    private async Task WaitForPreviewOkWithFlagAsync(
        BufferedTcpChannel byteChan,
        byte[] byteKey,
        byte[] sessionKey,
        TaskCompletionSource<bool> previewOkFlag,
        int timeoutMs,
        CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs && !ct.IsCancellationRequested)
        {
            if (previewOkFlag.Task.IsCompleted) return;
            var bf = await byteChan.TryReadBytesFrameAsync(byteKey, 100, ct);
            if (bf.HasValue)
            {
                try
                {
                    byte[] raw = StarRiverCrypto.FrameEncode(9, 0, 0, bf.Value.Plain, lenient: true);
                    byte[] body = StarRiverCrypto.OpenEncryptedChannelFrame(raw, sessionKey);
                    foreach (var (t, v) in StarRiverCrypto.TlvList(body))
                    {
                        if (t != 1) continue;
                        foreach (var (ft, fv) in StarRiverCrypto.TlvList(v))
                            if (ft == 8 && Encoding.ASCII.GetString(fv) == "previewOK") return;
                    }
                }
                catch { }
            }
        }
    }

    private async Task<long> SendDFileBatchAsync(
        BufferedTcpChannel fileChan,
        byte[] fileKey,
        DFileCipher cipher,
        StarRiverPeerKind peerKind,
        ushort transNo,
        List<OutgoingItem> batch,
        string peerName,
        string peerIp,
        long priorSent,
        long grandTotal,
        System.Diagnostics.Stopwatch swTotal,
        CancellationToken ct)
    {
        if (peerKind == StarRiverPeerKind.Apple)
            await fileChan.WriteAsync(StarRiverCrypto.BuildCongestFrame(), ct);

        var entries = batch.Select(f => (f.Id, (ulong)f.Size, f.RelPath)).ToList();
        foreach (var mpkt in StarRiverCrypto.DFileBuildManifestPackets(entries, transNo))
            await fileChan.WriteAsync(StarRiverCrypto.DFileSealControl(cipher, peerKind, fileKey, mpkt), ct);

        var sentIds = new HashSet<ushort>();
        var doneIds = new HashSet<ushort>();
        long batchWritten = 0;
        var lastActivity = DateTime.UtcNow;
        var lastEmit = DateTime.MinValue;
        byte[] readBuf = new byte[StarRiverCrypto.DFileMaxContent];
        const int FlushThreshold = 512 * 1024;
        byte[] batchBuf = new byte[FlushThreshold + 70000];
        int batchPos = 0;
        using AesGcm? sendAesGcm = cipher == DFileCipher.Aes128Gcm && fileKey.Length >= 16
            ? new AesGcm(fileKey.AsSpan(0, 16), 16)
            : null;

        async Task SendDoneAckAsync(ushort tr)
        {
            byte[] ack = StarRiverCrypto.DFileSealControl(cipher, peerKind, fileKey,
                StarRiverCrypto.AssembleDFilePacket(7, 0, 0, tr, Array.Empty<byte>()));
            for (int i = 0; i < 3; i++)
            {
                try { await fileChan.WriteAsync(ack, ct); } catch when (i > 0) { break; }
                if (i < 2) await Task.Delay(15, ct);
            }
        }

        while (!ct.IsCancellationRequested)
        {
            if ((DateTime.UtcNow - lastActivity).TotalSeconds > 60)
                throw new TimeoutException("等待接收端 DFile 响应超时");

            byte[]? wf = await fileChan.TryReadDFileAsync(15, ct);
            if (wf == null) continue;
            lastActivity = DateTime.UtcNow;
            var (kind, flags, sess, tr, sz) = StarRiverCrypto.ParseDFileHeader(wf);
            byte[] pl = wf.AsSpan(8, sz).ToArray();

            if (kind == 11 || kind == 5) continue;
            if (kind == 9) throw new OperationCanceledException("接收端中止了本次传输");
            if (kind == 22) { await Task.Delay(20, ct); continue; }
            if (kind == 13) { await Task.Delay(50, ct); continue; }

            if (kind is 2 or 3)
            {
                byte[] inner = StarRiverCrypto.DFileOpenControl(cipher, fileKey, (kind, flags, sess, tr), pl);
                foreach (ushort id in ParseIds(inner))
                {
                    if (!sentIds.Add(id)) continue;
                    var item = batch.FirstOrDefault(x => x.Id == id);
                    if (item == null) continue;

                    using var fs = new FileStream(item.FullPath, FileMode.Open, FileAccess.Read, FileShare.Read, 256 * 1024);
                    uint chunkSeq = 0;
                    long offset = 0;
                    batchPos = 0;
                    while (offset < item.Size)
                    {
                        int n = await fs.ReadAsync(readBuf, ct);
                        if (n == 0) break;
                        offset += n;
                        byte dflag = offset >= item.Size ? (byte)3 : (chunkSeq == 0 ? (byte)0 : (byte)1);
                        int pktLen = StarRiverCrypto.DFileBuildDataBlockInto(
                            cipher, fileKey, readBuf.AsSpan(0, n), chunkSeq++, dflag, item.Id, tr,
                            batchBuf.AsSpan(batchPos), sendAesGcm);
                        batchPos += pktLen;
                        batchWritten += n;

                        if (batchPos >= FlushThreshold)
                        {
                            await fileChan.WriteMemoryAsync(batchBuf.AsMemory(0, batchPos), ct);
                            batchPos = 0;
                            lastActivity = DateTime.UtcNow;
                        }
                        if ((DateTime.UtcNow - lastEmit).TotalMilliseconds >= 180)
                        {
                            lastEmit = DateTime.UtcNow;
                            long nowSent = priorSent + batchWritten;
                            double mbps = nowSent / 1048576.0 / Math.Max(0.05, swTotal.Elapsed.TotalSeconds);
                            ProgressChanged?.Invoke(new StarRiverTransferProgress(
                                "send", peerName, peerIp, item.Name, nowSent, grandTotal, mbps, false, true, $"正在发送 {item.Name}"));
                        }
                    }
                    if (batchPos > 0)
                    {
                        await fileChan.WriteMemoryAsync(batchBuf.AsMemory(0, batchPos), ct);
                        batchPos = 0;
                    }
                }
            }
            else if (kind == 6)
            {
                byte[] inner = StarRiverCrypto.DFileOpenControl(cipher, fileKey, (kind, flags, sess, tr), pl);
                foreach (ushort id in ParseIds(inner)) doneIds.Add(id);
                if (doneIds.Count >= batch.Count)
                {
                    await SendDoneAckAsync(tr);
                    return batchWritten;
                }
                else
                {
                    byte[] ack = StarRiverCrypto.DFileSealControl(cipher, peerKind, fileKey,
                        StarRiverCrypto.AssembleDFilePacket(7, 0, 0, tr, Array.Empty<byte>()));
                    try { await fileChan.WriteAsync(ack, ct); } catch { }
                }
            }
        }
        throw new OperationCanceledException("发送已取消");
    }

    // =========================================================================
    // Protocol Builders & Path/Clipboard Utilities
    // =========================================================================

    private static int ParseSecureVersion(byte[] capResp)
    {
        try
        {
            var (mode, _, body) = StarRiverCrypto.OpenEnvelopeWithMeta(capResp);
            if (mode != 0) return 1;
            byte[] fields = StarRiverCrypto.RequireTlv(body, 3);
            int off = 0;
            ulong tag = StarRiverCrypto.VarintDecode(fields, ref off);
            int len = (int)StarRiverCrypto.VarintDecode(fields, ref off);
            if (tag != 1 || len > 10 || off + len > fields.Length) return 1;
            string s = Encoding.ASCII.GetString(fields, off, len);
            if (string.IsNullOrEmpty(s)) return 0;
            return int.TryParse(s, out int v) ? (v & 1) : 0;
        }
        catch { return 1; }
    }

    private static byte[] BuildOfferTlv(List<string> names, long totalBytes, string displayName, bool isApple, int topDirs)
    {
        string sendType = topDirs > 0 ? "4"
            : names.All(n => GalleryExts.Contains(Path.GetExtension(n).TrimStart('.'))) ? "0" : "3";

        var hist = new SortedDictionary<string, int>(StringComparer.Ordinal);
        foreach (var n in names)
        {
            string ext = Path.GetExtension(n).TrimStart('.').ToLowerInvariant();
            hist[ext] = hist.GetValueOrDefault(ext) + 1;
        }
        string summary = isApple
            ? "{  " + string.Join(", ", hist.Select(kv => string.IsNullOrEmpty(kv.Key) ? $"\"\": {kv.Value}" : $"\".{kv.Key}\" : {kv.Value}")) + "}"
            : "{" + string.Join(",", hist.Select(kv => $"\"{kv.Key}\":{kv.Value}")) + "}";

        var pairs = new (ulong Tag, string Val)[]
        {
            (1, sendType),
            (2, displayName),
            (3, names.Count.ToString()),
            (4, totalBytes.ToString()),
            (5, topDirs.ToString()),
            (6, names.Count.ToString()),
            (7, summary),
            (16, isApple ? "1" : "0"),
        };
        using var ms = new MemoryStream();
        foreach (var (t, v) in pairs) ms.Write(StarRiverCrypto.TlvEncode(t, Encoding.UTF8.GetBytes(v)));
        return StarRiverCrypto.TlvEncode(7, ms.ToArray());
    }

    private static byte[] BuildTag4Offer(string localIp) => StarRiverCrypto.TlvEncode(4, ConcatBytes(
        StarRiverCrypto.TlvEncode(1, Array.Empty<byte>()),
        StarRiverCrypto.TlvEncode(2, Array.Empty<byte>()),
        StarRiverCrypto.TlvEncode(3, Array.Empty<byte>()),
        StarRiverCrypto.TlvEncode(4, Encoding.ASCII.GetBytes(localIp))));

    private static byte[] BuildTag5Reply(string localIp) => StarRiverCrypto.TlvEncode(5, ConcatBytes(
        StarRiverCrypto.TlvEncode(1, Array.Empty<byte>()),
        StarRiverCrypto.TlvEncode(2, Array.Empty<byte>()),
        StarRiverCrypto.TlvEncode(3, "true"u8),
        StarRiverCrypto.TlvEncode(4, Encoding.ASCII.GetBytes(localIp))));

    private static byte[] BuildTag10Addr(string localIp) =>
        StarRiverCrypto.TlvEncode(10, StarRiverCrypto.TlvEncode(1, Encoding.ASCII.GetBytes(localIp)));

    private static string BuildMetaInfoJson(string displayName, string nodeHex, bool apple)
    {
        string safeName = JsonSerializer.Serialize(displayName);
        if (apple)
            return $"{{\"DEVICE_NAME\":{safeName},\"DEVICE_TYPE_ID\":{DeviceTypePc},\"FLAG\":100,\"META_AUTH_CAPA\":1,\"META_NODE_ID\":\"{nodeHex}\",\"TOKEN_ID\":\"0000000000000000000000000000000000000000000000000000000000000001\"}}";
        return $"{{\"DEVICE_NAME\":{safeName},\"DEVICE_TYPE_ID\":{DeviceTypePc},\"META_NODE_ID\":\"{nodeHex}\",\"FLAG\":100}}";
    }

    private static async Task SendMetaAsync(
        BufferedTcpChannel ch, byte[] key, string displayName, string nodeId, StarRiverPeerKind kind,
        (uint F0, uint F1, ulong F2, uint F3, uint F4)? peerHdr, Func<ulong> nextSeq, CancellationToken ct)
    {
        ulong innerSeq = (kind == StarRiverPeerKind.Harmony && peerHdr.HasValue) ? peerHdr.Value.F2 : RandU64();
        var infoHdr = (kind == StarRiverPeerKind.Harmony && peerHdr.HasValue) ? peerHdr.Value : (PeerMetaFrame, 5u, innerSeq, 0u, 0u);
        string info = BuildMetaInfoJson(displayName, nodeId, kind == StarRiverPeerKind.Apple);
        await ch.WriteAsync(StarRiverCrypto.SealChannelFrame(key, infoHdr, Encoding.UTF8.GetBytes(info), nextSeq()), ct);
        await ch.WriteAsync(StarRiverCrypto.SealChannelFrame(key, (PeerMetaAckFrame, 5, innerSeq, 0, 0), PeerMetaAckBytes, nextSeq()), ct);
    }

    private static byte[] BuildByteHandshake(byte[] sessionKey, string identity, string nodeId, byte[] byteKey, StarRiverPeerKind kind)
    {
        bool apple = kind == StarRiverPeerKind.Apple;
        string devId = apple ? nodeId : identity;
        string cbus = apple ? $"IShareSenderBytesSession_{identity}" : "IShareSenderBytesSession";
        uint tc = apple ? 19u : 0u;
        uint bt = apple ? 2u : 1u;
        uint flags = apple ? 0x90u : 0x94u;
        string json = $"{{\"CODE\":1,\"API_VERSION\":2,\"BUS_NAME\":\"IShareReceiverBytesSession\",\"CLIENT_BUS_NAME\":\"{cbus}\",\"PKG_NAME\":\"{PkgName}\",\"MTU_SIZE\":4194304,\"TRANS_CAPABILITY\":{tc},\"ROUTE_TYPE\":2,\"DEVICE_ID\":\"{devId}\",\"BUSINESS_TYPE\":{bt},\"TRANS_FLAGS\":2,\"SESSION_KEY\":\"{Convert.ToBase64String(byteKey)}\"}}\0";
        byte[] wire = StarRiverCrypto.SealChannelFrame(sessionKey, (StarRiverCrypto.FrameMagicWord, 6, RandU64(), flags, 0), Encoding.UTF8.GetBytes(json), 0);
        return wire.AsSpan(StarRiverCrypto.FrameHeaderSize).ToArray();
    }

    private static byte[] BuildFileChannelRequest(string localIp, string identity, string nodeId, byte[] fileKey, StarRiverPeerKind kind)
    {
        string k64 = Convert.ToBase64String(fileKey);
        bool apple = kind == StarRiverPeerKind.Apple;
        string devId = apple ? nodeId : identity;
        string json = apple
            ? $"{{\"MY_CHANNEL_ID\":2,\"MY_IP\":\"{localIp}\",\"DEVICE_ID\":\"{devId}\",\"CODE\":1538,\"API_VERSION\":2,\"CHANNEL_TYPE\":1,\"STREAM_TYPE\":0,\"UDP_CONN_TYPE\":1,\"BUS_NAME\":\"IShareReceiverFileSession\",\"BUSINESS_TYPE\":3,\"CLIENT_BUS_NAME\":\"IShareSenderFileSession_{identity}\",\"PKG_NAME\":\"{PkgName}\",\"TRANS_CAPABILITY\":19,\"UDP_CHANNEL_CAPABILITY\":0,\"SESSION_KEY\":\"{k64}\"}}\0"
            : $"{{\"MY_CHANNEL_ID\":1,\"MY_IP\":\"{localIp}\",\"DEVICE_ID\":\"{devId}\",\"CODE\":1538,\"API_VERSION\":2,\"BUSINESS_TYPE\":3,\"STREAM_TYPE\":255,\"CHANNEL_TYPE\":1,\"UDP_CONN_TYPE\":1,\"BUS_NAME\":\"IShareReceiverFileSession\",\"CLIENT_BUS_NAME\":\"IShareSenderFileSession\",\"PKG_NAME\":\"{PkgName}\",\"TRANS_CAPABILITY\":0,\"SESSION_KEY\":\"{k64}\"}}\0";
        return Encoding.UTF8.GetBytes(json);
    }

    private static byte[] BuildPreviewPayload(List<OutgoingItem> files)
    {
        string joined = string.Join('|', files.Select(f => f.Name));
        var stamps = new List<string>(files.Count);
        var details = new List<string>(files.Count);
        foreach (var f in files)
        {
            DateTimeOffset dto;
            try { dto = new DateTimeOffset(File.GetLastWriteTimeUtc(f.FullPath), TimeSpan.Zero); }
            catch { dto = DateTimeOffset.UtcNow; }
            stamps.Add(dto.ToUnixTimeMilliseconds().ToString());
            details.Add($"\"{dto.ToLocalTime():yyyy:MM:dd HH:mm:ss}\"");
        }
        string meta = $"{{\"date_added\":[{string.Join(',', stamps)}],\"date_taken\":[{string.Join(',', stamps)}],\"detail_time\":[{string.Join(',', details)}]}}";
        byte[] inner = ConcatBytes(
            StarRiverCrypto.TlvEncode(11, Encoding.UTF8.GetBytes(joined)),
            StarRiverCrypto.TlvEncode(13, Encoding.UTF8.GetBytes(meta)));
        return StarRiverCrypto.TlvEncode(8, inner);
    }

    private static void MergeManifest(List<(ushort Id, long Size, string Name)> expected, List<(ushort Id, string Name)> empty, ReadOnlySpan<byte> data)
    {
        if (data.Length < 2) return;
        var seen = new HashSet<ushort>(expected.Select(x => x.Id).Concat(empty.Select(x => x.Id)));
        int off = 2;
        while (off + 12 <= data.Length)
        {
            ushort id = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(off, 2));
            long fsize = (long)BinaryPrimitives.ReadUInt64BigEndian(data.Slice(off + 2, 8));
            int nlen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(off + 10, 2));
            off += 12;
            if (off + nlen > data.Length) break;
            string name = Encoding.UTF8.GetString(data.Slice(off, nlen));
            off += nlen;
            if (!seen.Add(id)) continue;
            if (fsize == 0) { empty.Add((id, name)); continue; }
            if (string.IsNullOrWhiteSpace(name)) continue;
            if (expected.Count + empty.Count >= 4096) break;
            expected.Add((id, fsize, name));
        }
    }

    private static List<ushort> ParseIds(byte[] inner)
    {
        var ids = new List<ushort>();
        if (inner.Length <= 8) return ids;
        for (int i = 8; i + 2 <= inner.Length; i += 2)
            ids.Add(BinaryPrimitives.ReadUInt16BigEndian(inner.AsSpan(i, 2)));
        return ids;
    }

    private static (List<OutgoingItem> Files, int TopDirs) CollectOutgoingFiles(IReadOnlyList<string> paths)
    {
        var list = new List<OutgoingItem>();
        int topDirs = 0;
        foreach (var p in paths)
        {
            if (Directory.Exists(p))
            {
                string rootName = Path.GetFileName(p.TrimEnd('\\', '/'));
                if (string.IsNullOrEmpty(rootName)) continue;
                int before = list.Count;
                WalkDir(p, rootName, 0, list);
                if (list.Count > before) topDirs++;
            }
            else if (File.Exists(p))
            {
                var fi = new FileInfo(p);
                list.Add(new OutgoingItem { Id = (ushort)(list.Count + 1), Name = fi.Name, RelPath = fi.Name, FullPath = fi.FullName, Size = fi.Length });
            }
        }
        return (list, topDirs);
    }

    private static void WalkDir(string dir, string prefix, int depth, List<OutgoingItem> list)
    {
        if (depth > 24 || list.Count >= 4096) return;
        foreach (var f in Directory.EnumerateFiles(dir).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            if (list.Count >= 4096) return;
            var fi = new FileInfo(f);
            list.Add(new OutgoingItem { Id = (ushort)(list.Count + 1), Name = fi.Name, RelPath = $"{prefix}/{fi.Name}", FullPath = fi.FullName, Size = fi.Length });
        }
        foreach (var sub in Directory.EnumerateDirectories(dir).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            string sn = Path.GetFileName(sub);
            WalkDir(sub, $"{prefix}/{sn}", depth + 1, list);
        }
    }

    private static bool IsClipboardFileName(string name)
    {
        string baseName = name.Split(['/', '\\']).LastOrDefault()?.Trim() ?? "";
        return baseName.Equals("Huawei Share.txt", StringComparison.OrdinalIgnoreCase);
    }

    private static string DecodeClipboardBytes(byte[] raw)
    {
        if (raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF)
            return Encoding.UTF8.GetString(raw, 3, raw.Length - 3);
        if (raw.Length >= 2 && raw[0] == 0xFF && raw[1] == 0xFE)
            return Encoding.Unicode.GetString(raw, 2, raw.Length - 2);
        if (raw.Length >= 2 && raw[0] == 0xFE && raw[1] == 0xFF)
            return Encoding.BigEndianUnicode.GetString(raw, 2, raw.Length - 2);
        return Encoding.UTF8.GetString(raw);
    }

    private static string SanitizeSegment(string seg)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(seg.Length);
        foreach (char c in seg) sb.Append(invalid.Contains(c) ? '_' : c);
        string clean = sb.ToString().Trim().TrimEnd('.');
        if (string.IsNullOrEmpty(clean) || clean is "." or "..") return "received.bin";
        string stem = Path.GetFileNameWithoutExtension(clean);
        if (ReservedWinNames.Contains(stem)) clean = "_" + clean;
        return clean.Length > 120 ? clean[..120] : clean;
    }

    private static string ResolveSafeDestination(string destRoot, string relName)
    {
        var parts = relName.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries)
            .Where(s => s is not "." and not ".." && !(s.Length == 2 && s[1] == ':'))
            .Select(SanitizeSegment)
            .ToArray();
        if (parts.Length == 0) parts = ["received.bin"];
        string full = Path.Combine(new[] { destRoot }.Concat(parts).ToArray());
        return EnsureUniquePath(full);
    }

    private static string EnsureUniquePath(string path)
    {
        if (!File.Exists(path) && !File.Exists(path + ".part")) return path;
        string dir = Path.GetDirectoryName(path) ?? ".";
        string stem = Path.GetFileNameWithoutExtension(path);
        string ext = Path.GetExtension(path);
        for (int i = 1; i < 10000; i++)
        {
            string cand = Path.Combine(dir, $"{stem} ({i}){ext}");
            if (!File.Exists(cand) && !File.Exists(cand + ".part")) return cand;
        }
        return Path.Combine(dir, $"{stem}_{Guid.NewGuid().ToString("N")[..6]}{ext}");
    }

    private static byte[] ConcatBytes(params byte[][] parts)
    {
        int total = parts.Sum(p => p.Length);
        byte[] outBuf = new byte[total];
        int pos = 0;
        foreach (var p in parts) { Buffer.BlockCopy(p, 0, outBuf, pos, p.Length); pos += p.Length; }
        return outBuf;
    }

    private static ulong RandU64()
    {
        Span<byte> b = stackalloc byte[8];
        RandomNumberGenerator.Fill(b);
        return BinaryPrimitives.ReadUInt64LittleEndian(b);
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes >= 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024 * 1024):F2} GB";
        if (bytes >= 1024L * 1024) return $"{bytes / (1024.0 * 1024):F1} MB";
        if (bytes >= 1024L) return $"{bytes / 1024.0:F1} KB";
        return $"{bytes} B";
    }
}
