using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Fenxiang.Core.Auth;
using Fenxiang.Core.Config;
using Fenxiang.Core.Identity;
using Fenxiang.Core.Protocol;
using Fenxiang.Radio;

namespace Fenxiang.App.Services;

/// <summary>
/// Redacted result of one PC -> phone send run.
///
/// Privacy boundary: this record contains only a public target summary, file
/// counts/bytes, the stage name and an error code. It never carries SSID,
/// passphrase, context32, RSA private material, raw Bluetooth addresses, or
/// captured wire bytes.
/// </summary>
public sealed record SendResult(
    bool Ok,
    string TargetSummaryHex,
    int FileCount,
    long TotalBytes,
    bool DfilePercent100,
    string Stage,
    string? ErrorCode);

/// <summary>
/// End-to-end PC -> phone share sender built only on
/// <c>Fenxiang.Core</c> and <c>Fenxiang.Radio</c>.
///
/// Sequence (mirrors the verified Python reference):
/// <list type="number">
/// <item>load the persisted identity, external Auth3 and local Bluetooth MAC,
/// derive <c>summary6</c>;</item>
/// <item>emit the <c>0e90</c> active-wake advertisement, delay 1.2 s, scan;</item>
/// <item>start the local Wi-Fi Direct GO (<c>192.168.137.1</c>) and bind a TCP
/// listener on that interface;</item>
/// <item>connect the FE35 GATT client and run the 4-step CCMP/RSA handshake,
/// then NotifyPeerToStartP2P + GC query + GoInfo;</item>
/// <item>accept the phone TCP link, repeat the 4-step handshake over TCP, then
/// publish the DTCP command/data ports with plaintext socket requests;</item>
/// <item>DTCP-600 preview/confirm/DFile request on the fixed 63127 port, send
/// the batch, and wait for <c>DfilePercent#100</c>.</item>
/// </list>
/// Every socket, GATT client, WFD GO publisher and HCI advertiser is released
/// in <c>finally</c>. Nothing here authenticates the peer or claims pairing.
/// </summary>
public sealed class ShareSendEngine
{
    private static readonly TimeSpan WakeDelay = TimeSpan.FromMilliseconds(400);
    private static readonly TimeSpan DefaultScanTimeout = TimeSpan.FromSeconds(8);
    private static readonly TimeSpan GoStartTimeout = TimeSpan.FromSeconds(90);
    private static readonly TimeSpan GattConnectTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan BleExchangeTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan TcpAcceptTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan DtcpOperationTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan Dtcp600FixedPortTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan DfilePercentTimeout = TimeSpan.FromSeconds(300);
    private static readonly UTF8Encoding Utf8 = new(false, true);

    private readonly string? _dataDirectory;

    /// <param name="dataDirectory">
    /// Optional root for <c>keys\</c> (the persistent device identity). The
    /// service passes <c>%PROGRAMDATA%\Fenxiang</c> so the LocalSystem
    /// account never falls back to its own <c>%LOCALAPPDATA%</c>; the parameter
    /// defaults to the standalone per-user location used before.
    /// </param>
    public ShareSendEngine(string? dataDirectory = null)
        => _dataDirectory = string.IsNullOrWhiteSpace(dataDirectory) ? null : dataDirectory;

    /// <summary>
    /// Starts the active-wake advertisement, waits 0.4 s and returns every
    /// deduplicated device seen in the scan window. Scanning stops 600 ms after
    /// the first named FE35 device so a nearby second phone is still captured.
    /// </summary>
    public async Task<IReadOnlyList<DiscoveredShareDevice>> DiscoverAsync(
        AppConfig config, TimeSpan scanTimeout, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (scanTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(
                nameof(scanTimeout), "Scan window must be a positive duration");

        SessionMaterial material = await LoadMaterialAsync(config, ct).ConfigureAwait(false);
        using var advertiser = new AdaptiveBleAdvertiser();
        advertiser.Start(BuildAdvertisement(material, config, activeWake: true));
        StartupLog.Write("tx_adv_backend:" + advertiser.BackendName);
        try
        {
            await Task.Delay(WakeDelay, ct).ConfigureAwait(false);
            return await new BleShareScanner()
                .ScanAsync(scanTimeout, stopEarlyOnFe35: true, ct)
                .ConfigureAwait(false);
        }
        finally
        {
            advertiser.Stop();
        }
    }

    /// <summary>
    /// Sends one file batch to the selected phone. When
    /// <paramref name="explicitTarget"/> is null the nearby FE35 targets are
    /// scanned and exactly one match is required.
    /// </summary>
    public async Task<SendResult> SendFilesAsync(
        AppConfig config,
        IReadOnlyList<string> filePaths,
        DiscoveredShareDevice? explicitTarget,
        Action<string>? onStatus,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(filePaths);

        List<PreviewFile> previewFiles;
        List<string> resolvedPaths;
        long totalBytes;
        try
        {
            (previewFiles, resolvedPaths, totalBytes) = PrepareFiles(filePaths);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException
                                       or UnauthorizedAccessException or NotSupportedException)
        {
            return new SendResult(
                false, explicitTarget?.SummaryHex ?? string.Empty, 0, 0,
                false, "validate", "file_invalid");
        }

        var fileCount = previewFiles.Count;
        var targetSummary = explicitTarget?.SummaryHex ?? string.Empty;
        var stage = "prepare";
        var percent100 = false;

        IBleAdvertiser? advertiser = null;
        WifiDirectGoHost? goHost = null;
        BleGattShareClient? gatt = null;
        TcpListener? listener = null;
        TcpClient? control = null;
        Socket? commandSocket = null;
        Socket? dataSocket = null;
        Socket? udpSocket = null;

        try
        {
            onStatus?.Invoke("加载本机身份、Auth3 与蓝牙地址");
            SessionMaterial material = await LoadMaterialAsync(config, ct).ConfigureAwait(false);

            stage = "wake";
            advertiser = new AdaptiveBleAdvertiser();
            advertiser.Start(BuildAdvertisement(material, config, activeWake: true));
            StartupLog.Write("tx_adv_backend:" + advertiser.BackendName);
            onStatus?.Invoke("已启动 0e90 主动唤醒广播");

            DiscoveredShareDevice target;
            if (explicitTarget is null)
            {
                stage = "scan";
                await Task.Delay(WakeDelay, ct).ConfigureAwait(false);
                IReadOnlyList<DiscoveredShareDevice> devices = await new BleShareScanner()
                    .ScanAsync(DefaultScanTimeout, stopEarlyOnFe35: true, ct)
                    .ConfigureAwait(false);
                List<DiscoveredShareDevice> matches = devices
                    .Where(static device => device.HasFe35)
                    .ToList();
                StartupLog.Write($"tx_scan:fe35={matches.Count},all={devices.Count}");
                if (matches.Count == 0 && devices.Count == 1)
                {
                    // Older HarmonyOS 4.x peers may reply with 0x027D discovery
                    // records without a 0xFE35 service-data section.
                    matches = devices.ToList();
                }

                if (matches.Count != 1)
                {
                    return new SendResult(
                        false, string.Empty, fileCount, totalBytes, false, "scan",
                        matches.Count == 0 ? "target_not_found" : "target_ambiguous");
                }

                target = matches[0];
                targetSummary = target.SummaryHex;
                onStatus?.Invoke("已选定唯一 FE35 目标 " + targetSummary);
            }
            else
            {
                target = explicitTarget;
                targetSummary = target.SummaryHex;
            }

            stage = "wifi_direct";
            onStatus?.Invoke("并行启动 Wi-Fi Direct GO 与 BLE 连接");
            goHost = new WifiDirectGoHost();
            Task<WifiDirectGoCredentials> goStart =
                goHost.StartAsync(GoStartTimeout, ct);

            stage = "gatt";
            onStatus?.Invoke("连接手机 FE35 GATT 服务");
            gatt = new BleGattShareClient();
            await gatt.ConnectAsync(target, GattConnectTimeout, ct)
                .ConfigureAwait(false);
            advertiser.Stop();
            onStatus?.Invoke("BLE 已连接，唤醒广播已停止");

            stage = "ble_handshake";
            var handshake = new SendHandshake(
                material.Identity.PrivatePkcs8,
                material.Identity.PublicSpki,
                material.Auth3,
                material.Summary6,
                allowUnpinnedPeer: true);
            await ExchangeBleStepAsync(
                gatt, handshake.InitialQuery,
                packet => handshake.ConsumeInitialResponse(packet), ct).ConfigureAwait(false);
            await ExchangeBleStepAsync(
                gatt, () => handshake.VersionOffer(new byte[] { 0x04 }),
                packet => handshake.ConsumeVersionResponse(packet), ct).ConfigureAwait(false);
            await ExchangeBleStepAsync(
                gatt, handshake.LocalPublicKeyMessage,
                packet => handshake.ConsumePeerPublic(packet), ct).ConfigureAwait(false);
            await ExchangeBleStepAsync(
                gatt, handshake.ChallengeMessage,
                packet => handshake.ConsumeChallengeResponse(packet), ct).ConfigureAwait(false);

            byte[] context32 = handshake.Context32
                ?? throw new UnsupportedControlExchangeException(
                    "BLE handshake produced no context32");
            onStatus?.Invoke("BLE 四步握手完成");

            // GO startup overlapped the GATT discovery and four-step handshake.
            stage = "wifi_direct";
            WifiDirectGoCredentials go = await goStart.ConfigureAwait(false);
            StartupLog.Write("go_backend:" + goHost.ActiveBackend);
            stage = "tcp_listen";
            listener = new TcpListener(IPAddress.Parse(go.Ipv4), 0);
            listener.Start(1);
            var listenerPort = ((IPEndPoint)listener.LocalEndpoint!).Port;

            stage = "ble_p2p";
            byte[] notifyRequest = P2pCodec.EncodeNotifyStartP2pRequest(
                material.Summary6, context32, RandomNumberGenerator.GetBytes(16));
            byte[] gcReply = await gatt
                .ExchangeAsync(notifyRequest, BleExchangeTimeout, ct)
                .ConfigureAwait(false);
            if (gcReply.Length == 0)
                throw new UnsupportedControlExchangeException(
                    "NotifyPeerToStartP2P received an empty GC reply");
            _ = LooksLikeGcReply(gcReply);

            byte[] goInfoRequest = P2pCodec.EncodeGoInfoRequest(
                go.Ssid, go.Passphrase, go.Mac6, go.Ipv4, go.Channel,
                listenerPort, context32, RandomNumberGenerator.GetBytes(16));
            await gatt.WriteOnlyAsync(goInfoRequest, ct).ConfigureAwait(false);
            onStatus?.Invoke("GoInfo 已下发，等待手机接入 TCP");

            stage = "tcp_accept";
            using var acceptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            acceptCts.CancelAfter(TcpAcceptTimeout);
            control = await listener.AcceptTcpClientAsync(acceptCts.Token)
                .ConfigureAwait(false);
            IPEndPoint remote = (IPEndPoint)control.Client.RemoteEndPoint!;
            IPAddress peerAddress = remote.Address;
            if (peerAddress.AddressFamily != AddressFamily.InterNetwork)
                throw new UnsupportedControlExchangeException(
                    "The phone TCP peer is not IPv4");

            stage = "tcp_handshake";
            using NetworkStream controlStream = control.GetStream();
            using var channel = new TcpControlChannel(controlStream);
            var tcpHandshake = new SendHandshake(
                material.Identity.PrivatePkcs8,
                material.Identity.PublicSpki,
                material.Auth3,
                material.Summary6,
                allowUnpinnedPeer: true);
            await ExchangeTcpStepAsync(
                channel, tcpHandshake.InitialQuery,
                packet => tcpHandshake.ConsumeInitialResponse(packet), ct).ConfigureAwait(false);
            await ExchangeTcpStepAsync(
                channel, () => tcpHandshake.VersionOffer(new byte[] { 0x04 }),
                packet => tcpHandshake.ConsumeVersionResponse(packet), ct).ConfigureAwait(false);
            await ExchangeTcpStepAsync(
                channel, tcpHandshake.LocalPublicKeyMessage,
                packet => tcpHandshake.ConsumePeerPublic(packet), ct).ConfigureAwait(false);
            await ExchangeTcpStepAsync(
                channel, tcpHandshake.ChallengeMessage,
                packet => tcpHandshake.ConsumeChallengeResponse(packet), ct).ConfigureAwait(false);
            byte[] tcpContext = tcpHandshake.Context32
                ?? throw new UnsupportedControlExchangeException(
                    "TCP handshake produced no context32");
            onStatus?.Invoke("TCP 四步握手完成");

            stage = "socket_ports";
            var cmdTag = Encoding.ASCII.GetBytes("DTCP:Cmd");
            var dataTag = Encoding.ASCII.GetBytes("DTCP:Data");
            var cmdPort = await OpenBusinessPortAsync(
                channel, material.Auth3, tcpContext, cmdTag, ct).ConfigureAwait(false);
            var dataPort = await OpenBusinessPortAsync(
                channel, material.Auth3, tcpContext, dataTag, ct).ConfigureAwait(false);

            stage = "dtcp";
            commandSocket = CreateBoundTcpSocket(go.Ipv4);
            await ConnectAsync(commandSocket, peerAddress, cmdPort, ct).ConfigureAwait(false);
            using var command = new DtcpCommandSender(
                commandSocket,
                peerVersionFirst: true,
                replyVersionLine: DtcpProtocol.DtcpVersion600Line,
                allowSignedSession: true,
                dtcp600FixedPort: true,
                readTimeoutMs: (int)DtcpOperationTimeout.TotalMilliseconds);
            _ = command.ExchangeVersion();
            StartupLog.Write("tx_dtcp_ver");
            byte[] session = command.ReceiveSession();
            StartupLog.Write("tx_dtcp_sess");

            // Open the data channel only after the command session is known;
            // the phone's DTCP:Data handler rejects an early connection.
            dataSocket = CreateBoundTcpSocket(go.Ipv4);
            await ConnectAsync(dataSocket, peerAddress, dataPort, ct).ConfigureAwait(false);

            byte[] preview = DtcpPreviewCodec.BuildPreview(
                Utf8.GetBytes(AppConfig.SanitizeDeviceName(config.DeviceName)),
                previewFiles,
                extra: null);

            using var dataSender = new DtcpDataSender(dataSocket, session);
            dataSender.SendPreview(preview);
            StartupLog.Write("tx_dtcp_preview_sent");
            command.ReceivePreviewOk();
            StartupLog.Write("tx_dtcp_preview_ok");
            command.ReceiveConfirm();
            StartupLog.Write("tx_dtcp_confirm");
            command.SendDfileRequest();
            var dfilePort = command.ReceiveStartOk();
            if (dfilePort != DtcpProtocol.Dtcp600FixedDfilePort)
                throw new DtcpProtocolException(
                    "DTCP-600 did not pin the DFile port to 63127");
            StartupLog.Write("tx_dtcp_start_ok");

            stage = "dfile";
            onStatus?.Invoke("开始 DFile UDP 文件传输");
            udpSocket = new Socket(
                AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            udpSocket.Bind(new IPEndPoint(IPAddress.Parse(go.Ipv4), 0));
            udpSocket.Connect(new IPEndPoint(peerAddress, dfilePort));
            var dfileSender = new DfileUdpSender(
                udpSocket, peerAddress.ToString(), 20000, StartupLog.Write);
            DfileSendResult dfile = dfileSender.SendFiles(resolvedPaths, transId: 1);
            if (!dfile.ProtocolComplete)
                throw new DfileProtocolException("DFile batch did not complete");
            StartupLog.Write("tx_dfile_done");

            stage = "dfile_percent";
            onStatus?.Invoke("等待手机确认 DfilePercent#100");
            command.WaitForDfilePercent100(DfilePercentTimeout);
            percent100 = command.DfilePercent100Received;
            if (!percent100)
                throw new DtcpProtocolException(
                    "The phone did not report DfilePercent#100");
            StartupLog.Write("tx_percent_100");

            onStatus?.Invoke("发送完成");
            return new SendResult(
                true, targetSummary, fileCount, totalBytes, true, "done", null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            var code = Classify(ex);
            if (ex is DfileException or DtcpException)
                StartupLog.Write("tx_err:" + stage + ":" + ex.GetType().Name + ":" + ex.Message);
            onStatus?.Invoke("发送失败: " + code);
            return new SendResult(
                false, targetSummary, fileCount, totalBytes, percent100, stage, code);
        }
        finally
        {
            StopQuietly(advertiser);
            advertiser?.Dispose();

            if (gatt is not null)
            {
                try
                {
                    gatt.Dispose();
                }
                catch
                {
                    // Best effort: the link may already be gone.
                }
            }

            try
            {
                listener?.Stop();
            }
            catch
            {
                // Best effort.
            }

            control?.Dispose();
            commandSocket?.Dispose();
            dataSocket?.Dispose();
            udpSocket?.Dispose();
            goHost?.Dispose();
        }
    }

    // ---- material / advertisement ---------------------------------------

    private async Task<SessionMaterial> LoadMaterialAsync(
        AppConfig config, CancellationToken ct)
    {
        var identity = LocalIdentityStore.LoadOrCreate(_dataDirectory);
        var keyPath = config.Auth3KeyPath;
        if (string.IsNullOrWhiteSpace(keyPath))
            throw new InvalidOperationException(
                "No external Auth3 key file path is configured");
        AuthKeyBundle auth3 = AuthKeyLoader.LoadKeyBundle(keyPath);
        byte[] mac6 = await BluetoothAdapterHelper
            .GetLocalBluetoothMac6Async(ct)
            .ConfigureAwait(false);
        byte[] summary6 = AuthKeyLoader.TransformSummary(mac6, auth3);
        return new SessionMaterial(identity, auth3, summary6);
    }

    private static BleAdvertisementConfig BuildAdvertisement(
        SessionMaterial material, AppConfig config, bool activeWake)
        => BleAdvertisementBuilder.BuildConfig(
            material.Summary6,
            AppConfig.SanitizeDeviceName(config.DeviceName),
            material.Identity.PublicSpki,
            activeWake);

    // ---- file preparation ------------------------------------------------

    private static (List<PreviewFile> Files, List<string> Paths, long TotalBytes)
        PrepareFiles(IReadOnlyList<string> filePaths)
    {
        if (filePaths.Count == 0)
            throw new ArgumentException("At least one file is required", nameof(filePaths));
        if (filePaths.Count > DtcpPreviewCodec.MaxFiles)
            throw new ArgumentException("At most 500 files are supported", nameof(filePaths));

        var files = new List<PreviewFile>(filePaths.Count);
        var paths = new List<string>(filePaths.Count);
        long totalBytes = 0;
        for (var index = 0; index < filePaths.Count; index++)
        {
            var raw = filePaths[index];
            if (string.IsNullOrWhiteSpace(raw))
                throw new ArgumentException("A file path is empty", nameof(filePaths));

            var fullPath = Path.GetFullPath(raw);
            var info = new FileInfo(fullPath);
            if (!info.Exists)
                throw new FileNotFoundException("Source file not found", fullPath);
            if ((info.Attributes & FileAttributes.Directory) != 0)
                throw new ArgumentException("Directory entries are not supported", nameof(filePaths));
            if (info.Length < 0 || info.Length > DtcpPreviewCodec.MaxDfileFileSize)
                throw new ArgumentException("File size is outside the DFile range", nameof(filePaths));

            using (File.Open(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                // Readability probe; the sender re-opens the file itself.
            }

            var name = info.Name;
            byte[] nameBytes = Utf8.GetBytes(name);
            if (nameBytes.Length is 0 or > DfileProtocol.MaxNameBytes)
                throw new ArgumentException("File name is invalid for DFile", nameof(filePaths));

            totalBytes += info.Length;
            if (totalBytes > DtcpPreviewCodec.MaxDfileFileSize)
                throw new ArgumentException("Batch size is outside the DFile range", nameof(filePaths));

            files.Add(new PreviewFile(
                index + 1,
                nameBytes,
                Utf8.GetBytes("/ShareLab/" + name),
                info.Length));
            paths.Add(fullPath);
        }

        return (files, paths, totalBytes);
    }

    // ---- BLE / TCP lockstep ---------------------------------------------

    private static async Task ExchangeBleStepAsync(
        BleGattShareClient gatt,
        Func<byte[]> build,
        Action<byte[]> consume,
        CancellationToken ct)
    {
        byte[] request = build();
        byte[] reply = await gatt
            .ExchangeAsync(request, BleExchangeTimeout, ct)
            .ConfigureAwait(false);
        consume(reply);
    }

    private static async Task ExchangeTcpStepAsync(
        TcpControlChannel channel,
        Func<byte[]> build,
        Action<byte[]> consume,
        CancellationToken ct)
    {
        await channel.WriteAsync(build(), ct).ConfigureAwait(false);
        byte[] reply = await channel.ReadAsync(ct).ConfigureAwait(false);
        consume(reply);
    }

    private static async Task<int> OpenBusinessPortAsync(
        TcpControlChannel channel,
        AuthKeyBundle auth3,
        byte[]? context32,
        byte[] tag,
        CancellationToken ct)
    {
        var exchange = new SocketRequestExchange(
            auth3,
            SocketRequestExchange.Ea1CandidateUnverified,
            sender8Factory: null,
            context32: context32);

        await channel.WriteAsync(exchange.BuildRequest(tag, "plaintext"), ct)
            .ConfigureAwait(false);
        byte[] first = await channel.ReadAsync(ct).ConfigureAwait(false);
        SocketReady ready;
        if (IsDirectModeTwoResult(first))
        {
            ready = exchange.ConsumeReady(first);
        }
        else
        {
            _ = exchange.ConsumeAck(first);
            byte[] second = await channel.ReadAsync(ct).ConfigureAwait(false);
            ready = exchange.ConsumeReady(second);
        }

        if (ready.Port is < 1 or > 65535)
            throw new DtcpProtocolException("The published business port is invalid");
        return ready.Port;
    }

    private static bool IsDirectModeTwoResult(byte[] packet)
    {
        var frame = CcmpCodec.DecodeControlFrame(packet);
        return frame.Header == 4 && frame.Metadata.Type == 2;
    }

    private static bool LooksLikeGcReply(byte[] packet)
    {
        try
        {
            var frame = CcmpCodec.DecodeControlFrame(packet);
            return frame.Header == 4;
        }
        catch (CcmpException)
        {
            // The live phone's GC reply shape is only observed, not pinned.
            return false;
        }
    }

    private static Socket CreateBoundTcpSocket(string localIpv4)
    {
        var socket = new Socket(
            AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Parse(localIpv4), 0));
        return socket;
    }

    private static async Task ConnectAsync(
        Socket socket, IPAddress peer, int port, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(Dtcp600FixedPortTimeout);
        await socket
            .ConnectAsync(new IPEndPoint(peer, port), timeout.Token)
            .ConfigureAwait(false);
    }

    // ---- result classification -------------------------------------------

    private static string Classify(Exception ex) => ex switch
    {
        FileNotFoundException => "file_not_found",
        UnauthorizedAccessException => "file_unreadable",
        DirectoryNotFoundException => "file_not_found",
        RadioException radio => "radio_" + radio.Reason.ToString().ToLowerInvariant(),
        DfileTimeoutException => "dfile_timeout",
        DfileProtocolException => "dfile_protocol",
        DfileException => "dfile_failed",
        DtcpTimeoutException => "dtcp_timeout",
        DtcpPeerRejectedException => "peer_rejected",
        DtcpException => "dtcp_failed",
        SocketException => "network_failed",
        UnsupportedControlExchangeException => "protocol_rejected",
        CcmpException => "protocol_invalid",
        CryptographicException => "crypto_failed",
        OperationCanceledException => "timeout",
        _ => "internal_error",
    };

    private static void StopQuietly(IBleAdvertiser? advertiser)
    {
        try
        {
            advertiser?.Stop();
        }
        catch
        {
            // Best effort: closing the driver handles follows below.
        }
    }

    private sealed record SessionMaterial(
        LocalIdentityStore Identity,
        AuthKeyBundle Auth3,
        byte[] Summary6);

    /// <summary>
    /// One bidirectional TCP byte stream framed as consecutive 0x7f control
    /// envelopes. Extra envelopes that arrive in the same read are queued so a
    /// fast peer (result2 + result0 in one segment) cannot lose a reply.
    /// </summary>
    private sealed class TcpControlChannel : IDisposable
    {
        private readonly NetworkStream _stream;
        private readonly CcmpCodec.ControlFrameDecoder _decoder = new();
        private readonly Queue<byte[]> _pending = new();

        public TcpControlChannel(NetworkStream stream)
        {
            _stream = stream;
        }

        public async Task<byte[]> ReadAsync(CancellationToken ct)
        {
            if (_pending.Count > 0)
                return _pending.Dequeue();

            var buffer = new byte[4096];
            while (true)
            {
                var read = await _stream
                    .ReadAsync(buffer.AsMemory(0, buffer.Length), ct)
                    .ConfigureAwait(false);
                if (read <= 0)
                    throw new IOException(
                        "The TCP control channel closed before a complete frame");

                var chunk = new byte[read];
                Array.Copy(buffer, chunk, read);
                IReadOnlyList<CcmpControlFrame> frames = _decoder.Feed(chunk);
                foreach (CcmpControlFrame frame in frames)
                    _pending.Enqueue(CcmpCodec.EncodeControlFrame(frame));

                if (_pending.Count > 0)
                    return _pending.Dequeue();
            }
        }

        public async Task WriteAsync(byte[] payload, CancellationToken ct)
        {
            await _stream.WriteAsync(payload, ct).ConfigureAwait(false);
            await _stream.FlushAsync(ct).ConfigureAwait(false);
        }

        public void Dispose() => _stream.Dispose();
    }
}
