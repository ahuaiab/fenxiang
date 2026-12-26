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
/// One automatically delivered inbound batch. Contains only local final paths,
/// byte counts and the DFile transaction id; never captures wire bytes, the
/// WFD passphrase, context32 or raw MAC values.
/// </summary>
public sealed record ReceivedBatchResult(
    ushort TransId,
    IReadOnlyList<string> FilePaths,
    long TotalBytes,
    int FileCount);

/// <summary>
/// Background phone -> PC auto-receiver (D-001 / D-017 / D-019).
///
/// It emits the passive <c>0e50</c> advertisement, serves the FE35 GATT service
/// (inbound 4-step <see cref="ReceiveHandshake"/> plus the Mode-2 GC query that
/// is answered with the local Wi-Fi Direct GO GoInfo), publishes DTCP:Cmd /
/// DTCP:Data business ports, and accepts the DTCP-600 command/data channels and
/// the fixed-port DFile UDP batch. Every batch is written directly into
/// <see cref="AppConfig.SaveDirectory"/>; there is no per-transfer prompt and
/// no 15-second confirmation window.
/// </summary>
public sealed class ShareReceiveEngine : IAsyncDisposable, IDisposable
{
    private static readonly TimeSpan GoStartTimeout = TimeSpan.FromSeconds(25);
    private static readonly TimeSpan ChannelAcceptTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan PreviewWaitTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan GoIdleTimeout = TimeSpan.FromSeconds(45);
    private static readonly TimeSpan PostTransferGoGrace = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan AdvertisingKeepaliveInterval = TimeSpan.FromMinutes(15);
    private const int DtcpReadTimeoutMs = 60000;
    private const int DfileReadTimeoutMs = 60000;

    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly SemaphoreSlim _bleGate = new(1, 1);
    private readonly SemaphoreSlim _goGate = new(1, 1);
    private readonly object _sync = new();
    private readonly List<TcpListener> _channelListeners = new();
    private readonly List<Socket> _activeSockets = new();
    private readonly string? _dataDirectory;

    private CancellationTokenSource? _lifetime;
    private Task? _acceptLoop;
    private Task? _keepaliveLoop;
    private BleGattShareServer? _gattServer;
    private IBleAdvertiser? _advertiser;
    private WifiDirectGoHost? _goHost;
    private WifiDirectGoCredentials? _goCredentials;
    private TcpListener? _controlListener;
    private LocalIdentityStore? _identity;
    private AuthKeyBundle? _auth3;
    private byte[]? _summary6;
    private ReceiveHandshake? _bleHandshake;
    private ActiveBatch? _activeBatch;
    private bool _running;
    private bool _disposed;
    private BleAdvertisementConfig? _lastAdvConfig;
    private string _statusText = "已停止";

    // ---- on-demand GO session state -------------------------------------
    // Guarded by _sync unless noted otherwise.
    private AppConfig? _activeConfig;
    private CancellationTokenSource? _goSessionCts;
    private Task<bool>? _goStartTask;
    private Task? _goWatchdogTask;
    private int _goGeneration;
    private int _activeControlConnections;
    private long _lastGoActivityTick;

    /// <summary>Raised after one complete batch has been persisted.</summary>
    public event Action<ReceivedBatchResult>? OnFilesReceived;

    /// <summary>Raised on every status transition (may come from a worker thread).</summary>
    public event Action<string>? OnStatusChanged;

    /// <param name="dataDirectory">
    /// Optional root for <c>keys\</c> (the persistent device identity). The
    /// service passes <c>%PROGRAMDATA%\Fenxiang</c> so the LocalSystem
    /// account never falls back to its own <c>%LOCALAPPDATA%</c>; the parameter
    /// defaults to the standalone per-user location used before.
    /// </param>
    public ShareReceiveEngine(string? dataDirectory = null)
        => _dataDirectory = string.IsNullOrWhiteSpace(dataDirectory) ? null : dataDirectory;

    /// <summary>True while advertising, listening and accepting inbound batches.</summary>
    public bool IsRunning
    {
        get
        {
            lock (_sync)
                return _running;
        }
    }

    /// <summary>Last human-readable, secret-free service status.</summary>
    public string StatusText
    {
        get
        {
            lock (_sync)
                return _statusText;
        }
    }

    /// <summary>
    /// Loads the local identity, the external Auth3 key and the local Bluetooth
    /// MAC, then starts the passive advertisement and the auto-receive loop.
    /// Returns once the receiver is ready; the loop runs in the background.
    /// No Wi-Fi Direct GO is started here: the GO is created on demand when a
    /// peer actually queries for it, and torn down after the transfer/idle.
    /// </summary>
    public async Task StartAsync(AppConfig config, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(config);
        await _lifecycle.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(ShareReceiveEngine));
            if (IsRunning)
                throw new InvalidOperationException("The receive service is already running.");
            if (string.IsNullOrWhiteSpace(config.Auth3KeyPath))
                throw new InvalidOperationException(
                    "No external Auth3 key file path is configured");

            RaiseStatus("正在加载本机身份与密钥");
            _identity = LocalIdentityStore.LoadOrCreate(_dataDirectory);
            _auth3 = AuthKeyLoader.LoadKeyBundle(config.Auth3KeyPath!);
            byte[] mac6 = await BluetoothAdapterHelper
                .GetLocalBluetoothMac6Async(ct)
                .ConfigureAwait(false);
            _summary6 = AuthKeyLoader.TransformSummary(mac6, _auth3);

            var lifetime = new CancellationTokenSource();
            _lifetime = lifetime;
            _activeConfig = config.Clone();
            try
            {
                RaiseStatus("正在启动 FE35 GATT 接收服务");
                _gattServer = new BleGattShareServer();
                _gattServer.OnWriteReceived += OnGattWriteAsync;
                await _gattServer.StartAsync(lifetime.Token).ConfigureAwait(false);

                RaiseStatus("正在发射 0e50 被动接收广播");
                _lastAdvConfig = BleAdvertisementBuilder.BuildConfig(
                    _summary6,
                    AppConfig.SanitizeDeviceName(config.DeviceName),
                    _identity.PublicSpki,
                    activeWake: false);
                _advertiser = new AdaptiveBleAdvertiser();
                _advertiser.Start(_lastAdvConfig);
                StartupLog.Write("rx_adv_backend:" + _advertiser.BackendName);

                lock (_sync)
                {
                    _running = true;
                    _keepaliveLoop = Task.Run(
                        () => AdvertisingKeepaliveLoopAsync(lifetime.Token),
                        CancellationToken.None);
                }
                RaiseStatus("正在接收（自动接收全部入站分享）");
                StartupLog.Write("rx_started");
            }
            catch
            {
                lifetime.Cancel();
                CleanupBleResources();
                CleanupIdentityResources();
                try { lifetime.Dispose(); } catch { }
                _lifetime = null;
                _activeConfig = null;
                throw;
            }
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    /// <summary>Stops advertising/listeners and releases every owned resource.</summary>
    public async Task StopAsync()
    {
        if (_disposed)
            return;

        await _lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            Task? keepalive;
            CancellationTokenSource? lifetime;
            ActiveBatch? batch;
            lock (_sync)
            {
                _running = false;
                _activeConfig = null;
                keepalive = _keepaliveLoop;
                _keepaliveLoop = null;
                lifetime = _lifetime;
                _lifetime = null;
                batch = _activeBatch;
                _activeBatch = null;
            }

            try
            {
                lifetime?.Cancel();
            }
            catch
            {
                // Best effort.
            }

            batch?.Cancel();

            CleanupBleResources();

            // Force-close any on-demand GO session. This never waits for the
            // BLE gate, so an in-flight GATT write that is awaiting the GO
            // cannot deadlock the service stop.
            await StopGoSessionAsync(-1, "service_stop").ConfigureAwait(false);

            if (keepalive is not null)
            {
                try
                {
                    await keepalive.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
                }
                catch
                {
                    // The keepalive loop may already be unwinding.
                }
            }

            CleanupIdentityResources();

            try
            {
                lifetime?.Dispose();
            }
            catch
            {
                // Best effort.
            }

            RaiseStatus("已停止");
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    /// <summary>Stops the service and disposes its synchronization primitives.</summary>
    public async ValueTask DisposeAsync()
    {
        if (_disposed)
            return;

        await StopAsync().ConfigureAwait(false);
        _disposed = true;
        _goGate.Dispose();
        _bleGate.Dispose();
        _lifecycle.Dispose();
        GC.SuppressFinalize(this);
    }

    /// <summary>Best-effort synchronous teardown.</summary>
    public void Dispose()
    {
        DisposeAsync().AsTask().GetAwaiter().GetResult();
        GC.SuppressFinalize(this);
    }

    // ---- inbound GATT (BLE) ---------------------------------------------

    private async Task<byte[]?> OnGattWriteAsync(byte[] packet, CancellationToken ct)
    {
        if (packet.Length == 0)
            return null;

        StartupLog.Write("rx_gatt_write");

        byte[]? reply = null;
        bool p2pQuery = false;
        byte[]? p2pContext32 = null;

        try
        {
            await _bleGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                CcmpControlFrame frame;
                try
                {
                    frame = CcmpCodec.DecodeControlFrame(packet);
                }
                catch (CcmpException)
                {
                    return null;
                }

                if (IsInitialQuery(frame))
                {
                    // A fresh first query must never inherit an old context.
                    _bleHandshake = NewHandshake();
                    TouchGoActivity();
                    BeginPreheatGo();
                }

                ReceiveHandshake handshake = _bleHandshake ??= NewHandshake();

                if (frame.Header == 4 && (frame.Metadata.Type == 2 || frame.Metadata.Type == 0))
                {
                    p2pQuery = true;
                    p2pContext32 = handshake.Context32;
                    if (p2pContext32 is null)
                        return null;
                    _ = handshake.DecodePayload(packet);
                    // GO readiness is awaited after _bleGate is released so the
                    // BLE gate is never nested with the GO gate/lifetime.
                }
                else
                {
                    reply = handshake.Respond(packet, RandomNumberGenerator.GetBytes(8));
                    RaiseStatus("BLE 握手阶段: " + handshake.Phase);
                    StartupLog.Write("rx_ble_phase:" + handshake.Phase);
                }
            }
            finally
            {
                _bleGate.Release();
            }

            if (p2pQuery)
            {
                bool goReady;
                try
                {
                    goReady = await EnsureGoReadyAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    goReady = false;
                }
                catch
                {
                    goReady = false;
                }

                if (!goReady)
                {
                    StartupLog.Write("rx_go_start_failed");
                    return null;
                }

                WifiDirectGoCredentials? credentials;
                TcpListener? listener;
                lock (_sync)
                {
                    credentials = _goCredentials;
                    listener = _controlListener;
                }

                if (credentials is null || listener is null)
                {
                    StartupLog.Write("rx_go_start_failed");
                    return null;
                }

                var port = ((IPEndPoint)listener.LocalEndpoint!).Port;
                RaiseStatus("已收到 P2P 查询，回发本机 GO 信息");
                StartupLog.Write("rx_go_offered");
                reply = P2pCodec.EncodeGoInfoRequest(
                    credentials.Ssid,
                    credentials.Passphrase,
                    credentials.Mac6,
                    credentials.Ipv4,
                    credentials.Channel,
                    port,
                    p2pContext32 ?? Array.Empty<byte>(),
                    RandomNumberGenerator.GetBytes(16));
            }

            return reply;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (Exception ex)
        {
            // A rejected handshake write is answered with silence; the server
            // then simply never notifies the peer.
            StartupLog.Write("rx_err:" + ex.GetType().Name);
            return null;
        }
    }

    private ReceiveHandshake NewHandshake()
    {
        LocalIdentityStore identity = _identity
            ?? throw new InvalidOperationException("The receive service is not started.");
        return new ReceiveHandshake(
            identity.PrivatePkcs8,
            identity.PublicSpki,
            _auth3 ?? throw new InvalidOperationException("Auth3 is not loaded."),
            _summary6 ?? throw new InvalidOperationException("Local summary is not loaded."));
    }

    private static bool IsInitialQuery(CcmpControlFrame frame)
    {
        if (frame.Header != 0 ||
            frame.Metadata.Type != 0 ||
            frame.Metadata.Body.Length != 0)
        {
            return false;
        }

        try
        {
            var records = ControlCrypto.DecodeRecords(frame.Payload);
            var kinds = records.Select(static record => record.Type).ToHashSet();
            return kinds.Contains(1) && kinds.Contains(3) && kinds.Contains(5);
        }
        catch (CcmpException)
        {
            return false;
        }
    }

    // ---- on-demand Wi-Fi Direct GO session ------------------------------

    private void TouchGoActivity()
        => Interlocked.Exchange(ref _lastGoActivityTick, Environment.TickCount64);

    /// <summary>
    /// Fire-and-forget preheat: starts the single-flight GO session so the
    /// subsequent P2P query does not have to wait for the 25 s GO start-up.
    /// Never blocks or interrupts the BLE 4-step handshake.
    /// </summary>
    private void BeginPreheatGo()
    {
        _ = Task.Run(async () =>
        {
            try
            {
                await EnsureGoReadyAsync(default).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                StartupLog.Write("rx_go_preheat_err:" + ex.GetType().Name);
            }
        }, CancellationToken.None);
    }

    /// <summary>
    /// Ensures an on-demand GO session is ready. Single-flight through
    /// <c>_goStartTask</c>; the GO gate is only held for bookkeeping, never across
    /// the host start-up. Returns false on cancellation/failure.
    /// </summary>
    private async Task<bool> EnsureGoReadyAsync(CancellationToken ct)
    {
        lock (_sync)
        {
            if (_goCredentials is not null && _controlListener is not null)
            {
                TouchGoActivity();
                return true;
            }
        }

        if (_disposed || !_running || _lifetime is null)
            return false;

        Task<bool>? startTask;
        lock (_sync)
        {
            if (_goCredentials is not null && _controlListener is not null)
            {
                TouchGoActivity();
                return true;
            }

            startTask = _goStartTask;
        }

        if (startTask is not null)
        {
            try
            {
                return await startTask.WaitAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return false;
            }
        }

        await _goGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            lock (_sync)
            {
                if (_goCredentials is not null && _controlListener is not null)
                {
                    TouchGoActivity();
                    return true;
                }

                startTask = _goStartTask;
            }

            if (startTask is null)
            {
                int sessionGen = Interlocked.Increment(ref _goGeneration);
                AppConfig? config = _activeConfig;
                if (config is null)
                    return false;

                var lifetimeToken = _lifetime?.Token;
                // The shared session token must never bind the single request's
                // ct, otherwise one caller's cancellation kills the session for
                // every other caller. Link only the engine lifetime.
                CancellationTokenSource sessionCts = lifetimeToken.HasValue
                    ? CancellationTokenSource.CreateLinkedTokenSource(lifetimeToken.Value)
                    : new CancellationTokenSource();

                bool stored = false;
                try
                {
                    _goSessionCts = sessionCts;
                    _goStartTask = StartGoSessionCoreAsync(sessionGen, config, sessionCts);
                    stored = true;
                    startTask = _goStartTask;
                }
                finally
                {
                    if (!stored)
                    {
                        try { sessionCts.Dispose(); } catch { }
                    }
                }
            }
        }
        finally
        {
            // The gate only guards the bookkeeping above; release it immediately
            // and never await the single-flight start while holding it.
            _goGate.Release();
        }

        if (startTask is null)
            return false;

        CancellationToken lifetimeWaitToken = _lifetime?.Token ?? CancellationToken.None;
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, lifetimeWaitToken);
        try
        {
            return await startTask.WaitAsync(linkedCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>
    /// Single-flight GO session body. Runs outside any gate; every failure
    /// path disposes the just-created host/listener so no orphan GO leaks.
    /// </summary>
    private async Task<bool> StartGoSessionCoreAsync(
        int sessionGen, AppConfig config, CancellationTokenSource sessionCts)
    {
        CancellationToken sessionToken = sessionCts.Token;
        WifiDirectGoHost? host = null;
        TcpListener? listener = null;
        bool started = false;

        try
        {
            if (sessionCts.IsCancellationRequested
                || Volatile.Read(ref _goGeneration) != sessionGen
                || !_running || _disposed)
            {
                return false;
            }

            host = new WifiDirectGoHost();
            WifiDirectGoCredentials credentials;
            try
            {
                credentials = await host.StartAsync(GoStartTimeout, sessionToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return false;
            }
            catch (Exception ex)
            {
                StartupLog.Write("rx_go_start_err:" + ex.GetType().Name);
                return false;
            }

            if (sessionCts.IsCancellationRequested
                || Volatile.Read(ref _goGeneration) != sessionGen
                || !_running || _disposed)
            {
                host.Dispose();
                return false;
            }

            StartupLog.Write("go_backend:" + host.ActiveBackend);

            listener = new TcpListener(IPAddress.Parse(credentials.Ipv4), 0);
            try
            {
                listener.Start(4);
            }
            catch (Exception ex)
            {
                StartupLog.Write("rx_go_start_err:" + ex.GetType().Name);
                host.Dispose();
                return false;
            }

            lock (_sync)
            {
                if (sessionCts.IsCancellationRequested
                    || Volatile.Read(ref _goGeneration) != sessionGen
                    || !_running || _disposed)
                {
                    listener.Stop();
                    host.Dispose();
                    return false;
                }

                _goHost = host;
                _goCredentials = credentials;
                _controlListener = listener;
                TouchGoActivity();
                _acceptLoop = Task.Run(
                    () => AcceptLoopAsync(listener, config, sessionGen, sessionToken),
                    CancellationToken.None);
                _goWatchdogTask = Task.Run(
                    () => GoIdleWatchdogLoopAsync(sessionGen, sessionToken),
                    CancellationToken.None);
                started = true;
            }

            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (Exception ex)
        {
            StartupLog.Write("rx_go_start_err:" + ex.GetType().Name);
            return false;
        }
        finally
        {
            if (!started)
            {
                if (listener is not null)
                {
                    try { listener.Stop(); } catch { }
                }

                if (host is not null)
                {
                    try { host.Dispose(); } catch { }
                }

                lock (_sync)
                {
                    if (Volatile.Read(ref _goGeneration) == sessionGen)
                    {
                        _goStartTask = null;
                        if (ReferenceEquals(_goSessionCts, sessionCts))
                            _goSessionCts = null;
                    }
                }
            }
            else
            {
                // Success: keep _goSessionCts so StopGoSessionAsync can cancel
                // the running session; only drop the single-flight task.
                lock (_sync)
                {
                    if (Volatile.Read(ref _goGeneration) == sessionGen)
                        _goStartTask = null;
                }
            }
        }
    }

    // ---- inbound TCP control connections ---------------------------------

    private async Task AcceptLoopAsync(
        TcpListener listener, AppConfig config, int goGeneration, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (SocketException)
            {
                return;
            }

            Interlocked.Increment(ref _activeControlConnections);
            TouchGoActivity();
            _ = Task.Run(
                () => HandleControlConnectionAsync(client, config, goGeneration, ct),
                CancellationToken.None);
            StartupLog.Write("rx_tcp_accepted");
        }
    }

    private async Task HandleControlConnectionAsync(
        TcpClient client, AppConfig config, int goGeneration, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                using var channel = new TcpControlChannel(client.GetStream());
                var remote = client.Client.RemoteEndPoint as IPEndPoint;
                if (remote is null ||
                    remote.Address.AddressFamily != AddressFamily.InterNetwork)
                {
                    return;
                }

                var channelQueryReplied = false;
                for (var index = 0; index < 8 && !ct.IsCancellationRequested; index++)
                {
                    byte[] raw = await channel.ReadAsync(ct).ConfigureAwait(false);
                    CcmpControlFrame frame = CcmpCodec.DecodeControlFrame(raw);
                    TouchGoActivity();

                    if (frame.Header == 33)
                    {
                        // The phone's AP-disconnect frame marks a clean end of
                        // the transfer; close this control connection instead
                        // of treating it as an unsupported exchange.
                        StartupLog.Write("rx_ap_disconnect");
                        ScheduleAdvertisingRefresh();
                        ScheduleGoShutdownAfterTransfer(goGeneration);
                        break;
                    }

                    if (frame.Header == 4)
                    {
                        await HandleSocketRequestAsync(channel, raw, config, ct)
                            .ConfigureAwait(false);
                        // The phone may send DTCP:Cmd and DTCP:Data either on
                        // separate control connections or back-to-back on the
                        // same one; keep reading until the peer closes.
                        continue;
                    }

                    if (frame.Header != 0 ||
                        frame.Metadata.Type != 0 ||
                        frame.Metadata.Body.Length != 0)
                    {
                        throw new UnsupportedControlExchangeException(
                            "Only the captured plaintext TCP channel query is supported");
                    }

                    if (channelQueryReplied)
                        throw new UnsupportedControlExchangeException(
                            "Repeated TCP channel query");

                    byte[] reply = BuildTcpChannelResponse(
                        frame, _summary6 ?? throw new InvalidOperationException(
                            "Local summary is not loaded."));
                    await channel.WriteAsync(reply, ct).ConfigureAwait(false);
                    channelQueryReplied = true;
                    StartupLog.Write("rx_tcp_query_ok");
                    RaiseStatus("TCP 通道查询已应答");
                }
            }
            catch (OperationCanceledException)
            {
                // Normal shutdown.
            }
            catch (ObjectDisposedException)
            {
                // Normal shutdown.
            }
            catch (Exception ex)
            {
                StartupLog.Write("rx_err:" + ex.GetType().Name + ":" + ex.Message);
                RaiseStatus("控制连接结束: " + SafeCode(ex));
            }
            finally
            {
                Interlocked.Decrement(ref _activeControlConnections);
                TouchGoActivity();
                ScheduleGoShutdownAfterTransfer(goGeneration);
            }
        }
    }

    /// <summary>
    /// Mirrors <c>channel.build_tcp_channel_response</c>: plaintext header-0
    /// reply with records 2 = 01, 4 = the local uppercase summary, 6 = 02.
    /// </summary>
    private static byte[] BuildTcpChannelResponse(
        CcmpControlFrame request, byte[] summary6)
    {
        if (request.Header != 0 ||
            request.Metadata.Type != 0 ||
            request.Metadata.Body.Length != 0)
        {
            throw new UnsupportedControlExchangeException(
                "TCP channel request must use plaintext header 0");
        }

        IReadOnlyList<CcmpFrame> incoming;
        try
        {
            incoming = ControlCrypto.DecodeRecords(request.Payload);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed TCP channel query records", ex);
        }

        CcmpFrame? version = incoming.FirstOrDefault(static r => r.Type == 1);
        CcmpFrame? peerSummary = incoming.FirstOrDefault(static r => r.Type == 3);
        CcmpFrame? encryption = incoming.FirstOrDefault(static r => r.Type == 5);
        if (version is null || peerSummary is null || encryption is null)
            throw new UnsupportedControlExchangeException(
                "TCP channel query missing required 1/3/5 records");

        if (version.Body.Length != 1 || version.Body[0] is < 0x01 or > 0x06 ||
            encryption.Body.Length != 1 || encryption.Body[0] is > 0x02)
        {
            throw new UnsupportedControlExchangeException(
                $"TCP version({Convert.ToHexString(version.Body)}) or enc({Convert.ToHexString(encryption.Body)}) unsupported");
        }

        byte[] summaryText = peerSummary.Body;
        var validSummary =
            (summaryText.Length == 13 && summaryText[^1] == 0x00 && IsHex(summaryText.AsSpan(0, 12))) ||
            (summaryText.Length == 12 && IsHex(summaryText.AsSpan(0, 12)));
        if (!validSummary)
        {
            throw new UnsupportedControlExchangeException(
                $"TCP peer summary malformed (len={summaryText.Length})");
        }

        var replyEnc = encryption.Body[0];
        var reply = new[]
        {
            new CcmpFrame(2, new byte[] { 0x01 }),
            new CcmpFrame(4, Encoding.ASCII.GetBytes(Convert.ToHexString(summary6))),
            new CcmpFrame(6, new byte[] { replyEnc }),
        };
        return CcmpCodec.EncodeControlFrame(new CcmpControlFrame(
            0,
            new CcmpFrame(0, Array.Empty<byte>()),
            ControlCrypto.JoinFrames(reply)));
    }

    private async Task HandleSocketRequestAsync(
        TcpControlChannel channel,
        byte[] raw,
        AppConfig config,
        CancellationToken ct)
    {
        var responder = new SocketRequestResponder(
            _auth3 ?? throw new InvalidOperationException("Auth3 is not loaded."),
            context32: null,
            seed16Factory: null,
            allowInitiatorField0Zero: true);
        SocketRequest request = responder.ConsumeRequest(raw);

        var tag = Encoding.ASCII.GetString(request.Tag);
        bool isCommand;
        if (string.Equals(tag, "DTCP:Cmd", StringComparison.Ordinal))
        {
            isCommand = true;
        }
        else if (string.Equals(tag, "DTCP:Data", StringComparison.Ordinal))
        {
            isCommand = false;
        }
        else
        {
            throw new UnsupportedControlExchangeException(
                "Socket request tag is not DTCP:Cmd or DTCP:Data");
        }

        StartupLog.Write(isCommand ? "rx_socket_cmd" : "rx_socket_data");

        ActiveBatch batch;
        if (isCommand)
        {
            batch = ReplaceActiveBatch();
        }
        else
        {
            batch = GetActiveBatch() ?? throw new UnsupportedControlExchangeException(
                "DTCP:Data arrived before DTCP:Cmd");
        }

        TcpListener listener = CreateChannelListener();
        var port = ((IPEndPoint)listener.LocalEndpoint!).Port;
        _ = Task.Run(
            () => AcceptChannelAsync(listener, isCommand, batch, config, ct),
            CancellationToken.None);

        // Mate 80 receive path requires direct-ready: send only result0 with
        // the bound port, never a preceding result2 ack.
        byte[] ready = responder.BuildReadyReply(request, port, "plaintext");
        await channel.WriteAsync(ready, ct).ConfigureAwait(false);
        RaiseStatus(isCommand
            ? "DTCP 命令端口已下发"
            : "DTCP 数据端口已下发");
    }

    // ---- inbound business channels ---------------------------------------

    private async Task AcceptChannelAsync(
        TcpListener listener,
        bool isCommand,
        ActiveBatch batch,
        AppConfig config,
        CancellationToken ct)
    {
        try
        {
            using var acceptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            acceptCts.CancelAfter(ChannelAcceptTimeout);
            using TcpClient client = await listener
                .AcceptTcpClientAsync(acceptCts.Token)
                .ConfigureAwait(false);

            StartupLog.Write(isCommand
                ? "rx_dtcp_cmd_accepted"
                : "rx_dtcp_data_accepted");

            Socket socket = client.Client;
            lock (_sync)
                _activeSockets.Add(socket);
            try
            {
                if (isCommand)
                {
                    await Task.Run(
                        () => RunCommandChannel(client, batch, ct),
                        CancellationToken.None).ConfigureAwait(false);
                }
                else
                {
                    await Task.Run(
                        () => RunDataChannel(client, batch, config, ct),
                        CancellationToken.None).ConfigureAwait(false);
                }
            }
            finally
            {
                lock (_sync)
                    _activeSockets.Remove(socket);
            }
        }
        catch (OperationCanceledException)
        {
            batch.Cancel();
        }
        catch (ObjectDisposedException)
        {
            batch.Cancel();
        }
        catch (Exception ex)
        {
            batch.Cancel();
            var detail = ex is DtcpException or DfileException
                ? ":" + ex.Message
                : string.Empty;
            StartupLog.Write("rx_err:" + ex.GetType().Name + detail);
            RaiseStatus("接收通道失败: " + SafeCode(ex));
        }
        finally
        {
            try
            {
                listener.Stop();
            }
            catch
            {
                // Best effort.
            }

            lock (_sync)
                _channelListeners.Remove(listener);
        }
    }

    private void RunCommandChannel(
        TcpClient client, ActiveBatch batch, CancellationToken ct)
    {
        using var receiver = new DtcpCommandReceiver(
            client.Client, readTimeoutMs: DtcpReadTimeoutMs);
        _ = receiver.RespondVersion(DtcpProtocol.DtcpVersion600Line);
        StartupLog.Write("rx_dtcp_ver_ok");
        byte[] session = receiver.SendSession(BuildSessionToken());
        StartupLog.Write("rx_dtcp_sess_sent");
        batch.Session.TrySetResult(session);
        RaiseStatus("DTCP 命令通道已建立，等待文件预览");

        _ = batch.Preview.Task
            .WaitAsync(PreviewWaitTimeout, ct)
            .GetAwaiter()
            .GetResult();

        // Fully automatic: previewOK + confirm, never a manual prompt (D-001).
        receiver.AcknowledgePreview();
        StartupLog.Write("rx_dtcp_confirm");
        receiver.ReceiveDfileRequest();
        var udpPort = batch.UdpPort.Task
            .WaitAsync(TimeSpan.FromSeconds(30), ct)
            .GetAwaiter()
            .GetResult();
        receiver.SendDfileNegotiate(udpPort);
        receiver.SendDfileStartOk();
        StartupLog.Write("rx_dfile_negotiated");
        RaiseStatus("DFile 接收已应答，等待数据传输");

        _ = batch.Dfile.Task
            .WaitAsync(ct)
            .GetAwaiter()
            .GetResult();

        receiver.SendDfilePercent100();
        try { receiver.SendDfileFinishOk(); } catch { }
        receiver.TryRespondToPeerFinish(timeoutMs: 1500);
        RaiseStatus("已发送 DfilePercent#100");
        try
        {
            // Graceful half-close: let the phone finish reading completion tokens
            // and close the DTCP command channel cleanly instead of seeing an
            // abrupt socket teardown / TCP RST.
            client.Client.Shutdown(SocketShutdown.Send);
            client.Client.ReceiveTimeout = 800;
            var drain = new byte[64];
            while (client.Client.Receive(drain) > 0)
            {
                // Drain until peer sends FIN or the short grace window elapses.
            }
        }
        catch
        {
            // Best effort; the batch itself is already finalized on disk.
        }

        ClearBatch(batch);
    }

    private void RunDataChannel(
        TcpClient client, ActiveBatch batch, AppConfig config, CancellationToken ct)
    {
        WifiDirectGoCredentials? credentials;
        lock (_sync)
            credentials = _goCredentials;
        if (credentials is null)
            throw new InvalidOperationException(
                "The Wi-Fi Direct GO is not running.");
        using var udp = new Socket(
            AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        udp.Bind(new IPEndPoint(IPAddress.Parse(credentials.Ipv4), 0));
        var udpPort = ((IPEndPoint)udp.LocalEndPoint!).Port;
        batch.UdpPort.TrySetResult(udpPort);

        byte[] session = batch.Session.Task
            .WaitAsync(PreviewWaitTimeout, ct)
            .GetAwaiter()
            .GetResult();
        using var dataReceiver = new DtcpDataReceiver(
            client.Client, readTimeoutMs: DtcpReadTimeoutMs);
        DtcpDataFrameData frame = dataReceiver.ReceivePreview(session);
        batch.Preview.TrySetResult(frame.Preview);
        RaiseStatus("已收到文件预览，开始自动接收全部文件");

        var targetDirectory = config.SaveDirectory;
        Directory.CreateDirectory(targetDirectory);
        var receiver = new DfileUdpReceiver(
            udp, targetDirectory, DfileReadTimeoutMs, finishTimeoutMs: 5000);
        DfileReceiveResult result = receiver.ReceiveFiles();
        batch.Dfile.TrySetResult(result);
        PublishBatch(result);
    }

    private void PublishBatch(DfileReceiveResult result)
    {
        StartupLog.Write("rx_dfile_done");
        TouchGoActivity();
        ScheduleAdvertisingRefresh();
        ScheduleGoShutdownAfterTransfer(Volatile.Read(ref _goGeneration));
        var paths = result.Files
            .Select(static file => file.FinalPath)
            .ToList();
        long totalBytes = result.Files.Sum(static file => file.Size);
        var batch = new ReceivedBatchResult(
            result.TransId, paths, totalBytes, paths.Count);
        RaiseStatus("已自动接收 " + paths.Count + " 个文件");

        Action<ReceivedBatchResult>? handler = OnFilesReceived;
        if (handler is null)
            return;
        try
        {
            handler(batch);
        }
        catch
        {
            // A subscriber failure must not break the receive loop.
        }
    }

    // ---- batch / listener bookkeeping ------------------------------------

    private ActiveBatch ReplaceActiveBatch()
    {
        var batch = new ActiveBatch();
        ActiveBatch? previous;
        lock (_sync)
        {
            previous = _activeBatch;
            _activeBatch = batch;
        }

        // Every new DTCP:Cmd connection starts a fresh batch; an old/session
        // token must never leak into the new transfer.
        previous?.Cancel();
        return batch;
    }

    private ActiveBatch? GetActiveBatch()
    {
        lock (_sync)
            return _activeBatch;
    }

    private void ClearBatch(ActiveBatch batch)
    {
        lock (_sync)
        {
            if (ReferenceEquals(_activeBatch, batch))
                _activeBatch = null;
        }
    }

    private TcpListener CreateChannelListener()
    {
        WifiDirectGoCredentials? credentials;
        lock (_sync)
            credentials = _goCredentials;
        if (credentials is null)
            throw new InvalidOperationException(
                "The Wi-Fi Direct GO is not running.");
        var listener = new TcpListener(IPAddress.Parse(credentials.Ipv4), 0);
        listener.Start(1);
        lock (_sync)
            _channelListeners.Add(listener);
        return listener;
    }

    // ---- teardown --------------------------------------------------------

    /// <summary>Stops the GATT server and the passive advertiser only.</summary>
    private void CleanupBleResources()
    {
        BleGattShareServer? gatt = _gattServer;
        _gattServer = null;
        if (gatt is not null)
        {
            try
            {
                gatt.OnWriteReceived -= OnGattWriteAsync;
                gatt.Stop();
                gatt.Dispose();
            }
            catch
            {
                // Best effort.
            }
        }

        IBleAdvertiser? advertiser = _advertiser;
        _advertiser = null;
        if (advertiser is not null)
        {
            try
            {
                advertiser.Stop();
            }
            catch
            {
                // Best effort.
            }

            advertiser.Dispose();
        }
    }

    /// <summary>Clears the loaded identity/key material only.</summary>
    private void CleanupIdentityResources()
    {
        _identity = null;
        _auth3 = null;
        _summary6 = null;
        _bleHandshake = null;
        _lastAdvConfig = null;
    }

    // ---- on-demand GO teardown ------------------------------------------

    private void ScheduleGoShutdownAfterTransfer(int generation)
    {
        CancellationToken? token = _lifetime?.Token;
        if (!token.HasValue)
            return;

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(PostTransferGoGrace, token.Value).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            if (!_running || _disposed)
                return;
            if (Volatile.Read(ref _goGeneration) != generation)
                return;
            if (Volatile.Read(ref _activeControlConnections) != 0)
                return;
            if (GetActiveBatch() is not null)
                return;
            if ((Environment.TickCount64 - Interlocked.Read(ref _lastGoActivityTick))
                < (long)PostTransferGoGrace.TotalMilliseconds)
            {
                return;
            }

            await StopGoSessionAsync(generation, "transfer_done").ConfigureAwait(false);
        }, CancellationToken.None);
    }

    private async Task GoIdleWatchdogLoopAsync(int generation, CancellationToken sessionCt)
    {
        try
        {
            while (!sessionCt.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(2), sessionCt)
                    .ConfigureAwait(false);

                if (sessionCt.IsCancellationRequested)
                    return;
                if (Volatile.Read(ref _goGeneration) != generation)
                    return;
                if (!_running || _disposed)
                    return;
                if (Volatile.Read(ref _activeControlConnections) != 0)
                    continue;
                if (GetActiveBatch() is not null)
                    continue;
                if ((Environment.TickCount64 - Interlocked.Read(ref _lastGoActivityTick))
                    < (long)GoIdleTimeout.TotalMilliseconds)
                {
                    continue;
                }

                await StopGoSessionAsync(generation, "idle_timeout").ConfigureAwait(false);
                return;
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
    }

    /// <summary>
    /// Tears down the on-demand GO session. <paramref name="expectedGeneration"/>
    /// <c>-1</c> forces shutdown (used by <see cref="StopAsync"/>); otherwise the
    /// generation, connection and batch guards must still match. The GO gate is
    /// only held for bookkeeping, never across the host teardown.
    /// </summary>
    private async Task StopGoSessionAsync(int expectedGeneration, string reason)
    {
        bool force = expectedGeneration < 0;

        await _goGate.WaitAsync().ConfigureAwait(false);
        try
        {
            CancellationTokenSource? sessionCts;
            Task<bool>? goStartTask;
            Task? acceptLoop;
            Task? watchdog;
            TcpListener? listener;
            WifiDirectGoHost? host;
            TcpListener[] channelListeners;
            Socket[] activeSockets;
            bool hadSession;

            lock (_sync)
            {
                if (!force)
                {
                    if (Volatile.Read(ref _goGeneration) != expectedGeneration ||
                        Volatile.Read(ref _activeControlConnections) != 0 ||
                        _activeBatch is not null ||
                        !(_goHost is not null || _controlListener is not null || _goStartTask is not null))
                    {
                        return;
                    }
                }

                hadSession = _goHost is not null
                    || _controlListener is not null
                    || _goStartTask is not null
                    || _goSessionCts is not null;
                if (!hadSession)
                    return;

                Interlocked.Increment(ref _goGeneration);

                sessionCts = _goSessionCts;
                _goSessionCts = null;
                goStartTask = _goStartTask;
                _goStartTask = null;
                acceptLoop = _acceptLoop;
                _acceptLoop = null;
                watchdog = _goWatchdogTask;
                _goWatchdogTask = null;
                listener = _controlListener;
                _controlListener = null;
                _goCredentials = null;
                host = _goHost;
                _goHost = null;
                channelListeners = _channelListeners.ToArray();
                _channelListeners.Clear();
                activeSockets = _activeSockets.ToArray();
                _activeSockets.Clear();
            }

            // Lock-free best-effort teardown.
            try { sessionCts?.Cancel(); } catch { }

            try { listener?.Stop(); } catch { }
            foreach (var cl in channelListeners)
            {
                try { cl.Stop(); } catch { }
            }

            foreach (var socket in activeSockets)
            {
                try { socket.Dispose(); } catch { }
            }

            if (host is not null)
            {
                try { host.Stop(); } catch { }
                try { host.Dispose(); } catch { }
            }

            var waitTasks = new List<Task>();
            if (acceptLoop is not null) waitTasks.Add(acceptLoop);
            // When the idle watchdog itself drives the stop, it must not wait on
            // its own completion (that would self-deadlock for the 3 s timeout).
            if (watchdog is not null
                && !string.Equals(reason, "idle_timeout", StringComparison.Ordinal))
                waitTasks.Add(watchdog);
            if (goStartTask is not null) waitTasks.Add(goStartTask);
            if (waitTasks.Count > 0)
            {
                try
                {
                    await Task.WhenAll(waitTasks)
                        .WaitAsync(TimeSpan.FromSeconds(3))
                        .ConfigureAwait(false);
                }
                catch
                {
                    // Best effort: the session is already torn down.
                }
            }

            try { sessionCts?.Dispose(); } catch { }

            if (hadSession)
            {
                StartupLog.Write("rx_go_stopped:" + reason);
                if (_running && !_disposed)
                    RaiseStatus("正在接收（自动接收全部入站分享）");
            }
        }
        finally
        {
            _goGate.Release();
        }
    }

    // ---- helpers ---------------------------------------------------------

    private async Task AdvertisingKeepaliveLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(AdvertisingKeepaliveInterval, ct).ConfigureAwait(false);
                if (ct.IsCancellationRequested || !_running || _disposed)
                    return;

                // Never disturb an active transfer.
                if (GetActiveBatch() is not null)
                    continue;

                if (!_lifecycle.Wait(0))
                    continue;

                try
                {
                    if (!_running || _disposed || _lastAdvConfig is null || GetActiveBatch() is not null)
                        continue;

                    try { _advertiser?.Dispose(); } catch { }
                    var next = new AdaptiveBleAdvertiser();
                    next.Start(_lastAdvConfig);
                    _advertiser = next;
                }
                catch
                {
                    // Best effort: transient HCI busy must not disrupt receive.
                }
                finally
                {
                    _lifecycle.Release();
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
    }

    private void ScheduleAdvertisingRefresh()
    {
        _ = Task.Run(async () =>
        {
            await Task.Delay(300).ConfigureAwait(false);
            if (!_lifecycle.Wait(0))
                return;
            try
            {
                if (!_running || _disposed || _lastAdvConfig is null)
                    return;
                try { _advertiser?.Dispose(); } catch { }
                var next = new AdaptiveBleAdvertiser();
                next.Start(_lastAdvConfig);
                _advertiser = next;
                StartupLog.Write("rx_adv_refreshed");
            }
            catch
            {
                // Best effort; transient radio busy must not crash receive.
            }
            finally
            {
                _lifecycle.Release();
            }
        });
    }

    private void RaiseStatus(string text)
    {
        Action<string>? handler;
        lock (_sync)
        {
            _statusText = text;
            handler = OnStatusChanged;
        }

        if (handler is null)
            return;
        try
        {
            handler(text);
        }
        catch
        {
            // Status observers must not break the receive loop.
        }
    }

    private static byte[] BuildSessionToken()
    {
        var value = RandomNumberGenerator.GetInt32(1000, 10000);
        return Encoding.ASCII.GetBytes(
            value.ToString(CultureInfo.InvariantCulture));
    }

    private static bool IsHex(ReadOnlySpan<byte> value)
    {
        foreach (byte b in value)
        {
            var isHex = b is >= (byte)'0' and <= (byte)'9'
                or >= (byte)'A' and <= (byte)'F'
                or >= (byte)'a' and <= (byte)'f';
            if (!isHex)
                return false;
        }

        return true;
    }

    private static string SafeCode(Exception ex) => ex switch
    {
        RadioException radio => "radio_" + radio.Reason.ToString().ToLowerInvariant(),
        UnsupportedControlExchangeException => "protocol_rejected",
        CcmpException => "protocol_invalid",
        DfileException => "dfile_failed",
        DtcpException => "dtcp_failed",
        SocketException => "network_failed",
        OperationCanceledException => "timeout",
        _ => "internal_error",
    };

    private sealed class ActiveBatch
    {
        public TaskCompletionSource<byte[]> Session { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<DtcpPreview> Preview { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<DfileReceiveResult> Dfile { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<int> UdpPort { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void Cancel()
        {
            Session.TrySetCanceled();
            Preview.TrySetCanceled();
            Dfile.TrySetCanceled();
            UdpPort.TrySetCanceled();
        }
    }

    /// <summary>
    /// One inbound TCP stream framed as consecutive 0x7f control envelopes.
    /// Extra envelopes that arrive in the same read are queued.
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
                {
                    throw new IOException(
                        "The TCP control channel closed before a complete frame");
                }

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
