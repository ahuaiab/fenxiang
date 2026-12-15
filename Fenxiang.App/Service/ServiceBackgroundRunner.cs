using System.Globalization;
using Fenxiang.App.Services;
using Fenxiang.Core.Config;
using Fenxiang.Core.Ipc;
using Fenxiang.Radio;

namespace Fenxiang.App.Service;

/// <summary>
/// Body of the <c>FenxiangService</c> Windows service (D-021).
///
/// It owns the radio engine for the whole machine: it loads
/// <c>%PROGRAMDATA%\Fenxiang\config.json</c>, starts the automatic
/// receive engine when an external <c>Auth3 key file</c> is configured, publishes a
/// loopback IPC endpoint for the non-elevated tray and Explorer context menu,
/// and serializes every radio access (receive, discover, send) through one
/// async gate.
///
/// The runner never writes a file path, credential, key byte or address to
/// <c>service.log</c>; trace lines contain only a fixed event tag and a count,
/// stage or exception type name.
/// </summary>
public static class ServiceBackgroundRunner
{
    /// <summary>
    /// Runs until <paramref name="ct"/> is canceled (the Windows service host
    /// cancels it on stop/shutdown). All owned resources are released before the
    /// returned task completes.
    /// </summary>
    public static Task RunAsync(CancellationToken ct)
        => new Runner().RunAsync(ct);

    private sealed class Runner
    {
        private readonly string _dataDir;
        private readonly object _stateLock = new();
        private readonly object _queueLock = new();
        private readonly object _traceLock = new();
        private readonly SemaphoreSlim _radioGate = new(1, 1);
        private readonly CancellationTokenSource _lifetime = new();
        private readonly List<string> _pendingPaths = new();
        private readonly HashSet<string> _pendingSet = new(StringComparer.OrdinalIgnoreCase);

        private AppConfig _config = new();
        private ShareReceiveEngine? _rx;
        private int _queueGeneration;
        private bool _sending;
        private long _receivedSequence;
        private long _sendEventSequence;
        private ServiceReceivedBatch? _lastReceivedBatch;
        private ServiceSendEvent? _lastSendEvent;
        private string _statusText = "后台服务已启动";

        public Runner()
            => _dataDir = SharedDataPaths.EnsureCreated();

        public async Task RunAsync(CancellationToken ct)
        {
            StartupLog.UseLogPath(SharedDataPaths.ServiceLogPath(_dataDir));
            WriteTrace("service_start");

            ServiceIpcServer? server = null;
            try
            {
                server = new ServiceIpcServer(
                    SharedDataPaths.IpcPath(_dataDir),
                    HandleRequestAsync,
                    ServiceIpcModes.Service);
                WriteTrace("ipc_listening");

                LoadConfig();
                await StartReceiveAsync(ct).ConfigureAwait(false);

                await Task.Delay(Timeout.InfiniteTimeSpan, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // Normal service stop.
            }
            catch (Exception ex)
            {
                // Secret-free only: exception type, never message or path.
                WriteTrace("service_failed:" + ex.GetType().Name);
                throw;
            }
            finally
            {
                server?.Dispose();
                _lifetime.Cancel();
                try
                {
                    await StopReceiveAsync().ConfigureAwait(false);
                }
                catch
                {
                    // Best effort during service stop.
                }

                WriteTrace("service_stop");
            }
        }

        // ---- command dispatch ------------------------------------------------

        private Task<ServiceIpcResponse> HandleRequestAsync(
            ServiceIpcRequest request, CancellationToken ct)
        {
            return request.Command switch
            {
                "status" => Task.FromResult(HandleStatus()),
                "reload" => HandleReloadAsync(ct),
                "discover" => HandleDiscoverAsync(request, ct),
                "send" => HandleSendAsync(request, ct),
                "enqueue_send" => Task.FromResult(HandleEnqueue(request)),
                "clear_log" => Task.FromResult(HandleClearLog()),
                _ => Task.FromResult(ServiceIpcResponse.Failure("unknown_command")),
            };
        }

        private ServiceIpcResponse HandleClearLog()
        {
            var cleared = StartupLog.Clear(SharedDataPaths.ServiceLogPath(_dataDir));
            return cleared
                ? new ServiceIpcResponse { Ok = true }
                : ServiceIpcResponse.Failure("clear_log_failed");
        }

        private ServiceIpcResponse HandleStatus()
        {
            ServiceStatusSnapshot snapshot;
            lock (_stateLock)
            {
                snapshot = new ServiceStatusSnapshot
                {
                    Running = _rx is { IsRunning: true },
                    Sending = _sending,
                    HasKey = HasUsableKey(_config),
                    StatusText = _statusText,
                    SaveDirectory = _config.SaveDirectory,
                    DeviceName = _config.DeviceName,
                    ReceivedSequence = _receivedSequence,
                    LastReceivedBatch = _lastReceivedBatch,
                    SendEventSequence = _sendEventSequence,
                    LastSendEvent = _lastSendEvent,
                };
            }

            return new ServiceIpcResponse { Ok = true, Status = snapshot };
        }

        private async Task<ServiceIpcResponse> HandleReloadAsync(CancellationToken ct)
        {
            await _radioGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                WriteTrace("reload");
                await StopReceiveAsync().ConfigureAwait(false);
                LoadConfig();
                await StartReceiveAsync(ct).ConfigureAwait(false);
                return new ServiceIpcResponse { Ok = true };
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                WriteTrace("reload_failed:" + ex.GetType().Name);
                return ServiceIpcResponse.Failure("reload_failed");
            }
            finally
            {
                _radioGate.Release();
            }
        }

        private async Task<ServiceIpcResponse> HandleDiscoverAsync(
            ServiceIpcRequest request, CancellationToken ct)
        {
            var scanTimeoutMs = Math.Clamp(request.ScanTimeoutMs ?? 8_000, 1_000, 30_000);

            await _radioGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await StopReceiveAsync().ConfigureAwait(false);
                try
                {
                    var engine = new ShareSendEngine(_dataDir);
                    IReadOnlyList<DiscoveredShareDevice> devices = await engine
                        .DiscoverAsync(
                            ConfigSnapshot(),
                            TimeSpan.FromMilliseconds(scanTimeoutMs),
                            ct)
                        .ConfigureAwait(false);

                    return new ServiceIpcResponse
                    {
                        Ok = true,
                        Devices = devices
                            .Select(static device => new ServiceDiscoveredDevice
                            {
                                SummaryHex = device.SummaryHex,
                                DeviceName = device.DeviceName ?? string.Empty,
                                HasFe35 = device.HasFe35,
                                BestRssiDbm = device.BestRssiDbm,
                                SeenCount = device.SeenCount,
                            })
                            .ToList(),
                    };
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    WriteTrace("discover_failed:" + ex.GetType().Name);
                    return ServiceIpcResponse.Failure("discover_failed");
                }
                finally
                {
                    await StartReceiveAsync(ct).ConfigureAwait(false);
                }
            }
            finally
            {
                _radioGate.Release();
            }
        }

        private async Task<ServiceIpcResponse> HandleSendAsync(
            ServiceIpcRequest request, CancellationToken ct)
        {
            if (request.Files is null || request.Files.Count == 0)
                return ServiceIpcResponse.Failure("file_invalid");

            await _radioGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await StopReceiveAsync().ConfigureAwait(false);
                try
                {
                    SendResult result = await ExecuteSendAsync(
                            request.Files,
                            request.AcceptTimeoutSeconds,
                            ct)
                        .ConfigureAwait(false);

                    return new ServiceIpcResponse
                    {
                        Ok = result.Ok,
                        Error = result.Ok ? null : result.ErrorCode,
                        SendResult = ToSummary(result),
                    };
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    WriteTrace("tx_failed:" + ex.GetType().Name);
                    return ServiceIpcResponse.Failure("internal_error");
                }
                finally
                {
                    await StartReceiveAsync(ct).ConfigureAwait(false);
                }
            }
            finally
            {
                _radioGate.Release();
            }
        }

        private ServiceIpcResponse HandleEnqueue(ServiceIpcRequest request)
        {
            List<string> valid = CollectValidFiles(request.Files);
            if (valid.Count == 0)
                return ServiceIpcResponse.Failure("file_invalid");

            int generation;
            lock (_queueLock)
            {
                foreach (var path in valid)
                {
                    if (_pendingSet.Add(path))
                        _pendingPaths.Add(path);
                }

                generation = ++_queueGeneration;
            }

            // Explorer multi-select invokes --shell-send once per file in quick
            // succession. Every call only bumps the generation; the single
            // delayed task that survives the 400 ms quiet window sends the
            // merged batch exactly once.
            _ = Task.Run(() => RunDebouncedSendAsync(generation), CancellationToken.None);
            return new ServiceIpcResponse { Ok = true };
        }

        private async Task RunDebouncedSendAsync(int generation)
        {
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(400), _lifetime.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            List<string> batch;
            lock (_queueLock)
            {
                if (generation != _queueGeneration || _pendingPaths.Count == 0)
                    return;

                batch = _pendingPaths.ToList();
                _pendingPaths.Clear();
                _pendingSet.Clear();
            }

            try
            {
                await _radioGate.WaitAsync(_lifetime.Token).ConfigureAwait(false);
                try
                {
                    await StopReceiveAsync().ConfigureAwait(false);
                    try
                    {
                        _ = await ExecuteSendAsync(batch, null, _lifetime.Token)
                            .ConfigureAwait(false);
                    }
                    finally
                    {
                        await StartReceiveAsync(_lifetime.Token).ConfigureAwait(false);
                    }
                }
                finally
                {
                    _radioGate.Release();
                }
            }
            catch (OperationCanceledException)
            {
                // Service stop cancels the queued batch.
            }
            catch (Exception ex)
            {
                WriteTrace("tx_failed:" + ex.GetType().Name);
            }
        }

        // ---- send / receive lifecycle ---------------------------------------

        private async Task<SendResult> ExecuteSendAsync(
            IReadOnlyList<string> files,
            int? acceptTimeoutSeconds,
            CancellationToken ct)
        {
            SetSending(true);
            WriteTrace("tx_start");

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (acceptTimeoutSeconds is > 0)
                linked.CancelAfter(TimeSpan.FromSeconds(acceptTimeoutSeconds.Value));

            try
            {
                var engine = new ShareSendEngine(_dataDir);
                SendResult result = await engine
                    .SendFilesAsync(
                        ConfigSnapshot(),
                        files,
                        explicitTarget: null,
                        status => SetStatusText(status),
                        linked.Token)
                    .ConfigureAwait(false);

                RecordSendEvent(result);
                WriteTrace("tx_done:" + (result.Ok ? "ok" : result.ErrorCode ?? "failed"));
                UserSessionNotifier.TryNotify(
                    result.Ok ? "Fenxiang — 发送成功" : "Fenxiang — 发送失败",
                    result.Ok
                        ? $"已发送 {result.FileCount} 个文件"
                        : "阶段 " + result.Stage + "，代码 " + (result.ErrorCode ?? "unknown"));
                SetStatusText(result.Ok
                    ? "发送完成"
                    : "发送失败: " + (result.ErrorCode ?? "unknown"));
                return result;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                var result = new SendResult(
                    false, string.Empty, files.Count, 0, false, "internal", "internal_error");
                RecordSendEvent(result);
                WriteTrace("tx_failed:" + ex.GetType().Name);
                SetStatusText("发送失败: internal_error");
                return result;
            }
            finally
            {
                SetSending(false);
            }
        }

        private async Task StartReceiveAsync(CancellationToken ct)
        {
            AppConfig config = ConfigSnapshot();
            if (!HasUsableKey(config))
            {
                WriteTrace("rx_skipped:no_key");
                SetStatusText("未配置 Auth3 密钥文件，后台接收未启动");
                return;
            }

            var engine = new ShareReceiveEngine(_dataDir);
            engine.OnFilesReceived += OnFilesReceived;
            engine.OnStatusChanged += OnStatusChanged;

            try
            {
                await engine.StartAsync(config, ct).ConfigureAwait(false);
                lock (_stateLock)
                    _rx = engine;
                WriteTrace("rx_started");
                SetStatusText(engine.StatusText);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                engine.OnFilesReceived -= OnFilesReceived;
                engine.OnStatusChanged -= OnStatusChanged;
                await DisposeEngineAsync(engine).ConfigureAwait(false);
                throw;
            }
            catch (Exception ex)
            {
                engine.OnFilesReceived -= OnFilesReceived;
                engine.OnStatusChanged -= OnStatusChanged;
                WriteTrace("rx_failed:" + ex.GetType().Name);
                SetStatusText("后台接收启动失败: " + ex.GetType().Name);
                await DisposeEngineAsync(engine).ConfigureAwait(false);
            }
        }

        private async Task StopReceiveAsync()
        {
            ShareReceiveEngine? engine;
            lock (_stateLock)
            {
                engine = _rx;
                _rx = null;
            }

            if (engine is null)
                return;

            engine.OnFilesReceived -= OnFilesReceived;
            engine.OnStatusChanged -= OnStatusChanged;
            await DisposeEngineAsync(engine).ConfigureAwait(false);
            SetStatusText("后台接收已暂停");
        }

        private static async Task DisposeEngineAsync(ShareReceiveEngine engine)
        {
            try
            {
                await engine.StopAsync().ConfigureAwait(false);
            }
            catch
            {
                // Best effort during stop/reload.
            }

            try
            {
                await engine.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
                // Best effort during stop/reload.
            }
        }

        private void LoadConfig()
        {
            var config = new AppConfigStore(_dataDir).Load();
            lock (_stateLock)
                _config = config;
            SetStatusText("后台服务已启动");
        }

        private AppConfig ConfigSnapshot()
        {
            lock (_stateLock)
                return _config;
        }

        // ---- state bookkeeping ----------------------------------------------

        private void OnFilesReceived(ReceivedBatchResult batch)
        {
            string saveDir;
            lock (_stateLock)
            {
                saveDir = _config.SaveDirectory;
                _receivedSequence++;
                _lastReceivedBatch = new ServiceReceivedBatch
                {
                    Sequence = _receivedSequence,
                    FileCount = batch.FileCount,
                    TotalBytes = batch.TotalBytes,
                    SaveDirectory = saveDir,
                    FirstFileName = batch.FilePaths.Count > 0
                        ? Path.GetFileName(batch.FilePaths[0])
                        : string.Empty,
                };
            }

            WriteTrace("rx_batch_done:" + batch.FileCount.ToString(CultureInfo.InvariantCulture));
            var body = batch.FileCount == 1 && batch.FilePaths.Count > 0
                ? Path.GetFileName(batch.FilePaths[0])
                : $"已自动接收 {batch.FileCount} 个文件";
            UserSessionNotifier.TryNotify("Fenxiang — 已自动接收", body, saveDir);
        }

        private void OnStatusChanged(string text) => SetStatusText(text);

        private void SetStatusText(string text)
        {
            lock (_stateLock)
                _statusText = text;
        }

        private void SetSending(bool sending)
        {
            lock (_stateLock)
                _sending = sending;
        }

        private void RecordSendEvent(SendResult result)
        {
            lock (_stateLock)
            {
                _sendEventSequence++;
                _lastSendEvent = new ServiceSendEvent
                {
                    Sequence = _sendEventSequence,
                    Ok = result.Ok,
                    Stage = result.Stage,
                    ErrorCode = result.ErrorCode,
                    SentFiles = result.FileCount,
                    TotalBytes = result.TotalBytes,
                    Message = result.Ok
                        ? "已发送 " + result.FileCount.ToString(CultureInfo.InvariantCulture) + " 个文件"
                        : "发送失败: " + (result.ErrorCode ?? "unknown"),
                };
            }
        }

        private static ServiceSendSummary ToSummary(SendResult result)
            => new()
            {
                Ok = result.Ok,
                TargetSummaryHex = result.TargetSummaryHex,
                FileCount = result.FileCount,
                TotalBytes = result.TotalBytes,
                DfilePercent100 = result.DfilePercent100,
                Stage = result.Stage,
                ErrorCode = result.ErrorCode,
            };

        private static List<string> CollectValidFiles(List<string>? files)
        {
            var valid = new List<string>();
            if (files is null)
                return valid;

            foreach (var raw in files)
            {
                if (string.IsNullOrWhiteSpace(raw))
                    continue;

                string full;
                try
                {
                    full = Path.GetFullPath(raw);
                }
                catch (Exception ex) when (ex is ArgumentException
                                               or NotSupportedException
                                               or PathTooLongException)
                {
                    continue;
                }

                try
                {
                    if (File.Exists(full) &&
                        (File.GetAttributes(full) & FileAttributes.Directory) == 0)
                    {
                        valid.Add(full);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // An unreadable entry is dropped; the rest of the selection
                    // must still be delivered.
                }
            }

            return valid
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        private static bool HasUsableKey(AppConfig config)
            => !string.IsNullOrWhiteSpace(config.Auth3KeyPath)
               && File.Exists(config.Auth3KeyPath);

        private void WriteTrace(string eventTag)
        {
            try
            {
                var line = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture)
                           + " " + eventTag + Environment.NewLine;
                lock (_traceLock)
                {
                    File.AppendAllText(SharedDataPaths.ServiceLogPath(_dataDir), line);
                }
            }
            catch
            {
                // Diagnostics must never take the service down.
            }
        }
    }
}
