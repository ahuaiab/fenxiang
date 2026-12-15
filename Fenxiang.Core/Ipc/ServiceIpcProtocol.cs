using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Fenxiang.Core.Config;

namespace Fenxiang.Core.Ipc;

/// <summary>Descriptor <c>Mode</c> values written to <c>ipc.json</c>.</summary>
public static class ServiceIpcModes
{
    /// <summary>The owner is the <c>LocalSystem</c> background service.</summary>
    public const string Service = "service";

    /// <summary>The owner is a standalone elevated tray process.</summary>
    public const string Tray = "tray";
}

/// <summary>
/// Endpoint descriptor published by <see cref="ServiceIpcServer"/>. It contains
/// only a loopback port, a random per-run bearer token, the owning process id
/// and the owner mode; no path, credential or hardware value is included.
/// </summary>
public sealed class ServiceIpcDescriptor
{
    /// <summary>Loopback TCP port the owner listens on.</summary>
    public int Port { get; set; }

    /// <summary>Random 16-byte hex bearer token (32 lower-case hex characters).</summary>
    public string Token { get; set; } = string.Empty;

    /// <summary>Process id of the owning tray or service process.</summary>
    public int Pid { get; set; }

    /// <summary><see cref="ServiceIpcModes.Service"/> or <see cref="ServiceIpcModes.Tray"/>.</summary>
    public string Mode { get; set; } = ServiceIpcModes.Service;
}

/// <summary>
/// One request line sent by <see cref="ServiceIpcClient"/>. The token is filled
/// in from the descriptor; the remaining fields are command-specific.
/// </summary>
public sealed class ServiceIpcRequest
{
    /// <summary>Bearer token copied from <see cref="ServiceIpcDescriptor.Token"/>.</summary>
    public string Token { get; set; } = string.Empty;

    /// <summary>
    /// One of <c>status</c>, <c>reload</c>, <c>discover</c>, <c>send</c> or
    /// <c>enqueue_send</c>.
    /// </summary>
    public string Command { get; set; } = string.Empty;

    /// <summary>File paths for <c>send</c> / <c>enqueue_send</c>.</summary>
    public List<string>? Files { get; set; }

    /// <summary>Optional previously discovered target summary.</summary>
    public string? TargetSummaryHex { get; set; }

    /// <summary>Optional discovery window for <c>discover</c>.</summary>
    public int? ScanTimeoutMs { get; set; }

    /// <summary>Optional accept timeout for <c>send</c>.</summary>
    public int? AcceptTimeoutSeconds { get; set; }
}

/// <summary>One response line produced by the IPC owner.</summary>
public sealed class ServiceIpcResponse
{
    /// <summary>True when the command completed (or was accepted) successfully.</summary>
    public bool Ok { get; set; }

    /// <summary>Secret-free failure code, for example <c>invalid_token</c>.</summary>
    public string? Error { get; set; }

    /// <summary>State snapshot returned by <c>status</c>.</summary>
    public ServiceStatusSnapshot? Status { get; set; }

    /// <summary>Redacted send summary returned by <c>send</c>.</summary>
    public ServiceSendSummary? SendResult { get; set; }

    /// <summary>Discovery result returned by <c>discover</c>.</summary>
    public List<ServiceDiscoveredDevice>? Devices { get; set; }

    /// <summary>Creates a secret-free failure response.</summary>
    public static ServiceIpcResponse Failure(string error)
        => new() { Ok = false, Error = error };
}

/// <summary>Non-blocking state snapshot returned by the <c>status</c> command.</summary>
public sealed class ServiceStatusSnapshot
{
    /// <summary>Whether the receive engine is currently advertising/listening.</summary>
    public bool Running { get; set; }

    /// <summary>Whether a send is in progress.</summary>
    public bool Sending { get; set; }

    /// <summary>Whether a usable external share.key is configured.</summary>
    public bool HasKey { get; set; }

    /// <summary>Last human-readable, secret-free status line.</summary>
    public string StatusText { get; set; } = string.Empty;

    /// <summary>Directory inbound files are saved into.</summary>
    public string SaveDirectory { get; set; } = string.Empty;

    /// <summary>Configured BLE device name.</summary>
    public string DeviceName { get; set; } = string.Empty;

    /// <summary>Monotonic count of completed inbound batches.</summary>
    public long ReceivedSequence { get; set; }

    /// <summary>Most recent completed inbound batch, if any.</summary>
    public ServiceReceivedBatch? LastReceivedBatch { get; set; }

    /// <summary>Monotonic count of completed send events.</summary>
    public long SendEventSequence { get; set; }

    /// <summary>Most recent send event, if any.</summary>
    public ServiceSendEvent? LastSendEvent { get; set; }
}

/// <summary>Redacted summary of one completed inbound batch.</summary>
public sealed class ServiceReceivedBatch
{
    /// <summary>Matches <see cref="ServiceStatusSnapshot.ReceivedSequence"/>.</summary>
    public long Sequence { get; set; }

    /// <summary>Number of files written by this batch.</summary>
    public int FileCount { get; set; }

    /// <summary>Total bytes written by this batch.</summary>
    public long TotalBytes { get; set; }

    /// <summary>Directory the batch was written into.</summary>
    public string SaveDirectory { get; set; } = string.Empty;

    /// <summary>File name (not full path) of the first file in the batch.</summary>
    public string FirstFileName { get; set; } = string.Empty;
}

/// <summary>
/// Redacted outcome of one send run, used by the tray to show a toast. It never
/// carries a WFD passphrase, context value, key material or raw address.
/// </summary>
public sealed class ServiceSendEvent
{
    /// <summary>Matches <see cref="ServiceStatusSnapshot.SendEventSequence"/>.</summary>
    public long Sequence { get; set; }

    /// <summary>True when every sent file was confirmed by the phone.</summary>
    public bool Ok { get; set; }

    /// <summary>Engine stage that produced the event.</summary>
    public string Stage { get; set; } = string.Empty;

    /// <summary>Secret-free error code when <see cref="Ok"/> is false.</summary>
    public string? ErrorCode { get; set; }

    /// <summary>Number of files in the batch.</summary>
    public int SentFiles { get; set; }

    /// <summary>Total bytes in the batch.</summary>
    public long TotalBytes { get; set; }

    /// <summary>Short user-facing message; never contains a path or secret.</summary>
    public string Message { get; set; } = string.Empty;
}

/// <summary>Redacted result of one <c>send</c> command.</summary>
public sealed class ServiceSendSummary
{
    /// <summary>True when the phone confirmed DfilePercent#100.</summary>
    public bool Ok { get; set; }

    /// <summary>Target summary the engine selected (wire value, not a credential).</summary>
    public string TargetSummaryHex { get; set; } = string.Empty;

    /// <summary>Number of files in the batch.</summary>
    public int FileCount { get; set; }

    /// <summary>Total bytes in the batch.</summary>
    public long TotalBytes { get; set; }

    /// <summary>Whether the final DfilePercent#100 was received.</summary>
    public bool DfilePercent100 { get; set; }

    /// <summary>Terminal engine stage.</summary>
    public string Stage { get; set; } = string.Empty;

    /// <summary>Secret-free failure code.</summary>
    public string? ErrorCode { get; set; }
}

/// <summary>One nearby FE35 target returned by <c>discover</c>.</summary>
public sealed class ServiceDiscoveredDevice
{
    /// <summary>Uppercase six-byte summary rendered as hex (public wire value).</summary>
    public string SummaryHex { get; set; } = string.Empty;

    /// <summary>Advertised device name.</summary>
    public string DeviceName { get; set; } = string.Empty;

    /// <summary>Whether the FE35 service was observed.</summary>
    public bool HasFe35 { get; set; }

    /// <summary>Best observed RSSI in dBm.</summary>
    public int BestRssiDbm { get; set; }

    /// <summary>Number of advertisements observed.</summary>
    public int SeenCount { get; set; }
}

/// <summary>
/// Loopback IPC listener shared by the service and the tray.
///
/// It binds <c>127.0.0.1:0</c>, generates a random 16-byte hex bearer token,
/// atomically publishes <c>ipc.json</c>, reads exactly one UTF-8 JSON request
/// line per connection, validates the token with
/// <see cref="CryptographicOperations.FixedTimeEquals"/>, awaits the async
/// handler, writes exactly one UTF-8 JSON response line, and removes
/// <c>ipc.json</c> on dispose when it still owns it.
/// </summary>
public sealed class ServiceIpcServer : IDisposable
{
    private const int MaxRequestLineBytes = 1024 * 1024;

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly TcpListener _listener;
    private readonly Func<ServiceIpcRequest, CancellationToken, Task<ServiceIpcResponse>> _handler;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly string _ipcPath;
    private readonly string _ipcDirectory;
    private readonly string _token;
    private readonly int _port;
    private readonly string _mode;
    private bool _disposed;

    /// <param name="ipcPath">Full path of the descriptor to publish.</param>
    /// <param name="handler">Async command handler; may throw (mapped to <c>internal_error</c>).</param>
    /// <param name="mode"><see cref="ServiceIpcModes.Service"/> or <see cref="ServiceIpcModes.Tray"/>.</param>
    public ServiceIpcServer(
        string ipcPath,
        Func<ServiceIpcRequest, CancellationToken, Task<ServiceIpcResponse>> handler,
        string mode = ServiceIpcModes.Service)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ipcPath);
        ArgumentNullException.ThrowIfNull(handler);

        _handler = handler;
        _ipcPath = Path.GetFullPath(ipcPath);
        _ipcDirectory = Path.GetDirectoryName(_ipcPath)
            ?? throw new ArgumentException("The IPC descriptor path has no directory.", nameof(ipcPath));
        _mode = string.IsNullOrWhiteSpace(mode) ? ServiceIpcModes.Service : mode;

        Directory.CreateDirectory(_ipcDirectory);

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        _port = ((IPEndPoint)_listener.LocalEndpoint!).Port;
        _token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

        try
        {
            WriteDescriptorAtomic();
        }
        catch
        {
            _listener.Stop();
            throw;
        }

        _ = Task.Run(() => AcceptLoopAsync(_lifetime.Token), CancellationToken.None);
    }

    /// <summary>Loopback port the listener is bound to.</summary>
    public int Port => _port;

    /// <summary>Full path of the descriptor ownership is tracked for.</summary>
    public string IpcPath => _ipcPath;

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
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

            _ = Task.Run(() => HandleClientAsync(client, ct), CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                using NetworkStream stream = client.GetStream();
                using var reader = new StreamReader(
                    stream, Utf8NoBom, detectEncodingFromByteOrderMarks: false,
                    MaxRequestLineBytes, leaveOpen: true);

                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(line) || line.Length > MaxRequestLineBytes)
                {
                    await WriteResponseAsync(stream, ServiceIpcResponse.Failure("invalid_request"), ct)
                        .ConfigureAwait(false);
                    return;
                }

                ServiceIpcRequest? request;
                try
                {
                    request = JsonSerializer.Deserialize<ServiceIpcRequest>(line, JsonOptions);
                }
                catch (JsonException)
                {
                    request = null;
                }

                if (request is null || string.IsNullOrWhiteSpace(request.Command))
                {
                    await WriteResponseAsync(stream, ServiceIpcResponse.Failure("invalid_request"), ct)
                        .ConfigureAwait(false);
                    return;
                }

                if (!TokenMatches(request.Token))
                {
                    await WriteResponseAsync(stream, ServiceIpcResponse.Failure("invalid_token"), ct)
                        .ConfigureAwait(false);
                    return;
                }

                ServiceIpcResponse response;
                try
                {
                    response = await _handler(request, ct).ConfigureAwait(false)
                               ?? ServiceIpcResponse.Failure("internal_error");
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception)
                {
                    response = ServiceIpcResponse.Failure("internal_error");
                }

                await WriteResponseAsync(stream, response, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Owner shutdown; no response is expected.
            }
            catch (ObjectDisposedException)
            {
                // Owner shutdown.
            }
            catch (IOException)
            {
                // The peer disconnected before the response was delivered.
            }
            catch (SocketException)
            {
                // The peer disconnected before the response was delivered.
            }
            catch (Exception)
            {
                // A malformed client must never take the listener down.
            }
        }
    }

    private bool TokenMatches(string? candidate)
    {
        if (string.IsNullOrEmpty(candidate))
            return false;

        var expected = Encoding.UTF8.GetBytes(_token);
        var actual = Encoding.UTF8.GetBytes(candidate);
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }

    private static async Task WriteResponseAsync(
        NetworkStream stream, ServiceIpcResponse response, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(response, JsonOptions) + "\n";
        var payload = Utf8NoBom.GetBytes(json);
        await stream.WriteAsync(payload, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private void WriteDescriptorAtomic()
    {
        var json = JsonSerializer.Serialize(
            new ServiceIpcDescriptor
            {
                Port = _port,
                Token = _token,
                Pid = Environment.ProcessId,
                Mode = _mode,
            },
            JsonOptions);

        var temp = _ipcPath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllText(temp, json, Utf8NoBom);
            File.Move(temp, _ipcPath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temp))
                    File.Delete(temp);
            }
            catch
            {
                // Best effort; a stale temp file must not fail publication.
            }
        }

        // The service normally runs as LocalSystem, so the shared root's
        // inherited read/execute rule makes ipc.json readable to standard
        // users. Re-apply here for callers that started before the installer.
        // A restricted host may deny the DACL change; IPC still works elevated.
        try
        {
            _ = SharedDataPaths.EnsureSharedAccess(_ipcDirectory);
        }
        catch
        {
            // Best effort: layout and listener must stay usable.
        }
    }

    private void DeleteDescriptorIfOwned()
    {
        try
        {
            if (!File.Exists(_ipcPath))
                return;

            var descriptor = JsonSerializer.Deserialize<ServiceIpcDescriptor>(
                File.ReadAllText(_ipcPath), JsonOptions);
            if (descriptor is not null &&
                string.Equals(descriptor.Token, _token, StringComparison.Ordinal))
            {
                File.Delete(_ipcPath);
            }
        }
        catch
        {
            // Best effort; a stale descriptor only makes the next client retry.
        }
    }

    /// <summary>Stops the listener, cancels in-flight handlers and removes the owned descriptor.</summary>
    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;

        try
        {
            _lifetime.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already torn down.
        }

        try
        {
            _listener.Stop();
        }
        catch
        {
            // Already stopped.
        }

        DeleteDescriptorIfOwned();
        _lifetime.Dispose();
        GC.SuppressFinalize(this);
    }
}

/// <summary>
/// Un-elevated loopback client for the service/tray IPC. Every method is
/// best-effort: missing or stale descriptors, refused connections and timeouts
/// all produce <c>null</c> instead of throwing.
/// </summary>
public static class ServiceIpcClient
{
    /// <summary>Reads and validates <c>ipc.json</c>; returns <c>null</c> when absent or malformed.</summary>
    public static ServiceIpcDescriptor? ReadDescriptor(string ipcPath)
    {
        if (string.IsNullOrWhiteSpace(ipcPath) || !File.Exists(ipcPath))
            return null;

        try
        {
            var json = File.ReadAllText(ipcPath);
            if (string.IsNullOrWhiteSpace(json))
                return null;

            var descriptor = JsonSerializer.Deserialize<ServiceIpcDescriptor>(
                json, ServiceIpcServer.JsonOptions);
            if (descriptor is null ||
                descriptor.Port is < 1 or > 65535 ||
                string.IsNullOrWhiteSpace(descriptor.Token) ||
                descriptor.Token.Length < 16)
            {
                return null;
            }

            if (!string.IsNullOrWhiteSpace(descriptor.Mode) &&
                !string.Equals(descriptor.Mode, ServiceIpcModes.Service, StringComparison.Ordinal) &&
                !string.Equals(descriptor.Mode, ServiceIpcModes.Tray, StringComparison.Ordinal))
            {
                return null;
            }

            return descriptor;
        }
        catch (Exception ex) when (ex is IOException
                                       or UnauthorizedAccessException
                                       or JsonException
                                       or ArgumentException
                                       or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>
    /// Sends one request line and reads one response line. Returns <c>null</c>
    /// when no live owner answers within <paramref name="timeoutMs"/>.
    /// </summary>
    public static async Task<ServiceIpcResponse?> TrySendAsync(
        string ipcPath,
        ServiceIpcRequest request,
        int timeoutMs,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);

        var descriptor = ReadDescriptor(ipcPath);
        if (descriptor is null)
            return null;

        if (timeoutMs <= 0)
            timeoutMs = 800;

        // The bearer token always comes from the current descriptor, never from
        // the caller, so the tray/shell-send client cannot cache a stale token.
        request.Token = descriptor.Token;

        try
        {
            using var socket = new Socket(
                AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(timeoutMs);

            await socket
                .ConnectAsync(new IPEndPoint(IPAddress.Loopback, descriptor.Port), timeout.Token)
                .ConfigureAwait(false);

            using var stream = new NetworkStream(socket, ownsSocket: false);
            using var writer = new StreamWriter(
                stream, new UTF8Encoding(false), 4096, leaveOpen: true)
            {
                NewLine = "\n",
                AutoFlush = false,
            };

            var json = JsonSerializer.Serialize(request, ServiceIpcServer.JsonOptions);
            await writer.WriteLineAsync(json.AsMemory(), timeout.Token).ConfigureAwait(false);
            await writer.FlushAsync().ConfigureAwait(false);

            try
            {
                socket.Shutdown(SocketShutdown.Send);
            }
            catch (SocketException)
            {
                // The owner may already be answering; reading still works.
            }

            using var reader = new StreamReader(
                stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false,
                4096, leaveOpen: true);
            var line = await reader.ReadLineAsync(timeout.Token).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(line))
                return null;

            return JsonSerializer.Deserialize<ServiceIpcResponse>(
                line, ServiceIpcServer.JsonOptions);
        }
        catch (Exception ex) when (ex is OperationCanceledException
                                       or IOException
                                       or SocketException
                                       or ObjectDisposedException
                                       or JsonException
                                       or ArgumentException
                                       or NotSupportedException)
        {
            return null;
        }
    }
}