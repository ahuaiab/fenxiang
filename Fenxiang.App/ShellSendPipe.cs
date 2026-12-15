using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Fenxiang.Core.Config;

namespace Fenxiang.App;

/// <summary>
/// Loopback IPC used by the Explorer context menu.
///
/// The elevated tray binds a TCP listener on <c>127.0.0.1:0</c>, writes a random
/// per-run token plus the chosen port to
/// <c>%LOCALAPPDATA%\Fenxiang\ipc.json</c>, and accepts file paths from
/// the un-elevated <c>--shell-send</c> client. Loopback TCP has no High-IL
/// mandatory-label restriction, so right-click delivery needs no UAC.
/// </summary>
internal static class ShellSendPipe
{
    public const string DescriptorFileName = "ipc.json";

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    public static string DescriptorPath
        => Path.Combine(AppConfigStore.DefaultAppDataDir(), DescriptorFileName);

    /// <summary>
    /// Best-effort delivery to the running tray. Returns false when the
    /// descriptor is absent/stale or the loopback connection fails.
    /// </summary>
    public static bool TryDeliver(IReadOnlyList<string> paths, int timeoutMs)
    {
        if (paths.Count == 0)
            return false;

        IpcDescriptor? descriptor = ReadDescriptor();
        if (descriptor is null)
            return false;

        try
        {
            using var socket = new Socket(
                AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            using var connectCts = new CancellationTokenSource(timeoutMs);
            socket.ConnectAsync(
                    new IPEndPoint(IPAddress.Loopback, descriptor.Port),
                    connectCts.Token)
                .AsTask()
                .GetAwaiter()
                .GetResult();
            socket.SendTimeout = 1000;
            socket.ReceiveTimeout = 1000;

            using var stream = new NetworkStream(socket, ownsSocket: false);
            using var writer = new StreamWriter(
                stream, new UTF8Encoding(false), 1024, leaveOpen: true)
            {
                AutoFlush = true,
            };
            writer.WriteLine(descriptor.Token);
            foreach (var path in paths)
            {
                if (!string.IsNullOrWhiteSpace(path))
                    writer.WriteLine(path);
            }

            writer.Flush();
            // Half-close the send side so the server sees EOF after the paths
            // and can answer without waiting for the whole socket to close.
            socket.Shutdown(SocketShutdown.Send);

            using var reader = new StreamReader(
                stream, Encoding.UTF8, false, 1024, leaveOpen: true);
            var acknowledgement = reader.ReadLine();
            return string.Equals(acknowledgement, "OK", StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    internal static IpcDescriptor? ReadDescriptor()
    {
        try
        {
            if (!File.Exists(DescriptorPath))
                return null;
            var json = File.ReadAllText(DescriptorPath);
            var descriptor = JsonSerializer.Deserialize<IpcDescriptor>(json, JsonOptions);
            if (descriptor is null ||
                descriptor.Port is < 1 or > 65535 ||
                string.IsNullOrWhiteSpace(descriptor.Token))
            {
                return null;
            }

            return descriptor;
        }
        catch
        {
            return null;
        }
    }

    internal static void DeleteDescriptorIfOwned(string token)
    {
        try
        {
            var descriptor = ReadDescriptor();
            if (descriptor is not null &&
                string.Equals(descriptor.Token, token, StringComparison.Ordinal))
            {
                File.Delete(DescriptorPath);
            }
        }
        catch
        {
            // Best effort; a stale descriptor only causes a fallback launch.
        }
    }
}

internal sealed class IpcDescriptor
{
    public int Port { get; set; }
    public string Token { get; set; } = string.Empty;
    public int Pid { get; set; }
}

/// <summary>
/// Tray-side loopback listener. Owns <c>ipc.json</c> and removes it on dispose.
/// </summary>
internal sealed class ShellSendIpcServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Action<string> _onPath;
    private readonly string _token;
    private readonly int _port;
    private bool _disposed;

    public ShellSendIpcServer(Action<string> onPath)
    {
        ArgumentNullException.ThrowIfNull(onPath);
        _onPath = onPath;

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        _port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16))
            .ToLowerInvariant();
        WriteDescriptor();
        _ = Task.Run(() => AcceptLoopAsync(_lifetime.Token));
    }

    private void WriteDescriptor()
    {
        Directory.CreateDirectory(AppConfigStore.DefaultAppDataDir());
        var json = JsonSerializer.Serialize(
            new IpcDescriptor
            {
                Port = _port,
                Token = _token,
                Pid = Environment.ProcessId,
            },
            ShellSendPipe.JsonOptions);
        File.WriteAllText(ShellSendPipe.DescriptorPath, json);
    }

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

            _ = Task.Run(() => HandleClientAsync(client, ct));
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                using var stream = client.GetStream();
                using var reader = new StreamReader(
                    stream, Encoding.UTF8, false, 1024, leaveOpen: true);

                var token = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (!string.Equals(token, _token, StringComparison.Ordinal))
                    return;

                var paths = new List<string>();
                while (!ct.IsCancellationRequested)
                {
                    var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                    if (line is null)
                        break;
                    if (line.Length > 0)
                        paths.Add(line);
                }

                foreach (var path in paths)
                    _onPath(path);

                var acknowledgement = Encoding.UTF8.GetBytes("OK\n");
                await stream.WriteAsync(acknowledgement, ct).ConfigureAwait(false);
                await stream.FlushAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Tray exit; no response is expected.
            }
            catch
            {
                // Malformed client; keep the listener alive.
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;

        _lifetime.Cancel();
        try
        {
            _listener.Stop();
        }
        catch
        {
            // Already stopped.
        }

        ShellSendPipe.DeleteDescriptorIfOwned(_token);
        GC.SuppressFinalize(this);
    }
}