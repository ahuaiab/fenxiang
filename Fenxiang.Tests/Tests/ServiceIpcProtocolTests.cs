using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Fenxiang.Core.Ipc;

namespace Fenxiang.Tests;

/// <summary>
/// Slice C-6b: loopback IPC contract between the <c>LocalSystem</c> service and
/// the un-elevated tray / Explorer <c>--shell-send</c> client. Every descriptor
/// is rooted in <see cref="TempDir"/>; no real endpoint, credential, hardware
/// value or user path is used.
/// </summary>
internal sealed class ServiceIpcProtocolTests
{
    private const int ClientTimeoutMs = 5_000;

    private static readonly JsonSerializerOptions TestJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    [Test]
    public static void ServiceIpc_LoopbackRoundtrip_StatusEnqueueSendReload()
    {
        using var temp = new TempDir();
        var ipcPath = temp.Combine("ipc.json");
        using var server = new ServiceIpcServer(ipcPath, HandleAsync, ServiceIpcModes.Service);

        var descriptor = ServiceIpcClient.ReadDescriptor(ipcPath);
        Check.NotNull(descriptor, "published descriptor must be readable");
        Check.Equal(server.Port, descriptor!.Port, "descriptor port must match the listener");
        Check.Equal(ServiceIpcModes.Service, descriptor.Mode, "descriptor owner mode");
        Check.Equal(Environment.ProcessId, descriptor.Pid, "descriptor owner pid");

        var status = Send(ipcPath, new ServiceIpcRequest { Command = "status" });
        Check.NotNull(status, "status must return a response");
        Check.True(status!.Ok, "status must succeed");
        Check.NotNull(status.Status, "status snapshot must be present");
        Check.True(status.Status!.Running, "status snapshot must round-trip Running");
        Check.Equal("ipc-roundtrip", status.Status.StatusText, "status snapshot must round-trip text");

        var enqueue = Send(ipcPath, new ServiceIpcRequest
        {
            Command = "enqueue_send",
            Files = new List<string> { temp.Combine("sample.txt") },
        });
        Check.NotNull(enqueue, "enqueue_send must return a response");
        Check.True(enqueue!.Ok, "enqueue_send must succeed");
        Check.Equal(1, enqueue.SendResult?.FileCount ?? -1, "enqueue_send files must round-trip");

        var reload = Send(ipcPath, new ServiceIpcRequest { Command = "reload" });
        Check.NotNull(reload, "reload must return a response");
        Check.True(reload!.Ok, "reload must succeed");
    }

    [Test]
    public static void ServiceIpc_InvalidToken_IsRejected()
    {
        using var temp = new TempDir();
        var ipcPath = temp.Combine("ipc.json");
        using var server = new ServiceIpcServer(ipcPath, HandleAsync, ServiceIpcModes.Service);

        var descriptor = ServiceIpcClient.ReadDescriptor(ipcPath);
        Check.NotNull(descriptor, "descriptor must exist for the invalid-token probe");

        using var client = new TcpClient();
        client.ReceiveTimeout = ClientTimeoutMs;
        client.Connect(IPAddress.Loopback, descriptor!.Port);

        using NetworkStream stream = client.GetStream();
        using var writer = new StreamWriter(
            stream, new UTF8Encoding(false), 4096, leaveOpen: true)
        {
            NewLine = "\n",
            AutoFlush = true,
        };
        writer.WriteLine("{\"token\":\"" + new string('0', 32) + "\",\"command\":\"status\"}");
        client.Client.Shutdown(SocketShutdown.Send);

        using var reader = new StreamReader(
            stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, 4096, leaveOpen: true);
        var line = reader.ReadLine();
        Check.NotNull(line, "server must answer an invalid-token request");

        var response = JsonSerializer.Deserialize<ServiceIpcResponse>(line!, TestJsonOptions);
        Check.NotNull(response, "invalid-token response must deserialize");
        Check.False(response!.Ok, "invalid token must not be accepted");
        Check.Equal("invalid_token", response.Error, "invalid token failure code");
    }

    [Test]
    public static void ServiceIpc_MissingOrStaleDescriptor_ReturnsNull()
    {
        using var temp = new TempDir();
        var ipcPath = temp.Combine("ipc.json");

        Check.Null(ServiceIpcClient.ReadDescriptor(ipcPath), "missing descriptor must read as null");
        Check.Null(
            Send(ipcPath, new ServiceIpcRequest { Command = "status" }),
            "missing descriptor must yield no response");

        File.WriteAllText(ipcPath, "{\"port\":1234,");
        Check.Null(ServiceIpcClient.ReadDescriptor(ipcPath), "malformed descriptor must read as null");
        Check.Null(
            Send(ipcPath, new ServiceIpcRequest { Command = "status" }),
            "malformed descriptor must yield no response");

        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var closedPort = ((IPEndPoint)probe.LocalEndpoint!).Port;
        probe.Stop();

        File.WriteAllText(ipcPath, JsonSerializer.Serialize(
            new ServiceIpcDescriptor
            {
                Port = closedPort,
                Token = new string('a', 32),
                Pid = 1,
                Mode = ServiceIpcModes.Service,
            },
            TestJsonOptions));

        Check.NotNull(ServiceIpcClient.ReadDescriptor(ipcPath), "well-formed stale descriptor is readable");
        Check.Null(
            Send(ipcPath, new ServiceIpcRequest { Command = "status" }),
            "stale descriptor with no live owner must yield null instead of throwing");
    }

    [Test]
    public static void ServiceIpc_Dispose_RemovesOwnedDescriptor()
    {
        using var temp = new TempDir();
        var ipcPath = temp.Combine("ipc.json");
        var server = new ServiceIpcServer(ipcPath, HandleAsync, ServiceIpcModes.Service);

        Check.True(File.Exists(ipcPath), "descriptor must be published on construction");
        server.Dispose();
        Check.False(File.Exists(ipcPath), "dispose must remove the owned ipc.json");
        server.Dispose();
    }

    private static ServiceIpcResponse? Send(string ipcPath, ServiceIpcRequest request)
        => ServiceIpcClient
            .TrySendAsync(ipcPath, request, ClientTimeoutMs, CancellationToken.None)
            .GetAwaiter()
            .GetResult();

    private static Task<ServiceIpcResponse> HandleAsync(
        ServiceIpcRequest request, CancellationToken ct)
    {
        ServiceIpcResponse response = request.Command switch
        {
            "status" => new ServiceIpcResponse
            {
                Ok = true,
                Status = new ServiceStatusSnapshot
                {
                    Running = true,
                    StatusText = "ipc-roundtrip",
                    SaveDirectory = "save",
                    DeviceName = "device",
                },
            },
            "enqueue_send" => new ServiceIpcResponse
            {
                Ok = true,
                SendResult = new ServiceSendSummary { FileCount = request.Files?.Count ?? 0 },
            },
            "reload" => new ServiceIpcResponse { Ok = true },
            _ => ServiceIpcResponse.Failure("unknown_command"),
        };

        return Task.FromResult(response);
    }
}