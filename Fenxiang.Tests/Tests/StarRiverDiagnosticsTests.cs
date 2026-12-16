using System.Net;
using System.Net.Sockets;
using System.Text;
using Fenxiang.Core.StarRiver;

namespace Fenxiang.Tests;

internal sealed class StarRiverDiagnosticsTests
{
    [Test]
    public static void StarRiverEngine_MalformedOpeningFrame_RaisesReceiveFailedHandshake()
    {
        using var temp = new TempDir();
        using var identity = StarRiverIdentity.LoadOrCreate(temp.Combine("starriver_id.pem"));
        using var engine = new StarRiverEngine(
            identity,
            "TestHost",
            () => temp.Combine("rx"),
            static _ => null,
            static _ => { });

        var tcs = new TaskCompletionSource<(string Stage, string ErrorType)>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        engine.ReceiveFailed += (stage, errorType) => tcs.TrySetResult((stage, errorType));

        int port = engine.StartServer(0);
        Check.True(port > 0, "loopback StarRiver listener must bind an ephemeral port");

        using var client = new TcpClient();
        client.Connect(IPAddress.Loopback, port);
        byte[] frame = StarRiverCrypto.FrameEncode(
            module: 8,
            sequence: 0,
            flags: 1,
            payload: Encoding.UTF8.GetBytes("{\"CODE\":99}\0"));
        var stream = client.GetStream();
        stream.Write(frame, 0, frame.Length);
        stream.Flush();

        Check.True(
            tcs.Task.Wait(TimeSpan.FromSeconds(5)),
            "ReceiveFailed must fire for a malformed opening frame");

        var (stage, errorType) = tcs.Task.GetAwaiter().GetResult();
        Check.Equal("handshake", stage, "failure stage must be handshake");
        Check.Equal("InvalidOperationException", errorType, "failure error type must be InvalidOperationException");
    }

    [Test]
    public static void StarRiverEngine_EmptyProbeEof_DoesNotRaiseReceiveFailed()
    {
        using var temp = new TempDir();
        using var identity = StarRiverIdentity.LoadOrCreate(temp.Combine("starriver_id.pem"));
        using var engine = new StarRiverEngine(
            identity,
            "TestHost",
            () => temp.Combine("rx"),
            static _ => null,
            static _ => { });

        int failedCount = 0;
        engine.ReceiveFailed += (_, _) => Interlocked.Increment(ref failedCount);

        int port = engine.StartServer(0);
        Check.True(port > 0, "loopback StarRiver listener must bind an ephemeral port");

        using (var client = new TcpClient())
        {
            client.Connect(IPAddress.Loopback, port);
        }

        Thread.Sleep(350);
        Check.Equal(0, Volatile.Read(ref failedCount), "clean probe EOF must not raise ReceiveFailed");
    }
}
