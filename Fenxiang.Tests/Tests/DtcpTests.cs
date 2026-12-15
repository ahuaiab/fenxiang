using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using Fenxiang.Core.Protocol;

namespace Fenxiang.Tests;

/// <summary>
/// DTCP protocol tests (slice C-2b2-A).
///
/// The preview golden vectors below were generated once from the Python mirror
/// with <c>python -B -c</c> (see the C-2b2-A evidence directory):
/// <c>send_dtcp.build_preview</c> over SYNTHETIC inputs only — no real
/// key material, WFD credential, MAC, or user file name is used. The test
/// itself needs no Python at run time; it only asserts the recorded bytes.
/// </summary>
internal sealed class DtcpTests
{
    // Synthetic inputs shared with the Python golden generator.
    // "\u6d4b\u8bd5\u7535\u8111" is a synthetic Chinese device name ("测试电脑").
    private const string ChineseDeviceName = "\u6d4b\u8bd5\u7535\u8111";
    private const string ChineseFileName = "\u62a5\u544a\u6587\u6863.txt"; // "报告文档.txt"
    private const string ChineseSourcePath =
        "/storage/emulated/0/Download/\u62a5\u544a\u6587\u6863.txt";

    private const string SingleFileGoldenHex =
        "00000000000004d20000000600000002000ce6b58be8af95e794b5e88491"
        + "000846696c65496e666f00117b636f6e74656e743a636f6e74656e747d"
        + "0006736f757263650010e68aa5e5918ae69687e6a1a32e747874"
        + "00000000000004d200000001000000010010e68aa5e5918ae69687e6a1a3"
        + "2e747874002d2f73746f726167652f656d756c617465642f302f446f776e"
        + "6c6f61642fe68aa5e5918ae69687e6a1a32e7478740010e68aa5e5918ae6"
        + "9687e6a1a32e74787400000000000004d2000c67656e6572616c2e66696c65";

    private const string MultiFileGoldenHex =
        "000000000010002a0000000600000002000b53796e7468657469635043"
        + "000846696c65496e666f00117b636f6e74656e743a636f6e74656e747d"
        + "0006736f75726365000b62617463682d6578747261"
        + "000000000010002a0000000100000003"
        + "0011e6b58be8af95e69687e4bbb6412e62696e"
        + "001b2f7364636172642f412fe6b58be8af95e69687e4bbb6412e62696e"
        + "0011e6b58be8af95e69687e4bbb6412e62696e"
        + "0000000000000000000c67656e6572616c2e66696c65"
        + "0010e4b8ade69687e5908de5ad972e747874"
        + "001a2f7364636172642f422fe4b8ade69687e5908de5ad972e747874"
        + "0010e4b8ade69687e5908de5ad972e747874"
        + "0000000000100000000c67656e6572616c2e66696c65"
        + "0009706c61696e2e646174"
        + "00132f7364636172642f432f706c61696e2e646174"
        + "0009706c61696e2e646174"
        + "000000000000002a000c67656e6572616c2e66696c65";

    private static PreviewFile[] MultiFileBatch() => new[]
    {
        new PreviewFile(
            1,
            Encoding.UTF8.GetBytes("\u6d4b\u8bd5\u6587\u4ef6A.bin"),
            Encoding.UTF8.GetBytes("/sdcard/A/\u6d4b\u8bd5\u6587\u4ef6A.bin"),
            0),
        new PreviewFile(
            2,
            Encoding.UTF8.GetBytes("\u4e2d\u6587\u540d\u5b57.txt"),
            Encoding.UTF8.GetBytes("/sdcard/B/\u4e2d\u6587\u540d\u5b57.txt"),
            1048576),
        new PreviewFile(
            3,
            Encoding.ASCII.GetBytes("plain.dat"),
            Encoding.ASCII.GetBytes("/sdcard/C/plain.dat"),
            42),
    };

    [Test]
    public static void Dtcp_BuildPreview_MatchesPythonGoldenVector_SingleChineseFile()
    {
        var files = new PreviewFile[]
        {
            new PreviewFile(
                1,
                Encoding.UTF8.GetBytes(ChineseFileName),
                Encoding.UTF8.GetBytes(ChineseSourcePath),
                1234),
        };

        var wire = DtcpPreviewCodec.BuildPreview(
            Encoding.UTF8.GetBytes(ChineseDeviceName), files);

        Check.Hex(SingleFileGoldenHex, wire, "single-file DTCP preview");
    }

    [Test]
    public static void Dtcp_BuildPreview_MatchesPythonGoldenVector_MultiFileBatch()
    {
        var wire = DtcpPreviewCodec.BuildPreview(
            Encoding.ASCII.GetBytes("SyntheticPC"),
            MultiFileBatch(),
            Encoding.ASCII.GetBytes("batch-extra"));

        Check.Hex(MultiFileGoldenHex, wire, "multi-file DTCP preview");
    }

    [Test]
    public static void Dtcp_BuildPreview_ParsePreview_RoundTrips_ChineseAndMultiFile()
    {
        var files = MultiFileBatch();
        var wire = DtcpPreviewCodec.BuildPreview(
            Encoding.ASCII.GetBytes("SyntheticPC"), files,
            Encoding.ASCII.GetBytes("batch-extra"));

        var preview = DtcpPreviewCodec.ParsePreview(wire);

        Check.Equal(2, preview.Kind, "preview record kind");
        Check.Equal(1048618L, preview.TotalSize, "preview total size");
        Check.BytesEqual(Encoding.ASCII.GetBytes("SyntheticPC"),
            preview.DeviceName, "preview device name");
        Check.Equal(4, preview.RecordFields.Length, "preview base field count");
        Check.BytesEqual(Encoding.ASCII.GetBytes("FileInfo"),
            preview.RecordFields[1], "preview field 1");
        Check.BytesEqual(Encoding.ASCII.GetBytes("{content:content}"),
            preview.RecordFields[2], "preview field 2");
        Check.BytesEqual(Encoding.ASCII.GetBytes("source"),
            preview.RecordFields[3], "preview field 3");
        Check.BytesEqual(Encoding.ASCII.GetBytes("batch-extra"),
            preview.Extra, "preview extra");

        Check.Equal(3, preview.Entries.Count, "preview entry count");
        for (var index = 0; index < files.Length; index++)
        {
            var entry = preview.Entries[index];
            Check.BytesEqual(files[index].Name, entry.Name,
                "entry " + index + " name");
            Check.BytesEqual(files[index].SourcePath, entry.SourcePath,
                "entry " + index + " source path");
            Check.BytesEqual(files[index].Name, entry.Third,
                "entry " + index + " third string equals the name");
            Check.Equal(files[index].Size, entry.Size, "entry " + index + " size");
            Check.BytesEqual(Encoding.ASCII.GetBytes("general.file"),
                entry.Tail, "entry " + index + " tail");
        }

        // The Chinese device name round-trips through the two-arg overload too.
        var single = DtcpPreviewCodec.BuildPreview(
            Encoding.UTF8.GetBytes(ChineseDeviceName),
            new PreviewFile[]
            {
                new PreviewFile(
                    1,
                    Encoding.UTF8.GetBytes(ChineseFileName),
                    Encoding.UTF8.GetBytes(ChineseSourcePath),
                    1234),
            });
        var singlePreview = DtcpPreviewCodec.ParsePreview(single);
        Check.BytesEqual(Encoding.UTF8.GetBytes(ChineseDeviceName),
            singlePreview.DeviceName, "single preview device name");
        Check.Equal(1, singlePreview.Entries.Count, "single preview entry count");
        Check.BytesEqual(Encoding.UTF8.GetBytes(ChineseFileName),
            singlePreview.Entries[0].Name, "single preview Chinese file name");
        Check.Equal(1234L, singlePreview.Entries[0].Size, "single preview size");
    }

    [Test]
    public static void Dtcp_DataFrame_Encode_PrefixesSessionLengthAndToken()
    {
        var session = Encoding.ASCII.GetBytes("1234");
        var preview = DtcpPreviewCodec.BuildPreview(
            Encoding.UTF8.GetBytes(ChineseDeviceName),
            new PreviewFile[]
            {
                new PreviewFile(
                    1,
                    Encoding.UTF8.GetBytes(ChineseFileName),
                    Encoding.UTF8.GetBytes(ChineseSourcePath),
                    1234),
            });

        var wire = DtcpDataSender.EncodeDataFrame(session, preview);

        Check.Equal(2 + session.Length + preview.Length, wire.Length,
            "data frame length");
        Check.Equal((byte)0, wire[0], "data frame session-length high byte");
        Check.Equal((byte)session.Length, wire[1],
            "data frame session-length low byte");
        Check.BytesEqual(session, wire.AsSpan(2, session.Length),
            "data frame session token");
        Check.BytesEqual(preview, wire.AsSpan(2 + session.Length),
            "data frame preview payload");
    }

    [Test]
    public static void Dtcp_Loopback_SenderReceiver_Reaches_DfilePercent100()
    {
        var deviceName = Encoding.UTF8.GetBytes("SyntheticPC");
        var files = new PreviewFile[]
        {
            new PreviewFile(
                1,
                Encoding.UTF8.GetBytes("\u6d4b\u8bd5\u6587\u4ef6A.bin"),
                Encoding.UTF8.GetBytes("/sdcard/A/\u6d4b\u8bd5\u6587\u4ef6A.bin"),
                1048576),
        };
        var preview = DtcpPreviewCodec.BuildPreview(deviceName, files);
        var expectedSession = Encoding.ASCII.GetBytes("1234");

        var commandListener = new TcpListener(IPAddress.Loopback, 0);
        var dataListener = new TcpListener(IPAddress.Loopback, 0);
        commandListener.Start();
        dataListener.Start();
        var commandEndpoint = (IPEndPoint)commandListener.LocalEndpoint;
        var dataEndpoint = (IPEndPoint)dataListener.LocalEndpoint;

        DtcpDataFrameData? received = null;
        Exception? receiverError = null;

        var receiverThread = new Thread(() =>
        {
            try
            {
                using var commandSocket = commandListener.AcceptSocket();
                using var dataSocket = dataListener.AcceptSocket();
                using var commandReceiver = new DtcpCommandReceiver(commandSocket, 20000);
                using var dataReceiver = new DtcpDataReceiver(dataSocket, 20000);

                commandReceiver.RespondVersion(DtcpProtocol.DtcpVersion900Line);
                commandReceiver.SendSession(expectedSession);
                received = dataReceiver.ReceivePreview(expectedSession);
                // Default fully-automatic acknowledgment; never a manual prompt.
                commandReceiver.AcknowledgePreview();
                commandReceiver.ReceiveDfileRequest();
                commandReceiver.SendDfileStartOk();
                commandReceiver.SendDfilePercent100();
            }
            catch (Exception error)
            {
                receiverError = error;
            }
        })
        {
            IsBackground = true,
        };
        receiverThread.Start();

        Socket? commandClient = null;
        Socket? dataClient = null;
        try
        {
            commandClient = new Socket(
                AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            commandClient.Connect(commandEndpoint);
            dataClient = new Socket(
                AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            dataClient.Connect(dataEndpoint);

            using var commandSender = new DtcpCommandSender(
                commandClient,
                peerVersionFirst: true,
                replyVersionLine: DtcpProtocol.DtcpVersion600Line,
                allowSignedSession: false,
                dtcp600FixedPort: true,
                readTimeoutMs: 20000);

            var peer = commandSender.ExchangeVersion();
            Check.Equal(DtcpProtocol.DtcpVersion900Line.TrimEnd('\n'),
                peer.ObservedLine,
                "sender observed peer version line");
            Check.Equal("read_then_reply", peer.Order, "version exchange order");

            var session = commandSender.ReceiveSession();
            Check.BytesEqual(expectedSession, session, "sender session token");

            using var dataSender = new DtcpDataSender(dataClient, session);
            dataSender.SendPreview(preview);

            commandSender.ReceivePreviewOk();
            commandSender.ReceiveConfirm();
            commandSender.SendDfileRequest();
            var port = commandSender.ReceiveStartOk();
            Check.Equal(DtcpProtocol.Dtcp600FixedDfilePort, port,
                "DTCP-600 fixed DFile port");
            Check.Equal(63127, port, "fixed DFile port is 63127");

            commandSender.WaitForDfilePercent100(TimeSpan.FromSeconds(20));
            Check.True(commandSender.DfilePercent100Received,
                "sender observed DfilePercent#100");

            var finished = receiverThread.Join(TimeSpan.FromSeconds(20));
            Check.True(finished, "receiver thread must finish");
            if (receiverError is not null)
                throw new TestFailureException(
                    "receiver threw " + receiverError.GetType().Name + ": "
                    + receiverError.Message);

            Check.NotNull(received, "receiver must decode a preview frame");
            Check.BytesEqual(expectedSession, received!.Session,
                "receiver session token");
            Check.Equal(2, received.Preview.Kind, "receiver preview kind");
            Check.BytesEqual(deviceName, received.Preview.DeviceName,
                "receiver preview device name");
            Check.Equal(1, received.Preview.Entries.Count,
                "receiver preview entry count");
            Check.BytesEqual(files[0].Name, received.Preview.Entries[0].Name,
                "receiver preview file name");
            Check.BytesEqual(files[0].SourcePath,
                received.Preview.Entries[0].SourcePath,
                "receiver preview source path");
            Check.Equal(1048576L, received.Preview.Entries[0].Size,
                "receiver preview file size");
        }
        finally
        {
            commandClient?.Dispose();
            dataClient?.Dispose();
            try
            {
                commandListener.Stop();
            }
            catch
            {
                // Best effort listener shutdown.
            }
            try
            {
                dataListener.Stop();
            }
            catch
            {
                // Best effort listener shutdown.
            }
            receiverThread.Join(TimeSpan.FromSeconds(5));
        }
    }
}
