using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Fenxiang.Core.Protocol;

namespace Fenxiang.Tests;

/// <summary>
/// DFile protocol tests (slice C-2b2-B).
///
/// The setting/frame golden vectors below were generated once from the Python
/// mirror with <c>python -B</c> over SYNTHETIC inputs only — no real
/// key material, WFD credential, MAC, or user file name is used. The test
/// needs no Python at run time; it only asserts the recorded bytes
/// (the reference mirror's DFile send module: <c>setting_request_frame</c> and
/// <c>_frame</c>).
/// </summary>
internal sealed class DfileTests
{
    // build_setting_request(1472, 1): 8-byte frame header + 100-byte payload.
    private const string SettingGoldenHex =
        "080000000000006405c00001000000010000000000000000000000000000000400000000"
        + "000000000000000000000000000000000000000000000000000000000000000000000000"
        + "000000000000000000000000000000000000000000000000000000000000000000000000";

    // _frame(7, 1): type=7, flag=0, session=0, transId=1, length=0.
    private const string FinishGoldenHex = "0700000000010000";

    // _frame(4, 0x1234, !HI(fileId=1, seq=0) + b"abc", flag=3).
    private const string DataGoldenHex = "0403000012340009000100000000616263";

    // _frame(1, 2, !H(node=1) + !HQH(1, 3, 5) + b"a.txt").
    private const string HeaderGoldenHex =
        "01000000000200130001000100000000000000030005612e747874";

    [Test]
    public static void Dfile_BuildSetting_MatchesPythonGoldenVector()
    {
        var request = DfileFrameCodec.BuildSettingRequest(1472, 1);
        Check.Equal(DfileProtocol.SettingFrameSize, request.Length, "setting request length");
        Check.Hex(SettingGoldenHex, request, "setting request bytes");

        var reply = DfileFrameCodec.BuildSettingReply(1472, 1);
        Check.Equal(DfileProtocol.SettingFrameSize, reply.Length, "setting reply length");
        Check.Hex(SettingGoldenHex, reply, "setting reply bytes equal the request layout");
    }

    [Test]
    public static void Dfile_EncodeFrame_MatchesPythonGoldenVectors()
    {
        var finish = DfileFrameCodec.EncodeFrame(7, 0, 0, 1, ReadOnlySpan<byte>.Empty);
        Check.Hex(FinishGoldenHex, finish, "finish frame");

        var dataPayload = new byte[6 + 3];
        BinaryPrimitives.WriteUInt16BigEndian(dataPayload.AsSpan(0, 2), 1);
        BinaryPrimitives.WriteUInt32BigEndian(dataPayload.AsSpan(2, 4), 0);
        Encoding.ASCII.GetBytes("abc").CopyTo(dataPayload, 6);
        var data = DfileFrameCodec.EncodeFrame(4, 3, 0, 0x1234, dataPayload);
        Check.Hex(DataGoldenHex, data, "data frame");

        var headerPayload = BuildHeaderPayload(1, (1, 3, Encoding.ASCII.GetBytes("a.txt")));
        var header = DfileFrameCodec.EncodeFrame(1, 0, 0, 2, headerPayload);
        Check.Hex(HeaderGoldenHex, header, "header frame");
    }

    [Test]
    public static void Dfile_DecodeFrame_RoundTripsAndValidates()
    {
        var payload = new byte[] { 9, 8, 7, 6 };
        var frame = DfileFrameCodec.EncodeFrame(4, 1, 0, 0x0102, payload);

        var decoded = DfileFrameCodec.DecodeFrame(frame, 0x0102);
        Check.Equal((byte)4, decoded.Kind, "decoded kind");
        Check.Equal((byte)1, decoded.Flag, "decoded flag");
        Check.Equal(0u, decoded.SessionId, "decoded session");
        Check.Equal((ushort)0x0102, decoded.TransId, "decoded transaction");
        Check.BytesEqual(payload, decoded.Payload, "decoded payload");

        Check.Throws<DfileProtocolException>(
            () => DfileFrameCodec.DecodeFrame(frame, 0x0103), "wrong transaction must throw");
        Check.Throws<DfileProtocolException>(
            () => DfileFrameCodec.DecodeFrame(frame.AsSpan(0, frame.Length - 1)),
            "truncated datagram must throw");
    }

    [Test]
    public static void Dfile_ParseSettingReply_Accepts108And111_RejectsOversizeAndMalformed()
    {
        var reply = DfileFrameCodec.BuildSettingReply(1472, 1);

        var parsed = DfileFrameCodec.ParseSettingReply(reply, allowExtendedSetting: true);
        Check.Equal(1472, parsed.Mtu, "108 B setting reply MTU");
        Check.Equal(1, parsed.ConnType, "108 B setting reply conn_type");
        Check.Equal("udp", parsed.Transport, "108 B setting reply transport");
        Check.Equal(1, parsed.Version, "108 B setting reply version");

        var strict = DfileFrameCodec.ParseSettingReply(reply, allowExtendedSetting: false);
        Check.Equal(1472, strict.Mtu, "frozen 108 B parse MTU");

        // Extended live reply (Mate 80: 111 B, declared 103).
        var extended = (byte[])reply.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(extended.AsSpan(6, 2), 103);
        Array.Resize(ref extended, 111);
        var extParsed = DfileFrameCodec.ParseSettingReply(extended, allowExtendedSetting: true);
        Check.Equal(1472, extParsed.Mtu, "111 B extended setting reply MTU");
        Check.Equal(1, extParsed.ConnType, "111 B extended setting reply conn_type");
        Check.Throws<DfileSettingException>(
            () => DfileFrameCodec.ParseSettingReply(extended, allowExtendedSetting: false),
            "111 B reply rejected when extended is disabled");

        // Oversize (>256 bytes) is always rejected in extended mode.
        var oversize = new byte[257];
        oversize[0] = 0x08;
        BinaryPrimitives.WriteUInt16BigEndian(oversize.AsSpan(6, 2), 249);
        Check.Throws<DfileSettingException>(
            () => DfileFrameCodec.ParseSettingReply(oversize, allowExtendedSetting: true),
            "oversize setting reply must be rejected");

        var badHeader = (byte[])reply.Clone();
        badHeader[0] = 0x00;
        Check.Throws<DfileSettingException>(
            () => DfileFrameCodec.ParseSettingReply(badHeader, allowExtendedSetting: true),
            "malformed setting header must be rejected");

        var badDeclared = (byte[])reply.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(badDeclared.AsSpan(6, 2), 99);
        Check.Throws<DfileSettingException>(
            () => DfileFrameCodec.ParseSettingReply(badDeclared, allowExtendedSetting: true),
            "declared length mismatch must be rejected");

        var badConnType = (byte[])reply.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(badConnType.AsSpan(10, 2), 2);
        Check.Throws<DfileSettingException>(
            () => DfileFrameCodec.ParseSettingReply(badConnType, allowExtendedSetting: true),
            "unknown conn_type must be rejected");
    }

    [Test]
    public static void Dfile_Loopback_SenderReceiver_TransfersTwoFileBatch()
    {
        using var source = new TempDir();
        using var target = new TempDir();

        var chineseBytes = Encoding.UTF8.GetBytes("这是测试文件的内容 content");
        var dataBytes = new byte[4096];
        for (var index = 0; index < dataBytes.Length; index++)
            dataBytes[index] = (byte)(index * 7 + 3);

        var chinesePath = source.Combine("测试文件.txt");
        var dataPath = source.Combine("data.bin");
        File.WriteAllBytes(chinesePath, chineseBytes);
        File.WriteAllBytes(dataPath, dataBytes);

        var (sent, received) = RunLoopback(
            new[] { chinesePath, dataPath }, target.Path, transId: 1);

        Check.True(sent.ProtocolComplete, "sender reports ProtocolComplete");
        Check.True(received.ProtocolComplete, "receiver reports ProtocolComplete");
        Check.Equal(2, sent.Files.Count, "sender file count");
        Check.Equal(2, received.Files.Count, "receiver file count");

        var expectedSha = new[]
        {
            Convert.ToHexString(SHA256.HashData(chineseBytes)).ToLowerInvariant(),
            Convert.ToHexString(SHA256.HashData(dataBytes)).ToLowerInvariant(),
        };
        var expectedBytes = new[] { chineseBytes, dataBytes };
        var expectedNames = new[] { "测试文件.txt", "data.bin" };

        for (var index = 0; index < 2; index++)
        {
            Check.Equal(expectedNames[index], sent.Files[index].Name, $"sender file {index} name");
            Check.Equal((long)expectedBytes[index].Length, sent.Files[index].Size, $"sender file {index} size");
            Check.Equal(expectedSha[index], sent.Files[index].Sha256Hex, $"sender file {index} sha256");

            Check.Equal(expectedNames[index], received.Files[index].FileName, $"receiver file {index} name");
            Check.Equal((long)expectedBytes[index].Length, received.Files[index].Size, $"receiver file {index} size");
            Check.Equal(expectedSha[index], received.Files[index].Sha256Hex, $"receiver file {index} sha256");

            var onDisk = File.ReadAllBytes(received.Files[index].FinalPath);
            Check.BytesEqual(expectedBytes[index], onDisk, $"on-disk bytes for file {index}");
            Check.Equal(
                Path.GetFullPath(Path.Combine(target.Path, expectedNames[index])),
                Path.GetFullPath(received.Files[index].FinalPath),
                $"final path for file {index}");
        }
    }

    [Test]
    public static void Dfile_Loopback_DataAckRetransmit_RecoversDroppedBlocks()
    {
        using var source = new TempDir();
        const int mtu = 1472;
        const int blockSize = mtu - DfileProtocol.FrameHeaderSize - DfileProtocol.FileDataHeaderSize;
        const int contentLength = 10 * 1024;
        const ushort transId = 0x2A2B;
        const int droppedSequence = 2;

        var content = new byte[contentLength];
        for (var index = 0; index < content.Length; index++)
            content[index] = (byte)(index * 13 + 7);
        var sourcePath = source.Combine("retransmit.bin");
        File.WriteAllBytes(sourcePath, content);
        var expectedSha = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();

        var expectedBlocks = (contentLength + blockSize - 1) / blockSize;
        Check.True(expectedBlocks >= 8, "retransmit test file must span at least eight blocks");
        var lastSequence = (uint)(expectedBlocks - 1);

        var receiverSocket = new Socket(
            AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiverSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        receiverSocket.ReceiveTimeout = 20000;
        var port = ((IPEndPoint)receiverSocket.LocalEndPoint!).Port;

        Exception? receiverError = null;
        byte[]? reassembled = null;
        string? reassembledSha = null;
        var retransmitted = new List<uint>();

        var receiverThread = new Thread(() =>
        {
            try
            {
                var scratch = new byte[65535];
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);

                // Setting handshake.
                var length = receiverSocket.ReceiveFrom(scratch, ref from);
                if (length < DfileProtocol.FrameHeaderSize
                    || scratch[0] != DfileProtocol.KindSetting)
                {
                    throw new TestFailureException("retransmit receiver expected a setting request");
                }

                receiverSocket.SendTo(
                    DfileFrameCodec.BuildSettingReply(mtu, DfileProtocol.ConnTypeUdp), from);

                // Header page -> per-file acknowledgement.
                length = receiverSocket.ReceiveFrom(scratch, ref from);
                var header = DfileFrameCodec.DecodeFrame(scratch.AsSpan(0, length), transId);
                if (header.Kind != DfileProtocol.KindHeader || header.Payload.Length < 14)
                    throw new TestFailureException("retransmit receiver expected a header page");
                var nodeCount = BinaryPrimitives.ReadUInt16BigEndian(header.Payload.AsSpan(0, 2));
                var headerFileId = BinaryPrimitives.ReadUInt16BigEndian(header.Payload.AsSpan(2, 2));
                var headerSize = (long)BinaryPrimitives.ReadUInt64BigEndian(header.Payload.AsSpan(4, 8));
                if (nodeCount != 1 || headerFileId != 1 || headerSize != contentLength)
                    throw new TestFailureException("retransmit receiver got unexpected header metadata");

                var idList = new byte[] { 0, 1 };
                receiverSocket.SendTo(
                    DfileFrameCodec.EncodeFrame(
                        DfileProtocol.KindHeaderAck, 0, DfileProtocol.SessionId, transId, idList),
                    from);

                // Data phase: intentionally drop sequence 2 and the final block.
                var received = new byte[contentLength];
                var stored = new bool[expectedBlocks];
                var initialSeen = new bool[expectedBlocks];
                var initialSeenCount = 0;
                var storedCount = 0;
                var ackSent = false;

                void Store(uint sequence, byte[] payload)
                {
                    var offset = (long)sequence * blockSize;
                    var take = (int)Math.Min(blockSize, contentLength - offset);
                    Array.Copy(payload, DfileProtocol.FileDataHeaderSize, received, offset, take);
                    stored[sequence] = true;
                    storedCount++;
                }

                while (true)
                {
                    length = receiverSocket.ReceiveFrom(scratch, ref from);
                    if (length < DfileProtocol.FrameHeaderSize)
                        continue;

                    var kind = scratch[0];
                    if (kind is 0 or DfileProtocol.KindDataAck
                        or DfileProtocol.KindControl or DfileProtocol.KindSetting)
                    {
                        continue;
                    }

                    if (kind != DfileProtocol.KindData)
                        continue;

                    var frame = DfileFrameCodec.DecodeFrame(scratch.AsSpan(0, length), transId);
                    if (frame.Payload.Length < DfileProtocol.FileDataHeaderSize)
                        throw new TestFailureException("retransmit receiver got a truncated data frame");

                    var fileId = BinaryPrimitives.ReadUInt16BigEndian(frame.Payload.AsSpan(0, 2));
                    var sequence = BinaryPrimitives.ReadUInt32BigEndian(frame.Payload.AsSpan(2, 4));
                    if (fileId != 1 || sequence >= (uint)expectedBlocks)
                        throw new TestFailureException("retransmit receiver got an out-of-range data frame");

                    var offset = (long)sequence * blockSize;
                    var expectedTake = (int)Math.Min(blockSize, contentLength - offset);
                    var expectedFlag = sequence == lastSequence
                        ? (byte)3
                        : sequence == 0 ? (byte)0 : (byte)1;
                    if (frame.Flag != expectedFlag)
                        throw new TestFailureException("retransmitted data flag disagrees with the block rule");
                    if (frame.Payload.Length - DfileProtocol.FileDataHeaderSize != expectedTake)
                        throw new TestFailureException("retransmitted data length disagrees with the block size");

                    if (!ackSent)
                    {
                        if (initialSeen[sequence])
                            throw new TestFailureException("sender duplicated an initial data block");
                        initialSeen[sequence] = true;
                        initialSeenCount++;

                        if (sequence != droppedSequence && sequence != lastSequence)
                            Store(sequence, frame.Payload);

                        if (initialSeenCount == expectedBlocks)
                        {
                            var missing = Enumerable.Range(0, expectedBlocks)
                                .Where(index => !stored[index])
                                .Select(index => (uint)index)
                                .ToList();
                            if (missing.Count != 2
                                || !missing.Contains((uint)droppedSequence)
                                || !missing.Contains(lastSequence))
                            {
                                throw new TestFailureException(
                                    "retransmit receiver did not drop exactly the expected two blocks");
                            }

                            // v1 KindDataAck: 6-byte DataRetryFeedback header,
                            // then one 6-byte DataRetryUnit per missing block.
                            var feedback = new byte[6 + missing.Count * 6];
                            for (var unit = 0; unit < missing.Count; unit++)
                            {
                                var at = 6 + unit * 6;
                                BinaryPrimitives.WriteUInt16BigEndian(feedback.AsSpan(at, 2), 1);
                                BinaryPrimitives.WriteUInt32BigEndian(
                                    feedback.AsSpan(at + 2, 4), missing[unit]);
                            }

                            receiverSocket.SendTo(
                                DfileFrameCodec.EncodeFrame(
                                    DfileProtocol.KindDataAck, 0, DfileProtocol.SessionId,
                                    transId, feedback),
                                from);
                            ackSent = true;
                        }
                    }
                    else
                    {
                        retransmitted.Add(sequence);
                        if (!stored[sequence])
                            Store(sequence, frame.Payload);
                    }

                    if (ackSent && storedCount == expectedBlocks)
                    {
                        var done = new byte[] { 0, 1 };
                        receiverSocket.SendTo(
                            DfileFrameCodec.EncodeFrame(
                                DfileProtocol.KindDone, 0, DfileProtocol.SessionId, transId, done),
                            from);
                        break;
                    }
                }

                reassembled = received;
                reassembledSha = Convert.ToHexString(SHA256.HashData(received)).ToLowerInvariant();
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

        DfileSendResult? sent = null;
        Exception? sendError = null;
        var senderSocket = new Socket(
            AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            senderSocket.Connect(new IPEndPoint(IPAddress.Loopback, port));
            var sender = new DfileUdpSender(senderSocket, "127.0.0.1", 20000);
            sent = sender.SendFiles(new[] { sourcePath }, transId);
        }
        catch (Exception error)
        {
            sendError = error;
        }
        finally
        {
            senderSocket.Dispose();
        }

        var joined = receiverThread.Join(TimeSpan.FromSeconds(30));
        receiverSocket.Dispose();

        Check.True(joined, "retransmit receiver thread must finish");
        if (sendError is not null)
        {
            throw new TestFailureException(
                "sender threw " + sendError.GetType().Name + ": " + sendError.Message);
        }

        if (receiverError is not null)
        {
            throw new TestFailureException(
                "retransmit receiver threw " + receiverError.GetType().Name + ": " + receiverError.Message);
        }

        Check.NotNull(sent, "sender result");
        Check.Equal(1, sent!.Files.Count, "sender file count");
        Check.Equal(expectedSha, sent.Files[0].Sha256Hex, "sender SHA-256 is unchanged by retransmission");
        Check.True(
            retransmitted.Contains((uint)droppedSequence),
            "sender automatically retransmitted the dropped second block");
        Check.True(
            retransmitted.Contains(lastSequence),
            "sender automatically retransmitted the dropped final block");
        Check.Equal(2, retransmitted.Count, "sender retransmitted exactly the two missing blocks");

        Check.NotNull(reassembled, "receiver reassembled the file");
        Check.Equal(expectedSha, reassembledSha, "reassembled SHA-256 matches the source");
        Check.BytesEqual(content, reassembled!, "reassembled bytes match the source byte for byte");
    }

    [Test]
    public static void Dfile_Loopback_RepeatedName_AvoidsCollision()
    {
        using var sourceA = new TempDir();
        using var sourceB = new TempDir();
        using var target = new TempDir();

        var contentA = Encoding.UTF8.GetBytes("first version");
        var contentB = Encoding.UTF8.GetBytes("second version, different length");
        var pathA = sourceA.Combine("same.txt");
        var pathB = sourceB.Combine("same.txt");
        File.WriteAllBytes(pathA, contentA);
        File.WriteAllBytes(pathB, contentB);

        var (_, first) = RunLoopback(new[] { pathA }, target.Path, transId: 1);
        Check.Equal("same.txt", first.Files[0].FileName, "first delivery keeps its name");
        Check.BytesEqual(contentA, File.ReadAllBytes(Path.Combine(target.Path, "same.txt")),
            "first delivery content");

        var (_, second) = RunLoopback(new[] { pathB }, target.Path, transId: 2);
        Check.Equal("same (1).txt", second.Files[0].FileName, "second delivery gets a (1) suffix");
        Check.BytesEqual(contentA, File.ReadAllBytes(Path.Combine(target.Path, "same.txt")),
            "original file is not overwritten");
        Check.BytesEqual(contentB, File.ReadAllBytes(Path.Combine(target.Path, "same (1).txt")),
            "collision file content");
    }

    [Test]
    public static void Dfile_Loopback_MaliciousTraversalFileName_StaysInsideTarget()
    {
        using var root = new TempDir();
        var targetDir = Path.Combine(root.Path, "nest", "downloads");
        Directory.CreateDirectory(targetDir);

        var data = Encoding.UTF8.GetBytes("traversal-payload");
        var expectedSha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        const ushort transId = 7;

        var receiverSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiverSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)receiverSocket.LocalEndPoint!).Port;

        DfileReceiveResult? received = null;
        Exception? receiveError = null;
        var receiver = new DfileUdpReceiver(receiverSocket, targetDir, 20000, 3000);
        var thread = new Thread(() =>
        {
            try
            {
                received = receiver.ReceiveFiles();
            }
            catch (Exception error)
            {
                receiveError = error;
            }
        })
        {
            IsBackground = true,
        };
        thread.Start();

        var rogue = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        rogue.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        rogue.ReceiveTimeout = 10000;
        var destination = new IPEndPoint(IPAddress.Loopback, port);
        var scratch = new byte[65535];
        EndPoint from = new IPEndPoint(IPAddress.Any, 0);

        try
        {
            // Setting handshake.
            rogue.SendTo(DfileFrameCodec.BuildSettingRequest(1472, 1), destination);
            _ = rogue.ReceiveFrom(scratch, ref from);

            // Header with a path-traversal name.
            var maliciousName = Encoding.UTF8.GetBytes("../../evil.txt");
            var headerPayload = BuildHeaderPayload(1, (1, data.Length, maliciousName));
            rogue.SendTo(DfileFrameCodec.EncodeFrame(1, 0, 0, transId, headerPayload), destination);
            _ = rogue.ReceiveFrom(scratch, ref from); // header ack

            // One data block (single block, last -> flag 3).
            var dataPayload = new byte[6 + data.Length];
            BinaryPrimitives.WriteUInt16BigEndian(dataPayload.AsSpan(0, 2), 1);
            BinaryPrimitives.WriteUInt32BigEndian(dataPayload.AsSpan(2, 4), 0);
            data.CopyTo(dataPayload, 6);
            rogue.SendTo(DfileFrameCodec.EncodeFrame(4, 3, 0, transId, dataPayload), destination);
            _ = rogue.ReceiveFrom(scratch, ref from); // done

            // Finish.
            rogue.SendTo(
                DfileFrameCodec.EncodeFrame(7, 0, 0, transId, ReadOnlySpan<byte>.Empty), destination);
        }
        finally
        {
            rogue.Dispose();
        }

        var joined = thread.Join(TimeSpan.FromSeconds(30));
        receiverSocket.Dispose();
        Check.True(joined, "receiver thread must finish");
        if (receiveError is not null)
            throw new TestFailureException(
                "receiver threw " + receiveError.GetType().Name + ": " + receiveError.Message);

        Check.NotNull(received, "receiver must complete the crafted transfer");
        Check.Equal(1, received!.Files.Count, "one sanitized file");
        var file = received.Files[0];
        Check.Equal("evil.txt", file.FileName, "traversal name reduced to a single segment");
        Check.Equal(expectedSha, file.Sha256Hex, "sanitized content hash");

        var inside = Path.GetFullPath(Path.Combine(targetDir, "evil.txt"));
        Check.Equal(inside, Path.GetFullPath(file.FinalPath), "final path stays inside target directory");
        Check.True(File.Exists(inside), "sanitized file is written inside the target");
        Check.BytesEqual(data, File.ReadAllBytes(inside), "sanitized file content");

        var escaped = Path.GetFullPath(Path.Combine(targetDir, "..", "..", "evil.txt"));
        Check.False(File.Exists(escaped), "nothing is written outside the target directory");
        Check.False(File.Exists(Path.Combine(root.Path, "evil.txt")), "no traversal file at the temp root");
    }

    [Test]
    public static void Dfile_SanitizeFileName_DefendsTraversal()
    {
        Check.True(DfileUdpReceiver.TrySanitizeFileName("../../evil.txt", out var cleaned),
            "forward-slash traversal is cleaned");
        Check.Equal("evil.txt", cleaned, "forward-slash traversal result");

        Check.True(DfileUdpReceiver.TrySanitizeFileName("..\\..\\evil.txt", out var cleanedBackslash),
            "backslash traversal is cleaned");
        Check.Equal("evil.txt", cleanedBackslash, "backslash traversal result");

        Check.True(DfileUdpReceiver.TrySanitizeFileName("sub/dir/ok.txt", out var nested),
            "nested path is reduced");
        Check.Equal("ok.txt", nested, "nested path result");

        Check.True(DfileUdpReceiver.TrySanitizeFileName("测试文件.txt", out var chinese),
            "Chinese name is allowed");
        Check.Equal("测试文件.txt", chinese, "Chinese name result");

        Check.False(DfileUdpReceiver.TrySanitizeFileName("..", out _), "bare .. is rejected");
        Check.False(DfileUdpReceiver.TrySanitizeFileName("...", out _), "dots-only is rejected");
        Check.False(DfileUdpReceiver.TrySanitizeFileName("", out _), "empty is rejected");
        Check.False(DfileUdpReceiver.TrySanitizeFileName("bad\0name.txt", out _), "NUL is rejected");
        Check.False(DfileUdpReceiver.TrySanitizeFileName("bad|name.txt", out _), "reserved char is rejected");

        var root = Path.Combine(Path.GetTempPath(), "dfile-roottest");
        var contained = Path.GetFullPath(Path.Combine(root, cleaned));
        var rootWithSeparator = Path.GetFullPath(root) + Path.DirectorySeparatorChar;
        Check.True(contained.StartsWith(rootWithSeparator, StringComparison.Ordinal),
            "cleaned name resolves inside the root directory");
    }

    // ----- helpers -----

    private static (DfileSendResult Sent, DfileReceiveResult Received) RunLoopback(
        IReadOnlyList<string> sourcePaths, string targetDirectory, ushort transId)
    {
        var receiverSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiverSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)receiverSocket.LocalEndPoint!).Port;

        DfileReceiveResult? received = null;
        Exception? receiveError = null;
        var receiver = new DfileUdpReceiver(receiverSocket, targetDirectory, 20000, 3000);
        var thread = new Thread(() =>
        {
            try
            {
                received = receiver.ReceiveFiles();
            }
            catch (Exception error)
            {
                receiveError = error;
            }
        })
        {
            IsBackground = true,
        };
        thread.Start();

        DfileSendResult? sent = null;
        Exception? sendError = null;
        var senderSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            senderSocket.Connect(new IPEndPoint(IPAddress.Loopback, port));
            var sender = new DfileUdpSender(senderSocket, "127.0.0.1", 20000);
            sent = sender.SendFiles(sourcePaths, transId);
        }
        catch (Exception error)
        {
            sendError = error;
        }
        finally
        {
            senderSocket.Dispose();
        }

        var joined = thread.Join(TimeSpan.FromSeconds(30));
        receiverSocket.Dispose();

        Check.True(joined, "receiver thread must finish");
        if (sendError is not null)
            throw new TestFailureException(
                "sender threw " + sendError.GetType().Name + ": " + sendError.Message);
        if (receiveError is not null)
            throw new TestFailureException(
                "receiver threw " + receiveError.GetType().Name + ": " + receiveError.Message);

        Check.NotNull(sent, "sender result");
        Check.NotNull(received, "receiver result");
        return (sent!, received!);
    }

    private static byte[] BuildHeaderPayload(
        int nodeCount, params (int Id, long Size, byte[] Name)[] files)
    {
        var buffer = new List<byte>(64);
        var count = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(count, (ushort)nodeCount);
        buffer.AddRange(count);

        foreach (var file in files)
        {
            var record = new byte[12];
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(0, 2), (ushort)file.Id);
            BinaryPrimitives.WriteUInt64BigEndian(record.AsSpan(2, 8), (ulong)file.Size);
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(10, 2), (ushort)file.Name.Length);
            buffer.AddRange(record);
            buffer.AddRange(file.Name);
        }

        return buffer.ToArray();
    }
}
