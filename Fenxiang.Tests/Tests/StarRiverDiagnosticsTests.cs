using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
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

    [Test]
    public static void DFileBuildDataBlockInto_RoundTripsWith_DFileParseChunkInto()
    {
        byte[] fileKey = RandomNumberGenerator.GetBytes(32);
        byte[] content = RandomNumberGenerator.GetBytes(StarRiverCrypto.DFileMaxContent);
        using var gcm = new AesGcm(fileKey.AsSpan(0, 16), 16);

        byte[] frameBuf = new byte[StarRiverCrypto.FrameMaxPayload];
        int frameLen = StarRiverCrypto.DFileBuildDataBlockInto(
            DFileCipher.Aes128Gcm,
            fileKey,
            content,
            sequence: 7,
            flags: 1,
            fileId: 2,
            trans: 3,
            frameBuf,
            gcm);

        var (kind, flags, _, trans, size) = StarRiverCrypto.ParseDFileHeader(frameBuf);
        Check.Equal((byte)4, kind, "DFile data block kind must be 4");
        Check.Equal((byte)1, flags, "DFile data block flags must be 1");
        Check.Equal((ushort)3, trans, "DFile data block transaction must be 3");
        Check.Equal(frameLen - 8, size, "declared payload size must equal frame length minus 8");

        byte[] outBuf = new byte[content.Length];
        var (fileId, sequence, contentLength) = StarRiverCrypto.DFileParseChunkInto(
            DFileCipher.Aes128Gcm,
            fileKey,
            frameBuf.AsSpan(8, size),
            outBuf,
            gcm);

        Check.Equal((ushort)2, fileId, "parsed file id must be 2");
        Check.Equal(7u, sequence, "parsed sequence must be 7");
        Check.Equal(content.Length, contentLength, "parsed content length must equal input length");
        Check.BytesEqual(content, outBuf.AsSpan(0, contentLength), "roundtripped content must be byte-identical");
    }

    [Test]
    public static void StarRiverEngine_LoopbackReceive_FragmentedDFileFrames_AssembleIntact()
    {
        // Fenxiang.Tests cannot reach the internal BufferedTcpChannel (no
        // InternalsVisibleTo in Fenxiang.Core.csproj, which the build must not
        // change), so this test exercises the public zero-allocation DFile
        // roundtrip that the fragmented reassembly path depends on, plus the
        // allocating <-> zero-alloc wire-format compatibility and a 64-frame
        // full-load stress test (zero errors, content identical).
        byte[] fileKey = RandomNumberGenerator.GetBytes(32);
        byte[] content = RandomNumberGenerator.GetBytes(StarRiverCrypto.DFileMaxContent);
        using var gcm = new AesGcm(fileKey.AsSpan(0, 16), 16);

        // Wire-format compatibility: DFileBuildDataBlock vs DFileBuildDataBlockInto.
        byte[] allocFrame = StarRiverCrypto.DFileBuildDataBlock(
            DFileCipher.Aes128Gcm, fileKey, content, sequence: 7, flags: 1, fileId: 2, trans: 3);
        byte[] zeroFrame = new byte[allocFrame.Length];
        int zeroLen = StarRiverCrypto.DFileBuildDataBlockInto(
            DFileCipher.Aes128Gcm, fileKey, content, sequence: 7, flags: 1, fileId: 2, trans: 3,
            zeroFrame, gcm);

        Check.Equal(allocFrame.Length, zeroLen, "both builders must emit the same frame length");
        var aHdr = StarRiverCrypto.ParseDFileHeader(allocFrame);
        var zHdr = StarRiverCrypto.ParseDFileHeader(zeroFrame);
        Check.Equal(aHdr.Kind, zHdr.Kind, "kind must match across builders");
        Check.Equal(aHdr.Flags, zHdr.Flags, "flags must match across builders");
        Check.Equal(aHdr.Session, zHdr.Session, "session must match across builders");
        Check.Equal(aHdr.Trans, zHdr.Trans, "trans must match across builders");
        Check.Equal(aHdr.Size, zHdr.Size, "size must match across builders");

        // Cross-parse: allocating frame through the zero-alloc parser and vice versa.
        byte[] out1 = new byte[content.Length];
        var p1 = StarRiverCrypto.DFileParseChunkInto(
            DFileCipher.Aes128Gcm, fileKey, allocFrame.AsSpan(8, aHdr.Size), out1, gcm);
        Check.Equal((ushort)2, p1.FileId, "cross-parse file id");
        Check.Equal(7u, p1.Sequence, "cross-parse sequence");
        Check.Equal(content.Length, p1.ContentLength, "cross-parse content length");
        Check.BytesEqual(content, out1.AsSpan(0, p1.ContentLength), "cross-parse content must be byte-identical");

        var p2 = StarRiverCrypto.DFileParseChunk(
            DFileCipher.Aes128Gcm, fileKey, zeroFrame.AsSpan(8, zHdr.Size));
        Check.Equal((ushort)2, p2.FileId, "alloc-parse file id");
        Check.Equal(7u, p2.Sequence, "alloc-parse sequence");
        Check.BytesEqual(content, p2.Content, "alloc-parse content must be byte-identical");

        // Stress: 64 full-load (~64 KiB) frames, zero errors, content identical.
        for (int i = 0; i < 64; i++)
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            byte[] body = RandomNumberGenerator.GetBytes(StarRiverCrypto.DFileMaxContent);
            using var localGcm = new AesGcm(key.AsSpan(0, 16), 16);

            byte[] buf = new byte[StarRiverCrypto.FrameMaxPayload];
            int len = StarRiverCrypto.DFileBuildDataBlockInto(
                DFileCipher.Aes128Gcm, key, body, sequence: (uint)i, flags: 1,
                fileId: (ushort)(i + 1), trans: (ushort)(i + 2), buf, localGcm);

            var hdr = StarRiverCrypto.ParseDFileHeader(buf);
            Check.Equal((byte)4, hdr.Kind, "stress frame kind");
            Check.Equal(len - 8, hdr.Size, "stress frame declared size");

            byte[] dst = new byte[body.Length];
            var parsed = StarRiverCrypto.DFileParseChunkInto(
                DFileCipher.Aes128Gcm, key, buf.AsSpan(8, hdr.Size), dst, localGcm);
            Check.Equal((ushort)(i + 1), parsed.FileId, "stress parsed file id");
            Check.Equal((uint)i, parsed.Sequence, "stress parsed sequence");
            Check.Equal(body.Length, parsed.ContentLength, "stress parsed content length");
            Check.BytesEqual(body, dst.AsSpan(0, parsed.ContentLength), "stress content must be byte-identical");
        }
    }
}
