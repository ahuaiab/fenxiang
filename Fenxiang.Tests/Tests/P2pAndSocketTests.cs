using System.Text;
using Fenxiang.Core.Auth;
using Fenxiang.Core.Protocol;

namespace Fenxiang.Tests;

internal sealed class P2pAndSocketTests
{
    // Synthetic, NON-REAL parameters and vectors. No real key material,
    // WFD credential, SSID, passphrase, MAC, or user file name is used.
    // Mode-2 vectors were recorded once from the reference Python mirror.
    private const string SyntheticSeedHex = "0102030405060708090a0b0c0d0e0f10";
    private const string SyntheticSeed1Hex = "1112131415161718191a1b1c1d1e1f20";
    private const string SyntheticSeed2Hex = "2122232425262728292a2b2c2d2e2f30";
    private const string SyntheticBaseKeyHex = "3132333435363738393a3b3c3d3e3f40";
    private const string SyntheticSender8Hex = "0011223344556677";
    private const string SyntheticContext32Hex =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private const string SyntheticSeed16Hex = "202122232425262728292a2b2c2d2e2f";
    private const string SyntheticSummary6Hex = "010203040506";
    private const string SyntheticMac6Hex = "001122334455";
    private const string SyntheticSsid = "SyntheticGoId";
    private const string SyntheticPassphrase = "Pass1234";
    private const string SyntheticIpv4 = "192.168.0.1";
    private const int SyntheticChannel = 1;
    private const int SyntheticPort = 18081;
    private const string DtcpCmdHex = "445443503a436d64";   // DTCP:Cmd
    private const string DtcpDataHex = "445443503a44617461"; // DTCP:Data

    private const string NotifyGoldenHex =
        "7fa182928190202122232425262728292a2b2c2d2e2f8e5edf335aa6a97e"
        + "ad76edc956adf56f93";
    private const string GoInfoTextGoldenHex =
        "3139322e3136382e302e31232353796e746865746963476f49640a30303a"
        + "31313a32323a33333a34343a35350a50617373313233340a3234313223"
        + "2376657273696f6e3a3523233138303831";
    private const string GoInfoRequestGoldenHex =
        "7fa182928190202122232425262728292a2b2c2d2e2fce549f3252a4b57f"
        + "a87ef7c94dace0763ec750f90b147580d26104af4e5970071bfad5dc3819"
        + "97c02abfd52387838bd1ec6c02d42a1d0c94dc785c93e764ab50987bea9f"
        + "a53f5bb8ebd633bec9f16d68ba";
    private const string SocketRequestPlaintextGoldenHex =
        "7f8480808e838c808188445443503a436d6481e183";
    private const string SocketPhoneRequestWireGoldenHex =
        "7f84808091838f838188445443503a436d6481818182b53d";
    private const string SocketAckGoldenHex =
        "7f84808091848f8280808188445443503a436d648080bb18";
    private const string SocketReadyGoldenHex =
        "7f84808093849180210d81808188445443503a436d648180f493";
    private const string SocketReadyModeTwoGoldenHex =
        "7f8482928190202122232425262728292a2b2c2d2e2f9353c2834a9b1ace"
        + "1fce9dad20cdf916002f905b0253";

    private static AuthKeyBundle Keys() => new(
        Convert.FromHexString(SyntheticSeedHex),
        Convert.FromHexString(SyntheticSeed1Hex),
        Convert.FromHexString(SyntheticSeed2Hex),
        Convert.FromHexString(SyntheticBaseKeyHex));
    private static byte[] Sender8() => Convert.FromHexString(SyntheticSender8Hex);
    private static byte[] Context32() => Convert.FromHexString(SyntheticContext32Hex);
    private static byte[] Seed16() => Convert.FromHexString(SyntheticSeed16Hex);
    private static byte[] Summary6() => Convert.FromHexString(SyntheticSummary6Hex);
    private static byte[] Mac6() => Convert.FromHexString(SyntheticMac6Hex);
    private static byte[] Ssid() => Encoding.ASCII.GetBytes(SyntheticSsid);
    private static byte[] Passphrase() => Encoding.ASCII.GetBytes(SyntheticPassphrase);
    private static byte[] CmdTag() => Convert.FromHexString(DtcpCmdHex);
    private static byte[] DataTag() => Convert.FromHexString(DtcpDataHex);

    [Test]
    public static void P2p_EncodeNotifyStartP2pRequest_MatchesPythonGoldenVector()
    {
        var wire = P2pCodec.EncodeNotifyStartP2pRequest(
            Summary6(), Context32(), Seed16());
        Check.Hex(NotifyGoldenHex, wire, "NotifyPeerToStartP2P Mode-2 request");
    }

    [Test]
    public static void P2p_EncodeGoInfoText_MatchesPythonGoldenVector()
    {
        var text = P2pCodec.EncodeGoInfoText(
            Ssid(), Passphrase(), Mac6(), SyntheticIpv4,
            SyntheticChannel, SyntheticPort);
        Check.Hex(GoInfoTextGoldenHex, text, "legacy GO text");
    }

    [Test]
    public static void P2p_EncodeGoInfoRequest_MatchesPythonGoldenVector()
    {
        var wire = P2pCodec.EncodeGoInfoRequest(
            Ssid(), Passphrase(), Mac6(), SyntheticIpv4,
            SyntheticChannel, SyntheticPort, Context32(), Seed16());
        Check.Hex(GoInfoRequestGoldenHex, wire, "GoInfo Mode-2 request");
    }

    [Test]
    public static void P2p_GoInfo_RoundTrips_And_DoesNotLeakSecrets()
    {
        var wire = P2pCodec.EncodeGoInfoRequest(
            Ssid(), Passphrase(), Mac6(), SyntheticIpv4,
            SyntheticChannel, SyntheticPort, Context32(), Seed16());
        var info = P2pCodec.DecodeGoInfo(wire, Context32());

        Check.BytesEqual(Ssid(), info.Ssid, "decoded SSID");
        Check.BytesEqual(Passphrase(), info.Passphrase, "decoded passphrase");
        Check.BytesEqual(Mac6(), info.Mac6, "decoded MAC");
        Check.Equal(SyntheticIpv4, info.Ipv4, "decoded IPv4");
        Check.Equal(SyntheticChannel, info.Channel, "decoded channel");
        Check.Equal(SyntheticPort, info.Port, "decoded port");
        Check.False(info.ToString().Contains(SyntheticPassphrase, StringComparison.Ordinal),
            "GoInfo ToString must not leak the passphrase");

        // The plaintext header-33 variant is accepted by the same decoder.
        var text = P2pCodec.EncodeGoInfoText(
            Ssid(), Passphrase(), Mac6(), SyntheticIpv4,
            SyntheticChannel, SyntheticPort);
        var plaintextWire = PlaintextControl(33, new CcmpFrame(3, text));
        var plaintextInfo = P2pCodec.DecodeGoInfo(plaintextWire, Context32());
        Check.BytesEqual(Ssid(), plaintextInfo.Ssid, "plaintext decoded SSID");
        Check.Equal(SyntheticPort, plaintextInfo.Port, "plaintext decoded port");
    }

    [Test]
    public static void P2p_GoInfoRequest_RejectsInvalidInputs()
    {
        var shortPassphrase = Encoding.ASCII.GetBytes("Pass123");
        Check.Throws<ArgumentException>(
            () => P2pCodec.EncodeGoInfoRequest(
                Ssid(), shortPassphrase, Mac6(), SyntheticIpv4,
                SyntheticChannel, SyntheticPort, Context32(), Seed16()),
            "seven-byte passphrase must be refused");

        var delimitedPassphrase = Encoding.ASCII.GetBytes("Pa##2345");
        Check.Throws<ArgumentException>(
            () => P2pCodec.EncodeGoInfoRequest(
                Ssid(), delimitedPassphrase, Mac6(), SyntheticIpv4,
                SyntheticChannel, SyntheticPort, Context32(), Seed16()),
            "reserved passphrase delimiter must be refused");

        var multicastMac = Convert.FromHexString("011122334455");
        Check.Throws<ArgumentException>(
            () => P2pCodec.EncodeGoInfoRequest(
                Ssid(), Passphrase(), multicastMac, SyntheticIpv4,
                SyntheticChannel, SyntheticPort, Context32(), Seed16()),
            "multicast MAC must be refused");

        Check.Throws<ArgumentException>(
            () => P2pCodec.EncodeGoInfoRequest(
                Ssid(), Passphrase(), Mac6(), "127.0.0.1",
                SyntheticChannel, SyntheticPort, Context32(), Seed16()),
            "loopback IPv4 must be refused");
        Check.Throws<ArgumentException>(
            () => P2pCodec.EncodeGoInfoRequest(
                Ssid(), Passphrase(), Mac6(), "192.168.0.01",
                SyntheticChannel, SyntheticPort, Context32(), Seed16()),
            "non-canonical IPv4 must be refused");
        Check.Throws<ArgumentException>(
            () => P2pCodec.EncodeGoInfoRequest(
                Ssid(), Passphrase(), Mac6(), SyntheticIpv4,
                256, SyntheticPort, Context32(), Seed16()),
            "channel above one byte must be refused");
        Check.Throws<ArgumentException>(
            () => P2pCodec.EncodeGoInfoRequest(
                Ssid(), Passphrase(), Mac6(), SyntheticIpv4,
                SyntheticChannel, 0, Context32(), Seed16()),
            "zero listener port must be refused");
        Check.Throws<ArgumentException>(
            () => P2pCodec.EncodeNotifyStartP2pRequest(
                Summary6(), Context32()[..31], Seed16()),
            "short context must be refused");
    }

    [Test]
    public static void P2p_DecodeGoInfo_RejectsMalformedFrames()
    {
        var text = P2pCodec.EncodeGoInfoText(
            Ssid(), Passphrase(), Mac6(), SyntheticIpv4,
            SyntheticChannel, SyntheticPort);

        Check.Throws<UnsupportedControlExchangeException>(
            () => P2pCodec.DecodeGoInfo(
                PlaintextControl(4, new CcmpFrame(3, text)), Context32()),
            "non-header-33 GoInfo must be refused");
        Check.Throws<UnsupportedControlExchangeException>(
            () => P2pCodec.DecodeGoInfo(
                PlaintextControl(33, new CcmpFrame(3,
                    Encoding.ASCII.GetBytes("garbage"))), Context32()),
            "malformed GoInfo text must be refused");

        var wire = P2pCodec.EncodeGoInfoRequest(
            Ssid(), Passphrase(), Mac6(), SyntheticIpv4,
            SyntheticChannel, SyntheticPort, Context32(), Seed16());
        wire[^5] ^= 0x01;
        Check.Throws<CcmpException>(
            () => P2pCodec.DecodeGoInfo(wire, Context32()),
            "tampered GoInfo ciphertext must fail closed");
        Check.Throws<ArgumentException>(
            () => P2pCodec.DecodeGoInfo(wire, Context32()[..31]),
            "short Mode-2 context must be refused");
    }

    [Test]
    public static void Socket_BuildRequest_PlaintextGoldenAndModeOneRoundTrip()
    {
        var plaintext = new SocketRequestExchange(Keys())
            .BuildRequest(CmdTag(), "plaintext");
        Check.Hex(SocketRequestPlaintextGoldenHex, plaintext,
            "plaintext socket request");

        // Mode-1 is symmetric and bundle-dependent: the encrypted request must
        // decode back to the same business tag with the same bundle.
        var exchange = new SocketRequestExchange(
                Keys(), sender8Factory: () => Sender8());
        var modeOne = exchange
            .BuildRequest(CmdTag(), "mode1");
        var responder = new SocketRequestResponder(Keys());
        var decoded = responder.ConsumeRequest(modeOne);
        Check.Equal(0, decoded.Field0, "mode-1 request field0");
        Check.Equal(1, decoded.Protocol, "mode-1 request protocol");
        Check.BytesEqual(CmdTag(), decoded.Tag, "mode-1 request tag round trip");
    }

    [Test]
    public static void Socket_Responder_BuildsPythonGoldenReplies()
    {
        var responder = new SocketRequestResponder(
            Keys(), Context32(), () => Seed16());
        var request = responder.ConsumeRequest(
            Convert.FromHexString(SocketPhoneRequestWireGoldenHex));

        Check.Equal(3, request.Field0, "decoded request field0");
        Check.Equal(1, request.Protocol, "decoded request protocol");
        Check.BytesEqual(CmdTag(), request.Tag, "decoded request tag");
        Check.BytesEqual(Convert.FromHexString("81818182"), request.Tail,
            "decoded request tail");
        Check.False(request.Authenticated, "request is not authentication");
        Check.False(request.IdentityBound, "request is not identity bound");
        Check.False(request.Paired, "request is not paired");

        Check.Hex(SocketAckGoldenHex, responder.BuildAckReply(request),
            "plaintext result2 acknowledgment");
        Check.Hex(SocketReadyGoldenHex,
            responder.BuildReadyReply(request, SyntheticPort),
            "plaintext result0 ready");
        Check.Hex(SocketReadyModeTwoGoldenHex,
            responder.BuildReadyReply(request, SyntheticPort, "mode2"),
            "Mode-2 result0 ready");
    }

    [Test]
    public static void Socket_Exchange_Responder_PlaintextRoundTrip()
    {
        var exchange = new SocketRequestExchange(Keys());
        var requestWire = exchange.BuildRequest(CmdTag(), "plaintext");
        var responder = new SocketRequestResponder(
            Keys(), allowInitiatorField0Zero: true);
        var request = responder.ConsumeRequest(requestWire);

        var ack = exchange.ConsumeAck(responder.BuildAckReply(request));
        Check.Equal(2, ack.ResultCode, "acknowledgment result code");
        Check.Equal(1, ack.Protocol, "acknowledgment protocol");
        Check.BytesEqual(CmdTag(), ack.Tag, "acknowledgment tag");
        Check.False(ack.Authenticated, "acknowledgment is not authentication");

        var ready = exchange.ConsumeReady(
            responder.BuildReadyReply(request, SyntheticPort));
        Check.Equal(0, ready.ResultCode, "ready result code");
        Check.Equal(1, ready.Protocol, "ready protocol");
        Check.BytesEqual(CmdTag(), ready.Tag, "ready tag");
        Check.Equal(SyntheticPort, ready.Port, "ready port");
        Check.False(ready.Authenticated, "ready is not authentication");
        Check.False(ready.IdentityBound, "ready is not identity bound");
        Check.False(ready.Paired, "ready is not paired");
        Check.Equal("ready", exchange.Phase, "exchange reaches ready");
    }

    [Test]
    public static void Socket_Exchange_Responder_ModeTwoDirectReadyRoundTrip()
    {
        var exchange = new SocketRequestExchange(
            Keys(), context32: Context32());
        var requestWire = exchange.BuildRequest(CmdTag(), "plaintext");
        var responder = new SocketRequestResponder(
            Keys(), Context32(), () => Seed16(), allowInitiatorField0Zero: true);
        var request = responder.ConsumeRequest(requestWire);

        // Mate 80 live path: no result2; a direct Mode-2 result0 is accepted
        // while the exchange is still in await_ack.
        var ready = exchange.ConsumeReady(
            responder.BuildReadyReply(request, SyntheticPort, "mode2"));
        Check.Equal(SyntheticPort, ready.Port, "Mode-2 direct ready port");
        Check.BytesEqual(CmdTag(), ready.Tag, "Mode-2 direct ready tag");
        Check.Equal("ready", exchange.Phase, "direct Mode-2 exchange ready");

        // The captured live [1,1,1,2] tail shape is also accepted.
        var liveShapeExchange = new SocketRequestExchange(
            Keys(), context32: Context32());
        liveShapeExchange.BuildRequest(CmdTag(), "plaintext");
        var liveShape = liveShapeExchange.ConsumeReady(
            ModeTwoResultPacket(4, 0, SyntheticPort, 0, CmdTag(), 1, 1, 1, 2));
        Check.Equal(SyntheticPort, liveShape.Port,
            "captured Mode-2 tail shape port");
    }

    [Test]
    public static void Socket_Exchange_RejectsInvalidPortAndMismatchedTag()
    {
        foreach (var port in new[] { 0, 65536, 70000 })
        {
            var exchange = new SocketRequestExchange(Keys());
            exchange.BuildRequest(CmdTag(), "plaintext");
            Check.Throws<UnsupportedControlExchangeException>(
                () => exchange.ConsumeReady(
                    PlaintextResultPacket(4, 0, port, 0, CmdTag(), 1, 0)),
                "plaintext result0 port " + port + " must be refused");
            Check.Equal("failed", exchange.Phase,
                "exchange fails after invalid port " + port);
        }

        var modeTwoPort = new SocketRequestExchange(
            Keys(), context32: Context32());
        modeTwoPort.BuildRequest(CmdTag(), "plaintext");
        Check.Throws<UnsupportedControlExchangeException>(
            () => modeTwoPort.ConsumeReady(
                ModeTwoResultPacket(4, 0, 65536, 0, CmdTag(), 1, 0)),
            "Mode-2 result0 port 65536 must be refused");

        var wrongTag = new SocketRequestExchange(Keys());
        wrongTag.BuildRequest(CmdTag(), "plaintext");
        Check.Throws<UnsupportedControlExchangeException>(
            () => wrongTag.ConsumeReady(
                PlaintextResultPacket(4, 0, SyntheticPort, 0, DataTag(), 1, 0)),
            "result0 tag mismatch must be refused");
        Check.Equal("failed", wrongTag.Phase,
            "exchange fails after tag mismatch");

        var wrongAckTag = new SocketRequestExchange(Keys());
        wrongAckTag.BuildRequest(CmdTag(), "plaintext");
        Check.Throws<UnsupportedControlExchangeException>(
            () => wrongAckTag.ConsumeAck(
                PlaintextResultPacket(4, 2, 0, 0, DataTag(), 0, 0)),
            "result2 tag mismatch must be refused");
        Check.Equal("failed", wrongAckTag.Phase,
            "exchange fails after ack tag mismatch");

        var earlyReady = new SocketRequestExchange(Keys());
        earlyReady.BuildRequest(CmdTag(), "plaintext");
        Check.Throws<UnsupportedControlExchangeException>(
            () => earlyReady.ConsumeReady(
                PlaintextResultPacket(4, 0, SyntheticPort, 0, CmdTag(), 1, 0)),
            "plaintext result0 before result2 must be refused");

        var repeatedBuild = new SocketRequestExchange(Keys());
        repeatedBuild.BuildRequest(CmdTag(), "plaintext");
        Check.Throws<UnsupportedControlExchangeException>(
            () => repeatedBuild.BuildRequest(CmdTag(), "plaintext"),
            "one exchange serves one tag");
    }

    [Test]
    public static void Socket_Responder_RejectsInvalidBusinessShape()
    {
        var tail = Convert.FromHexString("81818182");
        var responder = new SocketRequestResponder(Keys());

        var wrongTag = new SocketRequest(3, 1,
            Encoding.ASCII.GetBytes("OTHER"), tail);
        Check.Throws<UnsupportedControlExchangeException>(
            () => responder.BuildAckReply(wrongTag),
            "unsupported business tag must be refused");

        var wrongTail = new SocketRequest(3, 1, CmdTag(), new byte[] { 1, 2 });
        Check.Throws<UnsupportedControlExchangeException>(
            () => responder.BuildAckReply(wrongTail),
            "unsupported opaque tail must be refused");

        var wrongProtocol = new SocketRequest(3, 2, CmdTag(), tail);
        Check.Throws<UnsupportedControlExchangeException>(
            () => responder.BuildAckReply(wrongProtocol),
            "unsupported protocol must be refused");

        var valid = new SocketRequest(3, 1, CmdTag(), tail);
        Check.Throws<ArgumentException>(
            () => responder.BuildReadyReply(valid, 0),
            "zero listener port must be refused");
        Check.Throws<ArgumentException>(
            () => responder.BuildReadyReply(valid, 65536),
            "listener port above 65535 must be refused");
        Check.Throws<ArgumentException>(
            () => responder.BuildReadyReply(valid, SyntheticPort, "mode1"),
            "unsupported ready reply mode must be refused");
        Check.Throws<UnsupportedControlExchangeException>(
            () => responder.BuildReadyReply(valid, SyntheticPort, "mode2"),
            "Mode-2 ready without a context must be refused");

        var wrongHeader = PlaintextControl(
            0, new CcmpFrame(3, PhoneRequestBody()));
        Check.Throws<UnsupportedControlExchangeException>(
            () => responder.ConsumeRequest(wrongHeader),
            "non-header-4 request must be refused");
        var wrongKind = PlaintextControl(
            4, new CcmpFrame(4, PhoneRequestBody()));
        Check.Throws<UnsupportedControlExchangeException>(
            () => responder.ConsumeRequest(wrongKind),
            "non-kind-3 request must be refused");

        var badMode = new SocketRequestExchange(Keys());
        Check.Throws<ArgumentException>(
            () => badMode.BuildRequest(CmdTag(), "mode2"),
            "unsupported request mode must be refused");
    }

    private static byte[] PhoneRequestBody()
    {
        var body = new List<byte>();
        body.AddRange(CcmpCodec.EncodeEa(3));
        body.AddRange(CcmpCodec.EncodeEa(1));
        body.AddRange(CcmpCodec.EncodeEa(CmdTag().Length));
        body.AddRange(CmdTag());
        body.AddRange(Convert.FromHexString("81818182"));
        return body.ToArray();
    }

    private static byte[] PlaintextControl(int header, params CcmpFrame[] frames)
        => CcmpCodec.EncodeControlFrame(new CcmpControlFrame(
            header, new CcmpFrame(0, Array.Empty<byte>()),
            ControlCrypto.JoinFrames(frames)));

    private static byte[] PlaintextResultPacket(
        int header, int resultCode, int second, int third, byte[] tag,
        params int[] tail)
    {
        var plain = ResultBody(resultCode, second, third, tag, tail);
        return CcmpCodec.EncodeControlFrame(new CcmpControlFrame(
            header, new CcmpFrame(0, Array.Empty<byte>()), plain));
    }

    private static byte[] ModeTwoResultPacket(
        int header, int resultCode, int second, int third, byte[] tag,
        params int[] tail)
    {
        var plain = ResultBody(resultCode, second, third, tag, tail);
        return ControlCrypto.EncodeModeTwoControl(
            plain, Context32(), Seed16(), header);
    }

    private static byte[] ResultBody(
        int resultCode, int second, int third, byte[] tag, int[] tail)
    {
        var body = new List<byte>();
        body.AddRange(CcmpCodec.EncodeEa(resultCode));
        body.AddRange(CcmpCodec.EncodeEa(second));
        body.AddRange(CcmpCodec.EncodeEa(third));
        body.AddRange(CcmpCodec.EncodeEa(1));
        body.AddRange(CcmpCodec.EncodeEa(tag.Length));
        body.AddRange(tag);
        foreach (var value in tail)
            body.AddRange(CcmpCodec.EncodeEa(value));
        return CcmpCodec.EncodeFrame(new CcmpFrame(4, body.ToArray()));
    }
}
