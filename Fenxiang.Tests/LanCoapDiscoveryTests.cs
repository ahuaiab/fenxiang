using System.Net;
using System.Text;
using System.Text.Json;
using Fenxiang.Core.Lan;

namespace Fenxiang.Tests;

internal sealed class LanCoapDiscoveryTests
{
    [Test]
    public static void Broadcast_24Bits()
    {
        IPAddress broadcast = LanSubnetEnumerator.ComputeDirectedBroadcast(
            IPAddress.Parse("192.168.1.10"),
            IPAddress.Parse("255.255.255.0"));

        Check.Equal("192.168.1.255", broadcast.ToString(), "/24 directed broadcast");
    }

    [Test]
    public static void Broadcast_16Bits()
    {
        IPAddress broadcast = LanSubnetEnumerator.ComputeDirectedBroadcast(
            IPAddress.Parse("10.20.30.40"),
            IPAddress.Parse("255.255.0.0"));

        Check.Equal("10.20.255.255", broadcast.ToString(), "/16 directed broadcast");
    }

    [Test]
    public static void Broadcast_22Bits()
    {
        IPAddress broadcast = LanSubnetEnumerator.ComputeDirectedBroadcast(
            IPAddress.Parse("172.16.5.10"),
            IPAddress.Parse("255.255.252.0"));

        Check.Equal("172.16.7.255", broadcast.ToString(), "/22 directed broadcast");
    }

    [Test]
    public static void Broadcast_RejectsNonIpv4()
    {
        Check.Throws<ArgumentException>(
            () => LanSubnetEnumerator.ComputeDirectedBroadcast(
                IPAddress.IPv6Loopback,
                IPAddress.Parse("255.255.255.0")),
            "IPv6 address must be rejected");

        Check.Throws<ArgumentException>(
            () => LanSubnetEnumerator.ComputeDirectedBroadcast(
                IPAddress.Parse("10.0.0.1"),
                IPAddress.IPv6Any),
            "IPv6 mask must be rejected");
    }

    [Test]
    public static void DiscoverPacket_HeaderOptionsAndPayload_AreRfc7252()
    {
        byte[] packet = CoapDiscoveryCodec.BuildDiscoverPacket(
            "header-device",
            "name",
            "10.1.2.3",
            0x0102);

        Check.Equal((byte)0x50, packet[0], "CoAP version 1, NON, TKL 0");
        Check.Equal((byte)0x02, packet[1], "POST code");
        Check.Equal((byte)0x01, packet[2], "message id high byte");
        Check.Equal((byte)0x02, packet[3], "message id low byte");

        Check.Equal((byte)0x38, packet[4], "Uri-Host option header (delta 3, length 8)");
        Check.Equal("10.1.2.3", Encoding.ASCII.GetString(packet, 5, 8), "Uri-Host value");

        Check.Equal((byte)0x8D, packet[13], "Uri-Path option header (delta 8, length 15 extended)");
        Check.Equal((byte)0x02, packet[14], "Uri-Path extended length (15 - 13)");
        Check.Equal("device_discover", Encoding.UTF8.GetString(packet, 15, 15), "Uri-Path value");

        Check.Equal((byte)0x12, packet[30], "Content-Format option header (delta 1, length 2)");
        Check.Equal((byte)0x00, packet[31], "Content-Format high byte");
        Check.Equal((byte)0x32, packet[32], "Content-Format low byte (50 = application/json)");
        Check.Equal((byte)0xFF, packet[33], "payload marker");

        string json = Encoding.UTF8.GetString(packet, 34, packet.Length - 34);
        Check.True(json.Contains("\"mode\":1", StringComparison.Ordinal), "announce mode is 1");
        Check.True(json.Contains("\"capabilityBitmap\":[455]", StringComparison.Ordinal), "JSON capability array");
        Check.True(json.Contains("\"hicomversion\":\"\"", StringComparison.Ordinal), "empty hicomversion");

        Check.True(
            CoapDiscoveryCodec.TryParseDiscoverPacket(
                packet,
                null,
                out LanDiscoveredPeer? peer,
                out bool isConfirmable,
                out ushort messageId),
            "announce packet should parse");
        Check.NotNull(peer, "announce peer");
        Check.False(isConfirmable, "NON announce is not confirmable");
        Check.Equal((ushort)0x0102, messageId, "parsed message id");
    }

    [Test]
    public static void DiscoverPacket_ContainsNstackxFields()
    {
        byte[] packet = CoapDiscoveryCodec.BuildDiscoverPacket(
            "nstackx-device",
            "名称",
            "10.1.2.3",
            0x0102);

        using JsonDocument document = JsonDocument.Parse(ExtractPayloadJson(packet));
        JsonElement root = document.RootElement;

        Check.Equal(
            "{\"UDID\":\"nstackx-device\"}",
            root.GetProperty("deviceId").GetString(),
            "plain device id is wrapped as a UDID object");
        Check.Equal(string.Empty, root.GetProperty("deviceHash").GetString(), "deviceHash is empty");
        Check.Equal(string.Empty, root.GetProperty("hicomversion").GetString(), "hicomversion is empty");
        Check.Equal(1, root.GetProperty("mode").GetInt32(), "announce mode");
        Check.Equal("port:5684,", root.GetProperty("serviceData").GetString(), "serviceData default port");

        string extend = root.GetProperty("extendServiceData").GetString() ?? string.Empty;
        Check.True(extend.StartsWith("summary:", StringComparison.Ordinal), "extendServiceData starts with summary");
        Check.True(
            extend.EndsWith(",nbVer:9,OH:1,icon:1,abl:31,rssi:-58", StringComparison.Ordinal),
            "extendServiceData NStackX suffix");

        int comma = extend.IndexOf(',');
        Check.True(comma > "summary:".Length, "summary separator");
        string summary = extend["summary:".Length..comma];
        Check.Equal(40, summary.Length, "summary is a SHA-1 hex string");
        Check.True(summary.All(char.IsAsciiHexDigit), "summary is hexadecimal");

        Check.Equal(5, root.GetProperty("bType").GetInt32(), "bType");
        Check.Equal(1, root.GetProperty("seqNo").GetInt32(), "default seqNo");
        Check.Equal(
            "coap://10.1.2.3/device_discover",
            root.GetProperty("coapUri").GetString(),
            "coapUri");
    }

    [Test]
    public static void DiscoverPacket_CustomListenPortAndSeqNo()
    {
        byte[] packet = CoapDiscoveryCodec.BuildDiscoverPacket(
            "custom-port-device",
            "Custom",
            "192.168.1.9",
            3,
            listenPort: 36011,
            seqNo: 7);

        using JsonDocument document = JsonDocument.Parse(ExtractPayloadJson(packet));
        JsonElement root = document.RootElement;

        Check.Equal("port:36011,", root.GetProperty("serviceData").GetString(), "custom listen port");
        Check.Equal(7, root.GetProperty("seqNo").GetInt32(), "custom seqNo");
    }

    [Test]
    public static void DiscoverPacket_ResponseMode_UsesConAndAck()
    {
        byte[] packet = CoapDiscoveryCodec.BuildDiscoverPacket(
            "response-device",
            "Responder",
            "10.1.2.3",
            0x3344,
            listenPort: 36011,
            announceMode: false);

        Check.Equal((byte)0x42, packet[0], "CoAP version 1, CON, TKL 2");
        Check.Equal((byte)0x02, packet[1], "POST code");
        Check.Equal((byte)0x33, packet[2], "message id high byte");
        Check.Equal((byte)0x44, packet[3], "message id low byte");
        Check.Equal((byte)0x11, packet[4], "token byte 0");
        Check.Equal((byte)0x22, packet[5], "token byte 1");

        Check.Equal((byte)0xBD, packet[6], "Uri-Path option header (delta 11, length 15 extended)");
        Check.Equal((byte)0x02, packet[7], "Uri-Path extended length (15 - 13)");
        Check.Equal("device_discover", Encoding.UTF8.GetString(packet, 8, 15), "Uri-Path value");

        Check.Equal((byte)0x12, packet[23], "Content-Format option header");
        Check.Equal((byte)0x00, packet[24], "Content-Format high byte");
        Check.Equal((byte)0x32, packet[25], "Content-Format low byte (50)");
        Check.Equal((byte)0xFF, packet[26], "payload marker");

        using JsonDocument document = JsonDocument.Parse(ExtractPayloadJson(packet));
        Check.Equal(10, document.RootElement.GetProperty("mode").GetInt32(), "response mode is 10");
        Check.Equal("port:36011,", document.RootElement.GetProperty("serviceData").GetString(), "response port");

        Check.True(
            CoapDiscoveryCodec.TryParseDiscoverPacket(
                packet,
                null,
                out LanDiscoveredPeer? peer,
                out bool isConfirmable,
                out ushort messageId),
            "response packet should parse");
        Check.NotNull(peer, "response peer");
        Check.True(isConfirmable, "CON response is confirmable");
        Check.Equal((ushort)0x3344, messageId, "response message id");

        Check.BytesEqual(
            new byte[] { 0x60, 0x00, 0x33, 0x44 },
            CoapDiscoveryCodec.BuildAckPacket(0x3344),
            "ACK packet");
    }

    [Test]
    public static void Port_ParsedFromServiceData()
    {
        byte[] packet = BuildRawCoapPacket(
            "{\"deviceId\":\"peer-service-port\",\"devicename\":\"Svc\",\"type\":12," +
            "\"wlanIp\":\"10.0.0.9\",\"serviceData\":\"port:36011,\",\"port\":9999," +
            "\"capabilityBitmap\":[455]}");

        Check.True(
            CoapDiscoveryCodec.TryParseDiscoverPacket(packet, null, out LanDiscoveredPeer? peer),
            "serviceData port packet should parse");
        Check.NotNull(peer, "serviceData port peer");
        if (peer is not null)
            Check.Equal(36011, peer.Port, "serviceData port wins over port field");
    }

    [Test]
    public static void DiscoverPacket_RoundTrip_ChineseName_DefaultPort()
    {
        const string deviceId = "test-device-01";
        const string deviceName = "测试设备·分享";

        byte[] packet = CoapDiscoveryCodec.BuildDiscoverPacket(
            deviceId,
            deviceName,
            "192.168.1.50",
            0x4A2B);

        Check.True(
            CoapDiscoveryCodec.TryParseDiscoverPacket(packet, null, out LanDiscoveredPeer? peer),
            "packet should parse");
        Check.NotNull(peer, "decoded peer");
        if (peer is null)
            return;

        Check.Equal(
            "{\"UDID\":\"test-device-01\"}",
            peer.DeviceId,
            "device id is the wrapped UDID object");
        Check.Equal(deviceName, peer.DeviceName, "Chinese device name");
        Check.Equal("192.168.1.50", peer.WlanIp, "wlan ip");
        Check.Equal(CoapDiscoveryCodec.DefaultPort, peer.Port, "default port");
        Check.Equal(CoapDiscoveryCodec.DeviceTypePc, peer.DeviceType, "PC device type");
        Check.Equal(CoapDiscoveryCodec.DefaultLocalCapabilityBits, peer.CapabilityBits, "default capability bits");
        Check.True(peer.LastSeenUtc > DateTimeOffset.UtcNow.AddMinutes(-1), "last seen is current");
    }

    [Test]
    public static void CapabilityBitmap_AcceptsArrayAndScalar()
    {
        byte[] arrayPacket = BuildRawCoapPacket(
            "{\"deviceId\":\"peer-array\",\"devicename\":\"Array\",\"type\":12," +
            "\"wlanIp\":\"10.0.0.2\",\"capabilityBitmap\":[455]}");

        Check.True(
            CoapDiscoveryCodec.TryParseDiscoverPacket(arrayPacket, null, out LanDiscoveredPeer? arrayPeer),
            "array capability bitmap should parse");
        Check.NotNull(arrayPeer, "array peer");
        if (arrayPeer is not null)
            Check.Equal(455L, arrayPeer.CapabilityBits, "array capability bits");

        byte[] scalarPacket = BuildRawCoapPacket(
            "{\"deviceId\":\"peer-scalar\",\"devicename\":\"Scalar\",\"type\":12," +
            "\"wlanIp\":\"10.0.0.3\",\"capabilityBitmap\":455}");

        Check.True(
            CoapDiscoveryCodec.TryParseDiscoverPacket(scalarPacket, null, out LanDiscoveredPeer? scalarPeer),
            "scalar capability bitmap should parse");
        Check.NotNull(scalarPeer, "scalar peer");
        if (scalarPeer is not null)
            Check.Equal(455L, scalarPeer.CapabilityBits, "scalar capability bits");
    }

    [Test]
    public static void WlanIp_FallsBackToRemoteAddress()
    {
        byte[] packet = BuildRawCoapPacket(
            "{\"deviceId\":\"peer-fallback\",\"devicename\":\"Fallback\",\"type\":12," +
            "\"wlanIp\":\"\",\"capabilityBitmap\":[256]}");

        Check.True(
            CoapDiscoveryCodec.TryParseDiscoverPacket(
                packet,
                IPAddress.Parse("192.168.50.7"),
                out LanDiscoveredPeer? peer),
            "packet with empty wlanIp should parse");
        Check.NotNull(peer, "fallback peer");
        if (peer is not null)
            Check.Equal("192.168.50.7", peer.WlanIp, "wlan ip falls back to remote address");
        Check.Equal(CoapDiscoveryCodec.DefaultPort, peer?.Port ?? 0, "port defaults to 5684");
    }

    [Test]
    public static void MalformedPackets_ReturnFalseWithoutThrowing()
    {
        Check.False(
            CoapDiscoveryCodec.TryParseDiscoverPacket(Array.Empty<byte>(), null, out _),
            "empty datagram");

        Check.False(
            CoapDiscoveryCodec.TryParseDiscoverPacket(
                Encoding.UTF8.GetBytes("GET / HTTP/1.1\r\nHost: example\r\n\r\n"),
                null,
                out _),
            "non-CoAP datagram");

        Check.False(
            CoapDiscoveryCodec.TryParseDiscoverPacket(
                new byte[] { 0x50, 0x02, 0x00, 0x01 },
                null,
                out _),
            "CoAP header without payload");

        Check.False(
            CoapDiscoveryCodec.TryParseDiscoverPacket(
                BuildRawCoapPacket("{not-json"),
                null,
                out _),
            "malformed JSON payload");

        byte[] valid = CoapDiscoveryCodec.BuildDiscoverPacket("id", "name", "10.0.0.5", 7);
        Check.False(
            CoapDiscoveryCodec.TryParseDiscoverPacket(valid.AsSpan(0, 12), null, out _),
            "truncated datagram");

        Check.False(
            CoapDiscoveryCodec.TryParseDiscoverPacket(
                new byte[] { 0x50, 0x02, 0x00, 0x01, 0xFF, 0xFF, 0xFE },
                null,
                out _),
            "invalid UTF-8 JSON payload");
    }

    private static string ExtractPayloadJson(byte[] packet)
    {
        string text = Encoding.UTF8.GetString(packet);
        int index = text.IndexOf("{\"deviceId\"", StringComparison.Ordinal);
        Check.True(index >= 0, "payload JSON present");
        return text[index..];
    }

    private static byte[] BuildRawCoapPacket(string json)
    {
        byte[] payload = Encoding.UTF8.GetBytes(json);
        var datagram = new byte[5 + payload.Length];
        datagram[0] = 0x50;
        datagram[1] = 0x02;
        datagram[2] = 0x00;
        datagram[3] = 0x01;
        datagram[4] = 0xFF;
        payload.CopyTo(datagram, 5);
        return datagram;
    }
}