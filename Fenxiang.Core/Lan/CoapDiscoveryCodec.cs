// SPDX-License-Identifier: MIT
// Clean-room implementation, BCL only.

using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Fenxiang.Core.Lan;

/// <summary>
/// A peer discovered through the LAN CoAP discovery exchange.
/// </summary>
public sealed record LanDiscoveredPeer(string DeviceId, string DeviceName, string WlanIp, int Port, int DeviceType, long CapabilityBits, DateTimeOffset LastSeenUtc);

/// <summary>
/// Encodes and decodes the RFC 7252 (CoAP) unicast discovery messages used by
/// Huawei share devices.
/// </summary>
public static class CoapDiscoveryCodec
{
    /// <summary>Default CoAP discovery port.</summary>
    public const int DefaultPort = 5684;

    /// <summary>Device type value reported by a PC.</summary>
    public const int DeviceTypePc = 12;

    /// <summary>Capability bit indicating that sharing is supported.</summary>
    public const long ShareCapabilityBit = 256;

    /// <summary>Capability bitmap advertised by this client by default.</summary>
    public const long DefaultLocalCapabilityBits = 455;

    private const byte CoapHeader = 0x50; // Version 1, NON, token length 0.
    private const byte ConfirmableHeader = 0x42; // Version 1, CON, token length 2.
    private const byte CoapPost = 0x02;
    private const byte PayloadMarker = 0xFF;
    private const int UriHostOptionNumber = 3;
    private const int UriPathOptionNumber = 11;
    private const int ContentFormatOptionNumber = 12;
    private const int ContentFormatApplicationJson = 50;
    private const string DiscoverUriPath = "device_discover";

    /// <summary>
    /// Builds a CoAP NON POST /device_discover request carrying the JSON
    /// discovery body.
    /// </summary>
    public static byte[] BuildDiscoverPacket(
        string deviceId,
        string deviceName,
        string localWlanIp,
        ushort messageId,
        long capabilityBits = DefaultLocalCapabilityBits,
        int deviceType = DeviceTypePc,
        int listenPort = DefaultPort,
        int seqNo = 1,
        bool announceMode = true)
    {
        ArgumentNullException.ThrowIfNull(deviceId);
        ArgumentNullException.ThrowIfNull(deviceName);
        ArgumentNullException.ThrowIfNull(localWlanIp);

        if (listenPort is < 1 or > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(
                nameof(listenPort),
                listenPort,
                "The listen port must be between 1 and 65535.");
        }

        (string deviceIdJson, string udid) = NormalizeDeviceId(deviceId);
        string summaryHex = ComputeSummaryHex(udid);

        byte[] payload = BuildJsonPayload(
            deviceIdJson,
            deviceName,
            localWlanIp,
            capabilityBits,
            deviceType,
            listenPort,
            seqNo,
            announceMode,
            summaryHex);
        var datagram = new List<byte>(64 + payload.Length);

        datagram.Add(announceMode ? CoapHeader : ConfirmableHeader);
        datagram.Add(CoapPost);
        datagram.Add((byte)(messageId >> 8));
        datagram.Add((byte)(messageId & 0xFF));

        if (!announceMode)
        {
            // Confirmable response: fixed two-byte token.
            datagram.Add(0x11);
            datagram.Add(0x22);
        }

        if (announceMode)
        {
            // Option 3 (Uri-Host) from option number 0, then Uri-Path (delta 8).
            WriteOption(datagram, UriHostOptionNumber, Encoding.ASCII.GetBytes(localWlanIp));
            WriteOption(
                datagram,
                UriPathOptionNumber - UriHostOptionNumber,
                Encoding.UTF8.GetBytes(DiscoverUriPath));
        }
        else
        {
            // Option 11 (Uri-Path) from option number 0.
            WriteOption(datagram, UriPathOptionNumber, Encoding.UTF8.GetBytes(DiscoverUriPath));
        }

        // Option 12 (Content-Format) follows option 11; value 50 = application/json.
        WriteOption(
            datagram,
            ContentFormatOptionNumber - UriPathOptionNumber,
            new byte[] { 0x00, (byte)ContentFormatApplicationJson });

        datagram.Add(PayloadMarker);
        datagram.AddRange(payload);

        return datagram.ToArray();
    }

    /// <summary>Builds the empty CoAP ACK for a confirmable message.</summary>
    public static byte[] BuildAckPacket(ushort messageId)
        => new byte[] { 0x60, 0x00, (byte)(messageId >> 8), (byte)(messageId & 0xFF) };

    /// <summary>
    /// Tries to decode a CoAP discovery datagram. Malformed or unexpected
    /// input yields <see langword="false"/> instead of throwing.
    /// </summary>
    public static bool TryParseDiscoverPacket(
        ReadOnlySpan<byte> datagram,
        IPAddress? remoteIp,
        out LanDiscoveredPeer? peer)
        => TryParseDiscoverPacket(datagram, remoteIp, out peer, out _, out _);

    /// <summary>
    /// Tries to decode a CoAP discovery datagram and also reports whether the
    /// message was confirmable (CON) and its 16-bit message id.
    /// </summary>
    public static bool TryParseDiscoverPacket(
        ReadOnlySpan<byte> datagram,
        IPAddress? remoteIp,
        out LanDiscoveredPeer? peer,
        out bool isConfirmable,
        out ushort messageId)
    {
        peer = null;
        isConfirmable = false;
        messageId = 0;

        try
        {
            if (datagram.Length < 4)
            {
                return false;
            }

            byte firstByte = datagram[0];
            if ((firstByte >> 6) != 1)
            {
                // Only CoAP version 1 is understood.
                return false;
            }

            isConfirmable = ((firstByte >> 4) & 0x03) == 0;
            messageId = (ushort)((datagram[2] << 8) | datagram[3]);

            int tokenLength = firstByte & 0x0F;
            if (tokenLength > 8)
            {
                // Token lengths 9-15 are reserved by RFC 7252.
                return false;
            }

            int offset = 4 + tokenLength;
            if (offset > datagram.Length)
            {
                return false;
            }

            ReadOnlySpan<byte> payload = default;
            bool payloadMarkerFound = false;
            int optionNumber = 0;

            while (offset < datagram.Length)
            {
                byte optionHeader = datagram[offset++];
                if (optionHeader == PayloadMarker)
                {
                    payload = datagram[offset..];
                    payloadMarkerFound = true;
                    break;
                }

                if (!TryReadOptionField(datagram, ref offset, optionHeader >> 4, out int delta))
                {
                    return false;
                }

                if (!TryReadOptionField(datagram, ref offset, optionHeader & 0x0F, out int length))
                {
                    return false;
                }

                optionNumber += delta;
                if (optionNumber > ushort.MaxValue)
                {
                    return false;
                }

                if (length > datagram.Length - offset)
                {
                    return false;
                }

                offset += length;
            }

            if (!payloadMarkerFound || payload.Length == 0)
            {
                return false;
            }

            payload = TrimPayload(payload);
            if (payload.Length == 0)
            {
                return false;
            }

            using JsonDocument document = JsonDocument.Parse(payload.ToArray());
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            string? deviceId = GetString(root, "deviceId");
            if (string.IsNullOrWhiteSpace(deviceId))
            {
                return false;
            }

            string deviceName = GetString(root, "devicename", "deviceName")?.Trim() ?? string.Empty;
            string? wlanIp = GetString(root, "wlanIp", "wlanip");
            string effectiveWlanIp = string.IsNullOrWhiteSpace(wlanIp)
                ? remoteIp?.ToString() ?? string.Empty
                : wlanIp.Trim();

            long rawDeviceType = GetInt64(root, "type");
            int deviceType = rawDeviceType is >= int.MinValue and <= int.MaxValue ? (int)rawDeviceType : 0;

            int port = DefaultPort;
            if (TryGetProperty(root, new[] { "serviceData" }, out JsonElement serviceDataElement) &&
                serviceDataElement.ValueKind == JsonValueKind.String &&
                TryParseServiceDataPort(serviceDataElement.GetString(), out int serviceDataPort))
            {
                port = serviceDataPort;
            }
            else
            {
                long portValue = GetInt64(root, "port");
                if (portValue is > 0 and <= ushort.MaxValue)
                {
                    port = (int)portValue;
                }
            }

            long capabilityBits = GetCapabilityBits(root);

            peer = new LanDiscoveredPeer(
                deviceId.Trim(),
                deviceName,
                effectiveWlanIp,
                port,
                deviceType,
                capabilityBits,
                DateTimeOffset.UtcNow);

            return true;
        }
        catch (Exception)
        {
            // Malformed packets must never escape as exceptions.
            peer = null;
            isConfirmable = false;
            messageId = 0;
            return false;
        }
    }

    private static byte[] BuildJsonPayload(
        string deviceId,
        string deviceName,
        string localWlanIp,
        long capabilityBits,
        int deviceType,
        int listenPort,
        int seqNo,
        bool announceMode,
        string summaryHex)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("deviceId", deviceId);
            writer.WriteString("devicename", deviceName);
            writer.WriteNumber("type", deviceType);
            writer.WriteString("hicomversion", string.Empty);
            writer.WriteNumber("mode", announceMode ? 1 : 10);
            writer.WriteString("deviceHash", string.Empty);
            writer.WriteString("serviceData", $"port:{listenPort},");
            writer.WriteString(
                "extendServiceData",
                $"summary:{summaryHex},nbVer:9,OH:1,icon:1,abl:31,rssi:-58");
            writer.WriteString("wlanIp", localWlanIp);
            writer.WriteStartArray("capabilityBitmap");
            writer.WriteNumberValue(capabilityBits);
            writer.WriteEndArray();
            writer.WriteNumber("bType", 5);
            writer.WriteNumber("seqNo", seqNo);
            writer.WriteString("coapUri", $"coap://{localWlanIp}/device_discover");
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    /// <summary>
    /// NStackX expects the <c>deviceId</c> JSON value to be a serialized UDID
    /// object. Plain ids are wrapped as <c>{"UDID":"..."}</c>; ids that already
    /// start with <c>{</c> are treated as pre-serialized and used unchanged.
    /// </summary>
    private static (string DeviceIdJson, string Udid) NormalizeDeviceId(string deviceId)
    {
        if (deviceId.StartsWith('{'))
        {
            return (deviceId, ExtractUdid(deviceId));
        }

        return (JsonSerializer.Serialize(new { UDID = deviceId }), deviceId);
    }

    private static string ExtractUdid(string deviceIdJson)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(deviceIdJson);
            if (document.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (document.RootElement.TryGetProperty("UDID", out JsonElement exact) &&
                    exact.ValueKind == JsonValueKind.String)
                {
                    return exact.GetString() ?? deviceIdJson;
                }

                foreach (JsonProperty property in document.RootElement.EnumerateObject())
                {
                    if (string.Equals(property.Name, "UDID", StringComparison.OrdinalIgnoreCase) &&
                        property.Value.ValueKind == JsonValueKind.String)
                    {
                        return property.Value.GetString() ?? deviceIdJson;
                    }
                }
            }
        }
        catch (JsonException)
        {
            // Fall back to the raw value; hashing must stay deterministic.
        }

        return deviceIdJson;
    }

    private static string ComputeSummaryHex(string udid)
        => Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(udid)));

    /// <summary>
    /// Extracts the <c>port:&lt;number&gt;</c> entry from an NStackX
    /// <c>serviceData</c> value such as <c>"port:36011,"</c>.
    /// </summary>
    private static bool TryParseServiceDataPort(string? serviceData, out int port)
    {
        port = 0;
        if (string.IsNullOrEmpty(serviceData))
        {
            return false;
        }

        const string Marker = "port:";
        int markerIndex = serviceData.IndexOf(Marker, StringComparison.OrdinalIgnoreCase);
        if (markerIndex < 0)
        {
            return false;
        }

        int start = markerIndex + Marker.Length;
        int end = start;
        while (end < serviceData.Length && char.IsAsciiDigit(serviceData[end]))
        {
            end++;
        }

        if (end == start)
        {
            return false;
        }

        // The number must terminate at a separator or the end of the value.
        if (end < serviceData.Length && serviceData[end] != ',' && serviceData[end] != ';' && serviceData[end] != ' ')
        {
            return false;
        }

        if (!int.TryParse(
                serviceData.AsSpan(start, end - start),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out int parsed))
        {
            return false;
        }

        if (parsed is < 1 or > ushort.MaxValue)
        {
            return false;
        }

        port = parsed;
        return true;
    }

    private static void WriteOption(List<byte> datagram, int delta, byte[] value)
    {
        int length = value.Length;

        int deltaNibble;
        int deltaExtension;
        int deltaExtensionBytes;
        if (delta < 13)
        {
            deltaNibble = delta;
            deltaExtension = 0;
            deltaExtensionBytes = 0;
        }
        else if (delta < 269)
        {
            deltaNibble = 13;
            deltaExtension = delta - 13;
            deltaExtensionBytes = 1;
        }
        else
        {
            deltaNibble = 14;
            deltaExtension = delta - 269;
            deltaExtensionBytes = 2;
        }

        int lengthNibble;
        int lengthExtension;
        int lengthExtensionBytes;
        if (length < 13)
        {
            lengthNibble = length;
            lengthExtension = 0;
            lengthExtensionBytes = 0;
        }
        else if (length < 269)
        {
            lengthNibble = 13;
            lengthExtension = length - 13;
            lengthExtensionBytes = 1;
        }
        else
        {
            lengthNibble = 14;
            lengthExtension = length - 269;
            lengthExtensionBytes = 2;
        }

        datagram.Add((byte)((deltaNibble << 4) | lengthNibble));

        if (deltaExtensionBytes == 1)
        {
            datagram.Add((byte)deltaExtension);
        }
        else if (deltaExtensionBytes == 2)
        {
            datagram.Add((byte)(deltaExtension >> 8));
            datagram.Add((byte)deltaExtension);
        }

        if (lengthExtensionBytes == 1)
        {
            datagram.Add((byte)lengthExtension);
        }
        else if (lengthExtensionBytes == 2)
        {
            datagram.Add((byte)(lengthExtension >> 8));
            datagram.Add((byte)lengthExtension);
        }

        datagram.AddRange(value);
    }

    private static bool TryReadOptionField(
        ReadOnlySpan<byte> datagram,
        ref int offset,
        int nibble,
        out int value)
    {
        switch (nibble)
        {
            case 13:
                if (offset >= datagram.Length)
                {
                    value = 0;
                    return false;
                }

                value = datagram[offset++] + 13;
                return true;

            case 14:
                if (offset + 1 >= datagram.Length)
                {
                    value = 0;
                    return false;
                }

                value = ((datagram[offset] << 8) | datagram[offset + 1]) + 269;
                offset += 2;
                return true;

            case 15:
                // Reserved option field value.
                value = 0;
                return false;

            default:
                value = nibble;
                return true;
        }
    }

    private static ReadOnlySpan<byte> TrimPayload(ReadOnlySpan<byte> payload)
    {
        int end = payload.Length;
        while (end > 0)
        {
            byte last = payload[end - 1];
            if (last != 0 && last != (byte)' ' && last != (byte)'\r' && last != (byte)'\n' && last != (byte)'\t')
            {
                break;
            }

            end--;
        }

        return payload[..end];
    }

    private static long GetCapabilityBits(JsonElement root)
    {
        if (!TryGetProperty(root, new[] { "capabilityBitmap", "capabilityBitMap" }, out JsonElement element))
        {
            return 0;
        }

        if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in element.EnumerateArray())
            {
                long value = ToInt64(item);
                if (value != 0)
                {
                    return value;
                }
            }

            return 0;
        }

        return ToInt64(element);
    }

    private static string? GetString(JsonElement root, params string[] names)
    {
        if (!TryGetProperty(root, names, out JsonElement element))
        {
            return null;
        }

        return element.ValueKind switch
        {
            JsonValueKind.String => element.GetString(),
            JsonValueKind.Number => element.GetRawText(),
            _ => null,
        };
    }

    private static long GetInt64(JsonElement root, params string[] names)
    {
        return TryGetProperty(root, names, out JsonElement element) ? ToInt64(element) : 0;
    }

    private static long ToInt64(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Number && element.TryGetInt64(out long number))
        {
            return number;
        }

        if (element.ValueKind == JsonValueKind.String &&
            long.TryParse(element.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed))
        {
            return parsed;
        }

        return 0;
    }

    private static bool TryGetProperty(JsonElement root, string[] names, out JsonElement value)
    {
        foreach (string name in names)
        {
            if (root.TryGetProperty(name, out value))
            {
                return true;
            }
        }

        // Fall back to a case-insensitive scan to tolerate vendor casing.
        foreach (JsonProperty property in root.EnumerateObject())
        {
            foreach (string name in names)
            {
                if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    value = property.Value;
                    return true;
                }
            }
        }

        value = default;
        return false;
    }
}
