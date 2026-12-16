using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Fenxiang.Core.Protocol;

/// <summary>
/// Wi-Fi Direct GO bootstrapping payloads carried in header-33 Mode-2 requests.
///
/// The encoder is a 1:1 port of the reference Python mirror's P2P GO-info and
/// GATT bootstrap modules
/// (<c>encode_notify_start_p2p_request</c> / <c>encode_go_info_request</c>).
/// The decoder mirrors the same legacy GO text shape for the receive side.
/// Nothing here authenticates the peer or starts radio/listeners; every
/// credential is caller-supplied and never logged.
/// </summary>
public static class P2pCodec
{
    /// <summary>Header value used by the captured GoInfo/NotifyPeerToStartP2P requests.</summary>
    public const int GoInfoHeader = 33;

    /// <summary>Inner TLV kind of the NotifyPeerToStartP2P summary record.</summary>
    public const int NotifyStartP2pTag = 9;

    /// <summary>Local T2a request budget, in bytes, mirrored from the Python worker.</summary>
    public const int MaxRequestBytes = 512;

    private const int MaxSsidBytes = 32;
    private const int PassphraseBytes = 8;
    private const int MacBytes = 6;
    private static readonly byte[] Newline = { 0x0a };
    private static readonly byte[] Marker = { (byte)'#', (byte)'#' };
    private static readonly byte[] VersionMarker =
        Encoding.ASCII.GetBytes("##version:5##");

    /// <summary>
    /// Encodes the NotifyPeerToStartP2P request: Mode-2 plaintext is
    /// <c>Frame(9, uppercase ASCII hex of the six-byte summary)</c>.
    /// </summary>
    public static byte[] EncodeNotifyStartP2pRequest(
        ReadOnlySpan<byte> localSummary6,
        ReadOnlySpan<byte> context32,
        ReadOnlySpan<byte> seed16)
    {
        if (localSummary6.Length != 6)
            throw new ArgumentException(
                "Notify-start summary must contain six bytes", nameof(localSummary6));
        CheckModeTwoInputs(context32, seed16);

        var summaryHex = Convert.ToHexString(localSummary6);
        var body = Encoding.ASCII.GetBytes(summaryHex);
        var plain = CcmpCodec.EncodeFrame(new CcmpFrame(NotifyStartP2pTag, body));
        var wire = ControlCrypto.EncodeModeTwoControl(
            plain, context32.ToArray(), seed16.ToArray(), GoInfoHeader);
        if (wire.Length > MaxRequestBytes)
            throw new UnsupportedControlExchangeException(
                "Notify-start request exceeds the local request budget");
        return wire;
    }

    /// <summary>
    /// Serializes the legacy GO text exactly like <c>p2p.encode_go_info</c>.
    /// The caller must describe an actually running local GO/listener.
    /// </summary>
    public static byte[] EncodeGoInfoText(
        ReadOnlySpan<byte> ssid,
        ReadOnlySpan<byte> passphrase,
        ReadOnlySpan<byte> mac6,
        string ipv4,
        int channel,
        int port)
    {
        var canonicalIpv4 = ValidateGoInfo(
            ssid, passphrase, mac6, ipv4, channel, port);
        var frequency = FrequencyForChannel(channel);
        var macText = FormatMac(mac6);

        using var stream = new MemoryStream();
        WriteAscii(stream, canonicalIpv4);
        stream.Write(Marker);
        stream.Write(ssid);
        stream.Write(Newline);
        WriteAscii(stream, macText);
        stream.Write(Newline);
        stream.Write(passphrase);
        stream.Write(Newline);
        WriteAscii(stream, frequency.ToString(CultureInfo.InvariantCulture));
        stream.Write(VersionMarker);
        WriteAscii(stream, port.ToString(CultureInfo.InvariantCulture));
        return stream.ToArray();
    }

    /// <summary>
    /// Encodes the full GoInfo request as a header-33 Mode-2 control frame.
    /// </summary>
    public static byte[] EncodeGoInfoRequest(
        ReadOnlySpan<byte> ssid,
        ReadOnlySpan<byte> passphrase,
        ReadOnlySpan<byte> mac6,
        string ipv4,
        int channel,
        int port,
        ReadOnlySpan<byte> context32,
        ReadOnlySpan<byte> seed16)
    {
        CheckModeTwoInputs(context32, seed16);
        var text = EncodeGoInfoText(ssid, passphrase, mac6, ipv4, channel, port);
        var plain = CcmpCodec.EncodeFrame(new CcmpFrame(3, text));
        var wire = ControlCrypto.EncodeModeTwoControl(
            plain, context32.ToArray(), seed16.ToArray(), GoInfoHeader);
        if (wire.Length > MaxRequestBytes)
            throw new UnsupportedControlExchangeException(
                "GoInfo request exceeds the local request budget");
        return wire;
    }

    /// <summary>
    /// Strictly decodes a received header-33 GoInfo frame (plaintext or Mode-2).
    /// The returned <see cref="GoInfo"/> keeps credentials in memory only.
    /// </summary>
    public static GoInfo DecodeGoInfo(
        byte[] controlFrameBytes, ReadOnlySpan<byte> context32)
    {
        ArgumentNullException.ThrowIfNull(controlFrameBytes);
        if (context32.Length != 32)
            throw new ArgumentException(
                "Mode-2 decoding requires a negotiated 32-byte context",
                nameof(context32));

        var frame = CcmpCodec.DecodeControlFrame(controlFrameBytes);
        if (frame.Header != GoInfoHeader)
            throw new UnsupportedControlExchangeException(
                "GoInfo must use the captured header-33 envelope");

        var plain = DecryptGoInfoPayload(frame, context32.ToArray());
        IReadOnlyList<CcmpFrame> records;
        try
        {
            records = ControlCrypto.DecodeRecords(plain);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed GoInfo TLV records", ex);
        }

        if (records.Count != 1 || records[0].Type != 3)
            throw new UnsupportedControlExchangeException(
                "GoInfo must contain one kind-3 text record");
        return ParseGoInfoText(records[0].Body);
    }

    private static void CheckModeTwoInputs(
        ReadOnlySpan<byte> context32, ReadOnlySpan<byte> seed16)
    {
        if (context32.Length != 32)
            throw new ArgumentException(
                "GoInfo/notify request requires a 32-byte context", nameof(context32));
        if (seed16.Length != 16)
            throw new ArgumentException(
                "GoInfo/notify request requires a 16-byte seed", nameof(seed16));
    }

    private static byte[] DecryptGoInfoPayload(
        CcmpControlFrame frame, byte[] context32)
    {
        if (frame.Metadata.Type == 0 && frame.Metadata.Body.Length == 0)
            return frame.Payload;
        if (frame.Metadata.Type != 2)
            throw new UnsupportedControlExchangeException(
                "GoInfo must use plaintext or Mode-2 metadata");

        IReadOnlyList<CcmpFrame> metadata;
        try
        {
            metadata = ControlCrypto.DecodeRecords(frame.Metadata.Body);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed GoInfo Mode-2 metadata", ex);
        }

        if (metadata.Count != 1 || metadata[0].Type != 1 ||
            metadata[0].Body.Length != 16)
            throw new UnsupportedControlExchangeException(
                "Mode-2 GoInfo requires one inner type-1 16-byte seed");

        var seed16 = metadata[0].Body;
        var key = HMACSHA256.HashData(seed16.AsSpan(0, 8), context32);
        return ControlCrypto.AesCfb128(frame.Payload, key, seed16, decrypt: true);
    }

    private static GoInfo ParseGoInfoText(byte[] text)
    {
        var ipEnd = IndexOfSequence(text, Marker, 0);
        if (ipEnd < 1)
            throw MalformedGoInfo();

        var ipv4 = Encoding.ASCII.GetString(text, 0, ipEnd);
        if (!TryParseIpv4(ipv4, out var canonicalIpv4, out var address))
            throw MalformedGoInfo();
        if (IsForbiddenIpv4(address))
            throw MalformedGoInfo();

        var cursor = ipEnd + Marker.Length;
        var newline = IndexOfByte(text, Newline[0], cursor);
        if (newline < 0)
            throw MalformedGoInfo();
        var ssid = text[cursor..newline];
        cursor = newline + 1;

        newline = IndexOfByte(text, Newline[0], cursor);
        if (newline < 0)
            throw MalformedGoInfo();
        var macText = text[cursor..newline];
        cursor = newline + 1;

        newline = IndexOfByte(text, Newline[0], cursor);
        if (newline < 0)
            throw MalformedGoInfo();
        var passphrase = text[cursor..newline];
        cursor = newline + 1;

        var suffix = IndexOfSequence(text, VersionMarker, cursor);
        if (suffix < 0)
            throw MalformedGoInfo();
        var frequencyText = text[cursor..suffix];
        var portText = text[(suffix + VersionMarker.Length)..];

        if (ssid.Length is < 1 or > MaxSsidBytes || ContainsDelimiter(ssid))
            throw MalformedGoInfo();
        if (!TryParseMac(macText, out var mac6) || IsForbiddenMac(mac6))
            throw MalformedGoInfo();
        if (passphrase.Length != PassphraseBytes || !IsPrintableAscii(passphrase))
            throw MalformedGoInfo();
        if (!TryParseDecimal(frequencyText, allowNegative: true, out var frequency))
            throw MalformedGoInfo();
        if (!TryParseDecimal(portText, allowNegative: false, out var port) ||
            port is < 1 or > 65535)
            throw MalformedGoInfo();
        var channel = ChannelForFrequency(frequency);

        return new GoInfo(
            ssid.ToArray(),
            passphrase.ToArray(),
            mac6,
            canonicalIpv4,
            channel,
            port);
    }

    private static string ValidateGoInfo(
        ReadOnlySpan<byte> ssid,
        ReadOnlySpan<byte> passphrase,
        ReadOnlySpan<byte> mac6,
        string? ipv4,
        int channel,
        int port)
    {
        if (ssid.Length is < 1 or > MaxSsidBytes)
            throw new ArgumentException(
                "GO SSID must contain 1..32 bytes", nameof(ssid));
        if (passphrase.Length != PassphraseBytes)
            throw new ArgumentException(
                "GO passphrase must contain exactly eight bytes", nameof(passphrase));
        if (mac6.Length != MacBytes)
            throw new ArgumentException(
                "GO MAC must contain six bytes", nameof(mac6));
        if (ContainsDelimiter(ssid) || ContainsDelimiter(passphrase))
            throw new ArgumentException(
                "GO string contains a reserved delimiter");
        if (!IsPrintableAscii(passphrase))
            throw new ArgumentException(
                "GO passphrase must contain printable ASCII", nameof(passphrase));
        if (IsForbiddenMac(mac6))
            throw new ArgumentException(
                "GO MAC must be a nonzero unicast address", nameof(mac6));
        if (ipv4 is null)
            throw new ArgumentNullException(nameof(ipv4));
        if (!TryParseIpv4(ipv4, out var canonicalIpv4, out var address))
            throw new ArgumentException(
                "GO IPv4 address must be canonical dotted-quad text", nameof(ipv4));
        if (IsForbiddenIpv4(address))
            throw new ArgumentException(
                "GO IPv4 address cannot be used for a peer listener", nameof(ipv4));
        if (channel is < 0 or > 255)
            throw new ArgumentException(
                "GO channel must fit in one byte", nameof(channel));
        if (port is < 1 or > 65535)
            throw new ArgumentException(
                "GO listener port must fit in a nonzero uint16", nameof(port));
        return canonicalIpv4;
    }

    private static bool ContainsDelimiter(ReadOnlySpan<byte> value)
    {
        for (var index = 0; index < value.Length; index++)
        {
            if (value[index] is 0x00 or 0x0a or 0x0d)
                return true;
            if (index + 1 < value.Length && value[index] == (byte)'#' &&
                value[index + 1] == (byte)'#')
                return true;
        }
        return false;
    }

    private static bool IsPrintableAscii(ReadOnlySpan<byte> value)
    {
        foreach (var b in value)
        {
            if (b is < 0x20 or > 0x7e)
                return false;
        }
        return true;
    }

    private static bool IsForbiddenMac(ReadOnlySpan<byte> mac6)
    {
        var allZero = true;
        foreach (var b in mac6)
        {
            if (b != 0)
            {
                allZero = false;
                break;
            }
        }
        return allZero || (mac6[0] & 1) != 0;
    }

    private static bool IsForbiddenIpv4(ReadOnlySpan<byte> address)
        => (address[0] == 0 && address[1] == 0 && address[2] == 0 &&
            address[3] == 0)
           || address[0] == 127
           || address[0] is >= 224 and <= 239;

    private static int FrequencyForChannel(int channel)
        => channel is >= 1 and <= 13
            ? 2407 + (5 * channel)
            : channel is >= 34 and <= 165
                ? 5000 + (5 * channel)
                : -1;

    private static int ChannelForFrequency(int frequency)
    {
        if (frequency == -1)
            return 0;
        if (frequency is >= 2407 and <= 2472 && (frequency - 2407) % 5 == 0)
            return (frequency - 2407) / 5;
        if (frequency is >= 5170 and <= 5825 && (frequency - 5000) % 5 == 0)
            return (frequency - 5000) / 5;
        throw MalformedGoInfo();
    }

    private static string FormatMac(ReadOnlySpan<byte> mac6)
    {
        var hex = Convert.ToHexString(mac6).ToLowerInvariant();
        var chars = new char[17];
        for (var index = 0; index < 6; index++)
        {
            chars[index * 3] = hex[index * 2];
            chars[(index * 3) + 1] = hex[(index * 2) + 1];
            if (index < 5)
                chars[(index * 3) + 2] = ':';
        }
        return new string(chars);
    }

    private static bool TryParseMac(ReadOnlySpan<byte> text, out byte[] mac6)
    {
        mac6 = new byte[6];
        if (text.Length != 17)
            return false;
        for (var index = 0; index < 6; index++)
        {
            if (index < 5 && text[(index * 3) + 2] != (byte)':')
                return false;
            var high = HexValue(text[index * 3]);
            var low = HexValue(text[(index * 3) + 1]);
            if (high < 0 || low < 0)
                return false;
            mac6[index] = (byte)((high << 4) | low);
        }
        return true;
    }

    private static int HexValue(byte value)
    {
        if (value is >= (byte)'0' and <= (byte)'9')
            return value - '0';
        if (value is >= (byte)'a' and <= (byte)'f')
            return value - 'a' + 10;
        if (value is >= (byte)'A' and <= (byte)'F')
            return value - 'A' + 10;
        return -1;
    }

    private static bool TryParseIpv4(
        string text, out string canonical, out byte[] address)
    {
        canonical = string.Empty;
        address = new byte[4];
        var parts = text.Split('.');
        if (parts.Length != 4)
            return false;

        for (var index = 0; index < 4; index++)
        {
            var part = parts[index];
            if (part.Length is < 1 or > 3)
                return false;
            if (part.Length > 1 && part[0] == '0')
                return false;
            var value = 0;
            foreach (var c in part)
            {
                if (c is < '0' or > '9')
                    return false;
                value = (value * 10) + (c - '0');
            }
            if (value > 255)
                return false;
            address[index] = (byte)value;
        }

        canonical = string.Join(
            '.', address[0], address[1], address[2], address[3]);
        return true;
    }

    private static bool TryParseDecimal(
        ReadOnlySpan<byte> text, bool allowNegative, out int value)
    {
        value = 0;
        if (text.Length == 0)
            return false;
        var negative = text[0] == (byte)'-';
        var cursor = 0;
        if (negative)
        {
            if (!allowNegative || text.Length == 1)
                return false;
            cursor = 1;
        }

        var digits = text[cursor..];
        if (digits.Length == 0 || (digits.Length > 1 && digits[0] == (byte)'0'))
            return false;

        var magnitude = 0;
        foreach (var b in digits)
        {
            if (b is < (byte)'0' or > (byte)'9')
                return false;
            magnitude = (magnitude * 10) + (b - '0');
            if (magnitude > int.MaxValue)
                return false;
        }
        value = negative ? -magnitude : magnitude;
        return true;
    }

    private static int IndexOfByte(byte[] data, byte value, int start)
    {
        for (var index = start; index < data.Length; index++)
        {
            if (data[index] == value)
                return index;
        }
        return -1;
    }

    private static int IndexOfSequence(
        byte[] data, ReadOnlySpan<byte> needle, int start)
    {
        if (needle.Length == 0)
            return start;
        for (var index = start; index + needle.Length <= data.Length; index++)
        {
            if (data.AsSpan(index, needle.Length).SequenceEqual(needle))
                return index;
        }
        return -1;
    }

    private static void WriteAscii(Stream stream, string text)
        => stream.Write(Encoding.ASCII.GetBytes(text));

    /// <summary>Header value used by the Wi-Fi ability Mode-2 control exchange.</summary>
    public const int WifiAbilityHeader = 4;

    private static readonly int[] Channels24GhzTable =
        { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 };

    private static readonly int[] Channels5GhzTable =
        { 36, 40, 44, 48, 149, 153, 157, 161, 165 };

    /// <summary>
    /// Strictly decodes a received header-4 Wi-Fi ability frame (Mode-2 only).
    /// </summary>
    public static WifiAbilityInfo DecodeWifiAbility(
        byte[] controlFrameBytes, ReadOnlySpan<byte> context32)
    {
        ArgumentNullException.ThrowIfNull(controlFrameBytes);
        if (context32.Length != 32)
            throw new ArgumentException(
                "Mode-2 decoding requires a negotiated 32-byte context",
                nameof(context32));

        var frame = CcmpCodec.DecodeControlFrame(controlFrameBytes);
        if (frame.Header != WifiAbilityHeader)
            throw new UnsupportedControlExchangeException(
                "WifiAbility must use the header-4 envelope");

        var plain = DecryptGoInfoPayload(frame, context32.ToArray());
        IReadOnlyList<CcmpFrame> outer;
        try
        {
            outer = ControlCrypto.DecodeRecords(plain);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed WifiAbility outer records", ex);
        }

        if (outer.Count != 1 || outer[0].Type != 1)
            throw new UnsupportedControlExchangeException(
                "WifiAbility must contain one kind-1 outer record");

        var outerBody = outer[0].Body;
        var cursor = 0;
        var first = CcmpCodec.DecodeEa(outerBody, cursor, out cursor)
            ?? throw new UnsupportedControlExchangeException(
                "WifiAbility outer record is missing its leading property");
        int commonResourceAbility;
        int channelType;
        if (first == 101)
        {
            // Captured shape: 101, common resource ability, channel type.
            commonResourceAbility =
                CcmpCodec.DecodeEa(outerBody, cursor, out cursor)
                ?? throw new UnsupportedControlExchangeException(
                    "WifiAbility is missing the common resource ability");
            channelType = CcmpCodec.DecodeEa(outerBody, cursor, out cursor)
                ?? throw new UnsupportedControlExchangeException(
                    "WifiAbility is missing the channel type");
        }
        else
        {
            // The 101 prefix is optional; the leading EA is the channel type
            // and the cursor already points at the inner Type == 3 record.
            commonResourceAbility = 0;
            channelType = first;
        }

        IReadOnlyList<CcmpFrame> inner;
        try
        {
            inner = ControlCrypto.DecodeRecords(outerBody[cursor..]);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed WifiAbility inner records", ex);
        }

        if (inner.Count != 1 || inner[0].Type != 3)
            throw new UnsupportedControlExchangeException(
                "WifiAbility must contain one kind-3 inner record");

        var body = inner[0].Body;
        var properties = new List<KeyValuePair<int, int>>();
        var channels24 = new List<int>();
        var channels5 = new List<int>();
        var hasPeer = false;
        byte peerFlags = 0;
        var innerCursor = 0;

        while (innerCursor < body.Length)
        {
            var id = CcmpCodec.DecodeEa(body, innerCursor, out innerCursor)
                ?? throw new UnsupportedControlExchangeException(
                    "WifiAbility inner record has a truncated identifier");

            if (id == 13)
            {
                if (innerCursor + 14 > body.Length ||
                    body[innerCursor] != 0x0d)
                    throw new UnsupportedControlExchangeException(
                        "WifiAbility peer summary is malformed");
                peerFlags = body[innerCursor + 13];
                // Skip marker, the 12 summary bytes, and the flags byte.
                innerCursor += 14;
                hasPeer = true;
                continue;
            }

            var value = CcmpCodec.DecodeEa(body, innerCursor, out innerCursor)
                ?? throw new UnsupportedControlExchangeException(
                    "WifiAbility inner record has a truncated value");
            properties.Add(new KeyValuePair<int, int>(id, value));
            if (id == 5)
                AddChannelBits(value, Channels5GhzTable, channels5);
            else if (id == 12)
                AddChannelBits(value, Channels24GhzTable, channels24);
        }

        if (!hasPeer)
            throw new UnsupportedControlExchangeException(
                "WifiAbility is missing the peer summary record");

        return new WifiAbilityInfo(
            commonResourceAbility,
            channelType,
            properties,
            channels24,
            channels5,
            peerFlags);
    }

    /// <summary>
    /// Encodes the header-4 Wi-Fi ability request as a Mode-2 control frame.
    /// </summary>
    public static byte[] EncodeWifiAbilityRequest(
        ReadOnlySpan<byte> localSummary6,
        ReadOnlySpan<byte> peerSummary6,
        int actualRole,
        int expectRole,
        int prop15Value,
        byte peerFlags,
        ReadOnlySpan<byte> context32,
        ReadOnlySpan<byte> seed16,
        int commonResourceAbility = 0x0ae5,
        int channelType = 3)
    {
        if (localSummary6.Length != 6)
            throw new ArgumentException(
                "Local summary must contain six bytes", nameof(localSummary6));
        if (peerSummary6.Length != 6)
            throw new ArgumentException(
                "Peer summary must contain six bytes", nameof(peerSummary6));
        CheckModeTwoInputs(context32, seed16);

        using var innerStream = new MemoryStream();
        WriteEaPair(innerStream, 14, 0);
        WriteEaPair(innerStream, 15, prop15Value);
        WriteEaPair(innerStream, 1, 0);
        WriteEaPair(innerStream, 2, 0);
        WriteEaPair(innerStream, 3, 1);
        WriteEaPair(innerStream, 4, 1);
        WriteEaPair(innerStream, 6, 1);
        WriteEaPair(innerStream, 12, 0x1fff);
        WriteEaPair(innerStream, 5, 0x1ff);
        WriteEaPair(innerStream, 7, 0);
        WriteEaPair(innerStream, 9, actualRole);
        WriteEaPair(innerStream, 11, 0);
        WriteEaPair(innerStream, 10, expectRole);
        WriteEaPair(innerStream, 17, 1);
        WriteEaPair(innerStream, 18, 0);
        innerStream.Write(CcmpCodec.EncodeEa(13));
        innerStream.WriteByte(0x0d);
        innerStream.Write(localSummary6);
        innerStream.Write(peerSummary6);
        innerStream.WriteByte(peerFlags);

        var innerFrame = CcmpCodec.EncodeFrame(
            new CcmpFrame(3, innerStream.ToArray()));

        using var outerStream = new MemoryStream();
        outerStream.Write(CcmpCodec.EncodeEa(101));
        outerStream.Write(CcmpCodec.EncodeEa(commonResourceAbility));
        outerStream.Write(CcmpCodec.EncodeEa(channelType));
        outerStream.Write(innerFrame);

        var plain = CcmpCodec.EncodeFrame(
            new CcmpFrame(1, outerStream.ToArray()));
        return ControlCrypto.EncodeModeTwoControl(
            plain, context32.ToArray(), seed16.ToArray(), WifiAbilityHeader);
    }

    /// <summary>
    /// Encodes the header-4 AP-conflict acknowledgement as a Mode-2 control frame.
    /// </summary>
    public static byte[] EncodeApConflictAck(
        ReadOnlySpan<byte> context32, ReadOnlySpan<byte> seed16)
    {
        CheckModeTwoInputs(context32, seed16);

        using var bodyStream = new MemoryStream();
        bodyStream.Write(CcmpCodec.EncodeEa(3));
        bodyStream.Write(CcmpCodec.EncodeEa(2));
        var plain = CcmpCodec.EncodeFrame(
            new CcmpFrame(2, bodyStream.ToArray()));
        return ControlCrypto.EncodeModeTwoControl(
            plain, context32.ToArray(), seed16.ToArray(), WifiAbilityHeader);
    }

    /// <summary>
    /// Best-effort, never-throwing description of a control frame. Never emits
    /// SSID bytes, passphrases, or MAC addresses.
    /// </summary>
    public static string DescribeControlFrame(
        byte[] controlFrameBytes, ReadOnlySpan<byte> context32)
    {
        try
        {
            var frame = CcmpCodec.DecodeControlFrame(controlFrameBytes);
            var plain = context32.Length == 32 && frame.Metadata.Type == 2
                ? DecryptGoInfoPayload(frame, context32.ToArray())
                : frame.Payload;

            IReadOnlyList<CcmpFrame> records;
            try
            {
                records = ControlCrypto.DecodeRecords(plain);
            }
            catch (CcmpException)
            {
                return $"header={frame.Header} meta={frame.Metadata.Type} plain_len={plain.Length} types=[]";
            }

            var typeParts = new List<string>(records.Count);
            foreach (var record in records)
                typeParts.Add(record.Type.ToString(CultureInfo.InvariantCulture));
            var types = string.Join(",", typeParts);

            if (frame.Header == WifiAbilityHeader)
            {
                string? strictError = null;
                try
                {
                    var ability =
                        DecodeWifiAbility(controlFrameBytes, context32);
                    return $"header={frame.Header} meta={frame.Metadata.Type} types=[{types}] {ability}";
                }
                catch (UnsupportedControlExchangeException ex)
                {
                    // Keep the message for the loose header-4 fallback.
                    strictError = ex.Message;
                }
                catch (ArgumentException ex)
                {
                    // Keep the message for the loose header-4 fallback.
                    strictError = ex.Message;
                }

                if (strictError is not null &&
                    records.Count == 1 && records[0].Type == 2)
                {
                    var eas = new List<string>();
                    var eaBody = records[0].Body;
                    var eaCursor = 0;
                    while (eaCursor < eaBody.Length)
                    {
                        int? value;
                        try
                        {
                            value = CcmpCodec.DecodeEa(
                                eaBody, eaCursor, out eaCursor);
                        }
                        catch (Exception)
                        {
                            break;
                        }
                        if (value is null)
                            break;
                        eas.Add(value.Value.ToString(
                            CultureInfo.InvariantCulture));
                    }
                    return $"header={frame.Header} meta={frame.Metadata.Type} types=[{types}] plain_len={plain.Length} ea=[{string.Join(",", eas)}]";
                }

                if (strictError is not null &&
                    records.Count == 1 && records[0].Type == 1)
                {
                    var loose = DescribeWifiAbilityLoose(
                        records[0].Body, strictError);
                    return $"header={frame.Header} meta={frame.Metadata.Type} types=[{types}] plain_len={plain.Length} {loose}";
                }
                // Fall through to the generic description for other shapes.
            }

            if (frame.Header == GoInfoHeader &&
                records.Count == 1 &&
                records[0].Type is 3 or 10)
            {
                var info = ParseGoInfoText(records[0].Body);
                return $"header={frame.Header} meta={frame.Metadata.Type} tag={records[0].Type} GoInfo(ipv4={info.Ipv4}, channel={info.Channel}, port={info.Port}, ssid_bytes={info.Ssid.Length}, pass_bytes={info.Passphrase.Length})";
            }

            return $"header={frame.Header} meta={frame.Metadata.Type} plain_len={plain.Length} types=[{types}]";
        }
        catch (Exception ex)
        {
            return $"raw_len={controlFrameBytes?.Length ?? 0} err={ex.GetType().Name}";
        }
    }

    private static string DescribeWifiAbilityLoose(
        byte[] outerBody, string strictErr)
    {
        // The strict decoder expects one property-101 prefix; real devices may
        // send any other leading EA sequence. Only a leading 101 indicates the
        // captured three-EA prefix; otherwise the first EA is already the
        // channel type and the rest is the inner Type == 3 record.
        var prefix = new List<string>();
        var cursor = 0;
        int? first = null;
        try
        {
            first = CcmpCodec.DecodeEa(outerBody, cursor, out cursor);
        }
        catch (Exception)
        {
            first = null;
        }

        if (first is not null)
        {
            prefix.Add(first.Value.ToString(CultureInfo.InvariantCulture));
            if (first.Value == 101)
            {
                // Record up to two more prefix EAs after the 101 (total three).
                for (var index = 1; index < 3 && cursor < outerBody.Length; index++)
                {
                    int? value;
                    try
                    {
                        value = CcmpCodec.DecodeEa(
                            outerBody, cursor, out cursor);
                    }
                    catch (Exception)
                    {
                        break;
                    }
                    if (value is null)
                        break;
                    prefix.Add(
                        value.Value.ToString(CultureInfo.InvariantCulture));
                }
            }
        }

        var inner = new List<string>();
        var props = new List<string>();
        try
        {
            var records = ControlCrypto.DecodeRecords(outerBody[cursor..]);
            foreach (var record in records)
            {
                if (record.Type != 3)
                    continue;

                var body = record.Body;
                var innerCursor = 0;
                while (innerCursor < body.Length)
                {
                    var id = CcmpCodec.DecodeEa(
                        body, innerCursor, out innerCursor);
                    if (id is null)
                        break;

                    if (id == 13)
                    {
                        if (body.Length - innerCursor < 14)
                        {
                            inner.Add(
                                $"13=(rem={body.Length - innerCursor})");
                            break;
                        }
                        // Marker plus the 12 summary bytes and flags byte.
                        // Never print the summary (device/MAC) bytes.
                        inner.Add(
                            $"13=(marker=0x{body[innerCursor]:x2},flags=0x{body[innerCursor + 13]:x2})");
                        innerCursor += 14;
                        continue;
                    }

                    var value = CcmpCodec.DecodeEa(
                        body, innerCursor, out innerCursor);
                    if (value is null)
                    {
                        props.Add($"{id}=?");
                        break;
                    }
                    props.Add($"{id}={value}");
                }
            }
        }
        catch (CcmpException)
        {
            // Keep whatever prefix/properties were readable.
        }

        return $"prefix=[{string.Join(",", prefix)}] inner=[{string.Join(",", inner)}] props=[{string.Join(",", props)}] strict_err={strictErr}";
    }

    private static void WriteEaPair(Stream stream, int id, int value)
    {
        stream.Write(CcmpCodec.EncodeEa(id));
        stream.Write(CcmpCodec.EncodeEa(value));
    }

    private static void AddChannelBits(
        int mask, int[] table, List<int> channels)
    {
        for (var index = 0; index < table.Length; index++)
        {
            if ((mask & (1 << index)) != 0)
                channels.Add(table[index]);
        }
    }

    private static UnsupportedControlExchangeException MalformedGoInfo()
        => new("GoInfo text is malformed");
}

/// <summary>
/// Validated GoInfo credentials for an in-memory receive session. This is not
/// authentication; <see cref="ToString"/> deliberately omits credential bytes.
/// </summary>
public sealed record GoInfo(
    byte[] Ssid,
    byte[] Passphrase,
    byte[] Mac6,
    string Ipv4,
    int Channel,
    int Port)
{
    public override string ToString()
        => "GoInfo(ssid_bytes=" + Ssid.Length
           + ", passphrase_bytes=" + Passphrase.Length
           + ", mac=" + Convert.ToHexString(Mac6).ToLowerInvariant()
           + ", ipv4=" + Ipv4
           + ", channel=" + Channel
           + ", port=" + Port
           + ")";
}

/// <summary>
/// Parsed Wi-Fi ability advertised by the peer. <see cref="ToString"/>
/// deliberately omits any credential or hardware identifiers.
/// </summary>
public sealed record WifiAbilityInfo(
    int CommonResourceAbility,
    int ChannelType,
    IReadOnlyList<KeyValuePair<int, int>> Properties,
    IReadOnlyList<int> Channels24Ghz,
    IReadOnlyList<int> Channels5Ghz,
    byte PeerFlags)
{
    private const byte Support5GFlag = 0x80;
    private const byte PcFlag = 0x40;
    private const byte PcRequestFlag = 0x20;

    public bool IsSupport5G => (PeerFlags & Support5GFlag) != 0;

    public bool IsPc => (PeerFlags & PcFlag) != 0;

    public bool IsPcRequest => (PeerFlags & PcRequestFlag) != 0;

    public override string ToString()
        => $"WifiAbility(common=0x{CommonResourceAbility:x}, chType={ChannelType}, 5g={IsSupport5G}, pc={IsPc}, pcReq={IsPcRequest}, flags=0x{PeerFlags:x2}, ch24=[{string.Join(",", Channels24Ghz)}], ch5=[{string.Join(",", Channels5Ghz)}], props=[{string.Join(",", Properties.Select(p => $"{p.Key}={p.Value}"))}])";
}
