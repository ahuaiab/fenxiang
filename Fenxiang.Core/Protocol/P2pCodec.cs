using System.Globalization;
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
