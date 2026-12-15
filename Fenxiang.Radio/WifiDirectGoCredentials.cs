using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Fenxiang.Radio;

/// <summary>
/// In-memory Wi-Fi Direct Group Owner credentials produced by
/// <see cref="WifiDirectGoHost"/>. The byte arrays are defensive copies and are
/// consumed directly by <c>P2pCodec.EncodeGoInfoText</c>.
///
/// <see cref="ToString"/> deliberately redacts the SSID, passphrase and MAC.
/// </summary>
public sealed class WifiDirectGoCredentials
{
    public WifiDirectGoCredentials(
        byte[] mac6,
        byte[] ssid,
        byte[] passphrase,
        string ipv4,
        int channel)
    {
        ArgumentNullException.ThrowIfNull(mac6);
        ArgumentNullException.ThrowIfNull(ssid);
        ArgumentNullException.ThrowIfNull(passphrase);
        ArgumentNullException.ThrowIfNull(ipv4);

        if (mac6.Length != 6)
            throw new ArgumentException("GO MAC must contain six bytes.", nameof(mac6));

        var nonzero = false;
        foreach (var b in mac6)
            nonzero |= b != 0;
        if (!nonzero || (mac6[0] & 1) != 0)
            throw new ArgumentException("GO MAC must be a nonzero unicast address.", nameof(mac6));

        if (ssid.Length is < 1 or > 32)
            throw new ArgumentException("GO SSID must contain 1..32 UTF-8 bytes.", nameof(ssid));
        foreach (var b in ssid)
        {
            if (b is 0x00 or 0x0A or 0x0D)
                throw new ArgumentException("GO SSID contains a reserved delimiter.", nameof(ssid));
        }

        if (passphrase.Length is < 8 or > 63)
            throw new ArgumentException("GO passphrase must contain 8..63 bytes.", nameof(passphrase));
        foreach (var b in passphrase)
        {
            if (b is < 0x20 or > 0x7E)
                throw new ArgumentException("GO passphrase must contain printable ASCII.", nameof(passphrase));
        }

        if (!IPAddress.TryParse(ipv4, out var parsed) ||
            parsed.AddressFamily != AddressFamily.InterNetwork ||
            !string.Equals(parsed.ToString(), ipv4, StringComparison.Ordinal))
        {
            throw new ArgumentException("GO IPv4 must be canonical dotted-quad text.", nameof(ipv4));
        }

        if (channel is < 1 or > 255)
            throw new ArgumentException("GO channel must fit in one byte.", nameof(channel));

        Mac6 = (byte[])mac6.Clone();
        Ssid = (byte[])ssid.Clone();
        Passphrase = (byte[])passphrase.Clone();
        Ipv4 = ipv4;
        Channel = channel;
    }

    /// <summary>Six-byte GO virtual-adapter MAC address, in wire order.</summary>
    public byte[] Mac6 { get; }

    /// <summary>GO SSID as UTF-8 bytes.</summary>
    public byte[] Ssid { get; }

    /// <summary>GO passphrase as printable ASCII bytes.</summary>
    public byte[] Passphrase { get; }

    /// <summary>GO IPv4 address (the host uses <c>192.168.137.1</c>).</summary>
    public string Ipv4 { get; }

    /// <summary>GO channel (the host uses 149).</summary>
    public int Channel { get; }

    public override string ToString()
        => $"WifiDirectGoCredentials {{ Ipv4 = {Ipv4}, Channel = {Channel}, credentials = redacted }}";
}