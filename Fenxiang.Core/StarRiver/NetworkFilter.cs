using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Fenxiang.Core.StarRiver;

public sealed record PhysicalSubnet(
    string AdapterName,
    string Description,
    NetworkInterfaceType InterfaceType,
    IPAddress LocalIp,
    IPAddress SubnetMask,
    IPAddress BroadcastIp);

/// <summary>
/// Clean-room VPN / TUN / VM virtual adapter isolation filter (matches HwPcMod Phase 1 net_guard rules).
/// Prevents Clash/Mihomo/sing-box/EasyTier/Tailscale/ZeroTier/WireGuard/aTrust/VMware/Hyper-V/WSL
/// from hijacking UDP 5684 subnet broadcasts or leaking fake-IP 198.18.0.0/15 into wlanIp.
/// </summary>
public static class NetworkFilter
{
    private static readonly string[] BlockedKeywords =
    [
        "sing-tun", "singbox", "sing_tun", "wintun", "clash", "mihomo", "metacubex",
        "nekobox", "nekoray", "v2ray", "shadowsocks", "xray", "tun2socks",
        "easytier", "tailscale", "zerotier", "wireguard", "nordlynx", "surfshark",
        "expressvpn", "protonvpn", "mullvad", "warp", "cloudflare",
        "atrust", "sangfor", "easyconnect", "anyconnect", "fortinet", "fortissl",
        "globalprotect", "pulse secure", "ivanti", "array ssl", "softether",
        "openvpn", "tap-windows", "tap0901", "vpn",
        "vmware", "vmnet", "virtualbox", "vbox", "hyper-v", "vethernet", "wsl",
        "radmin", "hamachi", "npcap", "loopback", "teredo", "isatap", "6to4",
        "bluetooth device (personal area network)", "wan miniport", "kernel debug",
        "meta tunnel", "flclash", "verge"
    ];

    public static bool IsUsbTetherName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        return name.Contains("Remote NDIS", StringComparison.OrdinalIgnoreCase)
            || name.Contains("USB NCM", StringComparison.OrdinalIgnoreCase)
            || name.Contains("RNDIS", StringComparison.OrdinalIgnoreCase)
            || name.Contains("HUAWEI Mobile", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsVpnOrVirtualName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        if (IsUsbTetherName(name)) return false; // Allow HarmonyOS/Android USB RNDIS/NCM tethering LAN!
        if (name.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase)) return true; // SoftAP handled by PCManager P2P
        foreach (var kw in BlockedKeywords)
        {
            if (name.Contains(kw, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    public static bool IsFakeIp(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (b.Length != 4) return false;
        return b[0] == 198 && (b[1] == 18 || b[1] == 19);
    }

    public static bool IsCgnat(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (b.Length != 4) return false;
        return b[0] == 100 && b[1] >= 64 && b[1] <= 127;
    }

    public static bool IsUsableLanIpv4(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        if (b[0] == 0 || b[0] == 127) return false;
        if (b[0] == 169 && b[1] == 254) return false; // APIPA
        if (b[0] == 192 && b[1] == 168 && b[2] == 137) return false; // Windows SoftAP/ICS
        if (IsFakeIp(ip)) return false;
        return true;
    }

    public static IPAddress ComputeBroadcast(IPAddress ip, IPAddress mask)
    {
        var ib = ip.GetAddressBytes();
        var mb = mask.GetAddressBytes();
        var bb = new byte[4];
        for (int i = 0; i < 4; i++) bb[i] = (byte)(ib[i] | ~mb[i]);
        return new IPAddress(bb);
    }

    public static bool IsSameSubnet(IPAddress a, IPAddress b, IPAddress mask)
    {
        var ab = a.GetAddressBytes();
        var bb = b.GetAddressBytes();
        var mb = mask.GetAddressBytes();
        if (ab.Length != 4 || bb.Length != 4 || mb.Length != 4) return false;
        for (int i = 0; i < 4; i++)
        {
            if ((ab[i] & mb[i]) != (bb[i] & mb[i])) return false;
        }
        return true;
    }

    /// <summary>
    /// Dynamically enumerates up to 16 active physical IPv4 subnets (deduplicated by network prefix).
    /// Excludes all VPN/TUN/TAP/VM virtual adapters.
    /// </summary>
    public static List<PhysicalSubnet> GetActivePhysicalSubnets(int maxSubnets = 16)
    {
        var result = new List<PhysicalSubnet>();
        var seenNetworks = new HashSet<uint>();

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback
                or NetworkInterfaceType.Tunnel
                or NetworkInterfaceType.Ppp) continue;

            if (IsVpnOrVirtualName(nic.Name) || IsVpnOrVirtualName(nic.Description)) continue;

            IPInterfaceProperties props;
            try { props = nic.GetIPProperties(); }
            catch { continue; }

            foreach (var ua in props.UnicastAddresses)
            {
                var ip = ua.Address;
                if (!IsUsableLanIpv4(ip)) continue;
                var mask = ua.IPv4Mask;
                if (mask == null || mask.Equals(IPAddress.Any)) continue;

                bool isRealType = nic.NetworkInterfaceType is NetworkInterfaceType.Wireless80211
                    or NetworkInterfaceType.Ethernet
                    or NetworkInterfaceType.GigabitEthernet
                    or NetworkInterfaceType.FastEthernetT
                    || IsUsbTetherName(nic.Description)
                    || IsUsbTetherName(nic.Name);
                if (!isRealType && IsCgnat(ip)) continue;

                var ib = ip.GetAddressBytes();
                var mb = mask.GetAddressBytes();
                uint netId = (uint)(((ib[0] & mb[0]) << 24) | ((ib[1] & mb[1]) << 16) |
                                    ((ib[2] & mb[2]) << 8) | (ib[3] & mb[3]));
                if (!seenNetworks.Add(netId)) continue;

                var bcast = ComputeBroadcast(ip, mask);
                result.Add(new PhysicalSubnet(nic.Name, nic.Description, nic.NetworkInterfaceType, ip, mask, bcast));
                if (result.Count >= maxSubnets) return result;
            }
        }
        return result;
    }

    public static bool IsFromLocalSubnet(IPAddress remote, IReadOnlyList<PhysicalSubnet> subnets)
    {
        if (IPAddress.IsLoopback(remote)) return true;
        foreach (var s in subnets)
        {
            if (remote.Equals(s.LocalIp)) return false; // drop own reflected broadcast
        }
        foreach (var s in subnets)
        {
            if (IsSameSubnet(remote, s.LocalIp, s.SubnetMask)) return true;
        }
        return false;
    }
}
