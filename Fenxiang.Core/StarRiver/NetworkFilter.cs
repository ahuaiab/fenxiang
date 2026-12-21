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

    private static Func<IReadOnlySet<Guid>>? _excludedAdapterIdsProvider;
    private const long SubnetCacheTtlMs = 5_000;
    private static readonly object SubnetCacheLock = new();
    private static List<PhysicalSubnet>? _cachedSubnets;
    private static long _cachedSubnetsAtTick;

    public static Func<IReadOnlySet<Guid>>? ExcludedAdapterIdsProvider
    {
        get => Volatile.Read(ref _excludedAdapterIdsProvider);
        set
        {
            Volatile.Write(ref _excludedAdapterIdsProvider, value);
            InvalidateCache();
        }
    }

    /// <summary>Clears the cached physical subnet list so the next call re-enumerates NICs.</summary>
    public static void InvalidateCache()
    {
        lock (SubnetCacheLock)
        {
            _cachedSubnets = null;
            _cachedSubnetsAtTick = 0;
        }
    }

    /// <summary>
    /// Long ASCII / Chinese cellular keywords. These are specific enough that a
    /// plain case-insensitive <c>Contains</c> cannot misfire on a physical
    /// adapter name (e.g. <c>"Realtek"</c>).
    /// </summary>
    private static readonly string[] CellularKeywords =
    [
        "wwan", "mobile broadband", "cellular", "mbim", "gobinet", "rmnet",
        "手机网络", "移动宽带", "蜂窝", "数据网络",
        "fibocom", "quectel", "sierra wireless", "aircard", "telit", "simcom",
        "meig", "u-blox", "intel(r) xmm", "snapdragon x5", "snapdragon x6",
        "snapdragon x7", "huawei mobile broadband", "huawei mobile connect",
        "zte mobile", "广和通", "移远"
    ];

    /// <summary>
    /// Short ASCII cellular tokens that must match as whole ASCII words only.
    /// A bare <c>Contains</c> would misclassify names such as <c>"Realtek"</c>
    /// ("Rea[lte]k"), so every occurrence must be bounded by non-alphanumeric
    /// characters.
    /// </summary>
    private static readonly string[] CellularWholeTokenKeywords =
    [
        "lte", "4g", "qmi", "wcdma", "hsdpa", "hspa", "cdma", "umts",
        "gprs", "evdo", "nr 5g", "5g ww", "5g modem"
    ];

    /// <summary>
    /// Case-insensitive match of a cellular / 4G / 5G broadband adapter name or
    /// description. Bare <c>"5g"</c> is intentionally absent so <c>5GHz</c>
    /// Wi-Fi adapters are never misclassified.
    /// </summary>
    public static bool IsCellularOrWwanName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;

        foreach (var kw in CellularKeywords)
        {
            if (name.Contains(kw, StringComparison.OrdinalIgnoreCase)) return true;
        }

        foreach (var token in CellularWholeTokenKeywords)
        {
            if (ContainsAsciiToken(name, token)) return true;
        }

        return false;
    }

    /// <summary>
    /// Case-insensitive whole-ASCII-token match: every occurrence of
    /// <paramref name="token"/> must be preceded and followed by a character
    /// that is neither an ASCII letter nor a digit. Prevents substring false
    /// positives such as <c>lte</c> inside <c>Realtek</c>.
    /// </summary>
    private static bool ContainsAsciiToken(string text, string token)
    {
        int searchIndex = 0;
        while (true)
        {
            int index = text.IndexOf(token, searchIndex, StringComparison.OrdinalIgnoreCase);
            if (index < 0) return false;

            int before = index - 1;
            int after = index + token.Length;
            bool beforeBoundary = before < 0 || !IsAsciiAlphaNumeric(text[before]);
            bool afterBoundary = after >= text.Length || !IsAsciiAlphaNumeric(text[after]);
            if (beforeBoundary && afterBoundary) return true;

            searchIndex = index + 1;
        }
    }

    private static bool IsAsciiAlphaNumeric(char c) =>
        c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9';

    /// <summary>
    /// True when the adapter is a WWAN/cellular modem by type or by name/description.
    /// </summary>
    public static bool IsCellularOrWwanAdapter(
        NetworkInterfaceType interfaceType, string? name, string? description)
    {
        if (interfaceType is NetworkInterfaceType.Wwanpp
            or NetworkInterfaceType.Wwanpp2
            or NetworkInterfaceType.GenericModem)
        {
            return true;
        }

        return IsCellularOrWwanName(name) || IsCellularOrWwanName(description);
    }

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
        // WWAN/cellular adapters are not LAN-eligible and must never be let
        // through by the USB-tether shortcut below (e.g. "HUAWEI Mobile
        // Broadband" must not match "HUAWEI Mobile").
        if (IsCellularOrWwanName(name)) return true;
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

    /// <summary>
    /// True when <paramref name="mask"/> is a usable IPv4 LAN subnet mask:
    /// four bytes, a contiguous prefix of at most 30 bits. Point-to-point
    /// <c>/31</c> and <c>/32</c> masks and non-contiguous masks are rejected.
    /// </summary>
    public static bool IsUsableLanMask(IPAddress mask)
    {
        if (mask.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = mask.GetAddressBytes();
        if (b.Length != 4) return false;

        uint raw = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        if (raw == 0) return false; // all-zero mask is not a usable LAN mask
        uint inv = ~raw;
        // A contiguous host bit pattern satisfies (inv & (inv + 1)) == 0, and
        // inv == 0 means an all-ones mask (/32). Prefix length <= 30 requires
        // at least 3 host bits (inv >= 3), rejecting /31 and /32.
        return inv != 0 && (inv & (inv + 1)) == 0 && inv >= 3;
    }

    /// <summary>
    /// Full eligibility gate for a physical LAN candidate address: excludes
    /// WinRT-identified WWAN adapters, cellular modems, loopback/tunnel/PPP,
    /// VPN/virtual names, non-LAN types, unusable IPv4, CGNAT and unusable
    /// masks. USB tethering names are still admitted as LAN.
    /// </summary>
    public static bool IsEligiblePhysicalLanAddress(
        NetworkInterfaceType interfaceType,
        string? name,
        string? description,
        IPAddress ip,
        IPAddress mask,
        Guid? adapterId = null,
        IReadOnlySet<Guid>? excludedAdapterIds = null)
    {
        if (adapterId.HasValue && excludedAdapterIds is not null && excludedAdapterIds.Contains(adapterId.Value))
            return false;

        if (IsCellularOrWwanAdapter(interfaceType, name, description))
            return false;

        if (interfaceType is NetworkInterfaceType.Loopback
            or NetworkInterfaceType.Tunnel
            or NetworkInterfaceType.Ppp)
        {
            return false;
        }

        if (IsVpnOrVirtualName(name) || IsVpnOrVirtualName(description))
            return false;

        bool isLanType = interfaceType is NetworkInterfaceType.Wireless80211
            or NetworkInterfaceType.Ethernet
            or NetworkInterfaceType.GigabitEthernet
            or NetworkInterfaceType.FastEthernetT
            or NetworkInterfaceType.FastEthernetFx;
        bool isUsbTether = IsUsbTetherName(name) || IsUsbTetherName(description);
        if (!isLanType && !isUsbTether)
            return false;

        if (!IsUsableLanIpv4(ip) || IsCgnat(ip) || !IsUsableLanMask(mask))
            return false;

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
    /// Excludes all VPN/TUN/TAP/VM virtual adapters, cellular/WWAN adapters and
    /// WinRT-identified WWAN adapter GUIDs.
    /// </summary>
    public static List<PhysicalSubnet> GetActivePhysicalSubnets(int maxSubnets = 16)
    {
        lock (SubnetCacheLock)
        {
            if (_cachedSubnets is not null && (Environment.TickCount64 - _cachedSubnetsAtTick) < SubnetCacheTtlMs)
            {
                return _cachedSubnets.Count <= maxSubnets
                    ? new List<PhysicalSubnet>(_cachedSubnets)
                    : _cachedSubnets.GetRange(0, Math.Max(0, maxSubnets));
            }
        }

        int internalMax = Math.Max(16, maxSubnets);
        var result = new List<PhysicalSubnet>();
        var seenNetworks = new HashSet<uint>();

        IReadOnlySet<Guid>? excludedAdapterIds = null;
        try
        {
            excludedAdapterIds = ExcludedAdapterIdsProvider?.Invoke();
        }
        catch
        {
            // Best-effort: a failing provider must never break enumeration.
        }

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;

            Guid? adapterId = Guid.TryParse(nic.Id, out var parsed) ? parsed : null;

            IPInterfaceProperties props;
            try { props = nic.GetIPProperties(); }
            catch { continue; }

            foreach (var ua in props.UnicastAddresses)
            {
                var ip = ua.Address;
                var mask = ua.IPv4Mask;
                if (mask is null) continue;

                if (!IsEligiblePhysicalLanAddress(
                        nic.NetworkInterfaceType, nic.Name, nic.Description,
                        ip, mask, adapterId, excludedAdapterIds))
                {
                    continue;
                }

                var ib = ip.GetAddressBytes();
                var mb = mask.GetAddressBytes();
                uint netId = (uint)(((ib[0] & mb[0]) << 24) | ((ib[1] & mb[1]) << 16) |
                                    ((ib[2] & mb[2]) << 8) | (ib[3] & mb[3]));
                if (!seenNetworks.Add(netId)) continue;

                var bcast = ComputeBroadcast(ip, mask);
                result.Add(new PhysicalSubnet(nic.Name, nic.Description, nic.NetworkInterfaceType, ip, mask, bcast));
                if (result.Count >= internalMax) break;
            }
            if (result.Count >= internalMax) break;
        }

        if (internalMax == 16 || result.Count < internalMax)
        {
            lock (SubnetCacheLock)
            {
                _cachedSubnets = result;
                _cachedSubnetsAtTick = Environment.TickCount64;
            }
        }

        return result.Count <= maxSubnets
            ? new List<PhysicalSubnet>(result)
            : result.GetRange(0, Math.Max(0, maxSubnets));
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
