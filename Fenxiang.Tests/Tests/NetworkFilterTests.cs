using System.Net;
using System.Net.NetworkInformation;
using Fenxiang.Core.StarRiver;

namespace Fenxiang.Tests;

internal sealed class NetworkFilterTests
{
    private static IPAddress Ip(string value) => IPAddress.Parse(value);

    [Test]
    public static void IsCellularOrWwanAdapter_RejectsWwanInterfaceTypes()
    {
        var wwanTypes = new[]
        {
            NetworkInterfaceType.Wwanpp,
            NetworkInterfaceType.Wwanpp2,
            NetworkInterfaceType.GenericModem,
        };

        foreach (var type in wwanTypes)
        {
            Check.True(NetworkFilter.IsCellularOrWwanAdapter(type, "Ethernet", "Ethernet"),
                $"{type} must be detected as cellular");
            Check.False(NetworkFilter.IsEligiblePhysicalLanAddress(
                    type, "Ethernet", "Ethernet", Ip("10.12.34.56"), Ip("255.255.255.0")),
                $"{type} must be rejected with 10.12.34.56");
            Check.False(NetworkFilter.IsEligiblePhysicalLanAddress(
                    type, "Ethernet", "Ethernet", Ip("192.168.1.10"), Ip("255.255.255.0")),
                $"{type} must be rejected with 192.168.1.10");
        }
    }

    [Test]
    public static void IsCellularOrWwanName_RejectsCellularDescriptions()
    {
        var descriptions = new[]
        {
            "Fibocom L850-GL",
            "Quectel EM05",
            "Generic Mobile Broadband Adapter",
            "HUAWEI Mobile Broadband Module",
            "HUAWEI Mobile Connect - Network Card",
            "手机网络",
            "LTE",
            "移动宽带",
            "蜂窝",
            "Intel(R) XMM 7360",
        };

        foreach (var description in descriptions)
        {
            Check.True(NetworkFilter.IsCellularOrWwanName(description),
                $"{description} must be detected as a cellular name");
        }
    }

    [Test]
    public static void IsCellularOrWwanAdapter_RejectsCellularDescriptionsDisguisedAsEthernet()
    {
        var descriptions = new[]
        {
            "Fibocom L850-GL",
            "Quectel EM05",
            "Generic Mobile Broadband Adapter",
            "HUAWEI Mobile Broadband Module",
            "HUAWEI Mobile Connect - Network Card",
            "手机网络",
            "LTE",
            "移动宽带",
            "蜂窝",
            "Intel(R) XMM 7360",
        };

        foreach (var description in descriptions)
        {
            Check.False(NetworkFilter.IsEligiblePhysicalLanAddress(
                    NetworkInterfaceType.Ethernet, "Ethernet", description,
                    Ip("192.168.1.10"), Ip("255.255.255.0")),
                $"{description} must be rejected even when the interface type is Ethernet");
        }
    }

    [Test]
    public static void IsEligiblePhysicalLanAddress_AdmitsPhysicalLanAndUsbTether()
    {
        Check.True(NetworkFilter.IsEligiblePhysicalLanAddress(
            NetworkInterfaceType.Wireless80211, "Intel(R) Wi-Fi 6E AX210", null,
            Ip("192.168.1.10"), Ip("255.255.255.0")),
            "Wi-Fi 6E AX210 over 192.168.1.0/24 must be admitted");

        Check.True(NetworkFilter.IsEligiblePhysicalLanAddress(
            NetworkInterfaceType.Ethernet, "Realtek PCIe GbE Family Controller", null,
            Ip("192.168.1.10"), Ip("255.255.255.0")),
            "Realtek PCIe GbE over 192.168.1.0/24 must be admitted");

        Check.True(NetworkFilter.IsEligiblePhysicalLanAddress(
            NetworkInterfaceType.Wireless80211, "Intel(R) Wi-Fi 6E AX210 5GHz", null,
            Ip("192.168.1.10"), Ip("255.255.255.0")),
            "Wi-Fi 6E AX210 5GHz over 192.168.1.0/24 must be admitted");

        var usbTetherNames = new[]
        {
            "Remote NDIS based Internet Sharing Device",
            "USB NCM",
            "HUAWEI Mobile USB Tether",
        };

        foreach (var name in usbTetherNames)
        {
            Check.True(NetworkFilter.IsEligiblePhysicalLanAddress(
                    NetworkInterfaceType.Unknown, name, null,
                    Ip("192.168.1.10"), Ip("255.255.255.0")),
                $"{name} must be admitted as phone USB tethering");
        }
    }

    [Test]
    public static void IsUsableLanMask_RejectsNonUsableMasks()
    {
        Check.False(NetworkFilter.IsUsableLanMask(Ip("255.255.255.254")), "/31 mask must be rejected");
        Check.False(NetworkFilter.IsUsableLanMask(Ip("255.255.255.255")), "/32 mask must be rejected");
        Check.False(NetworkFilter.IsUsableLanMask(Ip("0.0.0.0")), "all-zero mask must be rejected");
        Check.False(NetworkFilter.IsUsableLanMask(Ip("255.0.255.0")), "non-contiguous mask must be rejected");
        Check.True(NetworkFilter.IsUsableLanMask(Ip("255.255.255.0")), "/24 mask must be usable");
    }

    [Test]
    public static void IsEligiblePhysicalLanAddress_RejectsBadLanAddresses()
    {
        Check.False(NetworkFilter.IsEligiblePhysicalLanAddress(
            NetworkInterfaceType.Ethernet, "Intel(R) Wi-Fi 6E AX210", null,
            Ip("100.64.10.2"), Ip("255.255.255.0")), "CGNAT must be rejected");

        Check.False(NetworkFilter.IsEligiblePhysicalLanAddress(
            NetworkInterfaceType.Ethernet, "Intel(R) Wi-Fi 6E AX210", null,
            Ip("192.168.137.1"), Ip("255.255.255.0")), "SoftAP must be rejected");

        Check.False(NetworkFilter.IsEligiblePhysicalLanAddress(
            NetworkInterfaceType.Ethernet, "Intel(R) Wi-Fi 6E AX210", null,
            Ip("169.254.1.2"), Ip("255.255.255.0")), "APIPA must be rejected");

        Check.False(NetworkFilter.IsEligiblePhysicalLanAddress(
            NetworkInterfaceType.Ethernet, "Intel(R) Wi-Fi 6E AX210", null,
            Ip("198.18.0.1"), Ip("255.255.255.0")), "FakeIP must be rejected");
    }

    [Test]
    public static void IsVpnOrVirtualName_ClassifiesNames()
    {
        Check.True(NetworkFilter.IsVpnOrVirtualName("Clash"), "VPN name must be virtual");
        Check.True(NetworkFilter.IsVpnOrVirtualName("Wintun"), "tunnel name must be virtual");
        Check.True(NetworkFilter.IsVpnOrVirtualName("Tailscale"), "Tailscale name must be virtual");
        Check.True(NetworkFilter.IsVpnOrVirtualName("Wi-Fi Direct"), "Wi-Fi Direct must be virtual");
        Check.True(NetworkFilter.IsVpnOrVirtualName("HUAWEI Mobile Broadband Module"), "cellular name must be virtual");
        Check.False(NetworkFilter.IsVpnOrVirtualName("Remote NDIS based Internet Sharing Device"), "USB tether must not be virtual");
        Check.False(NetworkFilter.IsVpnOrVirtualName("HUAWEI Mobile USB Tether"), "USB tether must not be virtual");
        Check.False(NetworkFilter.IsVpnOrVirtualName("Intel(R) Wi-Fi 6E AX210"), "physical LAN name must not be virtual");
    }

    [Test]
    public static void IsEligiblePhysicalLanAddress_ExcludedAdapterIdsRejectsDisguisedWwan()
    {
        var wwanId = Guid.NewGuid();
        var excluded = new HashSet<Guid> { wwanId };

        Check.False(NetworkFilter.IsEligiblePhysicalLanAddress(
                NetworkInterfaceType.Ethernet, "Intel(R) Wi-Fi 6E AX210", null,
                Ip("192.168.1.10"), Ip("255.255.255.0"), wwanId, excluded),
            "a disguised WWAN adapter in the exclusion set must be rejected");

        Check.True(NetworkFilter.IsEligiblePhysicalLanAddress(
                NetworkInterfaceType.Ethernet, "Intel(R) Wi-Fi 6E AX210", null,
                Ip("192.168.1.10"), Ip("255.255.255.0"), wwanId, null),
            "the same adapter must be admitted when no exclusion set is supplied");

        var other = new HashSet<Guid> { Guid.NewGuid() };
        Check.True(NetworkFilter.IsEligiblePhysicalLanAddress(
                NetworkInterfaceType.Ethernet, "Intel(R) Wi-Fi 6E AX210", null,
                Ip("192.168.1.10"), Ip("255.255.255.0"), wwanId, other),
            "the same adapter must be admitted when its id is not excluded");
    }
}
