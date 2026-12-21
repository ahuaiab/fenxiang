// SPDX-License-Identifier: MIT
// Clean-room implementation, BCL only.

using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Fenxiang.Core.Lan;

/// <summary>
/// Describes a physical IPv4 LAN interface together with its subnet mask and
/// directed broadcast address.
/// </summary>
public sealed record LanInterfaceInfo(string Name, IPAddress LocalAddress, IPAddress SubnetMask, IPAddress BroadcastAddress);

/// <summary>
/// Enumerates physical IPv4 LAN interfaces and computes their directed
/// broadcast addresses. Virtual, loopback and link-local adapters are ignored.
/// </summary>
public static class LanSubnetEnumerator
{
    /// <summary>
    /// Adapter name/description fragments that identify virtual or otherwise
    /// non-physical network adapters. Matching is case-insensitive.
    /// </summary>
    private static readonly string[] IgnoredNameFragments =
    {
        "Wi-Fi Direct",
        "Virtual",
        "Hyper-V",
        "vEthernet",
        "WSL",
        "VMware",
        "VirtualBox",
        "TAP",
        "TUN",
        "WireGuard",
        "Wintun",
        "Sing-Box",
        "Clash",
        "Mihomo",
        "Tailscale",
        "ZeroTier",
        "Loopback",
        "Pseudo",
        "WWAN",
        "Mobile Broadband",
        "Cellular",
        "MBIM",
        "手机网络",
        "移动宽带",
        "蜂窝",
    };

    private static readonly HashSet<NetworkInterfaceType> PhysicalInterfaceTypes = new()
    {
        NetworkInterfaceType.Ethernet,
        NetworkInterfaceType.Wireless80211,
        NetworkInterfaceType.GigabitEthernet,
        NetworkInterfaceType.FastEthernetT,
        NetworkInterfaceType.FastEthernetFx,
    };

    /// <summary>
    /// Computes the directed broadcast address for an IPv4 address and mask by
    /// OR-ing the address with the inverse of the mask, byte by byte.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// <paramref name="address"/> or <paramref name="mask"/> is not IPv4.
    /// </exception>
    public static IPAddress ComputeDirectedBroadcast(IPAddress address, IPAddress mask)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(mask);

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("The address must be an IPv4 address.", nameof(address));
        }

        if (mask.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("The subnet mask must be an IPv4 address.", nameof(mask));
        }

        byte[] addressBytes = address.GetAddressBytes();
        byte[] maskBytes = mask.GetAddressBytes();
        var broadcastBytes = new byte[4];

        for (int i = 0; i < broadcastBytes.Length; i++)
        {
            broadcastBytes[i] = (byte)(addressBytes[i] | ~maskBytes[i]);
        }

        return new IPAddress(broadcastBytes);
    }

    /// <summary>
    /// Returns the usable IPv4 addresses of physical LAN interfaces, excluding
    /// loopback, APIPA, the Windows mobile-hotspot address and virtual adapters.
    /// Interfaces are de-duplicated by local address.
    /// </summary>
    public static IReadOnlyList<LanInterfaceInfo> GetPhysicalLanInterfaces()
    {
        var result = new List<LanInterfaceInfo>();
        var seenAddresses = new HashSet<IPAddress>();

        NetworkInterface[] interfaces;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (NetworkInformationException)
        {
            return result;
        }

        foreach (NetworkInterface networkInterface in interfaces)
        {
            try
            {
                if (networkInterface.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                if (!PhysicalInterfaceTypes.Contains(networkInterface.NetworkInterfaceType))
                {
                    continue;
                }

                if (IsIgnoredAdapterName(networkInterface.Name) ||
                    IsIgnoredAdapterName(networkInterface.Description))
                {
                    continue;
                }

                IPInterfaceProperties properties = networkInterface.GetIPProperties();
                foreach (UnicastIPAddressInformation unicast in properties.UnicastAddresses)
                {
                    IPAddress address = unicast.Address;
                    if (address.AddressFamily != AddressFamily.InterNetwork)
                    {
                        continue;
                    }

                    IPAddress? mask = unicast.IPv4Mask;
                    if (mask is null || mask.AddressFamily != AddressFamily.InterNetwork)
                    {
                        continue;
                    }

                    byte[] maskBytes = mask.GetAddressBytes();
                    if (maskBytes.Length != 4 || IsAllZero(maskBytes))
                    {
                        continue;
                    }

                    if (IsIgnoredAddress(address))
                    {
                        continue;
                    }

                    // De-duplicate by local address, even when the same address
                    // is reported by more than one adapter.
                    if (!seenAddresses.Add(address))
                    {
                        continue;
                    }

                    IPAddress broadcast = ComputeDirectedBroadcast(address, mask);
                    result.Add(new LanInterfaceInfo(networkInterface.Name, address, mask, broadcast));
                }
            }
            catch (NetworkInformationException)
            {
                // The adapter disappeared or its properties are unavailable.
            }
            catch (PlatformNotSupportedException)
            {
                // The adapter type does not expose IP properties on this platform.
            }
        }

        return result;
    }

    private static bool IsIgnoredAdapterName(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        // Reuse the shared whole-token aware cellular/WWAN matcher so short
        // tokens like "LTE"/"4G" can never misfire on a physical adapter name
        // such as "Realtek" ("Rea[lte]k").
        if (Fenxiang.Core.StarRiver.NetworkFilter.IsCellularOrWwanName(value))
        {
            return true;
        }

        foreach (string fragment in IgnoredNameFragments)
        {
            if (value.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsIgnoredAddress(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        if (bytes.Length != 4)
        {
            return true;
        }

        // Loopback (127.0.0.0/8).
        if (bytes[0] == 127)
        {
            return true;
        }

        // Link-local / APIPA (169.254.0.0/16).
        if (bytes[0] == 169 && bytes[1] == 254)
        {
            return true;
        }

        // Windows mobile hotspot gateway (192.168.137.1).
        return bytes[0] == 192 && bytes[1] == 168 && bytes[2] == 137 && bytes[3] == 1;
    }

    private static bool IsAllZero(byte[] bytes)
    {
        foreach (byte value in bytes)
        {
            if (value != 0)
            {
                return false;
            }
        }

        return true;
    }
}
