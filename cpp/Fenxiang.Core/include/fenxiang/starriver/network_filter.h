#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace fenxiang {
namespace starriver {

// .NET `System.Net.NetworkInformation.NetworkInterfaceType` numeric values.
enum class NetworkInterfaceType : uint32_t {
    Unknown = 1,
    Ethernet = 6,
    Ppp = 23,
    Loopback = 24,
    GenericModem = 48,
    FastEthernetT = 62,
    FastEthernetFx = 69,
    Wireless80211 = 71,
    GigabitEthernet = 117,
    Tunnel = 131,
    Wwanpp = 243,
    Wwanpp2 = 244,
};

// 16-byte adapter GUID parsed from the adapter's `{...}` identifier.
using Guid = std::array<uint8_t, 16>;

// A physical IPv4 subnet discovered from a live network adapter.
struct PhysicalSubnet {
    std::string adapter_name;
    std::string description;
    NetworkInterfaceType interface_type{};
    std::string local_ip;
    std::string subnet_mask;
    std::string broadcast_ip;
};

// --- name / interface-type classification ---

bool is_cellular_or_wwan_name(const std::optional<std::string>& name);

bool is_cellular_or_wwan_adapter(NetworkInterfaceType interface_type,
                                 const std::optional<std::string>& name,
                                 const std::optional<std::string>& description);

bool is_usb_tether_name(const std::optional<std::string>& name);

bool is_vpn_or_virtual_name(const std::optional<std::string>& name);

// --- IPv4 address helpers (dotted-quad strings) ---

bool is_fake_ip(const std::string& ip);
bool is_cgnat(const std::string& ip);
bool is_usable_lan_ipv4(const std::string& ip);
bool is_usable_lan_mask(const std::string& mask);

bool is_eligible_physical_lan_address(
    NetworkInterfaceType interface_type, const std::optional<std::string>& name,
    const std::optional<std::string>& description, const std::string& ip,
    const std::string& mask, const std::optional<Guid>& adapter_id,
    const std::optional<std::set<Guid>>& excluded_adapter_ids);

std::string compute_broadcast(const std::string& ip, const std::string& mask);
bool is_same_subnet(const std::string& a, const std::string& b, const std::string& mask);

// --- active subnet enumeration ---

// Replaces the function used to supply excluded adapter GUIDs and invalidates
// the cached subnet list.
void set_excluded_adapter_ids_provider(std::function<std::set<Guid>()> provider);

void invalidate_cache();

std::vector<PhysicalSubnet> get_active_physical_subnets(size_t max_subnets);

bool is_from_local_subnet(const std::string& remote,
                          const std::vector<PhysicalSubnet>& subnets);

}  // namespace starriver
}  // namespace fenxiang
