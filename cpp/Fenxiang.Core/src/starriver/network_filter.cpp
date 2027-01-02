#include "fenxiang/starriver/network_filter.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>

#include "../lan/lan_internal.h"

#include <chrono>
#include <cstdint>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace fenxiang {
namespace starriver {

namespace {

using fenxiang::lan::detail::ascii_lower;
using fenxiang::lan::detail::contains_ascii_token;
using fenxiang::lan::detail::format_ipv4;
using fenxiang::lan::detail::parse_ipv4_octets;
using fenxiang::lan::detail::trim;

// Adapter-name fragments that identify VPN, tunnel or virtual adapters.
constexpr const char* kBlockedKeywords[] = {
    "sing-tun",      "singbox",      "sing_tun",     "wintun",
    "clash",         "mihomo",       "metacubex",    "nekobox",
    "nekoray",       "v2ray",        "shadowsocks",  "xray",
    "tun2socks",     "easytier",     "tailscale",    "zerotier",
    "wireguard",     "nordlynx",     "surfshark",    "expressvpn",
    "protonvpn",     "mullvad",      "warp",         "cloudflare",
    "atrust",        "sangfor",      "easyconnect",  "anyconnect",
    "fortinet",      "fortissl",     "globalprotect", "pulse secure",
    "ivanti",        "array ssl",    "softether",    "openvpn",
    "tap-windows",   "tap0901",      "vpn",          "vmware",
    "vmnet",         "virtualbox",   "vbox",         "hyper-v",
    "vethernet",     "wsl",          "radmin",       "hamachi",
    "npcap",         "loopback",     "teredo",       "isatap",
    "6to4",          "bluetooth device (personal area network)",
    "wan miniport",  "kernel debug", "meta tunnel",  "flclash",
    "verge",
};

// Cellular / WWAN matcher keywords (whole-string contains).
constexpr const char* kCellularKeywords[] = {
    "wwan",          "mobile broadband", "cellular",         "mbim",
    "gobinet",       "rmnet",            "手机网络",         "移动宽带",
    "蜂窝",          "数据网络",         "fibocom",          "quectel",
    "sierra wireless", "aircard",        "telit",            "simcom",
    "meig",          "u-blox",           "intel(r) xmm",     "snapdragon x5",
    "snapdragon x6", "snapdragon x7",    "huawei mobile broadband",
    "huawei mobile connect", "zte mobile", "广和通",         "移远",
};

// Cellular / WWAN matcher keywords (whole-token match).
constexpr const char* kCellularWholeTokenKeywords[] = {
    "lte", "4g", "qmi", "wcdma", "hsdpa", "hspa", "cdma",
    "umts", "gprs", "evdo", "nr 5g", "5g ww", "5g modem",
};

constexpr int64_t kSubnetCacheTtlMs = 5000;

// C# `string.Contains(needle, StringComparison.OrdinalIgnoreCase)`.
bool contains_ignore_case(const std::string& text, const std::string& needle) {
    if (needle.empty()) return true;
    return ascii_lower(text).find(ascii_lower(needle)) != std::string::npos;
}

// Whole-token, ASCII case-insensitive match.
bool contains_ascii_token_ci(const std::string& text, const std::string& token) {
    if (token.empty()) return true;
    return contains_ascii_token(ascii_lower(text), ascii_lower(token));
}

struct RawUnicast {
    std::string address;
    std::string ipv4_mask;
};

struct RawNic {
    std::string id;
    std::string name;
    std::string description;
    NetworkInterfaceType interface_type{};
    std::vector<RawUnicast> unicast_addresses;
};

struct SubnetCache {
    std::vector<PhysicalSubnet> cached_subnets;
    std::chrono::steady_clock::time_point cached_at{};
    bool valid = false;
};

SubnetCache& cache() {
    static SubnetCache instance;
    return instance;
}

std::mutex& cache_mutex() {
    static std::mutex m;
    return m;
}

std::function<std::set<Guid>()>& excluded_provider() {
    static std::function<std::set<Guid>()> provider;
    return provider;
}

std::mutex& provider_mutex() {
    static std::mutex m;
    return m;
}

std::optional<std::set<Guid>> current_excluded_ids() {
    std::function<std::set<Guid>()> fn;
    {
        std::lock_guard<std::mutex> lock(provider_mutex());
        fn = excluded_provider();
    }
    if (!fn) return std::nullopt;
    try {
        return fn();
    } catch (...) {
        return std::nullopt;
    }
}

std::string wide_to_utf8(const wchar_t* w) {
    if (w == nullptr) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n - 1), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    return s;
}

std::optional<std::string> prefix_to_mask(uint8_t prefix_length) {
    if (prefix_length > 32) return std::nullopt;
    uint32_t mask = (prefix_length == 0) ? 0u : (0xFFFFFFFFu << (32 - prefix_length));
    std::array<uint8_t, 4> octets = {
        static_cast<uint8_t>((mask >> 24) & 0xFF),
        static_cast<uint8_t>((mask >> 16) & 0xFF),
        static_cast<uint8_t>((mask >> 8) & 0xFF),
        static_cast<uint8_t>(mask & 0xFF),
    };
    return format_ipv4(octets);
}

std::optional<Guid> parse_guid(const std::string& text) {
    std::vector<uint8_t> hex;
    for (char c : text) {
        if (c >= '0' && c <= '9') {
            hex.push_back(static_cast<uint8_t>(c - '0'));
        } else if (c >= 'a' && c <= 'f') {
            hex.push_back(static_cast<uint8_t>(c - 'a' + 10));
        } else if (c >= 'A' && c <= 'F') {
            hex.push_back(static_cast<uint8_t>(c - 'A' + 10));
        }
    }
    if (hex.size() < 32) return std::nullopt;
    Guid out{};
    for (size_t i = 0; i < 16; i++) {
        out[i] = static_cast<uint8_t>((hex[i * 2] << 4) | hex[i * 2 + 1]);
    }
    return out;
}

std::vector<RawNic> enumerate_network_interfaces() {
    std::vector<RawNic> result;
    ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                  GAA_FLAG_SKIP_DNS_SERVER;

    ULONG size = 15 * 1024;
    std::vector<uint8_t> buffer;
    ULONG status = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 4; attempt++) {
        buffer.assign(static_cast<size_t>(size), 0);
        status = ::GetAdaptersAddresses(0, flags, nullptr,
                                        reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()),
                                        &size);
        if (status == ERROR_SUCCESS) break;
        if (status != ERROR_BUFFER_OVERFLOW) return result;
    }
    if (status != ERROR_SUCCESS) return result;

    for (PIP_ADAPTER_ADDRESSES current = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
         current != nullptr; current = current->Next) {
        if (current->OperStatus != IfOperStatusUp) continue;

        RawNic nic;
        nic.name = wide_to_utf8(current->FriendlyName);
        nic.description = wide_to_utf8(current->Description);
        nic.id = current->AdapterName != nullptr ? std::string(current->AdapterName)
                                                 : std::string();
        nic.interface_type = static_cast<NetworkInterfaceType>(current->IfType);

        for (PIP_ADAPTER_UNICAST_ADDRESS ua = current->FirstUnicastAddress; ua != nullptr;
             ua = ua->Next) {
            SOCKADDR* sa = ua->Address.lpSockaddr;
            if (sa == nullptr || sa->sa_family != AF_INET) continue;
            const SOCKADDR_IN* sin = reinterpret_cast<const SOCKADDR_IN*>(sa);

            std::array<uint8_t, 4> octets = {
                sin->sin_addr.S_un.S_un_b.s_b1,
                sin->sin_addr.S_un.S_un_b.s_b2,
                sin->sin_addr.S_un.S_un_b.s_b3,
                sin->sin_addr.S_un.S_un_b.s_b4,
            };
            std::optional<std::string> mask = prefix_to_mask(ua->OnLinkPrefixLength);
            if (!mask.has_value()) continue;

            RawUnicast u;
            u.address = format_ipv4(octets);
            u.ipv4_mask = *mask;
            nic.unicast_addresses.push_back(std::move(u));
        }
        result.push_back(std::move(nic));
    }
    return result;
}

}  // namespace

bool is_cellular_or_wwan_name(const std::optional<std::string>& name) {
    if (!name.has_value()) return false;
    if (trim(*name).empty()) return false;
    for (const char* kw : kCellularKeywords) {
        if (contains_ignore_case(*name, kw)) return true;
    }
    for (const char* token : kCellularWholeTokenKeywords) {
        if (contains_ascii_token_ci(*name, token)) return true;
    }
    return false;
}

bool is_cellular_or_wwan_adapter(NetworkInterfaceType interface_type,
                                 const std::optional<std::string>& name,
                                 const std::optional<std::string>& description) {
    if (interface_type == NetworkInterfaceType::Wwanpp ||
        interface_type == NetworkInterfaceType::Wwanpp2 ||
        interface_type == NetworkInterfaceType::GenericModem) {
        return true;
    }
    return is_cellular_or_wwan_name(name) || is_cellular_or_wwan_name(description);
}

bool is_usb_tether_name(const std::optional<std::string>& name) {
    if (!name.has_value()) return false;
    if (trim(*name).empty()) return false;
    return contains_ignore_case(*name, "Remote NDIS") ||
           contains_ignore_case(*name, "USB NCM") ||
           contains_ignore_case(*name, "RNDIS") ||
           contains_ignore_case(*name, "HUAWEI Mobile");
}

bool is_vpn_or_virtual_name(const std::optional<std::string>& name) {
    if (!name.has_value()) return false;
    if (trim(*name).empty()) return false;
    if (is_cellular_or_wwan_name(name)) return true;
    if (is_usb_tether_name(name)) return false;
    if (contains_ignore_case(*name, "Wi-Fi Direct")) return true;
    for (const char* kw : kBlockedKeywords) {
        if (contains_ignore_case(*name, kw)) return true;
    }
    return false;
}

bool is_fake_ip(const std::string& ip) {
    std::optional<std::array<uint8_t, 4>> octets = parse_ipv4_octets(ip);
    if (!octets.has_value()) return false;
    return (*octets)[0] == 198 && ((*octets)[1] == 18 || (*octets)[1] == 19);
}

bool is_cgnat(const std::string& ip) {
    std::optional<std::array<uint8_t, 4>> octets = parse_ipv4_octets(ip);
    if (!octets.has_value()) return false;
    return (*octets)[0] == 100 && (*octets)[1] >= 64 && (*octets)[1] <= 127;
}

bool is_usable_lan_ipv4(const std::string& ip) {
    std::optional<std::array<uint8_t, 4>> octets = parse_ipv4_octets(ip);
    if (!octets.has_value()) return false;
    const std::array<uint8_t, 4>& b = *octets;
    if (b[0] == 0 || b[0] == 127) return false;
    if (b[0] == 169 && b[1] == 254) return false;
    if (b[0] == 192 && b[1] == 168 && b[2] == 137) return false;
    if (is_fake_ip(ip)) return false;
    return true;
}

bool is_usable_lan_mask(const std::string& mask) {
    std::optional<std::array<uint8_t, 4>> octets = parse_ipv4_octets(mask);
    if (!octets.has_value()) return false;
    const std::array<uint8_t, 4>& b = *octets;
    uint32_t raw = (static_cast<uint32_t>(b[0]) << 24) |
                   (static_cast<uint32_t>(b[1]) << 16) |
                   (static_cast<uint32_t>(b[2]) << 8) | static_cast<uint32_t>(b[3]);
    if (raw == 0) return false;
    uint32_t inv = ~raw;
    return inv != 0u && (inv & (inv + 1u)) == 0u && inv >= 3u;
}

bool is_eligible_physical_lan_address(
    NetworkInterfaceType interface_type, const std::optional<std::string>& name,
    const std::optional<std::string>& description, const std::string& ip,
    const std::string& mask, const std::optional<Guid>& adapter_id,
    const std::optional<std::set<Guid>>& excluded_adapter_ids) {
    if (adapter_id.has_value() && excluded_adapter_ids.has_value() &&
        excluded_adapter_ids->count(*adapter_id) != 0) {
        return false;
    }

    if (is_cellular_or_wwan_adapter(interface_type, name, description)) return false;

    if (interface_type == NetworkInterfaceType::Loopback ||
        interface_type == NetworkInterfaceType::Tunnel ||
        interface_type == NetworkInterfaceType::Ppp) {
        return false;
    }

    if (is_vpn_or_virtual_name(name) || is_vpn_or_virtual_name(description)) return false;

    bool is_lan_type = interface_type == NetworkInterfaceType::Wireless80211 ||
                       interface_type == NetworkInterfaceType::Ethernet ||
                       interface_type == NetworkInterfaceType::GigabitEthernet ||
                       interface_type == NetworkInterfaceType::FastEthernetT ||
                       interface_type == NetworkInterfaceType::FastEthernetFx;
    bool is_usb_tether = is_usb_tether_name(name) || is_usb_tether_name(description);
    if (!is_lan_type && !is_usb_tether) return false;

    if (!is_usable_lan_ipv4(ip) || is_cgnat(ip) || !is_usable_lan_mask(mask)) return false;
    return true;
}

std::string compute_broadcast(const std::string& ip, const std::string& mask) {
    std::optional<std::array<uint8_t, 4>> a = parse_ipv4_octets(ip);
    std::optional<std::array<uint8_t, 4>> m = parse_ipv4_octets(mask);
    if (!a.has_value() || !m.has_value()) return "0.0.0.0";
    std::array<uint8_t, 4> b{};
    for (size_t i = 0; i < 4; i++) {
        b[i] = static_cast<uint8_t>((*a)[i] | static_cast<uint8_t>(~(*m)[i]));
    }
    return format_ipv4(b);
}

bool is_same_subnet(const std::string& a, const std::string& b, const std::string& mask) {
    std::optional<std::array<uint8_t, 4>> ao = parse_ipv4_octets(a);
    std::optional<std::array<uint8_t, 4>> bo = parse_ipv4_octets(b);
    std::optional<std::array<uint8_t, 4>> mo = parse_ipv4_octets(mask);
    if (!ao.has_value() || !bo.has_value() || !mo.has_value()) return false;
    for (size_t i = 0; i < 4; i++) {
        if (((*ao)[i] & (*mo)[i]) != ((*bo)[i] & (*mo)[i])) return false;
    }
    return true;
}

void set_excluded_adapter_ids_provider(std::function<std::set<Guid>()> provider) {
    {
        std::lock_guard<std::mutex> lock(provider_mutex());
        excluded_provider() = std::move(provider);
    }
    invalidate_cache();
}

void invalidate_cache() {
    std::lock_guard<std::mutex> lock(cache_mutex());
    cache().cached_subnets.clear();
    cache().valid = false;
}

std::vector<PhysicalSubnet> get_active_physical_subnets(size_t max_subnets) {
    int64_t max_subnets_i = static_cast<int64_t>(max_subnets);

    {
        std::lock_guard<std::mutex> lock(cache_mutex());
        SubnetCache& c = cache();
        if (c.valid) {
            auto elapsed = std::chrono::steady_clock::now() - c.cached_at;
            if (elapsed < std::chrono::milliseconds(kSubnetCacheTtlMs)) {
                if (static_cast<int64_t>(c.cached_subnets.size()) <= max_subnets_i) {
                    return c.cached_subnets;
                }
                size_t take = max_subnets_i > 0 ? static_cast<size_t>(max_subnets_i) : 0;
                return std::vector<PhysicalSubnet>(c.cached_subnets.begin(),
                                                   c.cached_subnets.begin() + take);
            }
        }
    }

    size_t internal_max = max_subnets > 16 ? max_subnets : 16;
    std::vector<PhysicalSubnet> result;
    std::set<uint32_t> seen_networks;

    std::optional<std::set<Guid>> excluded = current_excluded_ids();

    std::vector<RawNic> nics = enumerate_network_interfaces();
    for (RawNic& nic : nics) {
        for (RawUnicast& ua : nic.unicast_addresses) {
            std::optional<Guid> adapter_id = parse_guid(nic.id);
            if (!is_eligible_physical_lan_address(nic.interface_type, nic.name, nic.description,
                                                  ua.address, ua.ipv4_mask, adapter_id,
                                                  excluded)) {
                continue;
            }
            std::optional<std::array<uint8_t, 4>> ib = parse_ipv4_octets(ua.address);
            std::optional<std::array<uint8_t, 4>> mb = parse_ipv4_octets(ua.ipv4_mask);
            if (!ib.has_value() || !mb.has_value()) continue;
            uint32_t net_id = (static_cast<uint32_t>((*ib)[0] & (*mb)[0]) << 24) |
                              (static_cast<uint32_t>((*ib)[1] & (*mb)[1]) << 16) |
                              (static_cast<uint32_t>((*ib)[2] & (*mb)[2]) << 8) |
                              static_cast<uint32_t>((*ib)[3] & (*mb)[3]);
            if (!seen_networks.insert(net_id).second) continue;

            PhysicalSubnet sub;
            sub.adapter_name = nic.name;
            sub.description = nic.description;
            sub.interface_type = nic.interface_type;
            sub.local_ip = ua.address;
            sub.subnet_mask = ua.ipv4_mask;
            sub.broadcast_ip = compute_broadcast(ua.address, ua.ipv4_mask);
            result.push_back(std::move(sub));
            if (result.size() >= internal_max) break;
        }
        if (result.size() >= internal_max) break;
    }

    if (internal_max == 16 || result.size() < internal_max) {
        std::lock_guard<std::mutex> lock(cache_mutex());
        cache().cached_subnets = result;
        cache().cached_at = std::chrono::steady_clock::now();
        cache().valid = true;
    }

    if (static_cast<int64_t>(result.size()) <= max_subnets_i) {
        return result;
    }
    size_t take = max_subnets_i > 0 ? static_cast<size_t>(max_subnets_i) : 0;
    return std::vector<PhysicalSubnet>(result.begin(), result.begin() + take);
}

bool is_from_local_subnet(const std::string& remote,
                          const std::vector<PhysicalSubnet>& subnets) {
    std::optional<std::array<uint8_t, 4>> octets = parse_ipv4_octets(remote);
    if (octets.has_value() && (*octets)[0] == 127) return true;
    if (remote == "::1") return true;

    for (const PhysicalSubnet& s : subnets) {
        if (remote == s.local_ip) return false;
    }
    for (const PhysicalSubnet& s : subnets) {
        if (is_same_subnet(remote, s.local_ip, s.subnet_mask)) return true;
    }
    return false;
}

}  // namespace starriver
}  // namespace fenxiang
