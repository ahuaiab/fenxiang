#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>

#include "fenxiang/lan/subnet_enumerator.h"

#include "fenxiang/lan/error.h"
#include "lan_internal.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace lan {

namespace {

// Adapter name/description fragments that identify virtual or otherwise
// non-physical network adapters. Matching is case-insensitive.
constexpr const char* kIgnoredNameFragments[] = {
    "Wi-Fi Direct", "Virtual",     "Hyper-V",      "vEthernet",      "WSL",
    "VMware",       "VirtualBox",  "TAP",          "TUN",            "WireGuard",
    "Wintun",       "Sing-Box",    "Clash",        "Mihomo",         "Tailscale",
    "ZeroTier",     "Loopback",    "Pseudo",       "WWAN",           "Mobile Broadband",
    "Cellular",     "MBIM",        "手机网络",     "移动宽带",       "蜂窝",
};

// Cellular / WWAN matcher keywords (whole-string contains).
constexpr const char* kCellularKeywords[] = {
    "wwan",        "mobile broadband", "cellular",        "mbim",
    "gobinet",     "rmnet",            "手机网络",        "移动宽带",
    "蜂窝",        "数据网络",         "fibocom",         "quectel",
    "sierra wireless", "aircard",      "telit",           "simcom",
    "meig",        "u-blox",           "intel(r) xmm",    "snapdragon x5",
    "snapdragon x6", "snapdragon x7",  "huawei mobile broadband", "huawei mobile connect",
    "zte mobile",  "广和通",           "移远",
};

// Cellular / WWAN matcher keywords (whole-token match).
constexpr const char* kCellularWholeTokenKeywords[] = {
    "lte", "4g", "qmi", "wcdma", "hsdpa", "hspa", "cdma", "umts", "gprs", "evdo", "nr 5g",
    "5g ww", "5g modem",
};

std::string wide_to_utf8(const wchar_t* w) {
    if (w == nullptr) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n - 1), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    return s;
}

bool is_physical_type(IFTYPE type) {
    return type == 6 || type == 71 || type == 117 || type == 62 || type == 69;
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
    return detail::format_ipv4(octets);
}

bool is_cellular_or_wwan_name(const std::string& name) {
    if (detail::trim(name).empty()) return false;
    std::string lower = detail::ascii_lower(name);
    for (const char* kw : kCellularKeywords) {
        if (lower.find(detail::ascii_lower(kw)) != std::string::npos) return true;
    }
    for (const char* token : kCellularWholeTokenKeywords) {
        if (detail::contains_ascii_token(lower, detail::ascii_lower(token))) return true;
    }
    return false;
}

bool is_ignored_adapter_name(const std::string& value) {
    if (value.empty()) return false;

    // Reuse the shared whole-token aware cellular/WWAN matcher so short tokens
    // like "LTE"/"4G" can never misfire on a physical adapter name such as
    // "Realtek" ("Rea[lte]k").
    if (is_cellular_or_wwan_name(value)) return true;

    std::string lower = detail::ascii_lower(value);
    for (const char* fragment : kIgnoredNameFragments) {
        if (lower.find(detail::ascii_lower(fragment)) != std::string::npos) return true;
    }
    return false;
}

bool is_ignored_address(const std::array<uint8_t, 4>& octets) {
    // Loopback (127.0.0.0/8).
    if (octets[0] == 127) return true;
    // Link-local / APIPA (169.254.0.0/16).
    if (octets[0] == 169 && octets[1] == 254) return true;
    // Windows mobile hotspot gateway (192.168.137.1).
    return octets[0] == 192 && octets[1] == 168 && octets[2] == 137 && octets[3] == 1;
}

}  // namespace

std::string compute_directed_broadcast(const std::string& address, const std::string& mask) {
    std::optional<std::array<uint8_t, 4>> a = detail::parse_ipv4_octets(address);
    if (!a.has_value()) {
        throw argument_error("The address must be an IPv4 address.", "address");
    }
    std::optional<std::array<uint8_t, 4>> m = detail::parse_ipv4_octets(mask);
    if (!m.has_value()) {
        throw argument_error("The subnet mask must be an IPv4 address.", "mask");
    }

    std::array<uint8_t, 4> b{};
    for (size_t i = 0; i < 4; i++) {
        b[i] = static_cast<uint8_t>((*a)[i] | static_cast<uint8_t>(~(*m)[i]));
    }
    return detail::format_ipv4(b);
}

std::vector<LanInterfaceInfo> get_physical_lan_interfaces() {
    ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                  GAA_FLAG_SKIP_DNS_SERVER;

    ULONG size = 15 * 1024;
    std::vector<uint8_t> buffer;
    ULONG result = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 4; attempt++) {
        buffer.assign(static_cast<size_t>(size), 0);
        result = ::GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                        reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()),
                                        &size);
        if (result == ERROR_SUCCESS) break;
        if (result != ERROR_BUFFER_OVERFLOW) return {};
    }
    if (result != ERROR_SUCCESS) return {};

    std::vector<LanInterfaceInfo> out;
    std::vector<std::string> seen_addresses;

    PIP_ADAPTER_ADDRESSES current = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
    for (; current != nullptr; current = current->Next) {
        if (current->OperStatus != IfOperStatusUp) continue;
        if (!is_physical_type(current->IfType)) continue;

        std::string name = wide_to_utf8(current->FriendlyName);
        std::string description = wide_to_utf8(current->Description);
        if (is_ignored_adapter_name(name) || is_ignored_adapter_name(description)) continue;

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
            std::string address = detail::format_ipv4(octets);

            std::optional<std::string> mask = prefix_to_mask(ua->OnLinkPrefixLength);
            if (!mask.has_value() || *mask == "0.0.0.0") continue;
            if (is_ignored_address(octets)) continue;
            if (std::find(seen_addresses.begin(), seen_addresses.end(), address) !=
                seen_addresses.end()) {
                continue;
            }
            seen_addresses.push_back(address);

            std::string broadcast = "0.0.0.0";
            try {
                broadcast = compute_directed_broadcast(address, *mask);
            } catch (...) {
                // Non-fatal: keep the unspecified broadcast placeholder.
            }

            LanInterfaceInfo info;
            info.name = name;
            info.local_address = address;
            info.subnet_mask = *mask;
            info.broadcast_address = broadcast;
            out.push_back(std::move(info));
        }
    }

    return out;
}

}  // namespace lan
}  // namespace fenxiang
