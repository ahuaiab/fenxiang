#include "fenxiang/radio/modem/wifi_direct_gc.h"

#include "fenxiang/modem/dmodem_protocol.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <wlanapi.h>

#include "modem_radio_internal.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fenxiang {
namespace radio {
namespace modem {

namespace {

constexpr int32_t WLAN_STATE_DISCONNECTED = 4;
constexpr DWORD kErrorNotFound = 1168;
constexpr std::size_t kDeleteProfileMaxAttempts = 5;
constexpr std::chrono::milliseconds kDeleteProfileRetryDelay{200};
constexpr std::chrono::milliseconds kPollInterval{200};
constexpr std::chrono::milliseconds kDisconnectWait{1500};
constexpr std::chrono::milliseconds kProcessTimeout{5000};
constexpr std::chrono::milliseconds kPostDisconnectSettle{400};
constexpr std::chrono::milliseconds kPreConnectScanWait{500};
constexpr std::chrono::milliseconds kConnectRetryInterval{2500};
constexpr std::chrono::milliseconds kStaticIpDelayWhenNoDhcp{1500};
constexpr std::chrono::milliseconds kStaticIpFallbackDelayWhenDhcp{5500};

bool is_blank(std::string_view sv) noexcept {
    for (unsigned char c : sv) {
        if (c > ' ') {
            return false;
        }
    }
    return true;
}

std::string_view trim_view(std::string_view s) noexcept {
    while (!s.empty() && static_cast<unsigned char>(s.front()) <= ' ') {
        s.remove_prefix(1);
    }
    while (!s.empty() && static_cast<unsigned char>(s.back()) <= ' ') {
        s.remove_suffix(1);
    }
    return s;
}

bool try_run_netsh(std::string_view arguments) {
    return detail::try_run_tool("netsh.exe", arguments, kProcessTimeout).success;
}

const IP_ADAPTER_ADDRESSES_LH* find_adapter_by_guid(const detail::AdapterTable& table,
                                                    const Guid& guid) {
    for (const IP_ADAPTER_ADDRESSES_LH* cur = table.first_ptr(); cur != nullptr;
         cur = cur->Next) {
        const auto parsed = detail::adapter_guid(*cur);
        if (parsed.has_value() && *parsed == guid) {
            return cur;
        }
    }
    return nullptr;
}

bool is_connected_to_ssid(const Guid& target_guid, std::string_view expected_ssid) {
    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return false;
    }
    const GUID win_guid = detail::to_win_guid(target_guid);
    DWORD data_size = 0;
    PVOID data_ptr = nullptr;
    const DWORD err = ::WlanQueryInterface(
        handle->raw(), &win_guid, wlan_intf_opcode_current_connection, nullptr, &data_size,
        &data_ptr, nullptr);
    detail::WlanMemory memory(data_ptr);
    if (err != ERROR_SUCCESS || !memory || data_size < sizeof(WLAN_CONNECTION_ATTRIBUTES)) {
        return false;
    }

    const auto* attrs = memory.cast<WLAN_CONNECTION_ATTRIBUTES>();
    if (attrs->isState != wlan_interface_state_connected) {
        return false;
    }

    const std::string profile_name =
        detail::wide_slice_to_utf8(attrs->strProfileName, 256);
    if (profile_name == expected_ssid) {
        return true;
    }

    const ULONG ssid_len = attrs->wlanAssociationAttributes.dot11Ssid.uSSIDLength;
    if (ssid_len >= 1 && ssid_len <= 32) {
        const std::string connected_ssid(
            reinterpret_cast<const char*>(attrs->wlanAssociationAttributes.dot11Ssid.ucSSID),
            static_cast<std::size_t>(ssid_len));
        if (connected_ssid == expected_ssid) {
            return true;
        }
    }
    return false;
}

void try_trigger_directed_scan(const Guid& target_guid, std::string_view ssid) {
    if (ssid.empty() || ssid.size() > 32) {
        return;
    }
    DOT11_SSID dot11_ssid{};
    dot11_ssid.uSSIDLength = static_cast<ULONG>(ssid.size());
    std::memcpy(dot11_ssid.ucSSID, ssid.data(), ssid.size());

    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return;
    }
    const GUID win_guid = detail::to_win_guid(target_guid);
    (void)::WlanScan(handle->raw(), &win_guid, &dot11_ssid, nullptr, nullptr);
}

int32_t try_get_interface_state(const Guid& target_guid) {
    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return -1;
    }
    auto list = detail::WlanInterfaceList::enumerate(*handle);
    if (!list.has_value()) {
        return -1;
    }
    for (std::size_t i = 0; i < list->count(); ++i) {
        const WLAN_INTERFACE_INFO* info = list->get(i);
        if (info == nullptr) {
            continue;
        }
        if (detail::from_win_guid(info->InterfaceGuid) == target_guid) {
            return static_cast<int32_t>(info->isState);
        }
    }
    return -1;
}

std::vector<Guid> enumerate_non_disconnected_physical_wlan_guids(
    const detail::WlanHandle& handle) {
    std::vector<Guid> result;
    auto list = detail::WlanInterfaceList::enumerate(handle);
    if (!list.has_value()) {
        return result;
    }
    for (std::size_t i = 0; i < list->count(); ++i) {
        const WLAN_INTERFACE_INFO* info = list->get(i);
        if (info == nullptr) {
            continue;
        }
        const std::string description =
            detail::wide_slice_to_utf8(info->strInterfaceDescription, 256);
        if (is_wifi_direct_description(description)) {
            continue;
        }
        if (static_cast<int32_t>(info->isState) != WLAN_STATE_DISCONNECTED) {
            result.push_back(detail::from_win_guid(info->InterfaceGuid));
        }
    }
    return result;
}

std::optional<std::string> try_find_preferred_exact_ipv4(
    int32_t if_index, const std::array<uint8_t, 4>& exact_ip) {
    auto table = detail::AdapterTable::load();
    if (!table.has_value()) {
        return std::nullopt;
    }
    for (const IP_ADAPTER_ADDRESSES_LH* adapter = table->first_ptr(); adapter != nullptr;
         adapter = adapter->Next) {
        if (static_cast<int32_t>(adapter->IfIndex) != if_index) {
            continue;
        }
        for (const IP_ADAPTER_UNICAST_ADDRESS* unicast = adapter->FirstUnicastAddress;
             unicast != nullptr; unicast = unicast->Next) {
            const auto bytes = detail::unicast_ipv4(unicast->Address);
            if (bytes.has_value() && *bytes == exact_ip &&
                unicast->DadState == IpDadStatePreferred) {
                return detail::format_ipv4_octets(*bytes);
            }
        }
    }
    return std::nullopt;
}

std::optional<std::string> try_find_matching_subnet_ipv4(
    int32_t if_index, const std::array<uint8_t, 4>& go_bytes) {
    auto table = detail::AdapterTable::load();
    if (!table.has_value()) {
        return std::nullopt;
    }
    for (const IP_ADAPTER_ADDRESSES_LH* adapter = table->first_ptr(); adapter != nullptr;
         adapter = adapter->Next) {
        if (static_cast<int32_t>(adapter->IfIndex) != if_index) {
            continue;
        }
        for (const IP_ADAPTER_UNICAST_ADDRESS* unicast = adapter->FirstUnicastAddress;
             unicast != nullptr; unicast = unicast->Next) {
            const auto bytes = detail::unicast_ipv4(unicast->Address);
            if (!bytes.has_value()) {
                continue;
            }
            const auto& b = *bytes;
            if (!(b[0] == 169 && b[1] == 254) && b[0] == go_bytes[0] &&
                b[1] == go_bytes[1] && b[2] == go_bytes[2] && b[3] != go_bytes[3]) {
                return detail::format_ipv4_octets(b);
            }
        }
    }
    return std::nullopt;
}

}  // namespace

std::string ModemWlanAdapterInfo::to_string() const {
    return "ModemWlanAdapterInfo { InterfaceName = " + interface_name +
           ", InterfaceIndex = " + std::to_string(interface_index) +
           ", IsConnected = " + (is_connected ? "true" : "false") + ", mac = redacted }";
}

std::string ModemWlanAdapterInfo::to_debug_string() const {
    return to_string();
}

std::string ModemGcInfo::to_string() const {
    return "ModemGcInfo { LocalIpv4 = " + local_ipv4 + ", GoIpv4 = " + go_ipv4 +
           ", InterfaceIndex = " + std::to_string(interface_index) +
           ", UsedStaticIp = " + (used_static_ip ? "true" : "false") +
           ", UsedTemporaryProfile = " + (used_temporary_profile ? "true" : "false") +
           ", credentials = redacted }";
}

std::string ModemGcInfo::to_debug_string() const {
    return to_string();
}

namespace wifi_direct_gc_helpers {

std::string build_wpa2_profile_xml(std::string_view ssid, std::string_view passphrase,
                                   bool non_broadcast) {
    const std::string escaped_ssid = escape_xml(ssid);
    const std::string escaped_key = escape_xml(passphrase);
    const std::string ssid_hex = hex_upper(ssid);
    const std::string non_broadcast_text = non_broadcast ? "true" : "false";

    return "<?xml version=\"1.0\"?>\n"
           "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\n"
           "  <name>" +
           escaped_ssid +
           "</name>\n"
           "  <SSIDConfig>\n"
           "    <SSID>\n"
           "      <hex>" +
           ssid_hex +
           "</hex>\n"
           "      <name>" +
           escaped_ssid +
           "</name>\n"
           "    </SSID>\n"
           "    <nonBroadcast>" +
           non_broadcast_text +
           "</nonBroadcast>\n"
           "  </SSIDConfig>\n"
           "  <connectionType>ESS</connectionType>\n"
           "  <connectionMode>manual</connectionMode>\n"
           "  <MSM>\n"
           "    <security>\n"
           "      <authEncryption>\n"
           "        <authentication>WPA2PSK</authentication>\n"
           "        <encryption>AES</encryption>\n"
           "        <useOneX>false</useOneX>\n"
           "      </authEncryption>\n"
           "      <sharedKey>\n"
           "        <keyType>passPhrase</keyType>\n"
           "        <protected>false</protected>\n"
           "        <keyMaterial>" +
           escaped_key +
           "</keyMaterial>\n"
           "      </sharedKey>\n"
           "    </security>\n"
           "  </MSM>\n"
           "</WLANProfile>";
}

std::string static_ip_args(std::string_view interface_name, std::string_view ip) {
    return "interface ipv4 set address name=\"" + escape_netsh_arg(interface_name) +
           "\" static " + std::string(ip) + " 255.255.255.0";
}

std::string dhcp_args(std::string_view interface_name) {
    return "interface ipv4 set address name=\"" + escape_netsh_arg(interface_name) +
           "\" source=dhcp";
}

bool is_valid_same_subnet_host_ip(const std::optional<std::string>& ip_text,
                                  const std::array<uint8_t, 4>& go_bytes) noexcept {
    if (!ip_text.has_value()) {
        return false;
    }
    const std::string_view trimmed = trim_view(*ip_text);
    if (trimmed.empty()) {
        return false;
    }
    std::array<uint8_t, 4> b{};
    if (!detail::parse_ipv4_octets(trimmed, b)) {
        return false;
    }
    return b[0] == go_bytes[0] && b[1] == go_bytes[1] && b[2] == go_bytes[2] && b[3] >= 1 &&
           b[3] <= 254 && b[3] != go_bytes[3];
}

}  // namespace wifi_direct_gc_helpers

struct ModemWifiDirectGcClient::Impl {
    std::mutex sync;
    Guid interface_guid = EMPTY_GUID;
    std::string interface_name;
    std::optional<std::string> connected_ssid;
    std::optional<std::string> created_profile_name;
    bool static_ip_applied = false;
    bool disposed = false;

    bool issue_wlan_connect(const Guid& guid, const std::string& if_name,
                            const std::string& ssid, const std::string& passphrase,
                            const std::string& temp_profile_xml) {
        uint32_t open_err = 0;
        auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA, &open_err);
        if (!handle.has_value()) {
            throw GcError::from_radio(RadioError::with_native(
                RadioFailureReason::WifiDirectFailed,
                "wlan_open_failed:" + std::to_string(open_err),
                static_cast<int32_t>(open_err)));
        }

        const GUID win_guid = detail::to_win_guid(guid);
        const std::wstring temp_wide = detail::utf8_to_wide(temp_profile_xml);
        WLAN_CONNECTION_PARAMETERS temp_params{};
        temp_params.wlanConnectionMode = wlan_connection_mode_temporary_profile;
        temp_params.strProfile = temp_wide.c_str();
        temp_params.pDot11Ssid = nullptr;
        temp_params.pDesiredBssidList = nullptr;
        temp_params.dot11BssType = dot11_BSS_type_infrastructure;
        temp_params.dwFlags = 0;

        const DWORD temp_conn_err = ::WlanConnect(handle->raw(), &win_guid, &temp_params, nullptr);
        if (temp_conn_err == ERROR_SUCCESS) {
            std::lock_guard<std::mutex> lock(sync);
            interface_guid = guid;
            interface_name = if_name;
            connected_ssid = ssid;
            created_profile_name.reset();
            static_ip_applied = false;
            return true;
        }

        const std::string fallback_profile_xml =
            wifi_direct_gc_helpers::build_wpa2_profile_xml(ssid, passphrase, false);
        const std::wstring fallback_wide = detail::utf8_to_wide(fallback_profile_xml);
        DWORD reason_code = 0;
        const DWORD set_err = ::WlanSetProfile(
            handle->raw(), &win_guid, 0, fallback_wide.c_str(), nullptr, TRUE, nullptr,
            &reason_code);
        if (set_err != ERROR_SUCCESS) {
            throw GcError::from_radio(RadioError::with_native(
                RadioFailureReason::WifiDirectFailed,
                "wlan_set_profile_failed:" + std::to_string(set_err) + ":" +
                    std::to_string(reason_code),
                static_cast<int32_t>(set_err)));
        }

        {
            std::lock_guard<std::mutex> lock(sync);
            interface_guid = guid;
            interface_name = if_name;
            connected_ssid = ssid;
            created_profile_name = ssid;
            static_ip_applied = false;
        }

        const std::wstring ssid_wide = detail::utf8_to_wide(ssid);
        WLAN_CONNECTION_PARAMETERS conn_params{};
        conn_params.wlanConnectionMode = wlan_connection_mode_profile;
        conn_params.strProfile = ssid_wide.c_str();
        conn_params.pDot11Ssid = nullptr;
        conn_params.pDesiredBssidList = nullptr;
        conn_params.dot11BssType = dot11_BSS_type_infrastructure;
        conn_params.dwFlags = 0;

        const DWORD conn_err = ::WlanConnect(handle->raw(), &win_guid, &conn_params, nullptr);
        if (conn_err != ERROR_SUCCESS) {
            throw GcError::from_radio(RadioError::with_native(
                RadioFailureReason::WifiDirectFailed,
                "wlan_connect_failed:" + std::to_string(conn_err),
                static_cast<int32_t>(conn_err)));
        }
        return false;
    }

    ModemGcInfo connect_inner(const ModemWlanAdapterInfo& adapter, const Guid& guid,
                              const std::string& ssid, const std::string& passphrase,
                              const std::string& go_ip_text,
                              const std::array<uint8_t, 4>& go_bytes,
                              const std::optional<std::string>& suggested_gc_ipv4,
                              bool expect_dhcp, std::chrono::milliseconds timeout,
                              const std::string& temp_profile_xml,
                              const CancelToken* cancel) {
        const auto start_tp = std::chrono::steady_clock::now();
        try_trigger_directed_scan(guid, ssid);
        if (!sleep_cancellable(kPreConnectScanWait, cancel)) {
            throw GcError::cancelled();
        }

        bool used_temporary_profile = issue_wlan_connect(
            guid, adapter.interface_name, ssid, passphrase, temp_profile_xml);
        auto last_connect_attempt = std::chrono::steady_clock::now() - start_tp;
        std::optional<std::chrono::steady_clock::time_point> l2_connected_at;
        bool static_ip_attempted = false;
        bool static_ip_applied_local = false;
        bool static_ip_failed = false;

        const bool require_exact_static_ip =
            !expect_dhcp &&
            wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(suggested_gc_ipv4, go_bytes);
        std::optional<std::array<uint8_t, 4>> exact_target_ip;
        if (require_exact_static_ip && suggested_gc_ipv4.has_value()) {
            std::array<uint8_t, 4> parsed{};
            if (detail::parse_ipv4_octets(trim_view(*suggested_gc_ipv4), parsed)) {
                exact_target_ip = parsed;
            }
        }

        while (std::chrono::steady_clock::now() - start_tp < timeout) {
            if (check_cancel(cancel)) {
                throw GcError::cancelled();
            }

            if (is_connected_to_ssid(guid, ssid)) {
                const auto now = std::chrono::steady_clock::now();
                if (!l2_connected_at.has_value()) {
                    l2_connected_at = now;
                }

                if (require_exact_static_ip && !static_ip_failed && exact_target_ip.has_value()) {
                    if (const auto exact_ip =
                            try_find_preferred_exact_ipv4(adapter.interface_index, *exact_target_ip);
                        exact_ip.has_value()) {
                        return ModemGcInfo{
                            *exact_ip,
                            adapter.mac,
                            go_ip_text,
                            adapter.interface_index,
                            adapter.interface_name,
                            ssid,
                            static_ip_applied_local,
                            used_temporary_profile,
                        };
                    }

                    if (!static_ip_attempted) {
                        static_ip_attempted = true;
                        const std::string args = wifi_direct_gc_helpers::static_ip_args(
                            adapter.interface_name, detail::format_ipv4_octets(*exact_target_ip));
                        if (try_run_netsh(args)) {
                            static_ip_applied_local = true;
                            std::lock_guard<std::mutex> lock(sync);
                            static_ip_applied = true;
                        } else {
                            static_ip_failed = true;
                        }
                    }

                    if (!sleep_cancellable(kPollInterval, cancel)) {
                        throw GcError::cancelled();
                    }
                    continue;
                }

                if (const auto local_ip =
                        try_find_matching_subnet_ipv4(adapter.interface_index, go_bytes);
                    local_ip.has_value()) {
                    return ModemGcInfo{
                        *local_ip,
                        adapter.mac,
                        go_ip_text,
                        adapter.interface_index,
                        adapter.interface_name,
                        ssid,
                        static_ip_applied_local,
                        used_temporary_profile,
                    };
                }

                const auto elapsed_since_l2 = now - *l2_connected_at;
                const auto static_threshold =
                    expect_dhcp ? kStaticIpFallbackDelayWhenDhcp : kStaticIpDelayWhenNoDhcp;
                if (!static_ip_attempted && elapsed_since_l2 >= static_threshold &&
                    wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(suggested_gc_ipv4,
                                                                         go_bytes)) {
                    static_ip_attempted = true;
                    if (suggested_gc_ipv4.has_value()) {
                        const std::string args = wifi_direct_gc_helpers::static_ip_args(
                            adapter.interface_name, trim_view(*suggested_gc_ipv4));
                        if (try_run_netsh(args)) {
                            static_ip_applied_local = true;
                            std::lock_guard<std::mutex> lock(sync);
                            static_ip_applied = true;
                        }
                    }
                }
            } else {
                l2_connected_at.reset();
                const auto elapsed = std::chrono::steady_clock::now() - start_tp;
                if (elapsed - last_connect_attempt >= kConnectRetryInterval &&
                    try_get_interface_state(guid) == WLAN_STATE_DISCONNECTED) {
                    try_trigger_directed_scan(guid, ssid);
                    if (!sleep_cancellable(kPreConnectScanWait, cancel)) {
                        throw GcError::cancelled();
                    }
                    try {
                        used_temporary_profile = issue_wlan_connect(
                            guid, adapter.interface_name, ssid, passphrase, temp_profile_xml);
                    } catch (...) {
                    }
                    last_connect_attempt = std::chrono::steady_clock::now() - start_tp;
                }
            }

            if (!sleep_cancellable(kPollInterval, cancel)) {
                throw GcError::cancelled();
            }
        }

        throw GcError::from_radio(RadioError::timeout("gc_connect_timeout"));
    }
};

ModemWifiDirectGcClient::ModemWifiDirectGcClient() : impl_(std::make_unique<Impl>()) {}

ModemWifiDirectGcClient::~ModemWifiDirectGcClient() {
    if (impl_) {
        dispose();
    }
}

ModemWifiDirectGcClient::ModemWifiDirectGcClient(ModemWifiDirectGcClient&&) noexcept = default;
ModemWifiDirectGcClient& ModemWifiDirectGcClient::operator=(
    ModemWifiDirectGcClient&&) noexcept = default;

std::optional<ModemWlanAdapterInfo> ModemWifiDirectGcClient::try_get_primary_wlan_adapter() {
    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return std::nullopt;
    }
    auto list = detail::WlanInterfaceList::enumerate(*handle);
    if (!list.has_value()) {
        return std::nullopt;
    }
    auto table = detail::AdapterTable::load();
    if (!table.has_value()) {
        return std::nullopt;
    }

    for (std::size_t i = 0; i < list->count(); ++i) {
        const WLAN_INTERFACE_INFO* info = list->get(i);
        if (info == nullptr) {
            continue;
        }
        const std::string description =
            detail::wide_slice_to_utf8(info->strInterfaceDescription, 256);
        if (is_wifi_direct_description(description)) {
            continue;
        }

        const Guid guid = detail::from_win_guid(info->InterfaceGuid);
        const IP_ADAPTER_ADDRESSES_LH* adapter = find_adapter_by_guid(*table, guid);
        if (adapter == nullptr || adapter->PhysicalAddressLength != 6) {
            continue;
        }

        std::array<uint8_t, 6> mac6{};
        std::memcpy(mac6.data(), adapter->PhysicalAddress, 6);
        const bool all_zero = std::all_of(mac6.begin(), mac6.end(), [](uint8_t b) { return b == 0; });
        if ((mac6[0] & 1u) != 0 || all_zero) {
            continue;
        }

        return ModemWlanAdapterInfo{
            guid,
            static_cast<int32_t>(adapter->IfIndex),
            detail::adapter_name(*adapter),
            description,
            format_mac6(mac6),
            info->isState == wlan_interface_state_connected,
        };
    }

    return std::nullopt;
}

std::size_t ModemWifiDirectGcClient::cleanup_stale_direct_profiles() {
    std::size_t deleted = 0;
    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return 0;
    }
    auto interfaces = detail::WlanInterfaceList::enumerate(*handle);
    if (!interfaces.has_value()) {
        return 0;
    }

    for (std::size_t i = 0; i < interfaces->count(); ++i) {
        const WLAN_INTERFACE_INFO* info = interfaces->get(i);
        if (info == nullptr) {
            continue;
        }
        const std::string description =
            detail::wide_slice_to_utf8(info->strInterfaceDescription, 256);
        if (is_wifi_direct_description(description)) {
            continue;
        }
        const Guid guid = detail::from_win_guid(info->InterfaceGuid);
        const GUID win_guid = info->InterfaceGuid;

        PWLAN_PROFILE_INFO_LIST raw_profiles = nullptr;
        if (::WlanGetProfileList(handle->raw(), &win_guid, nullptr, &raw_profiles) !=
            ERROR_SUCCESS) {
            detail::WlanMemory free_guard(raw_profiles);
            continue;
        }
        detail::WlanMemory profile_list_mem(raw_profiles);
        if (!profile_list_mem) {
            continue;
        }

        const auto* profiles = profile_list_mem.cast<WLAN_PROFILE_INFO_LIST>();
        for (DWORD j = 0; j < profiles->dwNumberOfItems; ++j) {
            const std::string profile_name =
                detail::wide_slice_to_utf8(profiles->ProfileInfo[j].strProfileName, 256);
            if (is_blank(profile_name) || profile_name.rfind("DIRECT-", 0) != 0) {
                continue;
            }
            if (is_connected_to_ssid(guid, profile_name)) {
                continue;
            }

            const std::wstring name_wide = detail::utf8_to_wide(profile_name);
            LPWSTR xml_ptr = nullptr;
            DWORD flags = 0;
            DWORD granted_access = 0;
            const DWORD get_err = ::WlanGetProfile(
                handle->raw(), &win_guid, name_wide.c_str(), nullptr, &xml_ptr, &flags,
                &granted_access);
            detail::WlanMemory xml_memory(xml_ptr);
            if (get_err != ERROR_SUCCESS || !xml_memory) {
                continue;
            }
            const std::string xml = detail::wide_ptr_to_utf8(xml_ptr);
            if (fenxiang::modem::is_stale_fenxiang_direct_profile(profile_name, xml)) {
                if (::WlanDeleteProfile(handle->raw(), &win_guid, name_wide.c_str(), nullptr) ==
                    ERROR_SUCCESS) {
                    ++deleted;
                }
            }
        }
    }

    return deleted;
}

std::size_t ModemWifiDirectGcClient::disconnect_active_wlan(std::chrono::milliseconds timeout,
                                                            const CancelToken* cancel) {
    if (timeout.count() <= 0) {
        throw GcError::argument_out_of_range("timeout", "Timeout must be positive.");
    }

    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return 0;
    }

    const std::vector<Guid> active_guids =
        enumerate_non_disconnected_physical_wlan_guids(*handle);
    if (active_guids.empty()) {
        return 0;
    }

    std::size_t disconnected_count = 0;
    std::vector<Guid> target_guids;
    for (const Guid& guid : active_guids) {
        if (check_cancel(cancel)) {
            throw GcError::cancelled();
        }
        const GUID win_guid = detail::to_win_guid(guid);
        if (::WlanDisconnect(handle->raw(), &win_guid, nullptr) == ERROR_SUCCESS) {
            if (std::find(target_guids.begin(), target_guids.end(), guid) == target_guids.end()) {
                target_guids.push_back(guid);
            }
            ++disconnected_count;
        }
    }

    if (target_guids.empty()) {
        return disconnected_count;
    }

    const auto start_tp = std::chrono::steady_clock::now();
    while (true) {
        const auto elapsed = std::chrono::steady_clock::now() - start_tp;
        if (elapsed >= timeout) {
            break;
        }
        if (check_cancel(cancel)) {
            throw GcError::cancelled();
        }
        const std::vector<Guid> remaining =
            enumerate_non_disconnected_physical_wlan_guids(*handle);
        const bool any_still_active = std::any_of(
            remaining.begin(), remaining.end(), [&](const Guid& g) {
                return std::find(target_guids.begin(), target_guids.end(), g) != target_guids.end();
            });
        if (!any_still_active) {
            break;
        }
        const auto left =
            std::chrono::duration_cast<std::chrono::milliseconds>(timeout - elapsed);
        if (left.count() <= 0) {
            break;
        }
        const auto step = std::min(left, std::chrono::milliseconds(100));
        if (!sleep_cancellable(step, cancel)) {
            throw GcError::cancelled();
        }
    }

    if (!sleep_cancellable(kPostDisconnectSettle, cancel)) {
        throw GcError::cancelled();
    }
    return disconnected_count;
}

ModemGcInfo ModemWifiDirectGcClient::connect(
    std::string_view ssid, std::string_view passphrase, std::string_view expected_go_ipv4,
    const std::optional<std::string>& suggested_gc_ipv4, bool expect_dhcp,
    std::chrono::milliseconds timeout, const CancelToken* cancel) {
    if (is_blank(ssid)) {
        throw GcError::argument("ssid",
                                "Value cannot be null or whitespace. (Parameter 'ssid')");
    }
    if (is_blank(passphrase)) {
        throw GcError::argument(
            "passphrase", "Value cannot be null or whitespace. (Parameter 'passphrase')");
    }
    if (timeout.count() <= 0) {
        throw GcError::argument_out_of_range("timeout", "Timeout must be positive.");
    }

    std::array<uint8_t, 4> go_bytes{};
    if (!detail::parse_ipv4_octets(expected_go_ipv4, go_bytes)) {
        throw GcError::argument("expectedGoIpv4", "Expected GO IPv4 address is invalid.");
    }

    const auto adapter = try_get_primary_wlan_adapter();
    if (!adapter.has_value()) {
        throw GcError::from_radio(RadioError::wifi_direct_failed("no_physical_wlan_adapter"));
    }

    {
        std::lock_guard<std::mutex> lock(impl_->sync);
        if (impl_->disposed) {
            throw GcError::disposed();
        }
        if (impl_->connected_ssid.has_value() || impl_->created_profile_name.has_value()) {
            throw GcError::already_connected();
        }
    }

    const std::string ssid_str(ssid);
    const std::string pass_str(passphrase);
    const std::string temp_profile_xml =
        wifi_direct_gc_helpers::build_wpa2_profile_xml(ssid_str, pass_str, true);

    try {
        return impl_->connect_inner(
            *adapter, adapter->interface_guid, ssid_str, pass_str,
            detail::format_ipv4_octets(go_bytes), go_bytes, suggested_gc_ipv4, expect_dhcp,
            timeout, temp_profile_xml, cancel);
    } catch (...) {
        disconnect();
        throw;
    }
}

void ModemWifiDirectGcClient::disconnect() noexcept {
    if (!impl_) {
        return;
    }
    Guid guid = EMPTY_GUID;
    std::string if_name;
    std::optional<std::string> connected_ssid;
    std::optional<std::string> profile_name;
    bool restore_dhcp = false;
    {
        std::lock_guard<std::mutex> lock(impl_->sync);
        guid = impl_->interface_guid;
        if_name = impl_->interface_name;
        connected_ssid = std::move(impl_->connected_ssid);
        impl_->connected_ssid.reset();
        profile_name = std::move(impl_->created_profile_name);
        impl_->created_profile_name.reset();
        restore_dhcp = impl_->static_ip_applied;
        impl_->static_ip_applied = false;
    }

    if (restore_dhcp && !is_blank(if_name)) {
        try {
            (void)try_run_netsh(wifi_direct_gc_helpers::dhcp_args(if_name));
        } catch (...) {
        }
    }

    if (is_empty_guid(guid) || (!connected_ssid.has_value() && !profile_name.has_value())) {
        return;
    }

    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return;
    }
    const GUID win_guid = detail::to_win_guid(guid);

    if (connected_ssid.has_value() && is_connected_to_ssid(guid, *connected_ssid)) {
        (void)::WlanDisconnect(handle->raw(), &win_guid, nullptr);
        const auto wait_start = std::chrono::steady_clock::now();
        while (std::chrono::steady_clock::now() - wait_start < kDisconnectWait &&
               is_connected_to_ssid(guid, *connected_ssid)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    if (profile_name.has_value()) {
        const std::wstring name_wide = detail::utf8_to_wide(*profile_name);
        for (std::size_t attempt = 0; attempt < kDeleteProfileMaxAttempts; ++attempt) {
            const DWORD del_err =
                ::WlanDeleteProfile(handle->raw(), &win_guid, name_wide.c_str(), nullptr);
            if (del_err == ERROR_SUCCESS || del_err == kErrorNotFound) {
                break;
            }
            if (attempt + 1 < kDeleteProfileMaxAttempts) {
                std::this_thread::sleep_for(kDeleteProfileRetryDelay);
            }
        }
    }
}

void ModemWifiDirectGcClient::dispose() noexcept {
    if (!impl_) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(impl_->sync);
        if (impl_->disposed) {
            return;
        }
        impl_->disposed = true;
    }
    disconnect();
}

bool ModemWifiDirectGcClient::restore_dhcp_if_stuck_on_p2p_static_ip() {
    const auto adapter = try_get_primary_wlan_adapter();
    if (!adapter.has_value()) {
        return false;
    }
    auto table = detail::AdapterTable::load();
    if (!table.has_value()) {
        return false;
    }
    const IP_ADAPTER_ADDRESSES_LH* nic = find_adapter_by_guid(*table, adapter->interface_guid);
    if (nic == nullptr) {
        return false;
    }
    if ((nic->Flags & IP_ADAPTER_DHCP_ENABLED) != 0) {
        return false;
    }

    std::vector<std::array<uint8_t, 4>> non_apipa;
    for (const IP_ADAPTER_UNICAST_ADDRESS* unicast = nic->FirstUnicastAddress;
         unicast != nullptr; unicast = unicast->Next) {
        const auto b = detail::unicast_ipv4(unicast->Address);
        if (b.has_value() && !((*b)[0] == 169 && (*b)[1] == 254)) {
            non_apipa.push_back(*b);
        }
    }

    if (non_apipa.empty() ||
        !std::all_of(non_apipa.begin(), non_apipa.end(), [](const std::array<uint8_t, 4>& b) {
            return b[0] == 192 && b[1] == 168 && b[2] == 49;
        })) {
        return false;
    }

    return try_run_netsh(wifi_direct_gc_helpers::dhcp_args(adapter->interface_name));
}

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
