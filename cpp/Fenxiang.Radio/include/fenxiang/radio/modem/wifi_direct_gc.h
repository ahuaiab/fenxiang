#pragma once

#include "fenxiang/radio/error.h"
#include "fenxiang/radio/modem/modem_radio.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace fenxiang {
namespace radio {
namespace modem {

// Physical (non-Wi-Fi Direct) WLAN adapter metadata.
// `to_string()` and `to_debug_string()` deliberately redact the MAC address.
struct ModemWlanAdapterInfo {
    Guid interface_guid{};
    int32_t interface_index = 0;
    std::string interface_name;
    std::string description;
    std::string mac;
    bool is_connected = false;

    std::string to_string() const;
    std::string to_debug_string() const;

    bool operator==(const ModemWlanAdapterInfo& other) const noexcept = default;
};

// Active GC connection metadata after joining a phone's Wi-Fi Direct GO SSID.
// `to_string()` and `to_debug_string()` deliberately redact SSID and MAC.
struct ModemGcInfo {
    std::string local_ipv4;
    std::string local_mac;
    std::string go_ipv4;
    int32_t interface_index = 0;
    std::string interface_name;
    std::string ssid;
    bool used_static_ip = false;
    bool used_temporary_profile = false;

    std::string to_string() const;
    std::string to_debug_string() const;

    bool operator==(const ModemGcInfo& other) const noexcept = default;
};

class GcError : public std::runtime_error {
public:
    enum class Kind {
        Argument,
        ArgumentOutOfRange,
        Disposed,
        AlreadyConnected,
        Radio,
        Cancelled,
    };

    GcError(Kind kind, const std::string& message, std::string param = {},
            std::optional<RadioFailureReason> radio_reason = std::nullopt,
            int32_t native_error_code = 0)
        : std::runtime_error(message),
          kind_(kind),
          param_(std::move(param)),
          radio_reason_(radio_reason),
          native_error_code_(native_error_code) {}

    static GcError argument(std::string param, const std::string& message) {
        return GcError(Kind::Argument, message, std::move(param));
    }

    static GcError argument_out_of_range(std::string param, const std::string& message) {
        return GcError(Kind::ArgumentOutOfRange, message, std::move(param));
    }

    static GcError disposed() {
        return GcError(Kind::Disposed,
                       "Cannot access a disposed object: ModemWifiDirectGcClient.");
    }

    static GcError already_connected() {
        return GcError(Kind::AlreadyConnected,
                       "The modem Wi-Fi Direct GC client is already connected.");
    }

    static GcError from_radio(const RadioError& err) {
        return GcError(Kind::Radio, err.message(), {}, err.reason(),
                       err.native_error_code());
    }

    static GcError cancelled() {
        return GcError(Kind::Cancelled, "The operation was canceled.");
    }

    Kind kind() const noexcept { return kind_; }
    const std::string& param() const noexcept { return param_; }
    std::optional<RadioFailureReason> radio_reason() const noexcept { return radio_reason_; }
    int32_t native_error_code() const noexcept { return native_error_code_; }

private:
    Kind kind_;
    std::string param_;
    std::optional<RadioFailureReason> radio_reason_;
    int32_t native_error_code_ = 0;
};

// Pure helpers exposed for deterministic unit testing without touching WLAN hardware.
namespace wifi_direct_gc_helpers {

std::string build_wpa2_profile_xml(std::string_view ssid, std::string_view passphrase,
                                   bool non_broadcast);
std::string static_ip_args(std::string_view interface_name, std::string_view ip);
std::string dhcp_args(std::string_view interface_name);
bool is_valid_same_subnet_host_ip(const std::optional<std::string>& ip_text,
                                  const std::array<uint8_t, 4>& go_bytes) noexcept;

}  // namespace wifi_direct_gc_helpers

// Connects the PC's physical WLAN adapter as a standard WPA2-PSK STA client to
// a peer phone's autonomous Wi-Fi Direct GO SSID.
class ModemWifiDirectGcClient {
public:
    ModemWifiDirectGcClient();
    ~ModemWifiDirectGcClient();

    ModemWifiDirectGcClient(const ModemWifiDirectGcClient&) = delete;
    ModemWifiDirectGcClient& operator=(const ModemWifiDirectGcClient&) = delete;
    ModemWifiDirectGcClient(ModemWifiDirectGcClient&&) noexcept;
    ModemWifiDirectGcClient& operator=(ModemWifiDirectGcClient&&) noexcept;

    static std::optional<ModemWlanAdapterInfo> try_get_primary_wlan_adapter();
    static std::size_t cleanup_stale_direct_profiles();

    static std::size_t disconnect_active_wlan(std::chrono::milliseconds timeout,
                                              const CancelToken* cancel = nullptr);

    ModemGcInfo connect(std::string_view ssid, std::string_view passphrase,
                        std::string_view expected_go_ipv4,
                        const std::optional<std::string>& suggested_gc_ipv4,
                        bool expect_dhcp, std::chrono::milliseconds timeout,
                        const CancelToken* cancel = nullptr);

    void disconnect() noexcept;
    void dispose() noexcept;

    static bool restore_dhcp_if_stuck_on_p2p_static_ip();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
