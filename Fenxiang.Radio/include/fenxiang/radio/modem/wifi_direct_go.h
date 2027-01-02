#pragma once

#include "fenxiang/radio/error.h"
#include "fenxiang/radio/modem/modem_radio.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace fenxiang {
namespace radio {
namespace modem {

inline constexpr const char* DEFAULT_GO_IPV4 = "192.168.137.1";
inline constexpr int32_t DEFAULT_FREQUENCY_MHZ = 5745;  // Channel 149 (5 GHz)
inline constexpr std::size_t GO_PASSPHRASE_LENGTH = 8;
inline constexpr const char* GO_PASSPHRASE_ALPHABET =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

// Active Wi-Fi Direct Group Owner metadata for communication sharing.
// `to_string()` and `to_debug_string()` deliberately redact SSID, passphrase, and MAC.
struct ModemGoInfo {
    std::string ssid;
    std::string passphrase;
    std::string go_mac;
    std::string go_ipv4;
    int32_t frequency_mhz = 0;
    int32_t interface_index = 0;
    std::string interface_name;

    std::string to_string() const;
    std::string to_debug_string() const;

    bool operator==(const ModemGoInfo& other) const noexcept = default;
};

class GoError : public std::runtime_error {
public:
    enum class Kind {
        ArgumentOutOfRange,
        Disposed,
        AlreadyRunning,
        Radio,
        Platform,
        Cancelled,
    };

    GoError(Kind kind, const std::string& message, std::string param = {},
            std::optional<RadioFailureReason> radio_reason = std::nullopt,
            uint32_t hresult = 0, int32_t native_error_code = 0)
        : std::runtime_error(message),
          kind_(kind),
          param_(std::move(param)),
          radio_reason_(radio_reason),
          hresult_(hresult),
          native_error_code_(native_error_code) {}

    static GoError argument_out_of_range(std::string param, const std::string& message) {
        return GoError(Kind::ArgumentOutOfRange, message, std::move(param));
    }

    static GoError disposed() {
        return GoError(Kind::Disposed,
                       "Cannot access a disposed object: ModemWifiDirectGoHost.");
    }

    static GoError already_running() {
        return GoError(Kind::AlreadyRunning,
                       "The modem Wi-Fi Direct GO host is already running.");
    }

    static GoError from_radio(const RadioError& err) {
        return GoError(Kind::Radio, err.message(), {}, err.reason(), 0,
                       err.native_error_code());
    }

    static GoError platform(uint32_t hresult, const std::string& message) {
        return GoError(Kind::Platform, message, {}, std::nullopt, hresult);
    }

    static GoError cancelled() {
        return GoError(Kind::Cancelled, "The operation was canceled.");
    }

    Kind kind() const noexcept { return kind_; }
    const std::string& param() const noexcept { return param_; }
    std::optional<RadioFailureReason> radio_reason() const noexcept { return radio_reason_; }
    uint32_t hresult() const noexcept { return hresult_; }
    int32_t native_error_code() const noexcept { return native_error_code_; }

private:
    Kind kind_;
    std::string param_;
    std::optional<RadioFailureReason> radio_reason_;
    uint32_t hresult_ = 0;
    int32_t native_error_code_ = 0;
};

// Pure helpers exposed for deterministic unit testing without starting Wi-Fi Direct GO.
namespace wifi_direct_go_helpers {

int32_t channel_to_frequency_mhz(int32_t channel) noexcept;
std::string wifi_direct_error_to_string(int32_t err);
std::string generate_go_ssid();
std::string create_passphrase(std::size_t length = GO_PASSPHRASE_LENGTH);

}  // namespace wifi_direct_go_helpers

// Pure autonomous WinRT Wi-Fi Direct Group Owner (`192.168.137.1`) without touching
// Windows Mobile Hotspot / ICS so Mode B routing stays clean.
class ModemWifiDirectGoHost {
public:
    ModemWifiDirectGoHost();
    ~ModemWifiDirectGoHost();

    ModemWifiDirectGoHost(const ModemWifiDirectGoHost&) = delete;
    ModemWifiDirectGoHost& operator=(const ModemWifiDirectGoHost&) = delete;
    ModemWifiDirectGoHost(ModemWifiDirectGoHost&&) noexcept;
    ModemWifiDirectGoHost& operator=(ModemWifiDirectGoHost&&) noexcept;

    ModemGoInfo start(std::chrono::milliseconds timeout,
                      const CancelToken* cancel = nullptr);

    void stop() noexcept;
    void dispose() noexcept;

    static int32_t query_operating_frequency_mhz(int32_t fallback_mhz);
    static bool is_any_sta_connected();
    static std::optional<std::pair<int64_t, int64_t>> try_get_traffic_counters_default();
    static std::optional<std::pair<int64_t, int64_t>> try_get_traffic_counters(
        std::string_view local_ipv4);
    static std::optional<std::pair<int64_t, int64_t>>
    try_get_traffic_counters_by_interface_index(int32_t interface_index);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
