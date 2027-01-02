#pragma once

#include "fenxiang/radio/modem/modem_radio.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fenxiang {
namespace radio {
namespace modem {

inline constexpr int32_t WLAN_STATE_CONNECTED = 1;
inline constexpr int32_t WLAN_OPCODE_BACKGROUND_SCAN_ENABLED = 2;
inline constexpr int32_t WLAN_OPCODE_MEDIA_STREAMING_MODE = 3;

struct WlanInterfaceCandidate {
    Guid guid{};
    std::string description;
    int32_t state = 0;

    bool operator==(const WlanInterfaceCandidate& other) const noexcept = default;
};

// Pure helpers exposed for deterministic unit testing without opening native WLAN handles.
namespace wlan_low_latency_helpers {

bool should_skip_interface(std::string_view description) noexcept;
std::optional<Guid> select_target(const std::vector<WlanInterfaceCandidate>& candidates);
std::string format_low_latency_trace(bool media_streaming_enabled,
                                     bool background_scan_disabled);
std::vector<std::pair<int32_t, int32_t>> restore_requests(bool media_streaming_enabled,
                                                          bool background_scan_disabled);
std::string format_restored_trace(std::size_t count);
std::vector<std::pair<int32_t, int32_t>> restore_defaults_requests(
    std::optional<int32_t> media_streaming, std::optional<int32_t> background_scan);

}  // namespace wlan_low_latency_helpers

// RAII guard holding a `wlanapi.dll` client handle while communication sharing is
// active so Windows keeps media streaming mode enabled and background scans paused.
class WlanLowLatencyGuard {
public:
    ~WlanLowLatencyGuard();

    WlanLowLatencyGuard(const WlanLowLatencyGuard&) = delete;
    WlanLowLatencyGuard& operator=(const WlanLowLatencyGuard&) = delete;
    WlanLowLatencyGuard(WlanLowLatencyGuard&&) noexcept;
    WlanLowLatencyGuard& operator=(WlanLowLatencyGuard&&) noexcept;

    bool media_streaming_enabled() const noexcept;
    bool background_scan_disabled() const noexcept;
    bool is_disposed() const noexcept;

    static std::optional<WlanLowLatencyGuard> try_acquire(
        const std::function<void(const std::string&)>& trace = {});

    static std::size_t restore_defaults_on_startup(
        const std::function<void(const std::string&)>& trace = {});

    // Creates a detached guard without a native WLAN handle for pure unit testing.
    static WlanLowLatencyGuard create_detached_for_test(Guid interface_guid,
                                                        bool media_streaming_enabled,
                                                        bool background_scan_disabled);

    void dispose() noexcept;

private:
    struct Impl;
    explicit WlanLowLatencyGuard(std::unique_ptr<Impl> impl) noexcept;

    std::unique_ptr<Impl> impl_;
};

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
