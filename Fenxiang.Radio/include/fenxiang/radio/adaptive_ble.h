#pragma once

#include "fenxiang/protocol/ble_adv.h"
#include "fenxiang/radio/ble_advertiser.h"
#include "fenxiang/radio/error.h"

#include <array>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace radio {
namespace adaptive_ble {

// Ordered backend attempts used by the adaptive selector.
enum class BleBackendKind {
    MultiAdvHci,
    IntelHci,
    WinRt,
};

const char* to_string(BleBackendKind kind) noexcept;

std::array<BleBackendKind, 3> backend_attempt_order() noexcept;

// True when a failure from `current` is eligible to fall back to the next backend.
bool fallback_allowed(BleBackendKind current, RadioFailureReason reason) noexcept;

// Formats a redacted fallback diagnostic (`backend:reason` joined by `;`).
std::string format_fallback_diagnostic(
    const std::vector<std::pair<BleBackendKind, RadioFailureReason>>& entries);

// Chooses the advertising backend at start time:
// MultiAdvHci -> IntelHci -> WinRtBle.
class AdaptiveBleAdvertiser : public ble_advertiser::BleAdvertiser {
public:
    AdaptiveBleAdvertiser();
    ~AdaptiveBleAdvertiser() override;

    AdaptiveBleAdvertiser(const AdaptiveBleAdvertiser&) = delete;
    AdaptiveBleAdvertiser& operator=(const AdaptiveBleAdvertiser&) = delete;
    AdaptiveBleAdvertiser(AdaptiveBleAdvertiser&&) noexcept;
    AdaptiveBleAdvertiser& operator=(AdaptiveBleAdvertiser&&) noexcept;

    // The backend currently in effect, or "none" when stopped.
    const char* backend_name() const noexcept override;

    // Redacted fallback diagnostics collected during the most recent start().
    std::optional<std::string> last_fallback_reason() const;

    bool is_running() const noexcept override;
    void start(const fenxiang::protocol::BleAdvertisementConfig& config) override;
    bool try_keepalive() noexcept override;
    void stop() noexcept override;
    void dispose() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace adaptive_ble

using adaptive_ble::AdaptiveBleAdvertiser;
using adaptive_ble::BleBackendKind;

}  // namespace radio
}  // namespace fenxiang
