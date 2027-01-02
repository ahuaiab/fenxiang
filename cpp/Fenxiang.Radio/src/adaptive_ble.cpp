#include "fenxiang/radio/adaptive_ble.h"

#include "fenxiang/radio/intel_hci.h"
#include "fenxiang/radio/multi_adv_hci.h"

#include <mutex>
#include <variant>

namespace fenxiang {
namespace radio {
namespace adaptive_ble {

namespace {

using BackendVariant = std::variant<std::monostate, MultiAdvHciAdvertiser, IntelHciAdvertiser,
                                    ble_advertiser::WinRtBleAdvertiser>;

const char* variant_backend_name(const BackendVariant& active) noexcept {
    return std::visit(
        [](const auto& b) -> const char* {
            using T = std::decay_t<decltype(b)>;
            if constexpr (std::is_same_v<T, std::monostate>) {
                return "none";
            } else {
                return b.backend_name();
            }
        },
        active);
}

bool variant_is_running(const BackendVariant& active) noexcept {
    return std::visit(
        [](const auto& b) -> bool {
            using T = std::decay_t<decltype(b)>;
            if constexpr (std::is_same_v<T, std::monostate>) {
                return false;
            } else {
                return b.is_running();
            }
        },
        active);
}

bool variant_try_keepalive(BackendVariant& active) noexcept {
    return std::visit(
        [](auto& b) -> bool {
            using T = std::decay_t<decltype(b)>;
            if constexpr (std::is_same_v<T, std::monostate>) {
                return false;
            } else {
                return b.try_keepalive();
            }
        },
        active);
}

void variant_stop(BackendVariant& active) noexcept {
    std::visit(
        [](auto& b) {
            using T = std::decay_t<decltype(b)>;
            if constexpr (!std::is_same_v<T, std::monostate>) {
                b.stop();
            }
        },
        active);
}

}  // namespace

struct AdaptiveBleAdvertiser::Impl {
    std::mutex mutex;
    BackendVariant active;
    bool disposed = false;
    std::optional<std::string> last_fallback_reason;
};

const char* to_string(BleBackendKind kind) noexcept {
    switch (kind) {
        case BleBackendKind::MultiAdvHci:
            return "multi_adv_hci";
        case BleBackendKind::IntelHci:
            return "intel_hci";
        case BleBackendKind::WinRt:
            return "winrt_ble";
    }
    return "none";
}

std::array<BleBackendKind, 3> backend_attempt_order() noexcept {
    return {
        BleBackendKind::MultiAdvHci,
        BleBackendKind::IntelHci,
        BleBackendKind::WinRt,
    };
}

bool fallback_allowed(BleBackendKind current, RadioFailureReason reason) noexcept {
    switch (current) {
        case BleBackendKind::MultiAdvHci:
            return reason == RadioFailureReason::IoctlFailed ||
                   reason == RadioFailureReason::BluetoothUnavailable ||
                   reason == RadioFailureReason::AccessDenied;
        case BleBackendKind::IntelHci:
            return reason == RadioFailureReason::IntelDriverNotFound ||
                   reason == RadioFailureReason::IoctlFailed ||
                   reason == RadioFailureReason::AccessDenied;
        case BleBackendKind::WinRt:
            return false;
    }
    return false;
}

std::string format_fallback_diagnostic(
    const std::vector<std::pair<BleBackendKind, RadioFailureReason>>& entries) {
    std::string out;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (i > 0) {
            out.push_back(';');
        }
        out.append(to_string(entries[i].first));
        out.push_back(':');
        out.append(fenxiang::radio::to_string(entries[i].second));
    }
    return out;
}

AdaptiveBleAdvertiser::AdaptiveBleAdvertiser() : impl_(std::make_unique<Impl>()) {}

AdaptiveBleAdvertiser::~AdaptiveBleAdvertiser() {
    if (impl_) {
        dispose();
    }
}

AdaptiveBleAdvertiser::AdaptiveBleAdvertiser(AdaptiveBleAdvertiser&&) noexcept = default;
AdaptiveBleAdvertiser& AdaptiveBleAdvertiser::operator=(AdaptiveBleAdvertiser&&) noexcept =
    default;

const char* AdaptiveBleAdvertiser::backend_name() const noexcept {
    if (!impl_) return "none";
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return variant_backend_name(impl_->active);
}

std::optional<std::string> AdaptiveBleAdvertiser::last_fallback_reason() const {
    if (!impl_) return std::nullopt;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->last_fallback_reason;
}

bool AdaptiveBleAdvertiser::is_running() const noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return variant_is_running(impl_->active);
}

void AdaptiveBleAdvertiser::start(const fenxiang::protocol::BleAdvertisementConfig& config) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->disposed) {
        throw RadioError::invalid_configuration("AdaptiveBleAdvertiser was disposed.");
    }
    if (!std::holds_alternative<std::monostate>(impl_->active)) {
        throw RadioError::invalid_configuration("BLE advertising is already running.");
    }

    impl_->last_fallback_reason.reset();
    std::vector<std::pair<BleBackendKind, RadioFailureReason>> fallbacks;

    {
        MultiAdvHciAdvertiser multi_adv;
        try {
            multi_adv.start(config);
            impl_->active.emplace<MultiAdvHciAdvertiser>(std::move(multi_adv));
            return;
        } catch (const RadioError& err) {
            if (!fallback_allowed(BleBackendKind::MultiAdvHci, err.reason())) {
                throw;
            }
            fallbacks.emplace_back(BleBackendKind::MultiAdvHci, err.reason());
            impl_->last_fallback_reason = format_fallback_diagnostic(fallbacks);
        }
    }

    {
        IntelHciAdvertiser intel;
        try {
            intel.start(config);
            impl_->active.emplace<IntelHciAdvertiser>(std::move(intel));
            return;
        } catch (const RadioError& err) {
            if (!fallback_allowed(BleBackendKind::IntelHci, err.reason())) {
                throw;
            }
            fallbacks.emplace_back(BleBackendKind::IntelHci, err.reason());
            impl_->last_fallback_reason = format_fallback_diagnostic(fallbacks);
        }
    }

    ble_advertiser::WinRtBleAdvertiser winrt;
    winrt.start(config);
    impl_->active.emplace<ble_advertiser::WinRtBleAdvertiser>(std::move(winrt));
}

bool AdaptiveBleAdvertiser::try_keepalive() noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return variant_try_keepalive(impl_->active);
}

void AdaptiveBleAdvertiser::stop() noexcept {
    if (!impl_) return;
    BackendVariant active;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        active = std::move(impl_->active);
        impl_->active = std::monostate{};
    }
    variant_stop(active);
}

void AdaptiveBleAdvertiser::dispose() noexcept {
    if (!impl_) return;
    BackendVariant active;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->disposed) {
            return;
        }
        impl_->disposed = true;
        active = std::move(impl_->active);
        impl_->active = std::monostate{};
    }
    variant_stop(active);
}

}  // namespace adaptive_ble
}  // namespace radio
}  // namespace fenxiang
