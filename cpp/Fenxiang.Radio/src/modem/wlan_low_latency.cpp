#include "fenxiang/radio/modem/wlan_low_latency.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wlanapi.h>

#include "modem_radio_internal.h"

#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace fenxiang {
namespace radio {
namespace modem {

namespace {

std::optional<int32_t> query_int32_opcode(const detail::WlanHandle& handle, const Guid& guid,
                                          int32_t opcode) noexcept {
    const GUID win_guid = detail::to_win_guid(guid);
    DWORD data_size = 0;
    PVOID data_ptr = nullptr;
    const DWORD err = ::WlanQueryInterface(
        handle.raw(), &win_guid, static_cast<WLAN_INTF_OPCODE>(opcode), nullptr, &data_size,
        &data_ptr, nullptr);
    detail::WlanMemory memory(data_ptr);
    if (err != ERROR_SUCCESS || !memory || data_size < sizeof(int32_t)) {
        return std::nullopt;
    }
    int32_t value = 0;
    std::memcpy(&value, memory.ptr(), sizeof(int32_t));
    return value;
}

bool set_int32_opcode(const detail::WlanHandle& handle, const Guid& guid, int32_t opcode,
                      int32_t value) noexcept {
    const GUID win_guid = detail::to_win_guid(guid);
    int32_t data = value;
    return ::WlanSetInterface(handle.raw(), &win_guid, static_cast<WLAN_INTF_OPCODE>(opcode),
                              static_cast<DWORD>(sizeof(int32_t)), &data,
                              nullptr) == ERROR_SUCCESS;
}

}  // namespace

namespace wlan_low_latency_helpers {

bool should_skip_interface(std::string_view description) noexcept {
    return is_wifi_direct_description(description);
}

std::optional<Guid> select_target(const std::vector<WlanInterfaceCandidate>& candidates) {
    for (const auto& candidate : candidates) {
        if (should_skip_interface(candidate.description)) {
            continue;
        }
        if (candidate.state == WLAN_STATE_CONNECTED && !is_empty_guid(candidate.guid)) {
            return candidate.guid;
        }
    }
    return std::nullopt;
}

std::string format_low_latency_trace(bool media_streaming_enabled,
                                     bool background_scan_disabled) {
    return "modem_wlan_low_latency:stream=" +
           std::to_string(media_streaming_enabled ? 1 : 0) +
           ",bgscan_off=" + std::to_string(background_scan_disabled ? 1 : 0);
}

std::vector<std::pair<int32_t, int32_t>> restore_requests(bool media_streaming_enabled,
                                                          bool background_scan_disabled) {
    std::vector<std::pair<int32_t, int32_t>> requests;
    if (media_streaming_enabled) {
        requests.emplace_back(WLAN_OPCODE_MEDIA_STREAMING_MODE, 0);
    }
    if (background_scan_disabled) {
        requests.emplace_back(WLAN_OPCODE_BACKGROUND_SCAN_ENABLED, 1);
    }
    return requests;
}

std::string format_restored_trace(std::size_t count) {
    return "modem_wlan_low_latency_restored:count=" + std::to_string(count);
}

std::vector<std::pair<int32_t, int32_t>> restore_defaults_requests(
    std::optional<int32_t> media_streaming, std::optional<int32_t> background_scan) {
    std::vector<std::pair<int32_t, int32_t>> requests;
    if (media_streaming.has_value() && *media_streaming > 0) {
        requests.emplace_back(WLAN_OPCODE_MEDIA_STREAMING_MODE, 0);
    }
    if (background_scan.has_value() && *background_scan == 0) {
        requests.emplace_back(WLAN_OPCODE_BACKGROUND_SCAN_ENABLED, 1);
    }
    return requests;
}

}  // namespace wlan_low_latency_helpers

struct WlanLowLatencyGuard::Impl {
    std::mutex mutex;
    detail::WlanHandle handle;
    Guid interface_guid = EMPTY_GUID;
    bool disposed = false;
    bool media_streaming_enabled = false;
    bool background_scan_disabled = false;
};

WlanLowLatencyGuard::WlanLowLatencyGuard(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

WlanLowLatencyGuard::~WlanLowLatencyGuard() {
    if (impl_) {
        dispose();
    }
}

WlanLowLatencyGuard::WlanLowLatencyGuard(WlanLowLatencyGuard&&) noexcept = default;
WlanLowLatencyGuard& WlanLowLatencyGuard::operator=(WlanLowLatencyGuard&&) noexcept = default;

bool WlanLowLatencyGuard::media_streaming_enabled() const noexcept {
    return impl_ && impl_->media_streaming_enabled;
}

bool WlanLowLatencyGuard::background_scan_disabled() const noexcept {
    return impl_ && impl_->background_scan_disabled;
}

bool WlanLowLatencyGuard::is_disposed() const noexcept {
    if (!impl_) {
        return true;
    }
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->disposed;
}

WlanLowLatencyGuard WlanLowLatencyGuard::create_detached_for_test(
    Guid interface_guid, bool media_streaming_enabled, bool background_scan_disabled) {
    auto impl = std::make_unique<Impl>();
    impl->interface_guid = interface_guid;
    impl->media_streaming_enabled = media_streaming_enabled;
    impl->background_scan_disabled = background_scan_disabled;
    return WlanLowLatencyGuard(std::move(impl));
}

std::optional<WlanLowLatencyGuard> WlanLowLatencyGuard::try_acquire(
    const std::function<void(const std::string&)>& trace) {
    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return std::nullopt;
    }
    auto list = detail::WlanInterfaceList::enumerate(*handle);
    if (!list.has_value()) {
        return std::nullopt;
    }

    std::vector<WlanInterfaceCandidate> candidates;
    candidates.reserve(list->count());
    for (std::size_t i = 0; i < list->count(); ++i) {
        const WLAN_INTERFACE_INFO* info = list->get(i);
        if (info == nullptr) {
            continue;
        }
        candidates.push_back(WlanInterfaceCandidate{
            detail::from_win_guid(info->InterfaceGuid),
            detail::wide_slice_to_utf8(info->strInterfaceDescription, 256),
            static_cast<int32_t>(info->isState),
        });
    }

    const auto target_guid = wlan_low_latency_helpers::select_target(candidates);
    if (!target_guid.has_value()) {
        return std::nullopt;
    }

    const bool media_streaming_enabled =
        set_int32_opcode(*handle, *target_guid, WLAN_OPCODE_MEDIA_STREAMING_MODE, 1);

    bool background_scan_disabled = false;
    const auto bg_scan_was_enabled =
        query_int32_opcode(*handle, *target_guid, WLAN_OPCODE_BACKGROUND_SCAN_ENABLED);
    if (bg_scan_was_enabled.has_value() && *bg_scan_was_enabled > 0) {
        background_scan_disabled =
            set_int32_opcode(*handle, *target_guid, WLAN_OPCODE_BACKGROUND_SCAN_ENABLED, 0);
    }

    if (trace) {
        trace(wlan_low_latency_helpers::format_low_latency_trace(media_streaming_enabled,
                                                                 background_scan_disabled));
    }

    if (!media_streaming_enabled && !background_scan_disabled) {
        return std::nullopt;
    }

    auto impl = std::make_unique<Impl>();
    impl->handle = std::move(*handle);
    impl->interface_guid = *target_guid;
    impl->media_streaming_enabled = media_streaming_enabled;
    impl->background_scan_disabled = background_scan_disabled;
    return WlanLowLatencyGuard(std::move(impl));
}

std::size_t WlanLowLatencyGuard::restore_defaults_on_startup(
    const std::function<void(const std::string&)>& trace) {
    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return 0;
    }
    auto list = detail::WlanInterfaceList::enumerate(*handle);
    if (!list.has_value()) {
        return 0;
    }

    std::size_t restored = 0;
    for (std::size_t i = 0; i < list->count(); ++i) {
        const WLAN_INTERFACE_INFO* info = list->get(i);
        if (info == nullptr) {
            continue;
        }
        const std::string description =
            detail::wide_slice_to_utf8(info->strInterfaceDescription, 256);
        if (wlan_low_latency_helpers::should_skip_interface(description)) {
            continue;
        }
        const Guid guid = detail::from_win_guid(info->InterfaceGuid);
        if (is_empty_guid(guid)) {
            continue;
        }

        const auto media_streaming =
            query_int32_opcode(*handle, guid, WLAN_OPCODE_MEDIA_STREAMING_MODE);
        const auto background_scan =
            query_int32_opcode(*handle, guid, WLAN_OPCODE_BACKGROUND_SCAN_ENABLED);

        bool applied = false;
        for (const auto& [opcode, value] :
             wlan_low_latency_helpers::restore_defaults_requests(media_streaming,
                                                                 background_scan)) {
            if (set_int32_opcode(*handle, guid, opcode, value)) {
                applied = true;
            }
        }
        if (applied) {
            ++restored;
        }
    }

    if (restored > 0 && trace) {
        try {
            trace(wlan_low_latency_helpers::format_restored_trace(restored));
        } catch (...) {
        }
    }
    return restored;
}

void WlanLowLatencyGuard::dispose() noexcept {
    if (!impl_) {
        return;
    }
    detail::WlanHandle handle;
    Guid guid = EMPTY_GUID;
    bool media = false;
    bool bg = false;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->disposed) {
            return;
        }
        impl_->disposed = true;
        handle = std::move(impl_->handle);
        guid = impl_->interface_guid;
        impl_->interface_guid = EMPTY_GUID;
        media = impl_->media_streaming_enabled;
        bg = impl_->background_scan_disabled;
    }

    if (!handle) {
        return;
    }

    if (!is_empty_guid(guid)) {
        for (const auto& [opcode, value] :
             wlan_low_latency_helpers::restore_requests(media, bg)) {
            (void)set_int32_opcode(handle, guid, opcode, value);
        }
    }
    handle.reset();
}

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
