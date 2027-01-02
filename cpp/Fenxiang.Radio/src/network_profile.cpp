#include "fenxiang/radio/network_profile.h"

#include "fenxiang/radio/probe.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <winrt/base.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Networking.Connectivity.h>

#include <chrono>
#include <mutex>

namespace fenxiang {
namespace radio {

namespace {

struct WwanCache {
    bool valid = false;
    std::chrono::steady_clock::time_point cached_at{};
    std::set<AdapterGuid> ids;
};

std::mutex& cache_mutex() {
    static std::mutex m;
    return m;
}

WwanCache& wwan_cache() {
    static WwanCache c;
    return c;
}

bool is_zero_guid(const winrt::guid& g) noexcept {
    if (g.Data1 != 0 || g.Data2 != 0 || g.Data3 != 0) {
        return false;
    }
    for (uint8_t b : g.Data4) {
        if (b != 0) return false;
    }
    return true;
}

std::optional<AdapterGuid> wwan_adapter_id_for_profile(
    const winrt::Windows::Networking::Connectivity::ConnectionProfile& profile) noexcept {
    try {
        if (!profile) {
            return std::nullopt;
        }
        const bool is_wwan = profile.IsWwanConnectionProfile();
        const auto adapter = profile.NetworkAdapter();
        if (!adapter) {
            return std::nullopt;
        }
        std::optional<uint32_t> iana;
        try {
            iana = adapter.IanaInterfaceType();
        } catch (...) {
            iana = std::nullopt;
        }
        if (!is_wwan_profile_values(is_wwan, iana)) {
            return std::nullopt;
        }
        const winrt::guid adapter_id = adapter.NetworkAdapterId();
        if (is_zero_guid(adapter_id)) {
            return std::nullopt;
        }
        std::array<uint8_t, 8> data4{};
        for (std::size_t i = 0; i < 8; ++i) {
            data4[i] = adapter_id.Data4[i];
        }
        return guid_to_bytes(adapter_id.Data1, adapter_id.Data2, adapter_id.Data3, data4);
    } catch (...) {
        return std::nullopt;
    }
}

void invoke_callback(PVOID caller_context) noexcept {
    if (caller_context == nullptr) {
        return;
    }
    try {
        const auto* fn = static_cast<const std::function<void()>*>(caller_context);
        if (fn != nullptr && *fn) {
            (*fn)();
        }
    } catch (...) {
    }
}

VOID NETIOAPI_API_ on_ip_interface_change(PVOID caller_context, PMIB_IPINTERFACE_ROW row,
                                          MIB_NOTIFICATION_TYPE notification_type) {
    (void)row;
    (void)notification_type;
    invoke_callback(caller_context);
}

VOID NETIOAPI_API_ on_unicast_address_change(PVOID caller_context, PMIB_UNICASTIPADDRESS_ROW row,
                                             MIB_NOTIFICATION_TYPE notification_type) {
    (void)row;
    (void)notification_type;
    invoke_callback(caller_context);
}

}  // namespace

struct NetworkChangeWatcher::Impl {
    std::function<void()> callback;
    HANDLE interface_handle = nullptr;
    HANDLE address_handle = nullptr;

    ~Impl() { stop(); }

    void stop() noexcept {
        if (interface_handle != nullptr) {
            ::CancelMibChangeNotify2(interface_handle);
            interface_handle = nullptr;
        }
        if (address_handle != nullptr) {
            ::CancelMibChangeNotify2(address_handle);
            address_handle = nullptr;
        }
    }
};

void invalidate_cache() {
    std::lock_guard<std::mutex> lock(cache_mutex());
    wwan_cache().valid = false;
    wwan_cache().ids.clear();
}

AdapterGuid guid_to_bytes(uint32_t data1, uint16_t data2, uint16_t data3,
                          const std::array<uint8_t, 8>& data4) noexcept {
    AdapterGuid out{};
    out[0] = static_cast<uint8_t>((data1 >> 24) & 0xFFu);
    out[1] = static_cast<uint8_t>((data1 >> 16) & 0xFFu);
    out[2] = static_cast<uint8_t>((data1 >> 8) & 0xFFu);
    out[3] = static_cast<uint8_t>(data1 & 0xFFu);
    out[4] = static_cast<uint8_t>((data2 >> 8) & 0xFFu);
    out[5] = static_cast<uint8_t>(data2 & 0xFFu);
    out[6] = static_cast<uint8_t>((data3 >> 8) & 0xFFu);
    out[7] = static_cast<uint8_t>(data3 & 0xFFu);
    for (std::size_t i = 0; i < 8; ++i) {
        out[8 + i] = data4[i];
    }
    return out;
}

bool is_wwan_profile_values(bool is_wwan,
                            std::optional<uint32_t> iana_interface_type) noexcept {
    return is_wwan || (iana_interface_type.has_value() &&
                       (*iana_interface_type == 243u || *iana_interface_type == 244u));
}

std::set<AdapterGuid> get_wwan_adapter_ids() {
    {
        std::lock_guard<std::mutex> lock(cache_mutex());
        const auto& c = wwan_cache();
        if (c.valid &&
            (std::chrono::steady_clock::now() - c.cached_at) <
                std::chrono::milliseconds(CACHE_TTL_MS)) {
            return c.ids;
        }
    }

    std::set<AdapterGuid> ids;
    if (init_winrt() == 0) {
        try {
            const auto profiles =
                winrt::Windows::Networking::Connectivity::NetworkInformation::
                    GetConnectionProfiles();
            if (profiles) {
                for (const auto& profile : profiles) {
                    if (const auto id = wwan_adapter_id_for_profile(profile); id.has_value()) {
                        ids.insert(*id);
                    }
                }
            }
        } catch (...) {
        }
    }

    {
        std::lock_guard<std::mutex> lock(cache_mutex());
        wwan_cache().valid = true;
        wwan_cache().cached_at = std::chrono::steady_clock::now();
        wwan_cache().ids = ids;
    }
    return ids;
}

NetworkChangeWatcher::NetworkChangeWatcher(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

NetworkChangeWatcher::~NetworkChangeWatcher() = default;
NetworkChangeWatcher::NetworkChangeWatcher(NetworkChangeWatcher&&) noexcept = default;
NetworkChangeWatcher& NetworkChangeWatcher::operator=(NetworkChangeWatcher&&) noexcept = default;

std::optional<NetworkChangeWatcher> NetworkChangeWatcher::start(std::function<void()> callback,
                                                                uint32_t* out_error) {
    auto impl = std::make_unique<Impl>();
    impl->callback = std::move(callback);
    PVOID context = &impl->callback;

    HANDLE iface_handle = nullptr;
    const DWORD iface_err = ::NotifyIpInterfaceChange(AF_UNSPEC, &on_ip_interface_change,
                                                      context, FALSE, &iface_handle);
    if (iface_err != NO_ERROR) {
        if (out_error != nullptr) {
            *out_error = static_cast<uint32_t>(iface_err);
        }
        return std::nullopt;
    }
    impl->interface_handle = iface_handle;

    HANDLE addr_handle = nullptr;
    const DWORD addr_err = ::NotifyUnicastIpAddressChange(AF_INET, &on_unicast_address_change,
                                                          context, FALSE, &addr_handle);
    if (addr_err != NO_ERROR) {
        impl->stop();
        if (out_error != nullptr) {
            *out_error = static_cast<uint32_t>(addr_err);
        }
        return std::nullopt;
    }
    impl->address_handle = addr_handle;

    if (out_error != nullptr) {
        *out_error = 0;
    }
    return NetworkChangeWatcher(std::move(impl));
}

void NetworkChangeWatcher::stop() noexcept {
    if (impl_) {
        impl_->stop();
    }
}

}  // namespace radio
}  // namespace fenxiang
