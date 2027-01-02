#include "fenxiang/radio/modem/wifi_direct_go.h"

#include "fenxiang/radio/probe.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <wlanapi.h>
#include <bcrypt.h>

#include <winrt/base.h>
#include <winrt/Windows.Devices.WiFiDirect.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Credentials.h>

#include "modem_radio_internal.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

namespace fenxiang {
namespace radio {
namespace modem {

namespace {

using winrt::Windows::Devices::WiFiDirect::WiFiDirectAdvertisementPublisher;
using winrt::Windows::Devices::WiFiDirect::WiFiDirectAdvertisementPublisherStatus;
using winrt::Windows::Devices::WiFiDirect::
    WiFiDirectAdvertisementPublisherStatusChangedEventArgs;

constexpr std::size_t kMaxStartAttempts = 3;
constexpr std::chrono::milliseconds kRetryDelay{1200};
constexpr std::chrono::milliseconds kStopWait{2000};
constexpr std::chrono::milliseconds kTransientSettleTimeout{3500};
constexpr std::chrono::milliseconds kTransientSettlePoll{200};
constexpr std::chrono::seconds kStartAttemptMaxBudget{6};

bool fill_random(uint8_t* buf, std::size_t len) noexcept {
    if (buf == nullptr || len == 0) {
        return true;
    }
    const NTSTATUS status = ::BCryptGenRandom(
        nullptr, buf, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status == 0) {
        return true;
    }
    const uint64_t ticks = static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    uint64_t x = (ticks ^ (static_cast<uint64_t>(::GetCurrentProcessId()) << 17)) | 1ULL;
    for (std::size_t i = 0; i < len; ++i) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        buf[i] = static_cast<uint8_t>(x & 0xFFu);
    }
    return false;
}

GoError platform_error(const std::string& context, int32_t hr) {
    const uint32_t hru = hresult_of(hr);
    return GoError::platform(hru, context + " (" + describe_hresult("Exception", hru) + ")");
}

struct GoAdapter {
    std::string mac;
    int32_t if_index = 0;
    std::string if_name;
};

bool has_ipv4_address(const IP_ADAPTER_ADDRESSES_LH& adapter,
                      const std::array<uint8_t, 4>& target) noexcept {
    for (const IP_ADAPTER_UNICAST_ADDRESS* unicast = adapter.FirstUnicastAddress;
         unicast != nullptr; unicast = unicast->Next) {
        const auto bytes = detail::unicast_ipv4(unicast->Address);
        if (bytes.has_value() && *bytes == target) {
            return true;
        }
    }
    return false;
}

std::optional<GoAdapter> try_find_go_adapter() {
    auto table = detail::AdapterTable::load();
    if (!table.has_value()) {
        return std::nullopt;
    }
    std::array<uint8_t, 4> go_ip{};
    if (!detail::parse_ipv4_octets(DEFAULT_GO_IPV4, go_ip)) {
        return std::nullopt;
    }
    for (const IP_ADAPTER_ADDRESSES_LH* adapter = table->first_ptr(); adapter != nullptr;
         adapter = adapter->Next) {
        if (adapter->OperStatus == IfOperStatusUp && has_ipv4_address(*adapter, go_ip) &&
            adapter->PhysicalAddressLength == 6) {
            std::array<uint8_t, 6> mac6{};
            std::memcpy(mac6.data(), adapter->PhysicalAddress, 6);
            const bool any_nonzero =
                std::any_of(mac6.begin(), mac6.end(), [](uint8_t b) { return b != 0; });
            if ((mac6[0] & 1u) == 0 && any_nonzero) {
                return GoAdapter{
                    format_mac6(mac6),
                    static_cast<int32_t>(adapter->IfIndex),
                    detail::adapter_name(*adapter),
                };
            }
        }
    }
    return std::nullopt;
}

bool has_transient_wlan_interface() noexcept {
    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return false;
    }
    auto list = detail::WlanInterfaceList::enumerate(*handle);
    if (!list.has_value()) {
        return false;
    }
    for (std::size_t i = 0; i < list->count(); ++i) {
        const WLAN_INTERFACE_INFO* info = list->get(i);
        if (info == nullptr) {
            continue;
        }
        // 3=disconnecting, 5=associating, 6=discovering, 7=authenticating
        const int32_t st = static_cast<int32_t>(info->isState);
        if (st == 3 || st == 5 || st == 6 || st == 7) {
            return true;
        }
    }
    return false;
}

void wait_for_wlan_transient_state_to_settle(std::chrono::milliseconds max_wait,
                                             const CancelToken* cancel) {
    const auto started = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() - started < max_wait) {
        if (check_cancel(cancel)) {
            throw GoError::cancelled();
        }
        if (!has_transient_wlan_interface()) {
            return;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            max_wait - (std::chrono::steady_clock::now() - started));
        const auto step = std::min(remaining, kTransientSettlePoll);
        if (step.count() > 0 && !sleep_cancellable(step, cancel)) {
            throw GoError::cancelled();
        }
    }
}

struct PublisherErrorSlot {
    std::mutex mutex;
    std::optional<std::string> last_error;
};

struct GoPublisher {
    WiFiDirectAdvertisementPublisher inner{nullptr};
    winrt::event_token status_token{};
    bool has_token = false;
    std::shared_ptr<PublisherErrorSlot> error_slot;

    GoPublisher() = default;
    ~GoPublisher() {
        if (inner) {
            try {
                inner.Stop();
            } catch (...) {
            }
        }
        if (inner && has_token) {
            try {
                inner.StatusChanged(status_token);
            } catch (...) {
            }
            has_token = false;
        }
    }

    GoPublisher(const GoPublisher&) = delete;
    GoPublisher& operator=(const GoPublisher&) = delete;
    GoPublisher(GoPublisher&&) noexcept = default;
    GoPublisher& operator=(GoPublisher&&) noexcept = default;

    static std::unique_ptr<GoPublisher> create(const std::string& ssid,
                                               const std::string& passphrase,
                                               std::shared_ptr<PublisherErrorSlot> slot) {
        auto pub = std::make_unique<GoPublisher>();
        pub->error_slot = slot;

        try {
            pub->inner = WiFiDirectAdvertisementPublisher();
        } catch (const winrt::hresult_error& e) {
            throw platform_error("Wi-Fi Direct publisher creation failed",
                                 static_cast<int32_t>(e.code()));
        }

        std::weak_ptr<PublisherErrorSlot> weak_slot = slot;
        try {
            pub->status_token = pub->inner.StatusChanged(
                [weak_slot](const WiFiDirectAdvertisementPublisher&,
                            const WiFiDirectAdvertisementPublisherStatusChangedEventArgs& args) {
                    auto locked_slot = weak_slot.lock();
                    if (!locked_slot || !args) {
                        return;
                    }
                    try {
                        if (args.Status() == WiFiDirectAdvertisementPublisherStatus::Aborted) {
                            const int32_t err = static_cast<int32_t>(args.Error());
                            std::lock_guard<std::mutex> guard(locked_slot->mutex);
                            locked_slot->last_error =
                                wifi_direct_go_helpers::wifi_direct_error_to_string(err);
                        }
                    } catch (...) {
                    }
                });
            pub->has_token = true;
        } catch (const winrt::hresult_error& e) {
            throw platform_error("Wi-Fi Direct status handler failed",
                                 static_cast<int32_t>(e.code()));
        }

        try {
            const auto advertisement = pub->inner.Advertisement();
            advertisement.IsAutonomousGroupOwnerEnabled(true);
            const auto legacy = advertisement.LegacySettings();
            legacy.IsEnabled(true);
            legacy.Ssid(winrt::to_hstring(ssid));
            const auto credential = legacy.Passphrase();
            if (!credential) {
                throw GoError::from_radio(RadioError::wifi_direct_failed(
                    "Wi-Fi Direct legacy passphrase object was null."));
            }
            credential.Password(winrt::to_hstring(passphrase));
            pub->inner.Start();
        } catch (const GoError&) {
            throw;
        } catch (const winrt::hresult_error& e) {
            throw platform_error("Wi-Fi Direct publisher start failed",
                                 static_cast<int32_t>(e.code()));
        }

        return pub;
    }

    void stop_and_detach() noexcept {
        if (inner) {
            try {
                inner.Stop();
            } catch (...) {
            }
            const auto wait_start = std::chrono::steady_clock::now();
            while (std::chrono::steady_clock::now() - wait_start < kStopWait) {
                try {
                    const auto status = inner.Status();
                    if (status == WiFiDirectAdvertisementPublisherStatus::Stopped ||
                        status == WiFiDirectAdvertisementPublisherStatus::Aborted) {
                        break;
                    }
                } catch (...) {
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            if (has_token) {
                try {
                    inner.StatusChanged(status_token);
                } catch (...) {
                }
                has_token = false;
            }
        }
    }
};

}  // namespace

std::string ModemGoInfo::to_string() const {
    return "ModemGoInfo { GoIpv4 = " + go_ipv4 +
           ", FrequencyMhz = " + std::to_string(frequency_mhz) +
           ", InterfaceIndex = " + std::to_string(interface_index) +
           ", credentials = redacted }";
}

std::string ModemGoInfo::to_debug_string() const {
    return to_string();
}

namespace wifi_direct_go_helpers {

int32_t channel_to_frequency_mhz(int32_t channel) noexcept {
    if (channel >= 1 && channel <= 13) {
        return 2407 + channel * 5;
    }
    if (channel == 14) {
        return 2484;
    }
    if (channel >= 36) {
        return 5000 + channel * 5;
    }
    return 0;
}

std::string wifi_direct_error_to_string(int32_t err) {
    switch (err) {
        case 0:
            return "Success";
        case 1:
            return "RadioNotAvailable";
        case 2:
            return "ResourceInUse";
        default:
            return std::to_string(err);
    }
}

std::string generate_go_ssid() {
    std::array<uint8_t, 3> random{};
    fill_random(random.data(), random.size());
    return "DIRECT-" + hex_upper(random.data(), random.size()) + "-FX";
}

std::string create_passphrase(std::size_t length) {
    const std::size_t alphabet_len = std::strlen(GO_PASSPHRASE_ALPHABET);
    const std::size_t limit = 256u - (256u % alphabet_len);
    std::string out;
    out.reserve(length);
    while (out.size() < length) {
        uint8_t b = 0;
        fill_random(&b, 1);
        if (static_cast<std::size_t>(b) >= limit) {
            continue;
        }
        out.push_back(GO_PASSPHRASE_ALPHABET[static_cast<std::size_t>(b) % alphabet_len]);
    }
    return out;
}

}  // namespace wifi_direct_go_helpers

struct ModemWifiDirectGoHost::Impl {
    std::mutex sync;
    std::unique_ptr<GoPublisher> publisher;
    bool disposed = false;
    std::shared_ptr<PublisherErrorSlot> publisher_error =
        std::make_shared<PublisherErrorSlot>();

    void stop_internal() noexcept {
        std::unique_ptr<GoPublisher> pub;
        {
            std::lock_guard<std::mutex> lock(sync);
            pub = std::move(publisher);
        }
        if (pub) {
            pub->stop_and_detach();
        }
    }

    ModemGoInfo poll_attempt(const std::string& ssid, const std::string& passphrase,
                             std::chrono::milliseconds attempt_timeout,
                             const CancelToken* cancel) {
        const auto start_tp = std::chrono::steady_clock::now();
        while (std::chrono::steady_clock::now() - start_tp < attempt_timeout) {
            if (check_cancel(cancel)) {
                throw GoError::cancelled();
            }

            WiFiDirectAdvertisementPublisherStatus status =
                WiFiDirectAdvertisementPublisherStatus::Created;
            std::optional<std::string> last_error;
            {
                std::lock_guard<std::mutex> lock(sync);
                if (!publisher) {
                    throw GoError::from_radio(RadioError::wifi_direct_failed(
                        "The Wi-Fi Direct publisher was stopped."));
                }
                try {
                    status = publisher->inner.Status();
                } catch (const winrt::hresult_error& e) {
                    throw platform_error("Wi-Fi Direct status query failed",
                                         static_cast<int32_t>(e.code()));
                }
                std::lock_guard<std::mutex> err_lock(publisher_error->mutex);
                last_error = publisher_error->last_error;
            }

            if (status == WiFiDirectAdvertisementPublisherStatus::Aborted) {
                const std::string err = last_error.value_or("unknown");
                throw GoError::from_radio(RadioError::wifi_direct_failed(
                    "Wi-Fi Direct GO aborted (" + err + ")."));
            }

            if (status == WiFiDirectAdvertisementPublisherStatus::Started) {
                if (const auto adapter = try_find_go_adapter(); adapter.has_value()) {
                    const int32_t freq =
                        ModemWifiDirectGoHost::query_operating_frequency_mhz(
                            DEFAULT_FREQUENCY_MHZ);
                    return ModemGoInfo{
                        ssid,
                        passphrase,
                        adapter->mac,
                        DEFAULT_GO_IPV4,
                        freq,
                        adapter->if_index,
                        adapter->if_name,
                    };
                }
            }

            if (!sleep_cancellable(std::chrono::milliseconds(100), cancel)) {
                throw GoError::cancelled();
            }
        }

        throw GoError::from_radio(RadioError::timeout(
            std::string("Wi-Fi Direct GO did not publish ") + DEFAULT_GO_IPV4 +
            " within timeout."));
    }

    ModemGoInfo start_attempt(const std::string& ssid, const std::string& passphrase,
                              std::chrono::milliseconds attempt_timeout,
                              const CancelToken* cancel) {
        {
            std::lock_guard<std::mutex> lock(sync);
            if (disposed) {
                throw GoError::disposed();
            }
            if (publisher) {
                throw GoError::already_running();
            }
            {
                std::lock_guard<std::mutex> err_lock(publisher_error->mutex);
                publisher_error->last_error.reset();
            }
            publisher = GoPublisher::create(ssid, passphrase, publisher_error);
        }

        try {
            return poll_attempt(ssid, passphrase, attempt_timeout, cancel);
        } catch (...) {
            stop_internal();
            throw;
        }
    }
};

ModemWifiDirectGoHost::ModemWifiDirectGoHost() : impl_(std::make_unique<Impl>()) {}

ModemWifiDirectGoHost::~ModemWifiDirectGoHost() {
    if (impl_) {
        dispose();
    }
}

ModemWifiDirectGoHost::ModemWifiDirectGoHost(ModemWifiDirectGoHost&&) noexcept = default;
ModemWifiDirectGoHost& ModemWifiDirectGoHost::operator=(
    ModemWifiDirectGoHost&&) noexcept = default;

ModemGoInfo ModemWifiDirectGoHost::start(std::chrono::milliseconds timeout,
                                         const CancelToken* cancel) {
    if (timeout.count() <= 0) {
        throw GoError::argument_out_of_range("timeout", "Timeout must be positive.");
    }

    const int32_t init_hr = init_winrt();
    if (init_hr != 0) {
        throw platform_error("WinRT initialization failed", init_hr);
    }

    const std::string ssid = wifi_direct_go_helpers::generate_go_ssid();
    const std::string passphrase = wifi_direct_go_helpers::create_passphrase(GO_PASSPHRASE_LENGTH);
    const auto overall_start = std::chrono::steady_clock::now();

    wait_for_wlan_transient_state_to_settle(kTransientSettleTimeout, cancel);

    std::optional<GoError> last_error;
    for (std::size_t attempt = 1; attempt <= kMaxStartAttempts; ++attempt) {
        if (check_cancel(cancel)) {
            throw GoError::cancelled();
        }
        const auto elapsed = std::chrono::steady_clock::now() - overall_start;
        if (elapsed >= timeout) {
            break;
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(timeout - elapsed);
        const auto attempt_budget =
            (attempt < kMaxStartAttempts && remaining > kStartAttemptMaxBudget)
                ? std::chrono::duration_cast<std::chrono::milliseconds>(kStartAttemptMaxBudget)
                : remaining;

        try {
            return impl_->start_attempt(ssid, passphrase, attempt_budget, cancel);
        } catch (const GoError& err) {
            const bool retryable = err.kind() == GoError::Kind::Radio &&
                                   err.radio_reason() == RadioFailureReason::WifiDirectFailed;
            if (!retryable || attempt >= kMaxStartAttempts) {
                throw;
            }
            last_error = err;
            impl_->stop_internal();

            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                timeout - (std::chrono::steady_clock::now() - overall_start));
            if (left <= kRetryDelay) {
                break;
            }
            if (!sleep_cancellable(kRetryDelay, cancel)) {
                throw GoError::cancelled();
            }
            wait_for_wlan_transient_state_to_settle(kTransientSettleTimeout, cancel);
        }
    }

    if (last_error.has_value()) {
        throw *last_error;
    }
    throw GoError::from_radio(RadioError::timeout(
        std::string("Wi-Fi Direct GO did not publish ") + DEFAULT_GO_IPV4 +
        " within timeout."));
}

void ModemWifiDirectGoHost::stop() noexcept {
    if (impl_) {
        impl_->stop_internal();
    }
}

void ModemWifiDirectGoHost::dispose() noexcept {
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
    impl_->stop_internal();
}

int32_t ModemWifiDirectGoHost::query_operating_frequency_mhz(int32_t fallback_mhz) {
    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return fallback_mhz;
    }
    auto list = detail::WlanInterfaceList::enumerate(*handle);
    if (!list.has_value()) {
        return fallback_mhz;
    }

    int32_t sta_fallback_freq = 0;
    for (std::size_t i = 0; i < list->count(); ++i) {
        const WLAN_INTERFACE_INFO* info = list->get(i);
        if (info == nullptr || info->isState != wlan_interface_state_connected) {
            continue;
        }
        DWORD data_size = 0;
        PVOID data_ptr = nullptr;
        const DWORD err = ::WlanQueryInterface(
            handle->raw(), &info->InterfaceGuid, wlan_intf_opcode_channel_number, nullptr,
            &data_size, &data_ptr, nullptr);
        detail::WlanMemory memory(data_ptr);
        if (err != ERROR_SUCCESS || !memory || data_size < sizeof(int32_t)) {
            continue;
        }
        int32_t channel = 0;
        std::memcpy(&channel, memory.ptr(), sizeof(int32_t));
        const int32_t freq = wifi_direct_go_helpers::channel_to_frequency_mhz(channel);
        if (freq > 0) {
            const std::string description =
                detail::wide_slice_to_utf8(info->strInterfaceDescription, 256);
            if (is_wifi_direct_description(description)) {
                return freq;
            }
            if (sta_fallback_freq == 0) {
                sta_fallback_freq = freq;
            }
        }
    }

    return sta_fallback_freq > 0 ? sta_fallback_freq : fallback_mhz;
}

bool ModemWifiDirectGoHost::is_any_sta_connected() {
    auto handle = detail::WlanHandle::open(detail::WLAN_CLIENT_VERSION_VISTA);
    if (!handle.has_value()) {
        return false;
    }
    auto list = detail::WlanInterfaceList::enumerate(*handle);
    if (!list.has_value()) {
        return false;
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
        if (info->isState == wlan_interface_state_connected) {
            return true;
        }
    }
    return false;
}

std::optional<std::pair<int64_t, int64_t>>
ModemWifiDirectGoHost::try_get_traffic_counters_default() {
    return try_get_traffic_counters(DEFAULT_GO_IPV4);
}

std::optional<std::pair<int64_t, int64_t>> ModemWifiDirectGoHost::try_get_traffic_counters(
    std::string_view local_ipv4) {
    std::array<uint8_t, 4> target{};
    if (!detail::parse_ipv4_octets(local_ipv4, target)) {
        return std::nullopt;
    }
    auto table = detail::AdapterTable::load();
    if (!table.has_value()) {
        return std::nullopt;
    }
    for (const IP_ADAPTER_ADDRESSES_LH* adapter = table->first_ptr(); adapter != nullptr;
         adapter = adapter->Next) {
        if (adapter->OperStatus == IfOperStatusUp && has_ipv4_address(*adapter, target)) {
            MIB_IF_ROW2 row{};
            row.InterfaceIndex = adapter->IfIndex;
            if (::GetIfEntry2(&row) == NO_ERROR) {
                return std::pair<int64_t, int64_t>(static_cast<int64_t>(row.InOctets),
                                                   static_cast<int64_t>(row.OutOctets));
            }
        }
    }
    return std::nullopt;
}

std::optional<std::pair<int64_t, int64_t>>
ModemWifiDirectGoHost::try_get_traffic_counters_by_interface_index(int32_t interface_index) {
    if (interface_index <= 0) {
        return std::nullopt;
    }
    MIB_IF_ROW2 row{};
    row.InterfaceIndex = static_cast<NET_IFINDEX>(interface_index);
    if (::GetIfEntry2(&row) == NO_ERROR) {
        return std::pair<int64_t, int64_t>(static_cast<int64_t>(row.InOctets),
                                           static_cast<int64_t>(row.OutOctets));
    }
    return std::nullopt;
}

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
