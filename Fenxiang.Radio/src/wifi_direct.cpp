#include "fenxiang/radio/wifi_direct.h"

#include "fenxiang/radio/network_profile.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <bcrypt.h>

#include <winrt/base.h>
#include <winrt/Windows.Devices.WiFiDirect.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Networking.Connectivity.h>
#include <winrt/Windows.Networking.NetworkOperators.h>
#include <winrt/Windows.Security.Credentials.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace fenxiang {
namespace radio {
namespace wifi_direct {

namespace {

using winrt::Windows::Devices::WiFiDirect::WiFiDirectAdvertisementPublisher;
using winrt::Windows::Devices::WiFiDirect::WiFiDirectAdvertisementPublisherStatus;
using winrt::Windows::Devices::WiFiDirect::
    WiFiDirectAdvertisementPublisherStatusChangedEventArgs;
using winrt::Windows::Networking::Connectivity::ConnectionProfile;
using winrt::Windows::Networking::Connectivity::NetworkConnectivityLevel;
using winrt::Windows::Networking::Connectivity::NetworkInformation;
using winrt::Windows::Networking::NetworkOperators::
    NetworkOperatorTetheringAccessPointConfiguration;
using winrt::Windows::Networking::NetworkOperators::NetworkOperatorTetheringManager;
using winrt::Windows::Networking::NetworkOperators::TetheringCapability;
using winrt::Windows::Networking::NetworkOperators::TetheringOperationalState;
using winrt::Windows::Networking::NetworkOperators::TetheringOperationStatus;
using winrt::Windows::Networking::NetworkOperators::TetheringWiFiBand;

constexpr uint8_t kGoIpv4Bytes[4] = {192, 168, 137, 1};
constexpr std::chrono::milliseconds kStartTimeout(8000);
constexpr std::chrono::milliseconds kStopTimeout(2000);
constexpr std::chrono::milliseconds kPollInterval(100);
constexpr std::chrono::milliseconds kTetheringFallbackDelay(1200);
constexpr std::chrono::milliseconds kTetheringStopWait(2000);
constexpr uint32_t kIfTypeIeee80211 = 71;

bool is_canonical_ipv4(const std::string& text) noexcept {
    if (text.empty() || text.size() > 15) {
        return false;
    }
    int octets = 0;
    std::size_t i = 0;
    while (i < text.size()) {
        if (octets >= 4) {
            return false;
        }
        const std::size_t start = i;
        uint32_t val = 0;
        while (i < text.size() && text[i] != '.') {
            const char c = text[i];
            if (c < '0' || c > '9') {
                return false;
            }
            val = val * 10u + static_cast<uint32_t>(c - '0');
            if (val > 255u) {
                return false;
            }
            ++i;
        }
        const std::size_t digits = i - start;
        if (digits == 0 || (digits > 1 && text[start] == '0')) {
            return false;
        }
        ++octets;
        if (i < text.size()) {
            if (text[i] != '.' || i + 1 == text.size()) {
                return false;
            }
            ++i;
        }
    }
    return octets == 4;
}

void fill_random(uint8_t* buf, std::size_t len) noexcept {
    if (buf == nullptr || len == 0) {
        return;
    }
    const NTSTATUS status = ::BCryptGenRandom(nullptr, buf, static_cast<ULONG>(len),
                                              BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status == 0) {
        return;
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
}

std::string to_lower_ascii(std::wstring_view ws) {
    std::string out;
    out.reserve(ws.size());
    for (wchar_t wc : ws) {
        if (wc >= L'A' && wc <= L'Z') {
            out.push_back(static_cast<char>(wc - L'A' + L'a'));
        } else if (wc < 128) {
            out.push_back(static_cast<char>(wc));
        } else {
            out.push_back('?');
        }
    }
    return out;
}

bool adapter_has_go_ipv4(const IP_ADAPTER_ADDRESSES* adapter) noexcept {
    for (const IP_ADAPTER_UNICAST_ADDRESS* unicast = adapter->FirstUnicastAddress;
         unicast != nullptr; unicast = unicast->Next) {
        const SOCKET_ADDRESS& addr = unicast->Address;
        if (addr.lpSockaddr != nullptr &&
            static_cast<std::size_t>(addr.iSockaddrLength) >= sizeof(SOCKADDR_IN) &&
            addr.lpSockaddr->sa_family == AF_INET) {
            const auto* sin = reinterpret_cast<const SOCKADDR_IN*>(addr.lpSockaddr);
            uint8_t bytes[4]{};
            std::memcpy(bytes, &sin->sin_addr.S_un.S_addr, 4);
            if (std::memcmp(bytes, kGoIpv4Bytes, 4) == 0) {
                return true;
            }
        }
    }
    return false;
}

std::optional<std::array<uint8_t, 6>> find_go_adapter_mac() noexcept {
    const ULONG flags =
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG size = 15u * 1024u;
    std::vector<uint64_t> buffer;
    for (int attempt = 0; attempt < 5; ++attempt) {
        const std::size_t words = (static_cast<std::size_t>(size) + 7u) / 8u;
        if (buffer.size() < words) {
            buffer.resize(words, 0);
        }
        const ULONG ret = ::GetAdaptersAddresses(
            AF_INET, flags, nullptr,
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()), &size);
        if (ret == NO_ERROR) {
            break;
        }
        if (ret != ERROR_BUFFER_OVERFLOW || attempt == 4) {
            return std::nullopt;
        }
    }

    for (const IP_ADAPTER_ADDRESSES* current =
             reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());
         current != nullptr; current = current->Next) {
        if (current->OperStatus == IfOperStatusUp && current->PhysicalAddressLength == 6) {
            if (!adapter_has_go_ipv4(current)) {
                continue;
            }
            std::array<uint8_t, 6> mac{};
            std::memcpy(mac.data(), current->PhysicalAddress, 6);
            if (is_nonzero_unicast(mac)) {
                return mac;
            }
        }
    }
    return std::nullopt;
}

bool is_external_wifi_connected() noexcept {
    const ULONG flags =
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG size = 15u * 1024u;
    std::vector<uint64_t> buffer;
    for (int attempt = 0; attempt < 5; ++attempt) {
        const std::size_t words = (static_cast<std::size_t>(size) + 7u) / 8u;
        if (buffer.size() < words) {
            buffer.resize(words, 0);
        }
        const ULONG ret = ::GetAdaptersAddresses(
            AF_INET, flags, nullptr,
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()), &size);
        if (ret == NO_ERROR) {
            break;
        }
        if (ret != ERROR_BUFFER_OVERFLOW || attempt == 4) {
            return false;
        }
    }

    for (const IP_ADAPTER_ADDRESSES* current =
             reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());
         current != nullptr; current = current->Next) {
        if (current->OperStatus != IfOperStatusUp || current->IfType != kIfTypeIeee80211) {
            continue;
        }
        if (current->Description != nullptr) {
            const std::string desc = to_lower_ascii(current->Description);
            if (desc.find("wi-fi direct") != std::string::npos ||
                desc.find("virtual") != std::string::npos) {
                continue;
            }
        }
        return true;
    }
    return false;
}

enum class StopKind {
    Stopped,
    Aborted,
    Timeout,
    Error,
};

struct StopOutcome {
    StopKind kind = StopKind::Stopped;
    int32_t code = 0;
    int32_t hr = 0;
};

std::string stop_text(const StopOutcome& outcome) {
    switch (outcome.kind) {
        case StopKind::Stopped:
            return "stop_status=stopped";
        case StopKind::Aborted:
            return "stop_status=aborted_error=" + std::to_string(outcome.code);
        case StopKind::Timeout:
            return "stop_status=timeout";
        case StopKind::Error:
            return "stop_status=error_win32=" + std::to_string(win32_of(outcome.hr));
    }
    return "stop_status=timeout";
}

struct PublisherErrorSlot {
    std::mutex mutex;
    std::optional<int32_t> last_error;
};

struct WifiDirectPublisher {
    WiFiDirectAdvertisementPublisher inner{nullptr};
    winrt::event_token status_token{};
    bool has_token = false;
    std::shared_ptr<PublisherErrorSlot> error_slot = std::make_shared<PublisherErrorSlot>();

    WifiDirectPublisher() = default;
    ~WifiDirectPublisher() { cleanup(); }

    WifiDirectPublisher(const WifiDirectPublisher&) = delete;
    WifiDirectPublisher& operator=(const WifiDirectPublisher&) = delete;
    WifiDirectPublisher(WifiDirectPublisher&&) noexcept = default;
    WifiDirectPublisher& operator=(WifiDirectPublisher&&) noexcept = default;

    void cleanup() noexcept {
        if (inner && has_token) {
            try {
                inner.StatusChanged(status_token);
            } catch (...) {
            }
            has_token = false;
        }
        if (inner) {
            try {
                inner.Stop();
            } catch (...) {
            }
        }
    }

    static WifiDirectPublisher create(const std::string& ssid, const std::string& passphrase) {
        WifiDirectPublisher pub;
        pub.inner = WiFiDirectAdvertisementPublisher();
        std::weak_ptr<PublisherErrorSlot> weak_slot = pub.error_slot;
        pub.status_token = pub.inner.StatusChanged(
            [weak_slot](const WiFiDirectAdvertisementPublisher&,
                        const WiFiDirectAdvertisementPublisherStatusChangedEventArgs& args) {
                auto slot = weak_slot.lock();
                if (!slot || !args) {
                    return;
                }
                try {
                    if (args.Status() == WiFiDirectAdvertisementPublisherStatus::Aborted) {
                        const int32_t err = static_cast<int32_t>(args.Error());
                        std::lock_guard<std::mutex> lock(slot->mutex);
                        slot->last_error = err;
                    }
                } catch (...) {
                }
            });
        pub.has_token = true;

        const auto advertisement = pub.inner.Advertisement();
        advertisement.IsAutonomousGroupOwnerEnabled(true);
        const auto legacy = advertisement.LegacySettings();
        legacy.IsEnabled(true);
        legacy.Ssid(winrt::to_hstring(ssid));
        legacy.Passphrase().Password(winrt::to_hstring(passphrase));
        return pub;
    }

    std::optional<int32_t> last_error() const noexcept {
        std::lock_guard<std::mutex> lock(error_slot->mutex);
        return error_slot->last_error;
    }

    StopOutcome stop_and_verify() const noexcept {
        try {
            inner.Stop();
        } catch (const winrt::hresult_error& e) {
            return StopOutcome{StopKind::Error, 0, static_cast<int32_t>(e.code())};
        } catch (...) {
            return StopOutcome{StopKind::Error, 0, static_cast<int32_t>(0x80004005u)};
        }

        const auto deadline = std::chrono::steady_clock::now() + kStopTimeout;
        while (true) {
            try {
                const auto st = inner.Status();
                if (st == WiFiDirectAdvertisementPublisherStatus::Stopped) {
                    return StopOutcome{StopKind::Stopped, 0, 0};
                }
                if (st == WiFiDirectAdvertisementPublisherStatus::Aborted) {
                    return StopOutcome{StopKind::Aborted, last_error().value_or(0), 0};
                }
            } catch (const winrt::hresult_error& e) {
                return StopOutcome{StopKind::Error, 0, static_cast<int32_t>(e.code())};
            } catch (...) {
                return StopOutcome{StopKind::Error, 0, static_cast<int32_t>(0x80004005u)};
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                return StopOutcome{StopKind::Timeout, 0, 0};
            }
            std::this_thread::sleep_for(kPollInterval);
        }
    }
};

void stop_tethering_best_effort(const NetworkOperatorTetheringManager& manager) noexcept {
    const auto started = std::chrono::steady_clock::now();
    const auto window = kTetheringStopWait * 2;
    while (std::chrono::steady_clock::now() - started < window) {
        try {
            const auto state = manager.TetheringOperationalState();
            if (state == TetheringOperationalState::Off) {
                return;
            }
            if (state == TetheringOperationalState::InTransition) {
                std::this_thread::sleep_for(std::chrono::milliseconds(150));
                continue;
            }
            manager.StopTetheringAsync().get();
        } catch (...) {
            return;
        }
        if (std::chrono::steady_clock::now() - started >= window) {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }
}

void try_restore_tethering_configuration(const NetworkOperatorTetheringManager& manager,
                                         const winrt::hstring& ssid,
                                         const winrt::hstring& passphrase,
                                         TetheringWiFiBand band) noexcept {
    if (ssid.empty() || passphrase.empty()) {
        return;
    }
    try {
        NetworkOperatorTetheringAccessPointConfiguration restore;
        restore.Ssid(ssid);
        restore.Passphrase(passphrase);
        restore.Band(band);
        manager.ConfigureAccessPointAsync(restore).get();
    } catch (...) {
    }
}

struct TetheringSession {
    NetworkOperatorTetheringManager manager{nullptr};
    winrt::hstring original_ssid;
    winrt::hstring original_passphrase;
    TetheringWiFiBand original_band = TetheringWiFiBand::Auto;

    ~TetheringSession() {
        if (manager) {
            stop_tethering_best_effort(manager);
            try_restore_tethering_configuration(manager, original_ssid, original_passphrase,
                                                original_band);
        }
    }
};

std::optional<ConnectionProfile> try_select_tethering_profile() noexcept {
    try {
        std::vector<ConnectionProfile> candidates;
        try {
            auto internet = NetworkInformation::GetInternetConnectionProfile();
            if (internet) {
                candidates.push_back(std::move(internet));
            }
        } catch (...) {
        }
        try {
            const auto profiles = NetworkInformation::GetConnectionProfiles();
            if (profiles) {
                for (const auto& p : profiles) {
                    candidates.push_back(p);
                }
            }
        } catch (...) {
        }

        for (const auto& profile : candidates) {
            if (!profile) continue;
            bool is_wwan = false;
            try {
                is_wwan = profile.IsWwanConnectionProfile();
            } catch (...) {
                is_wwan = false;
            }
            std::optional<uint32_t> iana;
            try {
                const auto adapter = profile.NetworkAdapter();
                if (adapter) {
                    iana = adapter.IanaInterfaceType();
                }
            } catch (...) {
                iana = std::nullopt;
            }
            if (is_wwan_profile_values(is_wwan, iana)) {
                continue;
            }
            try {
                if (profile.IsWlanConnectionProfile()) {
                    continue;
                }
                if (profile.GetNetworkConnectivityLevel() == NetworkConnectivityLevel::None) {
                    continue;
                }
                if (NetworkOperatorTetheringManager::
                        GetTetheringCapabilityFromConnectionProfile(profile) ==
                    TetheringCapability::Enabled) {
                    return profile;
                }
            } catch (...) {
                continue;
            }
        }
    } catch (...) {
    }
    return std::nullopt;
}

std::optional<WifiDirectGoCredentials> try_read_credentials(const std::string& ssid,
                                                            const std::string& passphrase) {
    if (!is_printable_ascii_bytes(passphrase)) {
        return std::nullopt;
    }
    const auto mac = find_go_adapter_mac();
    if (!mac.has_value()) {
        return std::nullopt;
    }
    try {
        return WifiDirectGoCredentials::create(*mac, ssid, passphrase, GO_IPV4, GO_CHANNEL);
    } catch (...) {
        return std::nullopt;
    }
}

std::string format_seconds(double value) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%.3f", value);
    std::string s(buf);
    while (!s.empty() && s.back() == '0') {
        s.pop_back();
    }
    if (!s.empty() && s.back() == '.') {
        s.pop_back();
    }
    return s.empty() ? "0" : s;
}

}  // namespace

struct WifiDirectGoHost::Impl {
    std::mutex mutex;
    std::unique_ptr<WifiDirectPublisher> publisher;
    std::unique_ptr<TetheringSession> tethering;
    bool tethering_start_requested = false;
    bool start_attempted = false;
    bool starting = false;
    bool running = false;
    bool stopping = false;
    bool disposed = false;
    const char* active_backend = "none";

    std::optional<WifiDirectGoCredentials> try_start_tethering_5ghz(
        std::chrono::milliseconds budget) {
        if (budget.count() <= 0) {
            return std::nullopt;
        }
        const auto profile = try_select_tethering_profile();
        if (!profile.has_value()) {
            return std::nullopt;
        }

        try {
            auto manager = NetworkOperatorTetheringManager::CreateFromConnectionProfile(*profile);
            if (!manager) {
                return std::nullopt;
            }
            if (manager.TetheringOperationalState() == TetheringOperationalState::On) {
                return std::nullopt;
            }
            const auto original = manager.GetCurrentAccessPointConfiguration();
            if (!original || !original.IsBandSupported(TetheringWiFiBand::FiveGigahertz)) {
                return std::nullopt;
            }

            const winrt::hstring original_ssid = original.Ssid();
            const winrt::hstring original_pass = original.Passphrase();
            const TetheringWiFiBand original_band = original.Band();

            const std::string ssid = generate_tethering_ssid();
            const std::string passphrase = generate_passphrase();

            NetworkOperatorTetheringAccessPointConfiguration config;
            config.Ssid(winrt::to_hstring(ssid));
            config.Passphrase(winrt::to_hstring(passphrase));
            config.Band(TetheringWiFiBand::FiveGigahertz);
            manager.ConfigureAccessPointAsync(config).get();

            {
                std::lock_guard<std::mutex> lock(mutex);
                tethering_start_requested = true;
            }

            auto session = std::make_unique<TetheringSession>();
            session->manager = manager;
            session->original_ssid = original_ssid;
            session->original_passphrase = original_pass;
            session->original_band = original_band;

            const auto start_res = manager.StartTetheringAsync().get();
            if (!start_res || start_res.Status() != TetheringOperationStatus::Success) {
                return std::nullopt;
            }

            const auto started = std::chrono::steady_clock::now();
            while (true) {
                if (auto creds = try_read_credentials(ssid, passphrase); creds.has_value()) {
                    std::lock_guard<std::mutex> lock(mutex);
                    tethering = std::move(session);
                    running = true;
                    active_backend = "tethering_5ghz";
                    starting = false;
                    return creds;
                }
                const auto elapsed = std::chrono::steady_clock::now() - started;
                if (elapsed >= budget) {
                    return std::nullopt;
                }
                const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                    budget - elapsed);
                std::this_thread::sleep_for(std::min(remaining, kPollInterval));
            }
        } catch (...) {
            return std::nullopt;
        }
    }

    WifiDirectGoCredentials start_legacy(std::chrono::milliseconds timeout) {
        const std::string ssid = generate_ssid();
        const std::string passphrase = generate_passphrase();

        std::unique_ptr<WifiDirectPublisher> pub;
        try {
            pub = std::make_unique<WifiDirectPublisher>(
                WifiDirectPublisher::create(ssid, passphrase));
            pub->inner.Start();
        } catch (const winrt::hresult_error& e) {
            throw RadioError::wifi_direct_failed(
                "The Wi-Fi Direct publisher could not be configured (" +
                describe_hresult("Exception", hresult_of(static_cast<int32_t>(e.code()))) + ").");
        } catch (...) {
            throw RadioError::wifi_direct_failed(
                "The Wi-Fi Direct publisher could not be configured.");
        }

        {
            std::lock_guard<std::mutex> lock(mutex);
            publisher = std::move(pub);
            start_attempted = true;
            starting = false;
            running = false;
            stopping = false;
            active_backend = "none";
        }

        const auto started = std::chrono::steady_clock::now();
        while (true) {
            const auto elapsed = std::chrono::steady_clock::now() - started;
            if (elapsed >= timeout) {
                throw RadioError::timeout(
                    "Wi-Fi Direct GO did not publish " + std::string(GO_IPV4) + " within " +
                    format_seconds(static_cast<double>(timeout.count()) / 1000.0) + " s.");
            }

            WiFiDirectAdvertisementPublisherStatus status =
                WiFiDirectAdvertisementPublisherStatus::Created;
            std::optional<int32_t> last_error;
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (!publisher) {
                    throw RadioError::wifi_direct_failed(
                        "The Wi-Fi Direct publisher was stopped.");
                }
                try {
                    status = publisher->inner.Status();
                    last_error = publisher->last_error();
                } catch (const winrt::hresult_error& e) {
                    throw RadioError::wifi_direct_failed(
                        "Wi-Fi Direct GO start-up failed (" +
                        describe_hresult("Exception",
                                         hresult_of(static_cast<int32_t>(e.code()))) +
                        ").");
                }
            }

            if (status == WiFiDirectAdvertisementPublisherStatus::Aborted) {
                throw RadioError::wifi_direct_failed(
                    "The Wi-Fi Direct publisher aborted (" +
                    (last_error.has_value() ? std::to_string(*last_error) : "unknown") + ").");
            }

            if (status == WiFiDirectAdvertisementPublisherStatus::Started) {
                if (auto creds = try_read_credentials(ssid, passphrase); creds.has_value()) {
                    std::lock_guard<std::mutex> lock(mutex);
                    running = true;
                    active_backend = "wifidirect_legacy";
                    return *creds;
                }
            }

            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                timeout - (std::chrono::steady_clock::now() - started));
            if (remaining.count() > 0) {
                std::this_thread::sleep_for(std::min(remaining, kPollInterval));
            }
        }
    }
};

WifiDirectGoCredentials WifiDirectGoCredentials::create(const std::array<uint8_t, 6>& mac6,
                                                        std::string ssid,
                                                        std::string passphrase,
                                                        std::string ipv4,
                                                        uint8_t channel) {
    if (!is_nonzero_unicast(mac6)) {
        throw RadioError::invalid_configuration("GO MAC must be a nonzero unicast address");
    }
    if (ssid.empty() || ssid.size() > 32) {
        throw RadioError::invalid_configuration("GO SSID must contain 1..32 UTF-8 bytes");
    }
    for (unsigned char b : ssid) {
        if (b == 0x00u || b == 0x0Au || b == 0x0Du) {
            throw RadioError::invalid_configuration("GO SSID contains a reserved delimiter");
        }
    }
    if (passphrase.size() < 8 || passphrase.size() > 63) {
        throw RadioError::invalid_configuration("GO passphrase must contain 8..63 bytes");
    }
    for (unsigned char b : passphrase) {
        if (b < 0x20u || b > 0x7Eu) {
            throw RadioError::invalid_configuration("GO passphrase must contain printable ASCII");
        }
    }
    if (!is_canonical_ipv4(ipv4)) {
        throw RadioError::invalid_configuration("GO IPv4 must be canonical dotted-quad text");
    }
    if (channel == 0) {
        throw RadioError::invalid_configuration("GO channel must fit in one non-zero byte");
    }

    return WifiDirectGoCredentials(mac6, std::move(ssid), std::move(passphrase), std::move(ipv4),
                                   channel);
}

std::string WifiDirectGoCredentials::to_string() const {
    return "WifiDirectGoCredentials { Ipv4 = " + ipv4_ +
           ", Channel = " + std::to_string(channel_) + ", credentials = redacted }";
}

std::string WifiDirectGoCredentials::to_debug_string() const {
    return "WifiDirectGoCredentials { ipv4: \"" + ipv4_ +
           "\", channel: " + std::to_string(channel_) + ", credentials: \"redacted\" }";
}

bool is_nonzero_unicast(const std::array<uint8_t, 6>& mac) noexcept {
    if ((mac[0] & 1u) != 0) {
        return false;
    }
    return std::any_of(mac.begin(), mac.end(), [](uint8_t b) { return b != 0; });
}

bool is_printable_ascii_bytes(const std::string& value) noexcept {
    if (value.size() < 8 || value.size() > 63) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), [](unsigned char b) {
        return b >= 0x20u && b <= 0x7Eu;
    });
}

std::string generate_ssid() {
    uint8_t random[3]{};
    fill_random(random, sizeof(random));
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out = "DIRECT-";
    for (uint8_t b : random) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    out.append("-Fenxiang");
    return out;
}

std::string generate_tethering_ssid() {
    uint8_t random[3]{};
    fill_random(random, sizeof(random));
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out = "Fenxiang-";
    for (uint8_t b : random) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::string generate_passphrase() {
    const std::size_t alphabet_len = std::strlen(PASSPHRASE_ALPHABET);
    const std::size_t limit = 256u - (256u % alphabet_len);
    std::string out;
    out.reserve(PASSPHRASE_LENGTH);
    while (out.size() < PASSPHRASE_LENGTH) {
        uint8_t b = 0;
        fill_random(&b, 1);
        if (static_cast<std::size_t>(b) >= limit) {
            continue;
        }
        out.push_back(PASSPHRASE_ALPHABET[static_cast<std::size_t>(b) % alphabet_len]);
    }
    return out;
}

std::chrono::milliseconds tethering_budget(std::chrono::milliseconds timeout) noexcept {
    const auto half = timeout.count() / 2;
    const auto clamped = std::clamp<int64_t>(half, 2000, 8000);
    return std::chrono::milliseconds(clamped);
}

ProbeResult run_wifi_direct_probe() {
    const auto started_at = std::chrono::steady_clock::now();
    ProbeResult result("wifidirect");
    auto finish_failure = [&](ProbeFailure failure) {
        result.status = std::move(failure.status);
        result.hresult = failure.hresult;
        result.error_code = failure.error_code;
        result.detail = std::move(failure.detail);
        result.elapsed_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started_at)
                .count());
        return result;
    };

    const int32_t init_hr = init_winrt();
    if (init_hr != 0) {
        return finish_failure(ProbeFailure::from_winrt(init_hr, "winrt_init"));
    }

    const std::string ssid = generate_ssid();
    const std::string passphrase = generate_passphrase();

    std::unique_ptr<WifiDirectPublisher> pub;
    try {
        pub = std::make_unique<WifiDirectPublisher>(WifiDirectPublisher::create(ssid, passphrase));
    } catch (const winrt::hresult_error& e) {
        return finish_failure(
            ProbeFailure::from_winrt(static_cast<int32_t>(e.code()), "publisher_create"));
    } catch (...) {
        return finish_failure(
            ProbeFailure::from_winrt(static_cast<int32_t>(0x80004005u), "publisher_create"));
    }

    try {
        pub->inner.Start();
    } catch (const winrt::hresult_error& e) {
        return finish_failure(
            ProbeFailure::from_winrt(static_cast<int32_t>(e.code()), "publisher_start"));
    } catch (...) {
        return finish_failure(
            ProbeFailure::from_winrt(static_cast<int32_t>(0x80004005u), "publisher_start"));
    }

    const auto deadline = std::chrono::steady_clock::now() + kStartTimeout;
    while (true) {
        WiFiDirectAdvertisementPublisherStatus status =
            WiFiDirectAdvertisementPublisherStatus::Created;
        try {
            status = pub->inner.Status();
        } catch (const winrt::hresult_error& e) {
            const StopOutcome stop = pub->stop_and_verify();
            auto failure =
                ProbeFailure::from_winrt(static_cast<int32_t>(e.code()), "publisher_status");
            failure.detail.push_back(';');
            failure.detail.append(stop_text(stop));
            return finish_failure(std::move(failure));
        }

        if (status == WiFiDirectAdvertisementPublisherStatus::Aborted) {
            const int32_t code = pub->last_error().value_or(0);
            const StopOutcome stop = pub->stop_and_verify();
            return finish_failure(ProbeFailure::simple(
                "failed", static_cast<uint32_t>(code),
                "publisher_aborted_error=" + std::to_string(code) + ";ipv4_present=false;" +
                    stop_text(stop)));
        }

        if (status == WiFiDirectAdvertisementPublisherStatus::Started) {
            if (try_read_credentials(ssid, passphrase).has_value()) {
                break;
            }
        }

        if (std::chrono::steady_clock::now() >= deadline) {
            const StopOutcome stop = pub->stop_and_verify();
            result.status = "timeout";
            result.detail =
                "ipv4_present=false;timeout_ms=8000;credentials=redacted;" + stop_text(stop);
            result.elapsed_ms = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - started_at)
                    .count());
            return result;
        }

        std::this_thread::sleep_for(kPollInterval);
    }

    const StopOutcome stop = pub->stop_and_verify();
    switch (stop.kind) {
        case StopKind::Stopped:
            result.status = "ok";
            result.detail =
                "ipv4_present=true;ipv4=" + std::string(GO_IPV4) +
                ";credentials_set=true;credentials=redacted;stop_status=stopped";
            result.elapsed_ms = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - started_at)
                    .count());
            return result;
        case StopKind::Aborted:
            return finish_failure(ProbeFailure::simple(
                "failed", static_cast<uint32_t>(stop.code),
                "ipv4_present=true;credentials=redacted;stop_status=aborted_error=" +
                    std::to_string(stop.code)));
        case StopKind::Timeout:
            return finish_failure(ProbeFailure::simple(
                "timeout", std::nullopt,
                "ipv4_present=true;credentials=redacted;stop_status=timeout;stop_timeout_ms=2000"));
        case StopKind::Error: {
            ProbeFailure failure;
            failure.status = "failed";
            failure.hresult = hresult_of(stop.hr);
            failure.error_code = win32_of(stop.hr);
            failure.detail =
                "ipv4_present=true;credentials=redacted;publisher_stop_win32=" +
                std::to_string(*failure.error_code);
            return finish_failure(std::move(failure));
        }
    }
    return result;
}

WifiDirectGoHost::WifiDirectGoHost() : impl_(std::make_unique<Impl>()) {}

WifiDirectGoHost::~WifiDirectGoHost() {
    if (impl_) {
        dispose();
    }
}

WifiDirectGoHost::WifiDirectGoHost(WifiDirectGoHost&&) noexcept = default;
WifiDirectGoHost& WifiDirectGoHost::operator=(WifiDirectGoHost&&) noexcept = default;

bool WifiDirectGoHost::is_running() const noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->running;
}

std::string WifiDirectGoHost::active_backend() const {
    if (!impl_) return "none";
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->active_backend;
}

WifiDirectGoCredentials WifiDirectGoHost::start(std::chrono::milliseconds timeout) {
    if (timeout.count() <= 0) {
        throw RadioError::invalid_configuration("Start-up timeout must be positive.");
    }
    const int32_t init_hr = init_winrt();
    if (init_hr != 0) {
        throw RadioError::wifi_direct_failed(
            "Wi-Fi Direct GO start-up failed (" +
            describe_hresult("Exception", hresult_of(init_hr)) + ").");
    }

    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->disposed) {
            throw RadioError::invalid_configuration("WifiDirectGoHost was disposed.");
        }
        if (impl_->publisher || impl_->tethering || impl_->starting) {
            throw RadioError::invalid_configuration(
                "The Wi-Fi Direct GO host is already running.");
        }
        impl_->running = false;
        impl_->stopping = false;
        impl_->start_attempted = false;
        impl_->tethering_start_requested = false;
        impl_->starting = true;
        impl_->active_backend = "none";
    }

    try {
        if (!is_external_wifi_connected()) {
            const auto budget = tethering_budget(timeout);
            if (auto creds = impl_->try_start_tethering_5ghz(budget); creds.has_value()) {
                return *creds;
            }
            bool start_requested = false;
            {
                std::lock_guard<std::mutex> lock(impl_->mutex);
                start_requested = impl_->tethering_start_requested;
            }
            if (start_requested) {
                std::this_thread::sleep_for(kTetheringFallbackDelay);
            }
        }
        return impl_->start_legacy(timeout);
    } catch (...) {
        stop();
        throw;
    }
}

void WifiDirectGoHost::stop() noexcept {
    if (!impl_) return;
    std::unique_ptr<WifiDirectPublisher> publisher;
    std::unique_ptr<TetheringSession> tethering;
    bool start_attempted = false;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        publisher = std::move(impl_->publisher);
        tethering = std::move(impl_->tethering);
        start_attempted = impl_->start_attempted;
        impl_->tethering_start_requested = false;
        impl_->start_attempted = false;
        impl_->starting = false;
        impl_->running = false;
        impl_->stopping = true;
        impl_->active_backend = "none";
    }

    tethering.reset();

    if (publisher) {
        if (start_attempted && publisher->inner) {
            try {
                publisher->inner.Stop();
            } catch (...) {
            }
        }
        const auto wait = std::chrono::steady_clock::now();
        while (std::chrono::steady_clock::now() - wait < kStopTimeout) {
            try {
                const auto st = publisher->inner.Status();
                if (st == WiFiDirectAdvertisementPublisherStatus::Stopped ||
                    st == WiFiDirectAdvertisementPublisherStatus::Aborted) {
                    break;
                }
            } catch (...) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
}

void WifiDirectGoHost::dispose() noexcept {
    if (!impl_) return;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->disposed) {
            return;
        }
        impl_->disposed = true;
    }
    stop();
}

}  // namespace wifi_direct
}  // namespace radio
}  // namespace fenxiang
