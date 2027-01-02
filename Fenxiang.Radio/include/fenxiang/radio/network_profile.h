#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>

namespace fenxiang {
namespace radio {

inline constexpr uint64_t CACHE_TTL_MS = 10000;

// Core-compatible adapter GUID bytes (canonical hex order).
using AdapterGuid = std::array<uint8_t, 16>;

// Clears the cached WWAN adapter GUID set so the next lookup refreshes.
void invalidate_cache();

// Converts GUID fields into the canonical 16-byte big-endian form used by
// `fenxiang::starriver::network_filter`.
AdapterGuid guid_to_bytes(uint32_t data1, uint16_t data2, uint16_t data3,
                          const std::array<uint8_t, 8>& data4) noexcept;

// Pure predicate mirroring `IsWwanProfile`: WWAN connection profile or an
// adapter reporting an IANA WWANPP (243) / WWANPP2 (244) interface type.
bool is_wwan_profile_values(bool is_wwan,
                            std::optional<uint32_t> iana_interface_type) noexcept;

// Best-effort enumeration of network adapter GUIDs backing an active
// WWAN/cellular connection profile.
std::set<AdapterGuid> get_wwan_adapter_ids();

// RAII listener for native network topology changes (IP interface and unicast
// IPv4 address notifications).
class NetworkChangeWatcher {
public:
    ~NetworkChangeWatcher();

    NetworkChangeWatcher(const NetworkChangeWatcher&) = delete;
    NetworkChangeWatcher& operator=(const NetworkChangeWatcher&) = delete;
    NetworkChangeWatcher(NetworkChangeWatcher&&) noexcept;
    NetworkChangeWatcher& operator=(NetworkChangeWatcher&&) noexcept;

    // Registers native topology notifications. On failure returns std::nullopt
    // and optionally writes the Win32 error code to `out_error`.
    static std::optional<NetworkChangeWatcher> start(std::function<void()> callback,
                                                     uint32_t* out_error = nullptr);

    void stop() noexcept;

private:
    struct Impl;
    explicit NetworkChangeWatcher(std::unique_ptr<Impl> impl) noexcept;

    std::unique_ptr<Impl> impl_;
};

}  // namespace radio
}  // namespace fenxiang
