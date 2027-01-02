#pragma once

#include "fenxiang/radio/error.h"
#include "fenxiang/radio/probe.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace fenxiang {
namespace radio {
namespace wifi_direct {

inline constexpr const char* GO_IPV4 = "192.168.137.1";
inline constexpr uint8_t GO_CHANNEL = 149;
inline constexpr std::size_t PASSPHRASE_LENGTH = 8;
inline constexpr const char* PASSPHRASE_ALPHABET =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

// In-memory Wi-Fi Direct GO credentials.
// `to_string()` and `to_debug_string()` always redact SSID, passphrase and MAC.
class WifiDirectGoCredentials {
public:
    // Validates all fields and constructs credentials; throws RadioError(InvalidConfiguration)
    // on invalid MAC, SSID, passphrase, canonical IPv4, or zero channel.
    static WifiDirectGoCredentials create(const std::array<uint8_t, 6>& mac6,
                                          std::string ssid, std::string passphrase,
                                          std::string ipv4, uint8_t channel);

    const std::array<uint8_t, 6>& mac6() const noexcept { return mac6_; }
    const std::string& ssid() const noexcept { return ssid_; }
    const std::string& passphrase() const noexcept { return passphrase_; }
    const std::string& ipv4() const noexcept { return ipv4_; }
    uint8_t channel() const noexcept { return channel_; }

    std::string to_string() const;
    std::string to_debug_string() const;

    bool operator==(const WifiDirectGoCredentials& other) const noexcept = default;

private:
    WifiDirectGoCredentials(std::array<uint8_t, 6> mac6, std::string ssid,
                            std::string passphrase, std::string ipv4,
                            uint8_t channel) noexcept
        : mac6_(mac6),
          ssid_(std::move(ssid)),
          passphrase_(std::move(passphrase)),
          ipv4_(std::move(ipv4)),
          channel_(channel) {}

    std::array<uint8_t, 6> mac6_{};
    std::string ssid_;
    std::string passphrase_;
    std::string ipv4_;
    uint8_t channel_ = 0;
};

bool is_nonzero_unicast(const std::array<uint8_t, 6>& mac) noexcept;
bool is_printable_ascii_bytes(const std::string& value) noexcept;

std::string generate_ssid();
std::string generate_tethering_ssid();
std::string generate_passphrase();

// Computes the 5 GHz tethering attempt budget: half of `timeout`, clamped to 2..8 s.
std::chrono::milliseconds tethering_budget(std::chrono::milliseconds timeout) noexcept;

// Runs the Stage 1 Wi-Fi Direct GO probe and returns a structured result that
// never contains SSID, passphrase or MAC address.
ProbeResult run_wifi_direct_probe();

// Starts a Group Owner entirely in memory using 5 GHz Windows tethering first
// (when no external Wi-Fi is connected) and the Wi-Fi Direct autonomous GO
// publisher as fallback.
class WifiDirectGoHost {
public:
    WifiDirectGoHost();
    ~WifiDirectGoHost();

    WifiDirectGoHost(const WifiDirectGoHost&) = delete;
    WifiDirectGoHost& operator=(const WifiDirectGoHost&) = delete;
    WifiDirectGoHost(WifiDirectGoHost&&) noexcept;
    WifiDirectGoHost& operator=(WifiDirectGoHost&&) noexcept;

    bool is_running() const noexcept;

    // Backend that produced the active credentials:
    // "none", "tethering_5ghz", or "wifidirect_legacy".
    std::string active_backend() const;

    WifiDirectGoCredentials start(std::chrono::milliseconds timeout);
    void stop() noexcept;
    void dispose() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace wifi_direct

using wifi_direct::WifiDirectGoCredentials;
using wifi_direct::WifiDirectGoHost;

}  // namespace radio
}  // namespace fenxiang
