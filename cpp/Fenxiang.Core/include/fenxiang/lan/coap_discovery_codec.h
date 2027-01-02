#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace lan {

// Default CoAP discovery port.
inline constexpr int32_t DEFAULT_PORT = 5684;

// Device type value reported by a PC.
inline constexpr int32_t DEVICE_TYPE_PC = 12;

// Capability bit indicating that sharing is supported.
inline constexpr int64_t SHARE_CAPABILITY_BIT = 256;

// Capability bitmap advertised by this client by default.
inline constexpr int64_t DEFAULT_LOCAL_CAPABILITY_BITS = 455;

// A peer discovered through the LAN CoAP discovery exchange.
struct LanDiscoveredPeer {
    std::string device_id;
    std::string device_name;
    std::string wlan_ip;
    int32_t port = DEFAULT_PORT;
    int32_t device_type = 0;
    int64_t capability_bits = 0;
    std::chrono::system_clock::time_point last_seen_utc;
};

// Optional parameters for build_discover_packet.
struct DiscoverOptions {
    int64_t capability_bits = DEFAULT_LOCAL_CAPABILITY_BITS;
    int32_t device_type = DEVICE_TYPE_PC;
    int32_t listen_port = DEFAULT_PORT;
    int32_t seq_no = 1;
    bool announce_mode = true;
};

// Result of decoding a CoAP discovery datagram.
struct ParsedDiscover {
    LanDiscoveredPeer peer;
    bool is_confirmable = false;
    uint16_t message_id = 0;
};

// Builds a CoAP NON POST /device_discover request carrying the JSON discovery
// body. Throws LanError (ArgumentOutOfRange) for an out-of-range listen port.
std::vector<uint8_t> build_discover_packet(const std::string& device_id,
                                           const std::string& device_name,
                                           const std::string& local_wlan_ip,
                                           uint16_t message_id,
                                           const DiscoverOptions& options);

// Builds the empty CoAP ACK for a confirmable message.
std::vector<uint8_t> build_ack_packet(uint16_t message_id);

// Tries to decode a CoAP discovery datagram. Malformed or unexpected input
// yields `std::nullopt` instead of an error.
std::optional<ParsedDiscover> try_parse_discover_packet(
    const std::vector<uint8_t>& datagram,
    const std::optional<std::string>& remote_ip = std::nullopt);

}  // namespace lan
}  // namespace fenxiang
