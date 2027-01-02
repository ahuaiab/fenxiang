#pragma once

#include "fenxiang/starriver/network_filter.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace starriver {

// Default CoAP discovery port.
inline constexpr uint16_t PORT = 5684;

// Capability bit indicating that sharing is supported.
inline constexpr uint64_t SHARE_CAPABILITY_BIT = 256;

// Capability bitmap advertised by this client by default.
inline constexpr uint64_t CAPABILITY_BITS = 455;

// Device type value reported by a PC.
inline constexpr int32_t DEVICE_TYPE_PC = 12;

// A peer discovered through the StarRiver (UDP 5684) CoAP discovery exchange.
struct StarRiverPeer {
    std::string id;
    std::string host;
    int32_t port = 0;
    std::string name = "Huawei";
    std::string kind = "phone";
    bool accepts = true;
    std::chrono::system_clock::time_point last_seen_utc = std::chrono::system_clock::now();

    // A peer is online when last seen within the trailing 18 seconds.
    bool is_online() const;

    std::string kind_label() const;
};

// True when `data` is large enough and carries the `device_discover` marker.
bool is_discovery_packet(const std::vector<uint8_t>& data);

// Builds the CoAP discovery beacon (discovering=true -> announce mode=1;
// discovering=false -> unicast answer mode=10).
std::vector<uint8_t> build_discovery_beacon(const std::string& local_ip, int32_t tcp_port,
                                            const std::string& identity,
                                            const std::string& name, bool discovering);

// Builds the Harmony-specific CoAP query (mode=1 with a `coapUri` field).
std::vector<uint8_t> build_harmony_query(const std::string& local_ip, int32_t tcp_port,
                                         const std::string& identity,
                                         const std::string& name);

// Result of decoding a discovery datagram.
struct ParsedBeacon {
    StarRiverPeer peer;
    bool confirmable = false;
    uint16_t message_id = 0;
};

// Decodes a discovery datagram. Returns std::nullopt for malformed input, a
// remote host that is not on a known subnet, or a beacon that does not address
// `host`.
std::optional<ParsedBeacon> try_parse_discovery_beacon(
    const std::vector<uint8_t>& data, const std::string& host,
    const std::vector<PhysicalSubnet>& subnets);

}  // namespace starriver
}  // namespace fenxiang
