#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace modem {

// Parsed cellular interface metadata delivered by `unsolId=1` (1332 bytes).
struct ModemCellularNetInfo {
    std::string protocol;
    std::string interface_name;
    std::string ipv4_address;
    std::vector<std::string> ipv4_dns_servers;
    int32_t mtu = 0;
};

inline constexpr int32_t RECEIVER_DCMS = 2;
inline constexpr int32_t RECEIVER_DCP_RSP = 3;
inline constexpr int32_t RECEIVER_DCP_REQ = 4;
inline constexpr int32_t RECEIVER_RIL = 7;

inline constexpr uint16_t UNSOL_ID_CELL_DATA_INFO = 1;
inline constexpr uint16_t UNSOL_ID_RIL_HAND_SHAKE = 4;
inline constexpr uint16_t UNSOL_ID_ROUTE_CONFIG = 5502;
inline constexpr uint16_t UNSOL_ID_MODEM_STOPPED = 14004;
inline constexpr uint16_t UNSOL_ID_LOGICAL_READY = 14016;
inline constexpr uint16_t UNSOL_ID_CELL_DATA_RSP = 14026;
inline constexpr uint16_t UNSOL_ID_CELL_DATA_REQ = 14027;

inline constexpr int32_t DEFAULT_MTU = 1400;
inline constexpr int32_t MIN_MTU = 1280;
inline constexpr int32_t MAX_MTU = 1500;

// Returns true only when `profile_name` and `profile_xml` match a manual
// WPA2-PSK/AES `DIRECT-*` profile created by older versions of Fenxiang.
bool is_stale_fenxiang_direct_profile(const std::optional<std::string>& profile_name,
                                      const std::optional<std::string>& profile_xml);

// Formats a byte count into a human-readable traffic string using B/KB/MB/GB.
std::string format_traffic_bytes(int64_t bytes);

// True when `frame` is the 84-byte capability negotiate request.
bool is_capability_negotiate_request(const std::vector<uint8_t>& frame);

// True when `frame` is the 620-byte RIL handshake request (`unsolId=4`).
bool is_ril_handshake_request(const std::vector<uint8_t>& frame);

// True when `frame` is the 288-byte `unsolId=14016` LogicalState ready event.
bool is_logical_ready(const std::vector<uint8_t>& frame);

// Builds the exact 48-byte DCMS capability negotiate response (`payloadLen=28`).
std::vector<uint8_t> build_capability_negotiate_response();

// Builds the 620-byte RIL handshake reply (`R1`) by swapping modem/device IDs.
// Throws ModemError (Argument) when `ril_req620` is shorter than 620 bytes.
std::vector<uint8_t> build_ril_handshake_reply(const std::vector<uint8_t>& ril_req620);

// Builds the 296-byte `unsolId=14027` cellular data activation request.
std::vector<uint8_t> build_cellular_data_request(bool is_active);

// Builds the 342-byte `unsolId=5502` route configuration request.
// Throws ModemError (Argument) on a short request or an invalid IPv4 address.
std::vector<uint8_t> build_route_config_request(const std::vector<uint8_t>& ril_req620,
                                                const std::string& client_p2p_ip);

// Parses an `unsolId=14026` cellular data response frame (at least 300 bytes).
std::optional<std::pair<int32_t, int32_t>> try_parse_cellular_data_response(
    const std::vector<uint8_t>& frame);

// Parses the 94-byte short route configuration acknowledgment frame.
std::optional<std::pair<int32_t, int32_t>> try_parse_route_ack(
    const std::vector<uint8_t>& frame);

// Parses the 1332-byte `unsolId=1` cellular network metadata frame.
std::optional<ModemCellularNetInfo> try_parse_cellular_net_info(
    const std::vector<uint8_t>& frame);

}  // namespace modem
}  // namespace fenxiang
