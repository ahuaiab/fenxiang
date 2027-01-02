#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace modem {

// Parsed 24-byte SoftBus `ConnPktHead`.
struct SoftBusConnHeader {
    uint32_t magic = 0;
    int32_t module = 0;
    int64_t seq = 0;
    int32_t flag = 0;
    uint32_t len = 0;
};

// Parsed 24-byte SoftBus `AuthDataHead`.
struct SoftBusAuthHeader {
    uint32_t data_type = 0;
    int32_t module = 0;
    int64_t seq = 0;
    int32_t flag = 0;
    uint32_t len = 0;
};

// Parsed `KEY_CONTENT_TYPE = 1 (GO_INFO)` offer returned by a peer GO. Its
// `to_string()` deliberately redacts SSID, passphrase, and MACs.
struct P2pGoOffer {
    std::string ssid;
    std::string go_bssid;
    std::string passphrase;
    int32_t frequency_mhz = 0;
    std::string mode;
    std::string go_ip;
    std::string go_mac;
    int32_t go_port = 0;
    std::string gc_ip;
    bool expect_dhcp = false;

    std::string to_string() const;
};

inline constexpr uint32_t MAGIC = 0xBABEFACE;
inline constexpr size_t CONN_HEAD_SIZE = 24;
inline constexpr size_t AUTH_HEAD_SIZE = 24;
inline constexpr size_t TDC_DATA_HEAD_SIZE = 16;
inline constexpr int32_t MAX_PACKET_SIZE = 16 * 1024 * 1024;

inline constexpr int32_t MODULE_TRUST_ENGINE = 1;
inline constexpr int32_t MODULE_AUTH_CONNECTION = 5;
inline constexpr int32_t MODULE_SESSION = 6;
inline constexpr int32_t MODULE_AUTH_CHANNEL = 8;
inline constexpr int32_t MODULE_AUTH_MSG = 9;
inline constexpr int32_t MODULE_CONNECTION = 11;
inline constexpr int32_t MODULE_DEVICE_AUTH = 14;
inline constexpr int32_t MODULE_P2P_LINK = 15;
inline constexpr int32_t MODULE_P2P_LISTEN = 16;

inline constexpr int32_t CONN_HIGH = 3;
inline constexpr uint32_t FLAG_REQUEST = 0;
inline constexpr uint32_t FLAG_REPLY = 1;
inline constexpr uint32_t FLAG_BR = 2;
inline constexpr uint32_t FLAG_BYTES = 0;

inline constexpr int32_t ROUTE_TYPE_WIFI_STA = 1;
inline constexpr int32_t ROUTE_TYPE_WIFI_P2P = 2;
inline constexpr int32_t CODE_OPEN_CHANNEL = 1;
inline constexpr int32_t CODE_VERIFY_P2P = 3;
inline constexpr int32_t LNN_PROTOCOL_IP = 4;  // (1L << 2)

inline constexpr int32_t P2P_CMD_DISCONNECT_V1_REQ = 5;
inline constexpr int32_t P2P_CMD_CONN_V1_REQ = 8;
inline constexpr int32_t P2P_CMD_CONN_V1_RESP = 9;
inline constexpr int32_t P2P_CMD_CTRL_CHL_HANDSHAKE = 13;
inline constexpr int32_t P2P_CMD_FORCE_DISCONNECT_V1_REQ = 32;

inline constexpr int32_t P2P_CONTENT_TYPE_GO_INFO = 1;
inline constexpr int32_t P2P_CONTENT_TYPE_GC_INFO = 2;
inline constexpr int32_t P2P_CONTENT_TYPE_RESULT = 3;

inline constexpr int32_t P2P_ROLE_GO = 2;
inline constexpr int32_t P2P_ROLE_GC = 3;
inline constexpr int32_t P2P_ROLE_NONE = 5;
inline constexpr const char* DEFAULT_GC_CHANNEL_LIST_5G = "36##40##44##48##149##153##157##161##165";

inline constexpr uint32_t DATA_TYPE_DEVICE_INFO = 0xFFFF0002;
inline constexpr uint32_t DATA_TYPE_DEVICE_ID = 0xFFFF0003;
inline constexpr uint32_t DATA_TYPE_CONNECTION = 0xFFFF0004;
inline constexpr uint32_t DATA_TYPE_CLOSE_ACK = 0xFFFF0005;

// Packs a 24-byte `ConnPktHead` followed by `payload`.
std::vector<uint8_t> pack_conn_frame(int32_t module, int64_t seq, int32_t flag,
                                     const std::vector<uint8_t>& payload);

// Unpacks and validates a 24-byte `ConnPktHead`.
std::optional<SoftBusConnHeader> try_unpack_conn_header(const std::vector<uint8_t>& header24);

// Packs a Classic BT / BLE `MODULE_DEVICE_AUTH` frame wrapping an `AuthDataHead`.
std::vector<uint8_t> pack_br_auth_frame(int64_t conn_seq, uint32_t data_type, int32_t auth_module,
                                        int64_t auth_seq, int32_t auth_flag,
                                        const std::vector<uint8_t>& body);

// Unpacks an `AuthDataHead` and slices its body out of a connection frame payload.
std::optional<std::pair<SoftBusAuthHeader, std::vector<uint8_t>>> try_unpack_auth_data(
    const std::vector<uint8_t>& conn_payload);

std::string build_p2p_conn_v1_request_json(const std::string& go_mac, const std::string& peer_p2p_mac,
                                           const std::string& go_ip, int32_t go_auth_port,
                                           const std::string& ssid, const std::string& passphrase,
                                           int32_t freq_mhz);

std::string build_p2p_conn_v1_gc_request_json(const std::string& local_wlan_mac,
                                              int32_t station_frequency,
                                              const std::optional<std::string>& gc_channel_list);

std::string build_p2p_conn_v1_result_json(const std::string& local_mac, const std::string& local_ip,
                                          int32_t result);

std::string build_p2p_disconnect_v1_request_json(const std::string& local_mac);
std::string build_p2p_force_disconnect_v1_request_json(const std::string& local_mac);
std::string build_p2p_ctrl_chl_handshake_json(const std::string& local_mac,
                                              const std::string& local_ip);

std::string build_verify_p2p_request_json(const std::string& go_ip, int32_t local_session_port,
                                          const std::string& peer_p2p_ip);

// Parses a `CMD_CONN_V1_RESP (9)` / `GO_INFO (1)` JSON response from a peer GO.
std::optional<P2pGoOffer> try_parse_p2p_go_offer(const std::string& json);

// Builds the TDC `CODE_OPEN_CHANNEL` request JSON. Throws ModemError (Argument)
// when `channel_key32` is not 32 bytes.
std::string build_tdc_open_channel_json(const std::string& session_name,
                                        const std::string& local_uuid,
                                        const std::vector<uint8_t>& channel_key32,
                                        int32_t route_type, const std::string& pkg_name);

}  // namespace modem
}  // namespace fenxiang
