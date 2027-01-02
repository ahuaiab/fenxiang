#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

inline constexpr int GO_INFO_HEADER = 33;
inline constexpr int NOTIFY_START_P2P_TAG = 9;
inline constexpr std::size_t MAX_REQUEST_BYTES = 512;
inline constexpr int WIFI_ABILITY_HEADER = 4;

// Validated GoInfo credentials for an in-memory receive session.
struct GoInfo {
    std::vector<uint8_t> ssid;
    std::vector<uint8_t> passphrase;
    std::vector<uint8_t> mac6;
    std::string ipv4;
    int channel = 0;
    int port = 0;

    std::string to_string() const;
};

// Parsed Wi-Fi ability advertised by the peer.
struct WifiAbilityInfo {
    int common_resource_ability = 0;
    int channel_type = 0;
    std::vector<std::pair<int, int>> properties;
    std::vector<int> channels_24_ghz;
    std::vector<int> channels_5_ghz;
    uint8_t peer_flags = 0;

    bool is_support_5g() const;
    bool is_pc() const;
    bool is_pc_request() const;
    std::string to_string() const;
};

// Encodes the NotifyPeerToStartP2P request as a Mode-2 control frame.
std::vector<uint8_t> encode_notify_start_p2p_request(const std::vector<uint8_t>& local_summary6,
                                                     const std::vector<uint8_t>& context32,
                                                     const std::vector<uint8_t>& seed16);

// Serializes the legacy GO text exactly like `p2p.encode_go_info`.
std::vector<uint8_t> encode_go_info_text(const std::vector<uint8_t>& ssid,
                                         const std::vector<uint8_t>& passphrase,
                                         const std::vector<uint8_t>& mac6,
                                         const std::optional<std::string>& ipv4,
                                         int channel, int port);

// Encodes the full GoInfo request as a header-33 Mode-2 control frame.
std::vector<uint8_t> encode_go_info_request(const std::vector<uint8_t>& ssid,
                                            const std::vector<uint8_t>& passphrase,
                                            const std::vector<uint8_t>& mac6,
                                            const std::optional<std::string>& ipv4,
                                            int channel, int port,
                                            const std::vector<uint8_t>& context32,
                                            const std::vector<uint8_t>& seed16);

// Strictly decodes a received header-33 GoInfo frame (plaintext or Mode-2).
GoInfo decode_go_info(const std::vector<uint8_t>& control_frame_bytes,
                      const std::vector<uint8_t>& context32);

// Strictly decodes a received header-4 Wi-Fi ability frame (Mode-2 only).
WifiAbilityInfo decode_wifi_ability(const std::vector<uint8_t>& control_frame_bytes,
                                    const std::vector<uint8_t>& context32);

// Encodes the header-4 Wi-Fi ability request as a Mode-2 control frame.
std::vector<uint8_t> encode_wifi_ability_request(
    const std::vector<uint8_t>& local_summary6,
    const std::vector<uint8_t>& peer_summary6,
    int actual_role, int expect_role, int prop15_value, uint8_t peer_flags,
    const std::vector<uint8_t>& context32, const std::vector<uint8_t>& seed16,
    int common_resource_ability, int channel_type);

// Encodes the header-4 AP-conflict acknowledgement as a Mode-2 control frame.
std::vector<uint8_t> encode_ap_conflict_ack(const std::vector<uint8_t>& context32,
                                            const std::vector<uint8_t>& seed16);

// Best-effort, never-throwing description of a control frame.
std::string describe_control_frame(const std::vector<uint8_t>& control_frame_bytes,
                                   const std::vector<uint8_t>& context32);

}  // namespace protocol
}  // namespace fenxiang
