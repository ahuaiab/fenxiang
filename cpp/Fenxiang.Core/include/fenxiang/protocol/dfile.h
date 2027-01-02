#pragma once

#include "fenxiang/protocol/error.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace protocol {

// ---------------------------------------------------------------------------
// Frame sizes and kinds (mirrors dfile.rs / DfileProtocol.cs)
// ---------------------------------------------------------------------------

inline constexpr std::size_t FRAME_HEADER_SIZE = 8;
inline constexpr std::size_t FILE_INFO_SIZE = 12;
inline constexpr std::size_t FILE_DATA_HEADER_SIZE = 6;

inline constexpr uint8_t KIND_HEADER = 1;
inline constexpr uint8_t KIND_HEADER_ACK = 2;
inline constexpr uint8_t KIND_DATA = 4;
inline constexpr uint8_t KIND_DATA_ACK = 5;
inline constexpr uint8_t KIND_DONE = 6;
inline constexpr uint8_t KIND_FINISH = 7;
inline constexpr uint8_t KIND_SETTING = 8;
inline constexpr uint8_t KIND_RST = 9;
inline constexpr uint8_t KIND_FLOW_CONTROL = 10;
inline constexpr uint8_t KIND_CONTROL = 11;
inline constexpr uint8_t KIND_PEER_DOWN = 12;
inline constexpr uint8_t KIND_BACK_PRESSURE = 13;

inline constexpr std::size_t SETTING_FRAME_SIZE = 108;
inline constexpr std::size_t MAX_EXTENDED_SETTING_FRAME_SIZE = 256;
inline constexpr int CONN_TYPE_UDP = 1;
inline constexpr int CONN_TYPE_TCP = 0;
inline constexpr std::size_t SETTING_DECLARED = 100;
inline constexpr uint32_t SETTING_VERSION = 1;

inline constexpr int MIN_MTU = 64;
inline constexpr int MAX_MTU = 14720;
inline constexpr std::size_t MAX_FILE_COUNT = 500;
inline constexpr int64_t MAX_FILE_SIZE = 0x7FFFFFFFFFLL;
inline constexpr std::size_t MAX_NAME_BYTES = 256;
inline constexpr uint32_t SESSION_ID = 0;

// Maps a DFile setting `conn_type` to an explicit transport name.
std::string transport_name_for_conn_type(int conn_type);

// Decoded setting reply.
struct DfileSettingReply {
    int mtu = 0;
    int conn_type = 0;
    std::string transport;
    int version = 0;
};

// One complete DFile frame: header fields plus the raw payload bytes.
struct DfileFrame {
    uint8_t kind = 0;
    uint8_t flag = 0;
    uint32_t session_id = 0;
    uint16_t trans_id = 0;
    std::vector<uint8_t> payload;
};

// One input file for the header-page codec.
struct DfileHeaderFile {
    int32_t file_id = 0;
    int64_t size = 0;
    std::vector<uint8_t> name;
};

// One decoded header record.
struct DfileHeaderFileInfo {
    int32_t file_id = 0;
    int64_t size = 0;
    std::string name;  // UTF-8
};

// One decoded header page.
struct DfileHeaderPage {
    int32_t node_count = 0;
    std::vector<DfileHeaderFileInfo> files;
};

// Builds the 108-byte setting request/reply (same wire layout).
std::vector<uint8_t> build_setting_request(int mtu, int conn_type);
std::vector<uint8_t> build_setting_reply(int mtu, int conn_type);

// Parses a setting reply; `allow_extended_setting` accepts the live 16..256-byte envelope.
DfileSettingReply parse_setting_reply(const std::vector<uint8_t>& reply,
                                      bool allow_extended_setting);

// Encodes one complete DFile frame: 8-byte header + payload, big-endian.
std::vector<uint8_t> encode_frame(uint8_t kind, uint8_t flag, uint32_t session_id,
                                  uint16_t trans_id, const std::vector<uint8_t>& payload);

// Decodes one complete DFile datagram.
DfileFrame decode_frame(const std::vector<uint8_t>& datagram,
                        const std::optional<uint16_t>& expected_trans_id,
                        uint32_t expected_session_id);

// Splits file metadata into complete type-1 header pages sized for `mtu`.
std::vector<std::vector<uint8_t>> build_header_pages(
    const std::vector<DfileHeaderFile>& files, uint16_t trans_id, int mtu);

// Strictly decodes one complete type-1 header page payload.
DfileHeaderPage parse_header_page(const std::vector<uint8_t>& payload);

// Reduces an incoming name to a single safe file name within the target directory.
std::optional<std::string> try_sanitize_file_name(const std::string& raw);

// ---------------------------------------------------------------------------
// DFile UDP transport models and sender/receiver (mirrors dfile.rs)
// ---------------------------------------------------------------------------

struct DfileSendFile {
    int32_t file_id = 0;
    std::string name;
    int64_t size = 0;
    std::string sha256_hex;
};

struct DfileSendResult {
    uint16_t trans_id = 0;
    int32_t mtu = 0;
    std::vector<DfileSendFile> files;
    bool protocol_complete = false;
};

struct DfileReceivedFile {
    std::string final_path;
    std::string file_name;
    int64_t size = 0;
    std::string sha256_hex;
};

struct DfileReceiveResult {
    uint16_t trans_id = 0;
    std::vector<DfileReceivedFile> files;
    bool protocol_complete = false;
};

// UDP sender (initiator) over an owned connected UDP socket.
class DfileUdpSender {
public:
    using TraceCallback = std::function<void(const std::string&)>;

    DfileUdpSender(std::uintptr_t socket_handle, const std::string& peer_ip,
                   int32_t timeout_ms, TraceCallback on_trace = {});
    ~DfileUdpSender();

    DfileUdpSender(const DfileUdpSender&) = delete;
    DfileUdpSender& operator=(const DfileUdpSender&) = delete;
    DfileUdpSender(DfileUdpSender&&) noexcept;
    DfileUdpSender& operator=(DfileUdpSender&&) noexcept;

    DfileSendResult send_files(const std::vector<std::string>& paths, uint16_t trans_id);
    void close() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// UDP receiver (responder) over an owned bound UDP socket.
class DfileUdpReceiver {
public:
    DfileUdpReceiver(std::uintptr_t socket_handle, const std::string& target_directory,
                     int32_t timeout_ms, int32_t finish_timeout_ms);
    ~DfileUdpReceiver();

    DfileUdpReceiver(const DfileUdpReceiver&) = delete;
    DfileUdpReceiver& operator=(const DfileUdpReceiver&) = delete;
    DfileUdpReceiver(DfileUdpReceiver&&) noexcept;
    DfileUdpReceiver& operator=(DfileUdpReceiver&&) noexcept;

    DfileReceiveResult receive_files();
    void close() noexcept;

    static std::optional<std::string> try_sanitize_file_name(const std::string& raw);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace protocol
}  // namespace fenxiang
