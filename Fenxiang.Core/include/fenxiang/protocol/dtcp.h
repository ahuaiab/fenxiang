#pragma once

#include "fenxiang/protocol/error.h"

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace protocol {

// ---------------------------------------------------------------------------
// DTCP line tokens and local limits (mirrors dtcp.rs / DtcpProtocol.cs)
// ---------------------------------------------------------------------------

inline constexpr const char* DTCP_VERSION_600_LINE = "Huawei.DTCP.Version:600\n";
inline constexpr const char* DTCP_VERSION_900_LINE = "Huawei.DTCP.Version:900\n";
inline constexpr int DTCP_600_FIXED_DFILE_PORT = 63127;
inline constexpr const char* PREVIEW_OK_LINE = "previewOK";
inline constexpr const char* CONFIRM_LINE = "confirm";
inline constexpr const char* DFILE_REQUEST_LINE = "dfileCreateSocketServerReq";
inline constexpr const char* DFILE_START_OK_LINE = "DfileStartServerOk";
inline constexpr const char* DFILE_PERCENT_100_LINE = "DfilePercent#100";
inline constexpr const char* DFILE_FINISH_OK_LINE = "DfileFinishOk";
inline constexpr const char* FINISH_LINE = "finish";
inline constexpr const char* FINISH_OK_LINE = "finishOK";

inline constexpr std::size_t MAX_FILES = 500;
inline constexpr std::size_t MAX_STRING = 65535;
inline constexpr std::size_t MAX_BLOB = 16 * 1024 * 1024;
inline constexpr std::size_t MAX_PREVIEW = 64 * 1024 * 1024;
inline constexpr int64_t MAX_DFILE_FILE_SIZE = 0x7FFFFFFFFFLL;
inline constexpr uint32_t PREFIX_U32_CAPTURED = 6;
inline constexpr uint32_t RECORD_VALUE_U32_CAPTURED = 1;

namespace dtcp_detail {
inline const std::vector<uint8_t>& empty_bytes() {
    static const std::vector<uint8_t> empty;
    return empty;
}
}  // namespace dtcp_detail

// One local file in a DTCP preview batch (file_id must be 1..N).
struct PreviewFile {
    int32_t file_id = 0;
    std::vector<uint8_t> name;
    std::vector<uint8_t> source_path;
    int64_t size = 0;
};

// One decoded preview file entry (name, source path, third string, size).
struct DtcpPreviewEntry {
    std::vector<std::vector<uint8_t>> fields;
    int64_t value_u64 = 0;
    std::vector<uint8_t> tail;

    const std::vector<uint8_t>& name() const {
        return fields.empty() ? dtcp_detail::empty_bytes() : fields[0];
    }
    const std::vector<uint8_t>& source_path() const {
        return fields.size() < 2 ? dtcp_detail::empty_bytes() : fields[1];
    }
    const std::vector<uint8_t>& third() const {
        return fields.size() < 3 ? dtcp_detail::empty_bytes() : fields[2];
    }
    int64_t size() const { return value_u64; }
};

// Strictly decoded DTCP preview payload; not authentication.
struct DtcpPreview {
    uint64_t prefix_u64 = 0;
    uint32_t prefix_u32 = 0;
    int32_t kind = 0;
    std::vector<std::vector<uint8_t>> record_fields;
    std::vector<uint8_t> extra;
    uint64_t record_value_u64 = 0;
    uint32_t record_value_u32 = 0;
    std::vector<uint8_t> blob;
    std::vector<DtcpPreviewEntry> entries;

    const std::vector<uint8_t>& device_name() const {
        return record_fields.empty() ? dtcp_detail::empty_bytes() : record_fields[0];
    }
    int64_t total_size() const { return static_cast<int64_t>(prefix_u64); }
    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }
};

// Builds the captured kind=2 preview using the captured prefix/record constants.
std::vector<uint8_t> build_preview(const std::vector<uint8_t>& device_name,
                                   const std::vector<PreviewFile>& files,
                                   const std::optional<std::vector<uint8_t>>& extra);

// Builds a preview with explicit prefix_u32 / record value_u32 values.
std::vector<uint8_t> build_preview_with(const std::vector<uint8_t>& device_name,
                                        const std::vector<PreviewFile>& files,
                                        const std::optional<std::vector<uint8_t>>& extra,
                                        uint32_t prefix_u32, uint32_t record_value_u32);

// Strictly decodes a complete preview payload with the captured big-endian layout.
DtcpPreview parse_preview(const std::vector<uint8_t>& payload);

// Validates a DTCP session token (four digits or a signed i32 integer).
bool is_valid_session(const std::vector<uint8_t>& session);

// Builds the data-port frame (2-byte session length + session + preview).
std::vector<uint8_t> encode_data_frame(const std::vector<uint8_t>& session,
                                       const std::vector<uint8_t>& preview);

// ---------------------------------------------------------------------------
// DTCP Winsock2 transport channel helpers (mirrors dtcp.rs)
// ---------------------------------------------------------------------------

// Observed peer version line; not authentication.
struct DtcpPeerVersion {
    std::string observed_line;
    std::string order;
    bool accepted = false;

    bool authenticated() const noexcept { return false; }
    bool identity_bound() const noexcept { return false; }
    bool paired() const noexcept { return false; }
};

// Decoded data-port frame carrying a session token and preview; not authentication.
struct DtcpDataFrameData {
    std::vector<uint8_t> session;
    DtcpPreview preview;

    bool authenticated() const noexcept { return false; }
    bool identity_bound() const noexcept { return false; }
    bool paired() const noexcept { return false; }
};

// Initiator command channel over an owned connected TCP socket.
class DtcpCommandSender {
public:
    explicit DtcpCommandSender(std::uintptr_t socket_handle);
    static DtcpCommandSender with_options(std::uintptr_t socket_handle,
                                          bool peer_version_first,
                                          const std::string& reply_version_line,
                                          bool allow_signed_session,
                                          bool dtcp600_fixed_port,
                                          int32_t read_timeout_ms);
    ~DtcpCommandSender();

    DtcpCommandSender(const DtcpCommandSender&) = delete;
    DtcpCommandSender& operator=(const DtcpCommandSender&) = delete;
    DtcpCommandSender(DtcpCommandSender&&) noexcept;
    DtcpCommandSender& operator=(DtcpCommandSender&&) noexcept;

    const std::string& phase() const noexcept;
    const std::optional<std::vector<uint8_t>>& session() const noexcept;
    int32_t dfile_port() const noexcept;
    const std::optional<std::string>& peer_version_line() const noexcept;
    bool dfile_percent100_received() const noexcept;
    bool authenticated() const noexcept { return false; }
    bool identity_bound() const noexcept { return false; }
    bool paired() const noexcept { return false; }
    std::uintptr_t socket_handle() const noexcept;

    DtcpPeerVersion exchange_version();
    std::vector<uint8_t> receive_session();
    void receive_preview_ok();
    void receive_confirm();
    std::vector<uint8_t> send_dfile_request();
    int32_t receive_negotiate();
    int32_t receive_start_ok();
    void wait_for_dfile_percent100(std::chrono::milliseconds timeout);
    void close() noexcept;

private:
    struct Impl;
    struct PrivateTag {};
    DtcpCommandSender(PrivateTag, std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

// Initiator data channel over an owned connected TCP socket.
class DtcpDataSender {
public:
    DtcpDataSender(std::uintptr_t socket_handle, std::vector<uint8_t> session);
    static DtcpDataSender with_write_timeout(std::uintptr_t socket_handle,
                                             std::vector<uint8_t> session,
                                             int32_t write_timeout_ms);
    ~DtcpDataSender();

    DtcpDataSender(const DtcpDataSender&) = delete;
    DtcpDataSender& operator=(const DtcpDataSender&) = delete;
    DtcpDataSender(DtcpDataSender&&) noexcept;
    DtcpDataSender& operator=(DtcpDataSender&&) noexcept;

    const std::vector<uint8_t>& session() const noexcept;
    void send_preview(const std::vector<uint8_t>& preview);
    void close() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Responder command channel over an owned accepted TCP socket.
class DtcpCommandReceiver {
public:
    explicit DtcpCommandReceiver(std::uintptr_t socket_handle);
    static DtcpCommandReceiver with_read_timeout(std::uintptr_t socket_handle,
                                                 int32_t read_timeout_ms);
    ~DtcpCommandReceiver();

    DtcpCommandReceiver(const DtcpCommandReceiver&) = delete;
    DtcpCommandReceiver& operator=(const DtcpCommandReceiver&) = delete;
    DtcpCommandReceiver(DtcpCommandReceiver&&) noexcept;
    DtcpCommandReceiver& operator=(DtcpCommandReceiver&&) noexcept;

    std::string respond_version(const std::string& version_line);
    std::vector<uint8_t> send_session(
        const std::optional<std::vector<uint8_t>>& session = std::nullopt);
    void send_preview_ok();
    void send_confirm();
    void acknowledge_preview();
    std::string receive_dfile_request();
    void send_dfile_start_ok();
    void send_dfile_negotiate(int32_t port);
    void send_dfile_percent100();
    void send_dfile_finish_ok();
    void send_finish_ok();
    void try_respond_to_peer_finish(int32_t timeout_ms);
    void close() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Responder data channel over an owned accepted TCP socket.
class DtcpDataReceiver {
public:
    explicit DtcpDataReceiver(std::uintptr_t socket_handle);
    static DtcpDataReceiver with_read_timeout(std::uintptr_t socket_handle,
                                              int32_t read_timeout_ms);
    ~DtcpDataReceiver();

    DtcpDataReceiver(const DtcpDataReceiver&) = delete;
    DtcpDataReceiver& operator=(const DtcpDataReceiver&) = delete;
    DtcpDataReceiver(DtcpDataReceiver&&) noexcept;
    DtcpDataReceiver& operator=(DtcpDataReceiver&&) noexcept;

    DtcpDataFrameData receive_preview(
        const std::optional<std::vector<uint8_t>>& expected_session = std::nullopt);
    void close() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace protocol
}  // namespace fenxiang
