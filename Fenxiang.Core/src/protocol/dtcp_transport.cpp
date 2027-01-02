#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "fenxiang/protocol/dtcp.h"

#include "fenxiang/protocol/error.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

namespace {

constexpr std::size_t MAX_COMMAND_LINE = 128;
constexpr std::size_t SESSION_BYTES = 4;
constexpr std::size_t MAX_SESSION_BYTES = 16;

constexpr const char* PEER_VERSION_PREFIX = "Huawei.DTCP.Version:";
constexpr const char* REJECT_LINES[] = {"reject", "rejectOK", "cancel"};

bool ensure_wsa_startup() {
    static const bool ok = [] {
        WSADATA data{};
        return ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ok;
}

std::vector<uint8_t> ascii_bytes(std::string_view text) {
    std::vector<uint8_t> out;
    out.reserve(text.size());
    for (unsigned char c : text) {
        out.push_back(c < 0x80 ? static_cast<uint8_t>(c) : static_cast<uint8_t>('?'));
    }
    return out;
}

std::string ascii_string(const uint8_t* data, std::size_t len) {
    std::string out;
    out.reserve(len);
    for (std::size_t i = 0; i < len; i++) {
        uint8_t b = data[i];
        out.push_back(b < 0x80 ? static_cast<char>(b) : '?');
    }
    return out;
}

std::string wsa_error_string(int err) {
    return "WSA error " + std::to_string(err);
}

ProtocolError map_wsa_error(int err) {
    if (err == WSAETIMEDOUT) {
        return dtcp_timeout_error("DTCP channel read exceeded the explicit diagnostic timeout");
    }
    return dtcp_protocol_error("DTCP channel transport failed: " + wsa_error_string(err));
}

bool is_reject(std::string_view line) {
    for (const char* reject : REJECT_LINES) {
        if (line == reject) return true;
    }
    return false;
}

bool is_peer_version_token(std::string_view line) {
    std::string_view prefix(PEER_VERSION_PREFIX);
    if (line.empty() || line.size() <= prefix.size() || line.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    std::string_view suffix = line.substr(prefix.size());
    if (suffix.size() < 3 || suffix.size() > 4) {
        return false;
    }
    for (unsigned char c : suffix) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

void check_not_rejected(std::string_view line) {
    if (is_reject(line)) {
        throw dtcp_peer_rejected_error("DTCP peer answered " + std::string(line));
    }
}

bool wait_socket(SOCKET s, bool for_write, std::optional<uint64_t> timeout_ms) {
    if (s == INVALID_SOCKET) {
        throw dtcp_protocol_error("DTCP channel socket is closed");
    }
    for (;;) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(s, &fds);

        timeval tv{};
        timeval* ptv = nullptr;
        if (timeout_ms.has_value()) {
            uint64_t ms = *timeout_ms;
            tv.tv_sec = static_cast<long>(ms / 1000ULL);
            tv.tv_usec = static_cast<long>((ms % 1000ULL) * 1000ULL);
            ptv = &tv;
        }

        int rc = ::select(0, for_write ? nullptr : &fds, for_write ? &fds : nullptr, nullptr, ptv);
        if (rc > 0) {
            return true;
        }
        if (rc == 0) {
            return false;
        }
        int err = ::WSAGetLastError();
        if (err == WSAEINTR) {
            continue;
        }
        throw map_wsa_error(err);
    }
}

std::size_t read_with_timeout(SOCKET s, uint8_t* buffer, std::size_t len,
                              std::optional<uint64_t> timeout_ms) {
    if (s == INVALID_SOCKET) {
        throw dtcp_protocol_error("DTCP channel socket is closed");
    }
    if (timeout_ms.has_value()) {
        if (!wait_socket(s, false, timeout_ms)) {
            throw dtcp_timeout_error("DTCP channel read exceeded the explicit diagnostic timeout");
        }
    }
    int received = ::recv(s, reinterpret_cast<char*>(buffer), static_cast<int>(len), 0);
    if (received < 0) {
        throw map_wsa_error(::WSAGetLastError());
    }
    return static_cast<std::size_t>(received);
}

void write_all_with_timeout(SOCKET s, const uint8_t* data, std::size_t len,
                            std::optional<uint64_t> timeout_ms) {
    if (s == INVALID_SOCKET) {
        throw dtcp_protocol_error("DTCP channel socket is closed");
    }
    std::optional<std::chrono::steady_clock::time_point> deadline;
    if (timeout_ms.has_value()) {
        deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(*timeout_ms);
    }
    std::size_t offset = 0;
    while (offset < len) {
        if (deadline.has_value()) {
            auto now = std::chrono::steady_clock::now();
            if (now >= *deadline) {
                throw dtcp_timeout_error(
                    "DTCP channel read exceeded the explicit diagnostic timeout");
            }
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(*deadline - now);
            uint64_t rem_ms = static_cast<uint64_t>((std::max)(int64_t{1}, rem.count()));
            if (!wait_socket(s, true, rem_ms)) {
                throw dtcp_timeout_error(
                    "DTCP channel read exceeded the explicit diagnostic timeout");
            }
        }
        int sent = ::send(s, reinterpret_cast<const char*>(data + offset),
                          static_cast<int>(len - offset), 0);
        if (sent < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAEWOULDBLOCK && deadline.has_value()) {
                continue;
            }
            throw map_wsa_error(err);
        }
        if (sent == 0) {
            throw dtcp_protocol_error("DTCP channel send returned 0 bytes");
        }
        offset += static_cast<std::size_t>(sent);
    }
}

struct DtcpLineBuffer {
    std::array<uint8_t, 512> buffer{};
    std::size_t start = 0;
    std::size_t end = 0;

    std::string read_line(SOCKET s, std::size_t max_line, std::optional<uint64_t> timeout_ms) {
        for (;;) {
            for (std::size_t index = start; index < end; index++) {
                if (buffer[index] != static_cast<uint8_t>('\n')) {
                    continue;
                }
                std::size_t length = index - start;
                if (length + 1 > max_line) {
                    throw dtcp_protocol_error("DTCP command line exceeds the local bound");
                }
                std::string line = ascii_string(buffer.data() + start, length);
                start = index + 1;
                return line;
            }

            if (end - start > max_line) {
                throw dtcp_protocol_error(
                    "DTCP command line exceeds the local bound without a newline");
            }
            if (start > 0) {
                std::size_t remaining = end - start;
                if (remaining > 0) {
                    std::memmove(buffer.data(), buffer.data() + start, remaining);
                }
                end = remaining;
                start = 0;
            }
            if (end >= buffer.size()) {
                throw dtcp_protocol_error("DTCP command line exceeds the local buffer");
            }

            std::size_t available = buffer.size() - end;
            std::size_t read = read_with_timeout(s, buffer.data() + end, available, timeout_ms);
            if (read == 0) {
                throw dtcp_eof_error("DTCP channel closed before the expected line");
            }
            end += read;
        }
    }

    void write(SOCKET s, const std::vector<uint8_t>& data, std::optional<uint64_t> timeout_ms) {
        write_all_with_timeout(s, data.data(), data.size(), timeout_ms);
    }

    void write_token(SOCKET s, std::string_view token, std::optional<uint64_t> timeout_ms) {
        std::vector<uint8_t> wire = ascii_bytes(token);
        wire.push_back(static_cast<uint8_t>('\n'));
        write(s, wire, timeout_ms);
    }
};

struct OwnedSocket {
    SOCKET handle = INVALID_SOCKET;

    OwnedSocket() = default;
    explicit OwnedSocket(std::uintptr_t raw) : handle(static_cast<SOCKET>(raw)) {}
    ~OwnedSocket() { close(); }

    OwnedSocket(const OwnedSocket&) = delete;
    OwnedSocket& operator=(const OwnedSocket&) = delete;
    OwnedSocket(OwnedSocket&& other) noexcept : handle(other.handle) {
        other.handle = INVALID_SOCKET;
    }
    OwnedSocket& operator=(OwnedSocket&& other) noexcept {
        if (this != &other) {
            close();
            handle = other.handle;
            other.handle = INVALID_SOCKET;
        }
        return *this;
    }

    void close() noexcept {
        if (handle != INVALID_SOCKET) {
            ::closesocket(handle);
            handle = INVALID_SOCKET;
        }
    }
};

// Preview measurement helper matching dtcp.rs `try_measure_preview`.
struct PreviewMeasureReader {
    const uint8_t* data = nullptr;
    std::size_t len = 0;
    std::size_t pos = 0;

    enum class Status { Ok, Incomplete, CodecError };
    Status status = Status::Ok;
    std::string error_message;

    bool need(std::size_t size) {
        if (pos + size > len) {
            status = Status::Incomplete;
            return false;
        }
        return true;
    }

    bool skip(std::size_t size) {
        if (!need(size)) return false;
        pos += size;
        return true;
    }

    bool read_u16(uint16_t& out) {
        if (!need(2)) return false;
        out = static_cast<uint16_t>((static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1]);
        pos += 2;
        return true;
    }

    bool read_u32(uint32_t& out) {
        if (!need(4)) return false;
        out = (static_cast<uint32_t>(data[pos]) << 24) |
              (static_cast<uint32_t>(data[pos + 1]) << 16) |
              (static_cast<uint32_t>(data[pos + 2]) << 8) |
              static_cast<uint32_t>(data[pos + 3]);
        pos += 4;
        return true;
    }

    bool skip_string() {
        uint16_t size = 0;
        if (!read_u16(size)) return false;
        return skip(size);
    }

    bool read_all() {
        if (!skip(8)) return false;  // prefix_u64
        if (!skip(4)) return false;  // prefix_u32
        uint32_t kind_u32 = 0;
        if (!read_u32(kind_u32)) return false;
        int32_t kind = static_cast<int32_t>(kind_u32);

        for (int i = 0; i < 4; i++) {
            if (!skip_string()) return false;
        }

        if (kind == 1 || kind == 2) {
            if (!skip_string()) return false;  // extra
            if (!skip(8)) return false;        // record_value_u64
            if (!skip(4)) return false;        // record_value_u32
            if (kind == 1) {
                uint32_t blob_size = 0;
                if (!read_u32(blob_size)) return false;
                if (blob_size > MAX_BLOB) {
                    status = Status::CodecError;
                    error_message = "DTCP preview blob exceeds the local size limit";
                    return false;
                }
                if (!skip(blob_size)) return false;
            }
        } else if (kind == 3) {
            if (!skip_string()) return false;
        }

        uint32_t count = 0;
        if (!read_u32(count)) return false;
        if (count > MAX_FILES) {
            status = Status::CodecError;
            error_message = "DTCP preview entry count exceeds 500";
            return false;
        }

        for (uint32_t i = 0; i < count; i++) {
            for (int f = 0; f < 3; f++) {
                if (!skip_string()) return false;
            }
            if (!skip(8)) return false;        // value_u64
            if (!skip_string()) return false;  // tail
        }
        return true;
    }
};

std::optional<std::size_t> try_measure_preview(const std::vector<uint8_t>& data) {
    PreviewMeasureReader reader{data.data(), data.size(), 0, PreviewMeasureReader::Status::Ok, {}};
    if (reader.read_all()) {
        return reader.pos;
    }
    if (reader.status == PreviewMeasureReader::Status::Incomplete) {
        return std::nullopt;
    }
    throw dtcp_codec_error(reader.error_message);
}

DtcpDataFrameData unrecognized_preview_fallback(std::vector<uint8_t> session) {
    DtcpDataFrameData data;
    data.session = std::move(session);
    data.preview.kind = 2;
    return data;
}

std::string strip_trailing_newline(std::string s) {
    while (!s.empty() && s.back() == '\n') s.pop_back();
    return s;
}

}  // namespace

// ---------------------------------------------------------------------------
// DtcpCommandSender
// ---------------------------------------------------------------------------

struct DtcpCommandSender::Impl {
    OwnedSocket socket;
    DtcpLineBuffer buffer;
    bool peer_version_first = true;
    std::string reply_version_line = DTCP_VERSION_600_LINE;
    bool allow_signed_session = false;
    bool dtcp600_fixed_port = false;
    std::optional<uint64_t> read_timeout_ms;
    std::string phase = "initial";
    std::optional<std::string> peer_version_line;
    std::optional<std::vector<uint8_t>> session;
    int32_t dfile_port = -1;
    bool dfile_percent100 = false;

    explicit Impl(std::uintptr_t sock) : socket(sock) { (void)ensure_wsa_startup(); }

    void require_phase(const std::string& allowed, const std::string& action) const {
        if (phase == "failed") {
            throw dtcp_state_error(
                "DTCP command channel already failed; construct a new exchange");
        }
        if (phase != allowed) {
            throw dtcp_state_error(action + " is not allowed in DTCP command phase " + phase);
        }
    }
};

DtcpCommandSender::DtcpCommandSender(PrivateTag, std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

DtcpCommandSender::DtcpCommandSender(std::uintptr_t socket_handle)
    : DtcpCommandSender(with_options(socket_handle, true, DTCP_VERSION_600_LINE, false, false, 0)) {
}

DtcpCommandSender DtcpCommandSender::with_options(std::uintptr_t socket_handle,
                                                  bool peer_version_first,
                                                  const std::string& reply_version_line,
                                                  bool allow_signed_session,
                                                  bool dtcp600_fixed_port,
                                                  int32_t read_timeout_ms) {
    auto impl = std::make_unique<Impl>(socket_handle);
    if (impl->socket.handle == INVALID_SOCKET) {
        throw argument_error("DTCP command sender socket must be valid", "socket");
    }
    if (reply_version_line != DTCP_VERSION_600_LINE &&
        reply_version_line != DTCP_VERSION_900_LINE) {
        throw argument_error("replyVersionLine must be DtcpVersion600Line or DtcpVersion900Line",
                             "replyVersionLine");
    }
    impl->peer_version_first = peer_version_first;
    impl->reply_version_line = reply_version_line;
    impl->allow_signed_session = allow_signed_session;
    impl->dtcp600_fixed_port = dtcp600_fixed_port;
    if (read_timeout_ms > 0) {
        impl->read_timeout_ms = static_cast<uint64_t>(read_timeout_ms);
    }

    return DtcpCommandSender(PrivateTag{}, std::move(impl));
}

DtcpCommandSender::~DtcpCommandSender() = default;
DtcpCommandSender::DtcpCommandSender(DtcpCommandSender&&) noexcept = default;
DtcpCommandSender& DtcpCommandSender::operator=(DtcpCommandSender&&) noexcept = default;

const std::string& DtcpCommandSender::phase() const noexcept {
    return impl_->phase;
}
const std::optional<std::vector<uint8_t>>& DtcpCommandSender::session() const noexcept {
    return impl_->session;
}
int32_t DtcpCommandSender::dfile_port() const noexcept {
    return impl_->dfile_port;
}
const std::optional<std::string>& DtcpCommandSender::peer_version_line() const noexcept {
    return impl_->peer_version_line;
}
bool DtcpCommandSender::dfile_percent100_received() const noexcept {
    return impl_->dfile_percent100;
}
std::uintptr_t DtcpCommandSender::socket_handle() const noexcept {
    return static_cast<std::uintptr_t>(impl_->socket.handle);
}
void DtcpCommandSender::close() noexcept {
    if (impl_) impl_->socket.close();
}

DtcpPeerVersion DtcpCommandSender::exchange_version() {
    impl_->require_phase("initial", "DTCP version exchange");
    try {
        std::string line;
        std::string order;
        if (impl_->peer_version_first) {
            line = impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE,
                                          impl_->read_timeout_ms);
            check_not_rejected(line);
            if (!is_peer_version_token(line)) {
                throw dtcp_protocol_error(
                    "Peer DTCP version line is outside the mirrored allowlist");
            }
            impl_->buffer.write(impl_->socket.handle, ascii_bytes(impl_->reply_version_line),
                                impl_->read_timeout_ms);
            order = "read_then_reply";
        } else {
            impl_->buffer.write(impl_->socket.handle, ascii_bytes(impl_->reply_version_line),
                                impl_->read_timeout_ms);
            line = impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE,
                                          impl_->read_timeout_ms);
            check_not_rejected(line);
            if (!is_peer_version_token(line)) {
                throw dtcp_protocol_error(
                    "Peer DTCP version line is outside the mirrored allowlist");
            }
            order = "reply_then_read";
        }

        impl_->peer_version_line = line;
        impl_->phase = "version";
        DtcpPeerVersion peer;
        peer.observed_line = std::move(line);
        peer.order = std::move(order);
        peer.accepted = true;
        return peer;
    } catch (...) {
        impl_->phase = "failed";
        throw;
    }
}

std::vector<uint8_t> DtcpCommandSender::receive_session() {
    impl_->require_phase("version", "DTCP session read");
    try {
        std::string line =
            impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE, impl_->read_timeout_ms);
        check_not_rejected(line);

        std::vector<uint8_t> token = ascii_bytes(line);
        if (impl_->allow_signed_session) {
            if (!is_valid_session(token) || token.size() > 12) {
                throw dtcp_protocol_error(
                    "DTCP signed session line must be an optional-sign decimal integer");
            }
        } else {
            bool all_digits = line.size() == SESSION_BYTES;
            if (all_digits) {
                for (unsigned char c : line) {
                    if (c < '0' || c > '9') {
                        all_digits = false;
                        break;
                    }
                }
            }
            if (!all_digits) {
                throw dtcp_protocol_error(
                    "DTCP session line must be exactly four ASCII digits and a newline");
            }
        }

        impl_->session = token;
        impl_->phase = "session";
        return token;
    } catch (...) {
        impl_->phase = "failed";
        throw;
    }
}

void DtcpCommandSender::receive_preview_ok() {
    impl_->require_phase("session", "DTCP previewOK read");
    try {
        std::string line =
            impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE, impl_->read_timeout_ms);
        check_not_rejected(line);
        if (line != PREVIEW_OK_LINE) {
            throw dtcp_protocol_error("Expected the captured previewOK line");
        }
        impl_->phase = "preview_ok";
    } catch (...) {
        impl_->phase = "failed";
        throw;
    }
}

void DtcpCommandSender::receive_confirm() {
    impl_->require_phase("preview_ok", "DTCP confirm read");
    try {
        std::string line =
            impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE, impl_->read_timeout_ms);
        check_not_rejected(line);
        if (line != CONFIRM_LINE) {
            throw dtcp_protocol_error("Expected the captured confirm line");
        }
        impl_->phase = "confirmed";
    } catch (...) {
        impl_->phase = "failed";
        throw;
    }
}

std::vector<uint8_t> DtcpCommandSender::send_dfile_request() {
    impl_->require_phase("confirmed", "DTCP dfile server request");
    try {
        impl_->buffer.write_token(impl_->socket.handle, DFILE_REQUEST_LINE,
                                  impl_->read_timeout_ms);
        impl_->phase = "dfile_requested";
        std::vector<uint8_t> wire = ascii_bytes(DFILE_REQUEST_LINE);
        wire.push_back(static_cast<uint8_t>('\n'));
        return wire;
    } catch (...) {
        impl_->phase = "failed";
        throw;
    }
}

int32_t DtcpCommandSender::receive_negotiate() {
    impl_->require_phase("dfile_requested", "DTCP Negotiate port read");
    try {
        std::string line =
            impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE, impl_->read_timeout_ms);
        check_not_rejected(line);
        const std::string prefix = "Negotiate#";
        if (line.size() <= prefix.size() || line.compare(0, prefix.size(), prefix) != 0) {
            throw dtcp_protocol_error("DTCP Negotiate line must be exactly Negotiate#<port>");
        }
        std::string digits = line.substr(prefix.size());
        if (digits.empty() || digits.size() > 5) {
            throw dtcp_protocol_error("DTCP Negotiate port must be 1..5 ASCII digits");
        }
        for (unsigned char c : digits) {
            if (c < '0' || c > '9') {
                throw dtcp_protocol_error("DTCP Negotiate port must be 1..5 ASCII digits");
            }
        }
        int32_t port = std::stoi(digits);
        if (port < 1 || port > 65535) {
            throw dtcp_protocol_error("DTCP Negotiate port must be 1..65535");
        }
        if (std::to_string(port) != digits) {
            throw dtcp_protocol_error("DTCP Negotiate port must use canonical decimal digits");
        }
        impl_->dfile_port = port;
        impl_->phase = "negotiated";
        return port;
    } catch (...) {
        impl_->phase = "failed";
        throw;
    }
}

int32_t DtcpCommandSender::receive_start_ok() {
    if (impl_->dtcp600_fixed_port) {
        impl_->require_phase("dfile_requested", "DTCP DfileStartServerOk read");
    } else {
        impl_->require_phase("negotiated", "DTCP DfileStartServerOk read");
    }
    try {
        std::string line =
            impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE, impl_->read_timeout_ms);
        check_not_rejected(line);
        if (line != DFILE_START_OK_LINE) {
            throw dtcp_protocol_error("Expected the captured DfileStartServerOk line");
        }
        if (impl_->dtcp600_fixed_port) {
            impl_->dfile_port = DTCP_600_FIXED_DFILE_PORT;
        }
        impl_->phase = "started";
        return impl_->dfile_port;
    } catch (...) {
        impl_->phase = "failed";
        throw;
    }
}

void DtcpCommandSender::wait_for_dfile_percent100(std::chrono::milliseconds timeout) {
    impl_->require_phase("started", "DTCP DfilePercent#100 wait");
    if (timeout.count() <= 0) {
        throw out_of_range_error("timeout", "DTCP wait timeout must be a positive duration");
    }
    uint64_t ms = static_cast<uint64_t>((std::min<int64_t>)(
        timeout.count(), static_cast<int64_t>((std::numeric_limits<int32_t>::max)())));
    for (;;) {
        std::string line =
            impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE, ms);
        check_not_rejected(line);
        if (line == DFILE_PERCENT_100_LINE) {
            impl_->dfile_percent100 = true;
            return;
        }
        if (line.compare(0, 13, "DfilePercent#") == 0) {
            continue;
        }
        throw dtcp_protocol_error("Unexpected line while waiting for DfilePercent#100: " + line);
    }
}

// ---------------------------------------------------------------------------
// DtcpDataSender
// ---------------------------------------------------------------------------

struct DtcpDataSender::Impl {
    OwnedSocket socket;
    std::vector<uint8_t> session;
    bool used = false;
    std::optional<uint64_t> write_timeout_ms;

    explicit Impl(std::uintptr_t sock) : socket(sock) { (void)ensure_wsa_startup(); }
};

DtcpDataSender::DtcpDataSender(std::uintptr_t socket_handle, std::vector<uint8_t> session)
    : impl_(std::make_unique<Impl>(socket_handle)) {
    if (impl_->socket.handle == INVALID_SOCKET) {
        throw argument_error("DTCP data sender socket must be valid", "socket");
    }
    if (!is_valid_session(session)) {
        throw argument_error("DTCP data sender session must be a valid session token", "session");
    }
    impl_->session = std::move(session);
}

DtcpDataSender DtcpDataSender::with_write_timeout(std::uintptr_t socket_handle,
                                                  std::vector<uint8_t> session,
                                                  int32_t write_timeout_ms) {
    DtcpDataSender sender(socket_handle, std::move(session));
    if (write_timeout_ms > 0) {
        sender.impl_->write_timeout_ms = static_cast<uint64_t>(write_timeout_ms);
    }
    return sender;
}

DtcpDataSender::~DtcpDataSender() = default;
DtcpDataSender::DtcpDataSender(DtcpDataSender&&) noexcept = default;
DtcpDataSender& DtcpDataSender::operator=(DtcpDataSender&&) noexcept = default;

const std::vector<uint8_t>& DtcpDataSender::session() const noexcept {
    return impl_->session;
}

void DtcpDataSender::close() noexcept {
    if (impl_) impl_->socket.close();
}

void DtcpDataSender::send_preview(const std::vector<uint8_t>& preview) {
    if (preview.empty()) {
        throw argument_error("DTCP preview must not be empty", "preview");
    }
    if (preview.size() > MAX_PREVIEW) {
        throw argument_error("DTCP preview exceeds the local size limit", "preview");
    }
    if (impl_->used) {
        throw dtcp_state_error("DTCP data sender already wrote its one preview frame");
    }

    DtcpPreview decoded = parse_preview(preview);
    if (decoded.kind != 2) {
        throw dtcp_protocol_error("DTCP preview record kind must be the captured 2");
    }

    std::vector<uint8_t> wire = encode_data_frame(impl_->session, preview);
    impl_->used = true;
    write_all_with_timeout(impl_->socket.handle, wire.data(), wire.size(),
                           impl_->write_timeout_ms);
}

// ---------------------------------------------------------------------------
// DtcpCommandReceiver
// ---------------------------------------------------------------------------

struct DtcpCommandReceiver::Impl {
    OwnedSocket socket;
    DtcpLineBuffer buffer;
    std::optional<uint64_t> read_timeout_ms;

    explicit Impl(std::uintptr_t sock) : socket(sock) { (void)ensure_wsa_startup(); }
};

DtcpCommandReceiver::DtcpCommandReceiver(std::uintptr_t socket_handle)
    : impl_(std::make_unique<Impl>(socket_handle)) {
    if (impl_->socket.handle == INVALID_SOCKET) {
        throw argument_error("DTCP command receiver socket must be valid", "socket");
    }
}

DtcpCommandReceiver DtcpCommandReceiver::with_read_timeout(std::uintptr_t socket_handle,
                                                           int32_t read_timeout_ms) {
    DtcpCommandReceiver receiver(socket_handle);
    if (read_timeout_ms > 0) {
        receiver.impl_->read_timeout_ms = static_cast<uint64_t>(read_timeout_ms);
    }
    return receiver;
}

DtcpCommandReceiver::~DtcpCommandReceiver() = default;
DtcpCommandReceiver::DtcpCommandReceiver(DtcpCommandReceiver&&) noexcept = default;
DtcpCommandReceiver& DtcpCommandReceiver::operator=(DtcpCommandReceiver&&) noexcept = default;

void DtcpCommandReceiver::close() noexcept {
    if (impl_) impl_->socket.close();
}

std::string DtcpCommandReceiver::respond_version(const std::string& version_line) {
    if (version_line != DTCP_VERSION_600_LINE && version_line != DTCP_VERSION_900_LINE) {
        throw argument_error("versionLine must be DtcpVersion600Line or DtcpVersion900Line",
                             "versionLine");
    }
    impl_->buffer.write(impl_->socket.handle, ascii_bytes(version_line), impl_->read_timeout_ms);
    std::string line =
        impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE, impl_->read_timeout_ms);
    check_not_rejected(line);
    if (!is_peer_version_token(line)) {
        throw dtcp_protocol_error("Peer DTCP version line is outside the mirrored allowlist");
    }
    return line;
}

std::vector<uint8_t> DtcpCommandReceiver::send_session(
    const std::optional<std::vector<uint8_t>>& session) {
    std::vector<uint8_t> token = session.value_or(std::vector<uint8_t>{'1', '2', '3', '4'});
    if (!is_valid_session(token) || token.size() > MAX_SESSION_BYTES) {
        throw argument_error("DTCP session token is invalid", "session");
    }
    std::vector<uint8_t> wire = token;
    wire.push_back(static_cast<uint8_t>('\n'));
    impl_->buffer.write(impl_->socket.handle, wire, impl_->read_timeout_ms);
    return token;
}

void DtcpCommandReceiver::send_preview_ok() {
    impl_->buffer.write_token(impl_->socket.handle, PREVIEW_OK_LINE, impl_->read_timeout_ms);
}

void DtcpCommandReceiver::send_confirm() {
    impl_->buffer.write_token(impl_->socket.handle, CONFIRM_LINE, impl_->read_timeout_ms);
}

void DtcpCommandReceiver::acknowledge_preview() {
    send_preview_ok();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    send_confirm();
}

std::string DtcpCommandReceiver::receive_dfile_request() {
    std::string line =
        impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE, impl_->read_timeout_ms);
    check_not_rejected(line);
    if (line != DFILE_REQUEST_LINE) {
        throw dtcp_protocol_error("Expected the captured dfileCreateSocketServerReq line");
    }
    return line;
}

void DtcpCommandReceiver::send_dfile_start_ok() {
    impl_->buffer.write_token(impl_->socket.handle, DFILE_START_OK_LINE, impl_->read_timeout_ms);
}

void DtcpCommandReceiver::send_dfile_negotiate(int32_t port) {
    if (port < 1 || port > 65535) {
        throw out_of_range_error("port", "DFile port is invalid");
    }
    std::string line = "Negotiate#" + std::to_string(port) + "\n";
    impl_->buffer.write(impl_->socket.handle, ascii_bytes(line), impl_->read_timeout_ms);
}

void DtcpCommandReceiver::send_dfile_percent100() {
    impl_->buffer.write_token(impl_->socket.handle, DFILE_PERCENT_100_LINE, impl_->read_timeout_ms);
}

void DtcpCommandReceiver::send_dfile_finish_ok() {
    impl_->buffer.write_token(impl_->socket.handle, DFILE_FINISH_OK_LINE, impl_->read_timeout_ms);
}

void DtcpCommandReceiver::send_finish_ok() {
    impl_->buffer.write_token(impl_->socket.handle, FINISH_OK_LINE, impl_->read_timeout_ms);
}

void DtcpCommandReceiver::try_respond_to_peer_finish(int32_t timeout_ms) {
    std::optional<uint64_t> timeout;
    if (timeout_ms > 0) {
        timeout = static_cast<uint64_t>(timeout_ms);
    }
    try {
        std::string line =
            impl_->buffer.read_line(impl_->socket.handle, MAX_COMMAND_LINE, timeout);
        if (strip_trailing_newline(line) == FINISH_LINE) {
            send_finish_ok();
        }
    } catch (...) {
        // Best-effort completion handshake.
    }
}

// ---------------------------------------------------------------------------
// DtcpDataReceiver
// ---------------------------------------------------------------------------

struct DtcpDataReceiver::Impl {
    OwnedSocket socket;
    std::optional<uint64_t> read_timeout_ms;

    explicit Impl(std::uintptr_t sock) : socket(sock) { (void)ensure_wsa_startup(); }

    bool poll_readable_500ms() const {
        try {
            return wait_socket(socket.handle, false, uint64_t{500});
        } catch (...) {
            return false;
        }
    }

    std::size_t read_up_to(uint8_t* dst, std::size_t len) const {
        return read_with_timeout(socket.handle, dst, len, read_timeout_ms);
    }

    void read_exactly(uint8_t* dst, std::size_t len) const {
        std::size_t offset = 0;
        while (offset < len) {
            std::size_t read = read_up_to(dst + offset, len - offset);
            if (read == 0) {
                throw dtcp_eof_error("DTCP data channel closed before the frame header");
            }
            offset += read;
        }
    }
};

DtcpDataReceiver::DtcpDataReceiver(std::uintptr_t socket_handle)
    : impl_(std::make_unique<Impl>(socket_handle)) {
    if (impl_->socket.handle == INVALID_SOCKET) {
        throw argument_error("DTCP data receiver socket must be valid", "socket");
    }
}

DtcpDataReceiver DtcpDataReceiver::with_read_timeout(std::uintptr_t socket_handle,
                                                     int32_t read_timeout_ms) {
    DtcpDataReceiver receiver(socket_handle);
    if (read_timeout_ms > 0) {
        receiver.impl_->read_timeout_ms = static_cast<uint64_t>(read_timeout_ms);
    }
    return receiver;
}

DtcpDataReceiver::~DtcpDataReceiver() = default;
DtcpDataReceiver::DtcpDataReceiver(DtcpDataReceiver&&) noexcept = default;
DtcpDataReceiver& DtcpDataReceiver::operator=(DtcpDataReceiver&&) noexcept = default;

void DtcpDataReceiver::close() noexcept {
    if (impl_) impl_->socket.close();
}

DtcpDataFrameData DtcpDataReceiver::receive_preview(
    const std::optional<std::vector<uint8_t>>& expected_session) {
    uint8_t header[2]{};
    impl_->read_exactly(header, sizeof(header));
    std::size_t session_length =
        (static_cast<std::size_t>(header[0]) << 8) | static_cast<std::size_t>(header[1]);
    if (session_length < 1 || session_length > MAX_SESSION_BYTES) {
        throw dtcp_protocol_error(
            "DTCP data frame session-length field is outside the local bound");
    }

    std::vector<uint8_t> session(session_length);
    impl_->read_exactly(session.data(), session.size());

    while (!session.empty() && (session.back() == static_cast<uint8_t>('\r') ||
                                session.back() == static_cast<uint8_t>('\n'))) {
        session.pop_back();
    }

    if (!is_valid_session(session)) {
        throw dtcp_protocol_error("DTCP data frame session token is invalid");
    }
    if (expected_session.has_value() && session != *expected_session) {
        throw dtcp_protocol_error(
            "DTCP data frame session token does not match the command session (gotLen=" +
            std::to_string(session.size()) + " expLen=" +
            std::to_string(expected_session->size()) + ")");
    }

    std::vector<uint8_t> accumulated;
    accumulated.reserve(256);
    std::size_t preview_length = 0;

    for (;;) {
        bool measured = false;
        try {
            if (auto len = try_measure_preview(accumulated)) {
                preview_length = *len;
                measured = accumulated.size() >= preview_length;
            }
        } catch (const ProtocolError& e) {
            if (e.kind() != ProtocolError::Kind::DtcpCodec) {
                throw;
            }
            measured = false;
        }

        if (measured) {
            break;
        }

        if (accumulated.size() > MAX_PREVIEW) {
            throw dtcp_protocol_error("DTCP data-frame preview exceeds the local size limit");
        }

        if (!accumulated.empty() && !impl_->poll_readable_500ms()) {
            return unrecognized_preview_fallback(std::move(session));
        }

        uint8_t chunk[1024]{};
        std::size_t read = impl_->read_up_to(chunk, sizeof(chunk));
        if (read == 0) {
            if (!accumulated.empty()) {
                return unrecognized_preview_fallback(std::move(session));
            }
            throw dtcp_eof_error("DTCP data channel closed before a complete preview");
        }
        accumulated.insert(accumulated.end(), chunk, chunk + read);
    }

    std::vector<uint8_t> preview_bytes(
        accumulated.begin(), accumulated.begin() + static_cast<std::ptrdiff_t>(preview_length));
    try {
        DtcpPreview preview = parse_preview(preview_bytes);
        if (preview.kind < 1 || preview.kind > 3) {
            throw dtcp_protocol_error(
                "DTCP data-frame preview record kind must be one of the captured 1/2/3");
        }
        DtcpDataFrameData frame_data;
        frame_data.session = std::move(session);
        frame_data.preview = std::move(preview);
        return frame_data;
    } catch (const ProtocolError& e) {
        if (e.kind() == ProtocolError::Kind::DtcpCodec) {
            return unrecognized_preview_fallback(std::move(session));
        }
        throw;
    }
}

}  // namespace protocol
}  // namespace fenxiang
