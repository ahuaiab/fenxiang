#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "fenxiang/protocol/dfile.h"

#include "fenxiang/protocol/error.h"
#include "protocol_internal.h"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t MAX_DATAGRAM = 65535;
constexpr DWORD kSioUdpConnReset = 0x9800000C;

bool ensure_wsa_startup() {
    static const bool ok = [] {
        WSADATA data{};
        return ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ok;
}

void disable_udp_connreset(SOCKET s) noexcept {
    if (s == INVALID_SOCKET) return;
    BOOL new_behavior = FALSE;
    DWORD bytes_returned = 0;
    (void)::WSAIoctl(s, kSioUdpConnReset, &new_behavior, sizeof(new_behavior), nullptr, 0,
                     &bytes_returned, nullptr, nullptr);
}

std::wstring wide_from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string utf8_from_wide(const std::wstring& w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                  nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr,
                          nullptr);
    return out;
}

std::string win32_error_string(DWORD code) {
    return "Win32 error " + std::to_string(code);
}

std::string wsa_error_string(int code) {
    return "WSA error " + std::to_string(code);
}

uint64_t now_ms() {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

fs::path full_path(const fs::path& p) {
    std::error_code ec;
    fs::path abs = fs::absolute(p, ec);
    return ec ? p : abs.lexically_normal();
}

std::string random_guid_hex() {
    return detail::hex_lower(detail::random_bytes(16));
}

void put_u16_be(std::vector<uint8_t>& buf, std::size_t offset, uint16_t val) {
    buf[offset] = static_cast<uint8_t>((val >> 8) & 0xFF);
    buf[offset + 1] = static_cast<uint8_t>(val & 0xFF);
}

void put_u32_be(std::vector<uint8_t>& buf, std::size_t offset, uint32_t val) {
    buf[offset] = static_cast<uint8_t>((val >> 24) & 0xFF);
    buf[offset + 1] = static_cast<uint8_t>((val >> 16) & 0xFF);
    buf[offset + 2] = static_cast<uint8_t>((val >> 8) & 0xFF);
    buf[offset + 3] = static_cast<uint8_t>(val & 0xFF);
}

uint16_t get_u16_be(const uint8_t* buf, std::size_t offset) {
    return static_cast<uint16_t>((static_cast<uint16_t>(buf[offset]) << 8) | buf[offset + 1]);
}

uint32_t get_u32_be(const uint8_t* buf, std::size_t offset) {
    return (static_cast<uint32_t>(buf[offset]) << 24) |
           (static_cast<uint32_t>(buf[offset + 1]) << 16) |
           (static_cast<uint32_t>(buf[offset + 2]) << 8) |
           static_cast<uint32_t>(buf[offset + 3]);
}

std::vector<int32_t> parse_id_list(const DfileFrame& frame) {
    if (frame.payload.empty() || frame.payload.size() % 2 != 0) {
        throw dfile_protocol_error("DFile file-ID list has invalid dimensions");
    }
    std::vector<int32_t> ids;
    ids.reserve(frame.payload.size() / 2);
    for (std::size_t offset = 0; offset < frame.payload.size(); offset += 2) {
        ids.push_back(static_cast<int32_t>(get_u16_be(frame.payload.data(), offset)));
    }
    return ids;
}

std::vector<uint8_t> build_id_list(const std::vector<int32_t>& ids) {
    std::vector<uint8_t> payload(ids.size() * 2);
    for (std::size_t index = 0; index < ids.size(); index++) {
        put_u16_be(payload, index * 2, static_cast<uint16_t>(ids[index]));
    }
    return payload;
}

// Streaming BCrypt SHA-256 wrapper so large files never need full buffering.
class StreamingSha256 {
public:
    StreamingSha256() {
        detail::nt_ok(::BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0),
                      "BCryptOpenAlgorithmProvider(SHA256)");
        try {
            detail::nt_ok(::BCryptCreateHash(alg_, &hash_, nullptr, 0, nullptr, 0, 0),
                          "BCryptCreateHash(SHA256)");
        } catch (...) {
            ::BCryptCloseAlgorithmProvider(alg_, 0);
            alg_ = nullptr;
            throw;
        }
    }

    ~StreamingSha256() {
        if (hash_) ::BCryptDestroyHash(hash_);
        if (alg_) ::BCryptCloseAlgorithmProvider(alg_, 0);
    }

    StreamingSha256(const StreamingSha256&) = delete;
    StreamingSha256& operator=(const StreamingSha256&) = delete;

    void update(const uint8_t* data, std::size_t len) {
        if (len == 0) return;
        detail::nt_ok(::BCryptHashData(hash_, const_cast<PUCHAR>(data),
                                       static_cast<ULONG>(len), 0),
                      "BCryptHashData(SHA256)");
    }

    std::string finish_hex() {
        DWORD hash_len = 0;
        DWORD cb = 0;
        detail::nt_ok(::BCryptGetProperty(alg_, BCRYPT_HASH_LENGTH,
                                          reinterpret_cast<PBYTE>(&hash_len), sizeof(hash_len), &cb,
                                          0),
                      "BCryptGetProperty(BCRYPT_HASH_LENGTH)");
        std::vector<uint8_t> out(hash_len);
        detail::nt_ok(::BCryptFinishHash(hash_, out.data(), hash_len, 0), "BCryptFinishHash");
        return detail::hex_lower(out);
    }

private:
    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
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

struct OwnedFile {
    HANDLE handle = INVALID_HANDLE_VALUE;

    OwnedFile() = default;
    explicit OwnedFile(HANDLE h) : handle(h) {}
    ~OwnedFile() { close(); }

    OwnedFile(const OwnedFile&) = delete;
    OwnedFile& operator=(const OwnedFile&) = delete;
    OwnedFile(OwnedFile&& other) noexcept : handle(other.handle) {
        other.handle = INVALID_HANDLE_VALUE;
    }
    OwnedFile& operator=(OwnedFile&& other) noexcept {
        if (this != &other) {
            close();
            handle = other.handle;
            other.handle = INVALID_HANDLE_VALUE;
        }
        return *this;
    }

    bool is_open() const noexcept { return handle != INVALID_HANDLE_VALUE; }

    void close() noexcept {
        if (handle != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
        }
    }
};

void seek_file(HANDLE h, uint64_t offset) {
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!::SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) {
        throw dfile_io_error("SetFilePointerEx failed: " + win32_error_string(::GetLastError()));
    }
}

void read_exact_file(HANDLE h, uint8_t* dst, std::size_t len) {
    std::size_t offset = 0;
    while (offset < len) {
        DWORD chunk = static_cast<DWORD>(
            (std::min<std::size_t>)(len - offset, std::numeric_limits<DWORD>::max()));
        DWORD got = 0;
        if (!::ReadFile(h, dst + offset, chunk, &got, nullptr)) {
            throw dfile_io_error("ReadFile failed: " + win32_error_string(::GetLastError()));
        }
        if (got == 0) {
            throw dfile_protocol_error("File ended before its advertised DFile size");
        }
        offset += static_cast<std::size_t>(got);
    }
}

void write_all_file(HANDLE h, const uint8_t* src, std::size_t len) {
    std::size_t offset = 0;
    while (offset < len) {
        DWORD chunk = static_cast<DWORD>(
            (std::min<std::size_t>)(len - offset, std::numeric_limits<DWORD>::max()));
        DWORD written = 0;
        if (!::WriteFile(h, src + offset, chunk, &written, nullptr)) {
            throw dfile_io_error("WriteFile failed: " + win32_error_string(::GetLastError()));
        }
        if (written == 0) {
            throw dfile_io_error("WriteFile wrote 0 bytes");
        }
        offset += static_cast<std::size_t>(written);
    }
}

struct PreparedFile {
    int32_t file_id = 0;
    fs::path path;
    std::string name;
    int64_t size = 0;
    std::vector<uint8_t> name_bytes;
    fs::file_time_type modified;
};

bool is_valid_send_name(const std::string& name, const std::vector<uint8_t>& name_bytes) {
    if (name_bytes.empty() || name_bytes.size() > MAX_NAME_BYTES) {
        return false;
    }
    if (name == "." || name == "..") {
        return false;
    }
    if (name.back() == ' ' || name.back() == '.') {
        return false;
    }
    for (unsigned char c : name) {
        if (c < 32 || c == '/' || c == '\\' || c == ':') {
            return false;
        }
    }
    return true;
}

std::vector<PreparedFile> prepare_files(const std::vector<std::string>& paths) {
    if (paths.empty()) {
        throw argument_error("At least one file is required", "paths");
    }
    if (paths.size() > MAX_FILE_COUNT) {
        throw argument_error("DFile supports at most 500 files per batch", "paths");
    }

    std::vector<PreparedFile> prepared;
    prepared.reserve(paths.size());
    for (std::size_t index = 0; index < paths.size(); index++) {
        const std::string& raw = paths[index];
        fs::path p(wide_from_utf8(raw));
        std::error_code ec;
        fs::file_status st = fs::status(p, ec);
        if (ec || !fs::exists(st)) {
            throw dfile_file_not_found_error("DFile source file not found");
        }
        if (fs::is_directory(st)) {
            throw argument_error("Not a regular file: " + raw, "paths");
        }
        uintmax_t file_size_u = fs::file_size(p, ec);
        if (ec) {
            throw dfile_file_not_found_error("DFile source file not found");
        }
        int64_t size = static_cast<int64_t>(file_size_u);
        if (size > MAX_FILE_SIZE) {
            throw argument_error("File exceeds the native DFile size range: " + raw, "paths");
        }

        std::string name = utf8_from_wide(p.filename().wstring());
        std::vector<uint8_t> name_bytes(name.begin(), name.end());
        if (!is_valid_send_name(name, name_bytes)) {
            throw argument_error("File name is not valid for DFile: " + name, "paths");
        }

        fs::file_time_type modified = fs::last_write_time(p, ec);
        if (ec) {
            modified = fs::file_time_type{};
        }

        PreparedFile pf;
        pf.file_id = static_cast<int32_t>(index) + 1;
        pf.path = full_path(p);
        pf.name = std::move(name);
        pf.size = size;
        pf.name_bytes = std::move(name_bytes);
        pf.modified = modified;
        prepared.push_back(std::move(pf));
    }
    return prepared;
}

void check_identity(const PreparedFile& file) {
    std::error_code ec;
    fs::file_status st = fs::status(file.path, ec);
    bool valid = !ec && fs::exists(st) && !fs::is_directory(st);
    if (valid) {
        uintmax_t sz = fs::file_size(file.path, ec);
        valid = !ec && static_cast<int64_t>(sz) == file.size;
    }
    if (valid) {
        fs::file_time_type m = fs::last_write_time(file.path, ec);
        valid = !ec && m == file.modified;
    }
    if (!valid) {
        throw dfile_protocol_error("File changed during DFile transfer: " +
                                   utf8_from_wide(file.path.wstring()));
    }
}

void write_data_frame_header(std::vector<uint8_t>& frame, uint8_t flag, uint16_t trans_id,
                             int32_t file_id, uint32_t sequence, std::size_t payload_length) {
    frame[0] = KIND_DATA;
    frame[1] = flag;
    put_u16_be(frame, 2, static_cast<uint16_t>(SESSION_ID));
    put_u16_be(frame, 4, trans_id);
    put_u16_be(frame, 6, static_cast<uint16_t>(payload_length));

    std::size_t data_offset = FRAME_HEADER_SIZE;
    put_u16_be(frame, data_offset, static_cast<uint16_t>(file_id));
    put_u32_be(frame, data_offset + 2, sequence);
}

bool wait_readable(SOCKET s, std::optional<int32_t> timeout_ms) {
    for (;;) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(s, &fds);

        timeval tv{};
        timeval* ptv = nullptr;
        if (timeout_ms.has_value() && *timeout_ms >= 0) {
            int32_t ms = *timeout_ms;
            tv.tv_sec = static_cast<long>(ms / 1000);
            tv.tv_usec = static_cast<long>((ms % 1000) * 1000);
            ptv = &tv;
        }

        int rc = ::select(0, &fds, nullptr, nullptr, ptv);
        if (rc > 0) return true;
        if (rc == 0) return false;
        int err = ::WSAGetLastError();
        if (err == WSAEINTR) continue;
        throw dfile_transport_error("DFile UDP select failed: " + wsa_error_string(err));
    }
}

bool is_ignored_receive_kind(uint8_t kind) {
    return kind == 0 || kind == KIND_DATA_ACK || kind == KIND_CONTROL;
}

bool try_collect_data_retry_units(const uint8_t* units, std::size_t units_len,
                                  const std::map<int32_t, PreparedFile>& files_by_id,
                                  int32_t block_size,
                                  std::vector<std::pair<int32_t, uint32_t>>& listed) {
    if (units_len % FILE_DATA_HEADER_SIZE != 0) {
        return false;
    }

    std::vector<std::pair<int32_t, uint32_t>> pending;
    std::set<std::pair<int32_t, uint32_t>> seen;
    for (std::size_t offset = 0; offset < units_len; offset += FILE_DATA_HEADER_SIZE) {
        int32_t file_id = static_cast<int32_t>(get_u16_be(units, offset));
        uint32_t sequence = get_u32_be(units, offset + 2);
        auto it = files_by_id.find(file_id);
        if (it == files_by_id.end() || it->second.size <= 0) {
            return false;
        }
        int64_t total_blocks = (it->second.size + block_size - 1) / block_size;
        if (static_cast<int64_t>(sequence) >= total_blocks) {
            return false;
        }
        std::pair<int32_t, uint32_t> unit{file_id, sequence};
        if (seen.insert(unit).second) {
            pending.push_back(unit);
        }
    }

    listed.insert(listed.end(), pending.begin(), pending.end());
    return true;
}

std::vector<std::pair<int32_t, uint32_t>> try_parse_data_ack_retries(
    const std::vector<uint8_t>& datagram, uint16_t expected_trans_id,
    const std::map<int32_t, PreparedFile>& files_by_id, int32_t block_size) {
    std::vector<std::pair<int32_t, uint32_t>> listed;
    if (datagram.size() < FRAME_HEADER_SIZE || datagram[0] != KIND_DATA_ACK) {
        return listed;
    }
    uint16_t trans_id = get_u16_be(datagram.data(), 4);
    std::size_t declared = get_u16_be(datagram.data(), 6);
    if (trans_id != expected_trans_id || declared != datagram.size() - FRAME_HEADER_SIZE) {
        return listed;
    }
    if (declared <= 6 || declared % 6 != 0) {
        return listed;
    }

    if (try_collect_data_retry_units(datagram.data() + FRAME_HEADER_SIZE + 6,
                                     datagram.size() - FRAME_HEADER_SIZE - 6, files_by_id,
                                     block_size, listed)) {
        return listed;
    }

    listed.clear();
    if (declared >= 12 &&
        try_collect_data_retry_units(datagram.data() + FRAME_HEADER_SIZE + 12,
                                     datagram.size() - FRAME_HEADER_SIZE - 12, files_by_id,
                                     block_size, listed)) {
        return listed;
    }
    listed.clear();
    return listed;
}

struct ReceiveFileState {
    int32_t file_id = 0;
    int64_t size = 0;
    std::string name;
    fs::path directory;
    std::size_t expected_blocks = 0;
    std::vector<uint8_t> received;
    fs::path temp_path;
    OwnedFile stream;
    uint64_t current_position = 0;
    std::size_t received_count = 0;
    int32_t highest_received = -1;
    bool end_seen = false;

    ReceiveFileState() = default;
    ReceiveFileState(int32_t fid, int64_t sz, std::string fname, int32_t block_size,
                     const fs::path& dir)
        : file_id(fid),
          size(sz),
          name(std::move(fname)),
          directory(dir),
          expected_blocks(sz <= 0 ? 0
                                  : static_cast<std::size_t>((sz + block_size - 1) / block_size)),
          received(expected_blocks, 0),
          temp_path(dir / wide_from_utf8("." + random_guid_hex() + ".part")),
          end_seen(expected_blocks == 0) {}

    ~ReceiveFileState() {
        stream.close();
        if (!temp_path.empty()) {
            std::error_code ec;
            fs::remove(temp_path, ec);
        }
    }

    ReceiveFileState(const ReceiveFileState&) = delete;
    ReceiveFileState& operator=(const ReceiveFileState&) = delete;
    ReceiveFileState(ReceiveFileState&& other) noexcept
        : file_id(other.file_id),
          size(other.size),
          name(std::move(other.name)),
          directory(std::move(other.directory)),
          expected_blocks(other.expected_blocks),
          received(std::move(other.received)),
          temp_path(std::move(other.temp_path)),
          stream(std::move(other.stream)),
          current_position(other.current_position),
          received_count(other.received_count),
          highest_received(other.highest_received),
          end_seen(other.end_seen) {
        other.temp_path.clear();
    }
    ReceiveFileState& operator=(ReceiveFileState&&) = delete;

    bool complete() const noexcept { return received_count == expected_blocks && end_seen; }

    void open() {
        HANDLE h = ::CreateFileW(temp_path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                 CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            throw dfile_io_error("CreateFileW failed for DFile temp file: " +
                                 win32_error_string(::GetLastError()));
        }
        stream = OwnedFile(h);
        current_position = 0;
    }

    void close() noexcept { stream.close(); }
};

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::pair<std::string, std::string> split_name_extension(const std::string& name) {
    std::size_t idx = name.rfind('.');
    if (idx != std::string::npos && idx != name.size() - 1) {
        return {name.substr(0, idx), name.substr(idx)};
    }
    return {name, std::string()};
}

fs::path resolve_unique_path(const fs::path& directory, const std::string& safe_name,
                             std::set<std::string>& reserved) {
    auto [base_name, extension] = split_name_extension(safe_name);
    std::string candidate = safe_name;
    int suffix = 1;
    std::error_code ec;
    while (reserved.count(ascii_lower(candidate)) != 0 ||
           fs::exists(directory / wide_from_utf8(candidate), ec)) {
        candidate = base_name + " (" + std::to_string(suffix) + ")" + extension;
        suffix++;
    }

    fs::path full = full_path(directory / wide_from_utf8(candidate));
    fs::path root = full_path(directory);
    std::wstring full_w = full.wstring();
    std::wstring root_w = root.wstring();
    if (!root_w.empty() && root_w.back() != L'\\' && root_w.back() != L'/') {
        root_w.push_back(L'\\');
    }
    if (full_w.size() <= root_w.size() ||
        full_w.compare(0, root_w.size(), root_w) != 0) {
        throw dfile_security_error("Resolved DFile path escaped the target directory");
    }

    reserved.insert(ascii_lower(candidate));
    return full;
}

std::string compute_sha256_file(HANDLE h, int64_t size) {
    StreamingSha256 hasher;
    std::vector<uint8_t> buffer(81920);
    seek_file(h, 0);
    int64_t remaining = size;
    while (remaining > 0) {
        DWORD take = static_cast<DWORD>(
            (std::min<int64_t>)(static_cast<int64_t>(buffer.size()), remaining));
        DWORD read = 0;
        if (!::ReadFile(h, buffer.data(), take, &read, nullptr)) {
            throw dfile_io_error("ReadFile failed during SHA-256: " +
                                 win32_error_string(::GetLastError()));
        }
        if (read == 0) {
            throw dfile_protocol_error("DFile temporary file is incomplete");
        }
        hasher.update(buffer.data(), static_cast<std::size_t>(read));
        remaining -= static_cast<int64_t>(read);
    }
    return hasher.finish_hex();
}

DfileReceivedFile finalize_file(ReceiveFileState& state, std::set<std::string>& reserved) {
    if (!state.stream.is_open()) {
        throw dfile_protocol_error("DFile temporary file is incomplete");
    }
    std::string digest = compute_sha256_file(state.stream.handle, state.size);
    state.close();

    std::optional<std::string> safe_name = try_sanitize_file_name(state.name);
    if (!safe_name.has_value()) {
        throw dfile_security_error("Unsafe DFile file name rejected: " + state.name);
    }

    fs::path final_path = resolve_unique_path(state.directory, *safe_name, reserved);
    std::error_code ec;
    fs::rename(state.temp_path, final_path, ec);
    if (ec) {
        throw dfile_io_error("Failed to rename DFile temporary file: " + ec.message());
    }
    state.temp_path.clear();

    DfileReceivedFile info;
    info.final_path = utf8_from_wide(final_path.wstring());
    info.file_name = utf8_from_wide(final_path.filename().wstring());
    if (info.file_name.empty()) {
        info.file_name = *safe_name;
    }
    info.size = state.size;
    info.sha256_hex = std::move(digest);
    return info;
}

void store_data_block(const uint8_t* payload, std::size_t payload_len,
                      std::map<int32_t, ReceiveFileState>& states, int32_t block_size) {
    if (payload_len < FILE_DATA_HEADER_SIZE) {
        throw dfile_protocol_error("DFile data frame is truncated");
    }

    int32_t file_id = static_cast<int32_t>(get_u16_be(payload, 0));
    uint32_t sequence = get_u32_be(payload, 2);
    auto it = states.find(file_id);
    if (it == states.end()) {
        throw dfile_protocol_error("DFile data frame has an unknown file ID");
    }
    ReceiveFileState& state = it->second;

    if (sequence < state.expected_blocks && state.received[sequence] != 0) {
        return;
    }
    if (sequence >= state.expected_blocks) {
        throw dfile_protocol_error("DFile data frame sequence is out of range");
    }

    bool last = sequence == static_cast<uint32_t>(state.expected_blocks - 1);
    int64_t offset = static_cast<int64_t>(sequence) * static_cast<int64_t>(block_size);
    std::size_t expected_length = static_cast<std::size_t>(
        (std::min<int64_t>)(static_cast<int64_t>(block_size), state.size - offset));
    std::size_t data_len = payload_len - FILE_DATA_HEADER_SIZE;
    if (data_len != expected_length) {
        throw dfile_protocol_error("DFile data length disagrees with the file size");
    }

    if (!state.stream.is_open()) {
        throw dfile_protocol_error("DFile temporary file is incomplete");
    }
    if (state.current_position != static_cast<uint64_t>(offset)) {
        seek_file(state.stream.handle, static_cast<uint64_t>(offset));
    }
    write_all_file(state.stream.handle, payload + FILE_DATA_HEADER_SIZE, data_len);
    state.current_position = static_cast<uint64_t>(offset) + static_cast<uint64_t>(data_len);

    if (state.received[sequence] == 0) {
        state.received[sequence] = 1;
        state.received_count += 1;
        if (static_cast<int32_t>(sequence) > state.highest_received) {
            state.highest_received = static_cast<int32_t>(sequence);
        }
    }
    if (last) {
        state.end_seen = true;
    }
}

bool has_gaps_below_highest_received(const std::map<int32_t, ReceiveFileState>& states) {
    for (const auto& [id, state] : states) {
        (void)id;
        if (state.complete()) continue;
        if (state.highest_received >= 0 &&
            state.received_count < static_cast<std::size_t>(state.highest_received + 1)) {
            return true;
        }
    }
    return false;
}

std::string format_stat_line(int64_t total_sent_bytes, double rate_bytes_per_sec,
                              int64_t ack_count, int64_t retry_blocks, int64_t other_kinds) {
    char buf[192]{};
    std::snprintf(buf, sizeof(buf),
                  "tx_dfile_stat:mb=%lld,rate_mb=%.1f,acks=%lld,retries=%lld,other=%lld",
                  static_cast<long long>(total_sent_bytes / (1024 * 1024)),
                  rate_bytes_per_sec / (1024.0 * 1024.0), static_cast<long long>(ack_count),
                  static_cast<long long>(retry_blocks), static_cast<long long>(other_kinds));
    return std::string(buf);
}

bool sockaddr_in_equal(const sockaddr_in& a, const sockaddr_in& b) noexcept {
    return a.sin_family == b.sin_family && a.sin_port == b.sin_port &&
           a.sin_addr.s_addr == b.sin_addr.s_addr;
}

}  // namespace

// ---------------------------------------------------------------------------
// DfileUdpSender
// ---------------------------------------------------------------------------

struct DfileUdpSender::Impl {
    OwnedSocket socket;
    TraceCallback on_trace;
    std::optional<std::vector<uint8_t>> early_done_datagram;
    std::optional<int32_t> timeout_ms;

    explicit Impl(std::uintptr_t sock) : socket(sock) {
        (void)ensure_wsa_startup();
        disable_udp_connreset(socket.handle);
    }

    std::vector<uint8_t> receive_datagram() const {
        if (timeout_ms.has_value()) {
            if (!wait_readable(socket.handle, timeout_ms)) {
                throw dfile_timeout_error("DFile UDP receive timed out");
            }
        }
        std::vector<uint8_t> buffer(MAX_DATAGRAM);
        int len = ::recv(socket.handle, reinterpret_cast<char*>(buffer.data()),
                         static_cast<int>(buffer.size()), 0);
        if (len < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK) {
                throw dfile_timeout_error("DFile UDP receive timed out");
            }
            throw dfile_transport_error("DFile UDP receive failed: " + wsa_error_string(err));
        }
        if (len == 0) {
            throw dfile_protocol_error("DFile UDP datagram is empty");
        }
        buffer.resize(static_cast<std::size_t>(len));
        return buffer;
    }

    void send_datagram(const std::vector<uint8_t>& datagram) const {
        int sent = ::send(socket.handle, reinterpret_cast<const char*>(datagram.data()),
                          static_cast<int>(datagram.size()), 0);
        if (sent < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK) {
                throw dfile_timeout_error("DFile UDP send timed out");
            }
            throw dfile_transport_error("DFile UDP send failed: " + wsa_error_string(err));
        }
        if (static_cast<std::size_t>(sent) != datagram.size()) {
            throw dfile_transport_error("DFile UDP datagram was sent incompletely");
        }
    }

    void send_slice(const uint8_t* data, std::size_t len) const {
        int sent = ::send(socket.handle, reinterpret_cast<const char*>(data),
                          static_cast<int>(len), 0);
        if (sent < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK) {
                throw dfile_timeout_error("DFile UDP send timed out");
            }
            throw dfile_transport_error("DFile UDP send failed: " + wsa_error_string(err));
        }
        if (static_cast<std::size_t>(sent) != len) {
            throw dfile_transport_error("DFile UDP datagram was sent incompletely");
        }
    }

    void retransmit_blocks(const std::vector<std::pair<int32_t, uint32_t>>& retries,
                           const std::map<int32_t, PreparedFile>& files_by_id,
                           int32_t block_size, uint16_t trans_id, double rate_bytes_per_sec) const {
        constexpr std::size_t DATA_OFFSET = FRAME_HEADER_SIZE + FILE_DATA_HEADER_SIZE;
        std::vector<uint8_t> retransmit_frame(DATA_OFFSET + static_cast<std::size_t>(block_size));
        std::map<int32_t, OwnedFile> streams;
        auto pace_watch = std::chrono::steady_clock::now();
        int64_t paced_bytes = 0;
        int64_t paced_blocks = 0;

        for (const auto& [file_id, sequence] : retries) {
            auto file_it = files_by_id.find(file_id);
            if (file_it == files_by_id.end()) continue;
            const PreparedFile& file = file_it->second;
            int64_t offset = static_cast<int64_t>(sequence) * static_cast<int64_t>(block_size);
            int64_t remaining = file.size - offset;
            if (remaining <= 0) continue;

            auto stream_it = streams.find(file_id);
            if (stream_it == streams.end()) {
                HANDLE h = ::CreateFileW(file.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (h == INVALID_HANDLE_VALUE) {
                    throw dfile_io_error("CreateFileW failed for DFile retransmit: " +
                                         win32_error_string(::GetLastError()));
                }
                stream_it = streams.emplace(file_id, OwnedFile(h)).first;
            }

            std::size_t take = static_cast<std::size_t>(
                (std::min<int64_t>)(static_cast<int64_t>(block_size), remaining));
            seek_file(stream_it->second.handle, static_cast<uint64_t>(offset));
            read_exact_file(stream_it->second.handle, retransmit_frame.data() + DATA_OFFSET, take);

            bool last = offset + static_cast<int64_t>(take) == file.size;
            uint8_t flag = last ? 3 : (sequence == 0 ? 0 : 1);

            write_data_frame_header(retransmit_frame, flag, trans_id, file_id, sequence,
                                    FILE_DATA_HEADER_SIZE + take);
            send_slice(retransmit_frame.data(), DATA_OFFSET + take);

            paced_bytes += static_cast<int64_t>(take);
            paced_blocks += 1;
            if (rate_bytes_per_sec > 0.0 && paced_blocks % 64 == 0) {
                double target_ms = static_cast<double>(paced_bytes) * 1000.0 / rate_bytes_per_sec;
                double elapsed_ms =
                    std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() -
                                                              pace_watch)
                        .count();
                if (target_ms > elapsed_ms + 1.0) {
                    uint64_t sleep_ms =
                        static_cast<uint64_t>((std::min)(target_ms - elapsed_ms, 200.0));
                    if (sleep_ms > 0) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
                    }
                }
            }
        }
    }

    DfileFrame receive_frame(uint16_t trans_id, uint8_t expected_kind,
                             const std::map<int32_t, PreparedFile>* files_by_id,
                             int32_t block_size) const {
        for (;;) {
            std::vector<uint8_t> datagram = receive_datagram();
            if (datagram.size() < FRAME_HEADER_SIZE) {
                continue;
            }
            uint8_t kind = datagram[0];
            if (kind == KIND_RST) {
                throw dfile_protocol_error("DFile peer sent RST");
            }
            if (kind == KIND_DATA_ACK && files_by_id != nullptr) {
                auto retries = try_parse_data_ack_retries(datagram, trans_id, *files_by_id,
                                                          block_size);
                if (!retries.empty()) {
                    retransmit_blocks(retries, *files_by_id, block_size, trans_id, 0.0);
                }
                continue;
            }
            if (kind != expected_kind) {
                continue;
            }
            return decode_frame(datagram, trans_id, SESSION_ID);
        }
    }

    void drain_available_acks(uint16_t trans_id,
                              const std::map<int32_t, PreparedFile>& files_by_id,
                              int32_t block_size, double& rate_bytes_per_sec,
                              double min_rate_bytes_per_sec,
                              std::chrono::steady_clock::time_point& clean_watch,
                              uint64_t& last_backoff_tick, int64_t& ack_count,
                              int64_t& retry_blocks, int64_t& other_kinds) {
        constexpr std::size_t MAX_DATAGRAMS_PER_DRAIN = 64;
        std::vector<std::pair<int32_t, uint32_t>> retry_order;
        std::set<std::pair<int32_t, uint32_t>> retry_seen;
        std::vector<uint8_t> buffer(MAX_DATAGRAM);

        for (std::size_t i = 0; i < MAX_DATAGRAMS_PER_DRAIN; i++) {
            if (!wait_readable(socket.handle, 0)) {
                break;
            }
            int len = ::recv(socket.handle, reinterpret_cast<char*>(buffer.data()),
                             static_cast<int>(buffer.size()), 0);
            if (len < 0) {
                break;
            }
            if (len == 0) {
                throw dfile_protocol_error("DFile UDP datagram is empty");
            }
            if (static_cast<std::size_t>(len) < FRAME_HEADER_SIZE) {
                continue;
            }
            std::vector<uint8_t> datagram(buffer.begin(),
                                          buffer.begin() + static_cast<std::ptrdiff_t>(len));
            uint8_t kind = datagram[0];
            if (kind == KIND_RST || kind == KIND_PEER_DOWN) {
                throw dfile_protocol_error("DFile peer aborted (kind=" + std::to_string(kind) +
                                           ")");
            }
            if (kind == KIND_FLOW_CONTROL || kind == KIND_BACK_PRESSURE) {
                other_kinds += 1;
                continue;
            }
            if (kind == KIND_DATA_ACK) {
                ack_count += 1;
                for (const auto& unit :
                     try_parse_data_ack_retries(datagram, trans_id, files_by_id, block_size)) {
                    if (retry_seen.insert(unit).second) {
                        retry_order.push_back(unit);
                    }
                }
                continue;
            }
            if (kind == 0 || kind == KIND_CONTROL) {
                continue;
            }
            if (kind == KIND_DONE && !early_done_datagram.has_value()) {
                early_done_datagram = std::move(datagram);
            }
            other_kinds += 1;
        }

        if (!retry_order.empty()) {
            uint64_t now = now_ms();
            if (now - last_backoff_tick >= 250) {
                rate_bytes_per_sec = (std::max)(min_rate_bytes_per_sec, rate_bytes_per_sec * 0.80);
                last_backoff_tick = now;
            }
            clean_watch = std::chrono::steady_clock::now();

            retry_blocks += static_cast<int64_t>(retry_order.size());
            retransmit_blocks(retry_order, files_by_id, block_size, trans_id, rate_bytes_per_sec);
        }
    }
};

DfileUdpSender::DfileUdpSender(std::uintptr_t socket_handle, const std::string& peer_ip,
                               int32_t timeout_ms, TraceCallback on_trace)
    : impl_(std::make_unique<Impl>(socket_handle)) {
    in_addr addr{};
    if (::inet_pton(AF_INET, peer_ip.c_str(), &addr) != 1) {
        throw argument_error("An explicit IPv4 DFile peer address is required", "peerIp");
    }
    uint32_t ip_host = ::ntohl(addr.s_addr);
    uint8_t first_octet = static_cast<uint8_t>((ip_host >> 24) & 0xFF);
    bool multicast = first_octet >= 224 && first_octet <= 239;
    bool broadcast = ip_host == 0xFFFFFFFFU;
    if (ip_host == 0 || multicast || broadcast) {
        throw argument_error("DFile peer must be an explicit unicast IPv4 address", "peerIp");
    }

    sockaddr_storage remote{};
    int remote_len = static_cast<int>(sizeof(remote));
    bool connected = false;
    if (impl_->socket.handle != INVALID_SOCKET &&
        ::getpeername(impl_->socket.handle, reinterpret_cast<sockaddr*>(&remote), &remote_len) == 0 &&
        remote.ss_family == AF_INET) {
        const auto* remote_v4 = reinterpret_cast<const sockaddr_in*>(&remote);
        connected = (remote_v4->sin_addr.s_addr == addr.s_addr);
    }
    if (!connected) {
        throw argument_error(
            "The UDP socket must already be connected to the selected DFile peer", "socket");
    }

    impl_->on_trace = std::move(on_trace);
    if (timeout_ms > 0) {
        impl_->timeout_ms = timeout_ms;
    }
}

DfileUdpSender::~DfileUdpSender() = default;
DfileUdpSender::DfileUdpSender(DfileUdpSender&&) noexcept = default;
DfileUdpSender& DfileUdpSender::operator=(DfileUdpSender&&) noexcept = default;

void DfileUdpSender::close() noexcept {
    if (impl_) impl_->socket.close();
}

DfileSendResult DfileUdpSender::send_files(const std::vector<std::string>& paths,
                                           uint16_t trans_id) {
    if (trans_id == 0) {
        throw argument_error("DFile transaction ID must come from the active session", "transId");
    }

    std::vector<PreparedFile> files = prepare_files(paths);
    impl_->early_done_datagram.reset();

    // 1) Setting negotiation.
    impl_->send_datagram(build_setting_request(1472, CONN_TYPE_UDP));
    std::vector<uint8_t> setting_reply;
    for (;;) {
        std::vector<uint8_t> datagram = impl_->receive_datagram();
        if (datagram.size() < FRAME_HEADER_SIZE) {
            continue;
        }
        uint8_t kind = datagram[0];
        if (kind == KIND_RST) {
            throw dfile_protocol_error("DFile peer sent RST");
        }
        if (kind != KIND_SETTING) {
            continue;
        }
        setting_reply = std::move(datagram);
        break;
    }

    DfileSettingReply setting = parse_setting_reply(setting_reply, true);
    if (setting.conn_type != CONN_TYPE_UDP) {
        throw dfile_setting_error("DfileUdpSender requires conn_type=" +
                                  std::to_string(CONN_TYPE_UDP) + ", peer selected " +
                                  std::to_string(setting.conn_type));
    }
    int32_t mtu = setting.mtu;

    // 2) Header pages, then wait for the full per-file confirmation set.
    std::vector<DfileHeaderFile> header_input;
    header_input.reserve(files.size());
    for (const auto& f : files) {
        header_input.push_back(DfileHeaderFile{f.file_id, f.size, f.name_bytes});
    }
    std::vector<std::vector<uint8_t>> pages = build_header_pages(header_input, trans_id, mtu);
    for (const auto& page : pages) {
        impl_->send_datagram(page);
    }

    std::set<int32_t> expected_ids;
    for (const auto& f : files) {
        expected_ids.insert(f.file_id);
    }
    std::set<int32_t> confirmed_ids;
    while (confirmed_ids != expected_ids) {
        DfileFrame frame = impl_->receive_frame(trans_id, KIND_HEADER_ACK, nullptr, 0);
        std::vector<int32_t> received = parse_id_list(frame);
        if (received.empty()) {
            throw dfile_protocol_error("DFile header confirmation contains an unknown file ID");
        }
        for (int32_t id : received) {
            if (expected_ids.count(id) == 0) {
                throw dfile_protocol_error(
                    "DFile header confirmation contains an unknown file ID");
            }
            confirmed_ids.insert(id);
        }
    }

    // 3) Stream type-4 data blocks with a running SHA-256 per file.
    int32_t block_size = mtu - static_cast<int32_t>(FRAME_HEADER_SIZE) -
                         static_cast<int32_t>(FILE_DATA_HEADER_SIZE);
    if (block_size <= 0) {
        throw dfile_protocol_error("DFile MTU is too small for a data block");
    }

    std::map<int32_t, PreparedFile> files_by_id;
    for (const auto& f : files) {
        files_by_id.emplace(f.file_id, f);
    }
    std::map<int32_t, std::string> digest_by_id;

    double rate_bytes_per_sec = 16.0 * 1024.0 * 1024.0;
    constexpr double MIN_RATE_BYTES_PER_SEC = 1.5 * 1024.0 * 1024.0;
    constexpr double MAX_RATE_BYTES_PER_SEC = 65.0 * 1024.0 * 1024.0;
    uint64_t last_backoff_tick = 0;
    constexpr std::size_t PACE_CHECK_BLOCKS = 32;
    auto pace_watch = std::chrono::steady_clock::now();
    double last_refill_sec = 0.0;
    double token_bytes = 256.0 * 1024.0;
    auto clean_watch = std::chrono::steady_clock::now();
    std::size_t sent_blocks = 0;
    int64_t total_sent_bytes = 0;
    int64_t ack_count = 0;
    int64_t retry_blocks = 0;
    int64_t other_kinds = 0;
    auto trace_watch = std::chrono::steady_clock::now();

    constexpr std::size_t DATA_OFFSET = FRAME_HEADER_SIZE + FILE_DATA_HEADER_SIZE;
    std::vector<uint8_t> frame_buffer(DATA_OFFSET + static_cast<std::size_t>(block_size));

    for (const auto& file : files) {
        check_identity(file);
        StreamingSha256 hasher;
        {
            HANDLE h = ::CreateFileW(file.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                     OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) {
                throw dfile_io_error("CreateFileW failed for DFile source: " +
                                     win32_error_string(::GetLastError()));
            }
            OwnedFile source(h);
            int64_t remaining = file.size;
            uint32_t sequence = 0;
            while (remaining > 0) {
                std::size_t take = static_cast<std::size_t>(
                    (std::min<int64_t>)(static_cast<int64_t>(block_size), remaining));
                read_exact_file(source.handle, frame_buffer.data() + DATA_OFFSET, take);
                bool last = static_cast<int64_t>(take) == remaining;
                uint8_t flag = last ? 3 : (sequence == 0 ? 0 : 1);

                write_data_frame_header(frame_buffer, flag, trans_id, file.file_id, sequence,
                                        FILE_DATA_HEADER_SIZE + take);
                impl_->send_slice(frame_buffer.data(), DATA_OFFSET + take);
                hasher.update(frame_buffer.data() + DATA_OFFSET, take);
                token_bytes -= static_cast<double>(take);
                total_sent_bytes += static_cast<int64_t>(take);
                remaining -= static_cast<int64_t>(take);
                sequence += 1;
                sent_blocks += 1;

                if (sent_blocks % PACE_CHECK_BLOCKS == 0) {
                    impl_->drain_available_acks(
                        trans_id, files_by_id, block_size, rate_bytes_per_sec,
                        MIN_RATE_BYTES_PER_SEC, clean_watch, last_backoff_tick, ack_count,
                        retry_blocks, other_kinds);

                    double clean_sec = std::chrono::duration<double>(
                                           std::chrono::steady_clock::now() - clean_watch)
                                           .count();
                    if (clean_sec >= 0.5 && rate_bytes_per_sec < MAX_RATE_BYTES_PER_SEC) {
                        rate_bytes_per_sec = (std::min)(
                            rate_bytes_per_sec + (3.0 * 1024.0 * 1024.0), MAX_RATE_BYTES_PER_SEC);
                        clean_watch = std::chrono::steady_clock::now();
                    }

                    double now_sec =
                        std::chrono::duration<double>(std::chrono::steady_clock::now() - pace_watch)
                            .count();
                    double delta_sec = now_sec - last_refill_sec;
                    last_refill_sec = now_sec;
                    double max_burst =
                        (std::max)(256.0 * 1024.0, rate_bytes_per_sec * 0.05);
                    token_bytes =
                        (std::min)(max_burst, token_bytes + (delta_sec * rate_bytes_per_sec));
                    if (token_bytes < 0.0) {
                        double wait_ms = (-token_bytes) * 1000.0 / rate_bytes_per_sec;
                        if (wait_ms >= 2.0) {
                            uint64_t sleep_ms =
                                static_cast<uint64_t>((std::min)(wait_ms - 1.0, 100.0));
                            if (sleep_ms > 0) {
                                std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
                            }
                            double after_sec =
                                std::chrono::duration<double>(std::chrono::steady_clock::now() -
                                                              pace_watch)
                                    .count();
                            token_bytes = (std::min)(
                                max_burst,
                                token_bytes + ((after_sec - last_refill_sec) * rate_bytes_per_sec));
                            last_refill_sec = after_sec;
                        }
                    }

                    double trace_sec = std::chrono::duration<double>(
                                           std::chrono::steady_clock::now() - trace_watch)
                                           .count();
                    if (trace_sec >= 10.0) {
                        if (impl_->on_trace) {
                            impl_->on_trace(format_stat_line(total_sent_bytes, rate_bytes_per_sec,
                                                             ack_count, retry_blocks, other_kinds));
                        }
                        trace_watch = std::chrono::steady_clock::now();
                    }
                }
            }
        }

        check_identity(file);
        digest_by_id[file.file_id] = hasher.finish_hex();
    }

    // 4) Wait for the full type-6 completion list.
    impl_->drain_available_acks(trans_id, files_by_id, block_size, rate_bytes_per_sec,
                                MIN_RATE_BYTES_PER_SEC, clean_watch, last_backoff_tick, ack_count,
                                retry_blocks, other_kinds);

    {
        DfileFrame frame;
        if (impl_->early_done_datagram.has_value()) {
            std::vector<uint8_t> early = std::move(*impl_->early_done_datagram);
            impl_->early_done_datagram.reset();
            frame = decode_frame(early, trans_id, SESSION_ID);
        } else {
            frame = impl_->receive_frame(trans_id, KIND_DONE, &files_by_id, block_size);
        }

        std::vector<int32_t> done_ids = parse_id_list(frame);
        std::set<int32_t> done_set(done_ids.begin(), done_ids.end());
        if (done_set != expected_ids) {
            throw dfile_protocol_error("Phone did not confirm every file in the DFile batch");
        }
    }

    // 5) Finish.
    impl_->send_datagram(encode_frame(KIND_FINISH, 0, SESSION_ID, trans_id, {}));

    DfileSendResult result;
    result.trans_id = trans_id;
    result.mtu = mtu;
    result.protocol_complete = true;
    result.files.reserve(files.size());
    for (const auto& f : files) {
        DfileSendFile sf;
        sf.file_id = f.file_id;
        sf.name = f.name;
        sf.size = f.size;
        sf.sha256_hex = digest_by_id.at(f.file_id);
        result.files.push_back(std::move(sf));
    }
    return result;
}

// ---------------------------------------------------------------------------
// DfileUdpReceiver
// ---------------------------------------------------------------------------

struct DfileUdpReceiver::Impl {
    OwnedSocket socket;
    fs::path target_directory;
    int32_t timeout_ms = 0;
    int32_t finish_timeout_ms = 3000;
    std::optional<sockaddr_in> peer;

    explicit Impl(std::uintptr_t sock) : socket(sock) {
        (void)ensure_wsa_startup();
        disable_udp_connreset(socket.handle);
    }

    sockaddr_in selected_peer() const {
        if (!peer.has_value()) {
            throw dfile_protocol_error("DFile peer is not selected");
        }
        return *peer;
    }

    void ensure_peer(const sockaddr_in& candidate) const {
        if (peer.has_value() && !sockaddr_in_equal(*peer, candidate)) {
            throw dfile_protocol_error("DFile datagram came from an unexpected peer");
        }
    }

    std::pair<std::vector<uint8_t>, sockaddr_in> receive_from_with_timeout(
        int32_t tmo_ms) const {
        if (tmo_ms > 0) {
            if (!wait_readable(socket.handle, tmo_ms)) {
                throw dfile_timeout_error("DFile UDP receive timed out");
            }
        }
        std::vector<uint8_t> buffer(MAX_DATAGRAM);
        sockaddr_storage from_storage{};
        int from_len = static_cast<int>(sizeof(from_storage));
        int len = ::recvfrom(socket.handle, reinterpret_cast<char*>(buffer.data()),
                             static_cast<int>(buffer.size()), 0,
                             reinterpret_cast<sockaddr*>(&from_storage), &from_len);
        if (len < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK) {
                throw dfile_timeout_error("DFile UDP receive timed out");
            }
            throw dfile_transport_error("DFile UDP receive failed: " + wsa_error_string(err));
        }
        if (len == 0) {
            throw dfile_protocol_error("DFile UDP datagram is empty");
        }
        if (from_storage.ss_family != AF_INET) {
            throw dfile_protocol_error("DFile datagram came from a non-IPv4 peer");
        }
        buffer.resize(static_cast<std::size_t>(len));
        sockaddr_in from_v4{};
        std::memcpy(&from_v4, &from_storage, sizeof(from_v4));
        return {std::move(buffer), from_v4};
    }

    std::pair<std::vector<uint8_t>, sockaddr_in> receive_from() const {
        return receive_from_with_timeout(timeout_ms);
    }

    void send_to(const std::vector<uint8_t>& datagram, const sockaddr_in& dest) const {
        int sent = ::sendto(socket.handle, reinterpret_cast<const char*>(datagram.data()),
                            static_cast<int>(datagram.size()), 0,
                            reinterpret_cast<const sockaddr*>(&dest),
                            static_cast<int>(sizeof(dest)));
        if (sent < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK) {
                throw dfile_timeout_error("DFile UDP send timed out");
            }
            throw dfile_transport_error("DFile UDP send failed: " + wsa_error_string(err));
        }
        if (static_cast<std::size_t>(sent) != datagram.size()) {
            throw dfile_transport_error("DFile UDP datagram was sent incompletely");
        }
    }

    void send_missing_data_ack(uint16_t trans_id,
                               const std::map<int32_t, ReceiveFileState>& states, int32_t mtu,
                               const sockaddr_in& dest) const {
        std::size_t max_units = static_cast<std::size_t>((std::max)(
            1, (mtu - static_cast<int32_t>(FRAME_HEADER_SIZE) - 6) /
                   static_cast<int32_t>(FILE_DATA_HEADER_SIZE)));
        std::vector<std::pair<uint16_t, uint32_t>> missing;
        for (const auto& [id, state] : states) {
            (void)id;
            if (state.complete()) continue;
            for (std::size_t seq = 0; seq < state.expected_blocks; seq++) {
                if (state.received[seq] != 0) continue;
                missing.emplace_back(static_cast<uint16_t>(state.file_id),
                                     static_cast<uint32_t>(seq));
                if (missing.size() == max_units) break;
            }
            if (missing.size() == max_units) break;
        }

        std::vector<uint8_t> payload(6 + missing.size() * FILE_DATA_HEADER_SIZE, 0);
        for (std::size_t index = 0; index < missing.size(); index++) {
            std::size_t at = 6 + index * FILE_DATA_HEADER_SIZE;
            put_u16_be(payload, at, missing[index].first);
            put_u32_be(payload, at + 2, missing[index].second);
        }
        send_to(encode_frame(KIND_DATA_ACK, 0, SESSION_ID, trans_id, payload), dest);
    }

    void wait_for_finish(uint16_t trans_id) const {
        for (;;) {
            try {
                auto [datagram, from] = receive_from_with_timeout(finish_timeout_ms);
                if (peer.has_value() && !sockaddr_in_equal(*peer, from)) {
                    continue;
                }
                if (datagram.size() < FRAME_HEADER_SIZE) continue;
                if (is_ignored_receive_kind(datagram[0])) continue;
                if (datagram[0] != KIND_FINISH) continue;
                (void)decode_frame(datagram, trans_id, SESSION_ID);
                return;
            } catch (const ProtocolError& e) {
                if (e.kind() == ProtocolError::Kind::DfileTimeout) {
                    return;
                }
                throw;
            }
        }
    }
};

DfileUdpReceiver::DfileUdpReceiver(std::uintptr_t socket_handle,
                                   const std::string& target_directory, int32_t timeout_ms,
                                   int32_t finish_timeout_ms)
    : impl_(std::make_unique<Impl>(socket_handle)) {
    sockaddr_storage local{};
    int local_len = static_cast<int>(sizeof(local));
    if (impl_->socket.handle == INVALID_SOCKET ||
        ::getsockname(impl_->socket.handle, reinterpret_cast<sockaddr*>(&local), &local_len) != 0) {
        throw argument_error("The UDP socket must be bound before receiving", "socket");
    }

    bool blank = true;
    for (unsigned char c : target_directory) {
        if (!std::isspace(c)) {
            blank = false;
            break;
        }
    }
    if (blank) {
        throw argument_error("A target directory is required", "targetDirectory");
    }

    impl_->target_directory = full_path(fs::path(wide_from_utf8(target_directory)));
    std::error_code ec;
    fs::create_directories(impl_->target_directory, ec);
    if (ec) {
        throw dfile_io_error("Failed to create DFile target directory: " + ec.message());
    }

    impl_->timeout_ms = timeout_ms;
    impl_->finish_timeout_ms = finish_timeout_ms > 0 ? finish_timeout_ms : 3000;
}

DfileUdpReceiver::~DfileUdpReceiver() = default;
DfileUdpReceiver::DfileUdpReceiver(DfileUdpReceiver&&) noexcept = default;
DfileUdpReceiver& DfileUdpReceiver::operator=(DfileUdpReceiver&&) noexcept = default;

void DfileUdpReceiver::close() noexcept {
    if (impl_) impl_->socket.close();
}

std::optional<std::string> DfileUdpReceiver::try_sanitize_file_name(const std::string& raw) {
    return fenxiang::protocol::try_sanitize_file_name(raw);
}

DfileReceiveResult DfileUdpReceiver::receive_files() {
    std::map<int32_t, ReceiveFileState> states;
    impl_->peer.reset();

    // 1) Setting request -> 108-byte reply.
    int32_t mtu = 0;
    int32_t block_size = 0;
    for (;;) {
        auto [request_bytes, from] = impl_->receive_from();
        if (request_bytes.size() < FRAME_HEADER_SIZE) continue;
        uint8_t kind = request_bytes[0];
        if (is_ignored_receive_kind(kind)) continue;
        if (kind == KIND_RST) {
            throw dfile_protocol_error("DFile peer sent RST");
        }
        if (kind != KIND_SETTING) continue;

        DfileSettingReply request = parse_setting_reply(request_bytes, true);
        impl_->peer = from;
        mtu = request.mtu;
        block_size = mtu - static_cast<int32_t>(FRAME_HEADER_SIZE) -
                     static_cast<int32_t>(FILE_DATA_HEADER_SIZE);
        if (block_size <= 0) {
            throw dfile_protocol_error("DFile MTU is too small for a data block");
        }
        impl_->send_to(build_setting_reply(mtu, CONN_TYPE_UDP), from);
        break;
    }

    // 2) Header pages -> per-page acknowledgements.
    std::optional<int32_t> node_count;
    uint16_t trans_id = 0;
    bool trans_known = false;
    for (;;) {
        auto [datagram, from] = impl_->receive_from();
        impl_->ensure_peer(from);
        if (datagram.size() < FRAME_HEADER_SIZE) {
            throw dfile_protocol_error("DFile datagram is truncated");
        }
        uint8_t kind = datagram[0];
        if (is_ignored_receive_kind(kind)) continue;
        if (kind == KIND_SETTING) {
            impl_->send_to(build_setting_reply(mtu, CONN_TYPE_UDP), from);
            continue;
        }
        if (kind != KIND_HEADER) {
            throw dfile_protocol_error("Expected a DFile file header (gotKind=" +
                                       std::to_string(kind) + " len=" +
                                       std::to_string(datagram.size()) + ")");
        }

        DfileFrame frame =
            decode_frame(datagram, trans_known ? std::optional<uint16_t>(trans_id) : std::nullopt,
                         SESSION_ID);
        if (!trans_known) {
            trans_id = frame.trans_id;
            trans_known = true;
        }

        DfileHeaderPage page = parse_header_page(frame.payload);
        if (!node_count.has_value()) {
            node_count = page.node_count;
        } else if (*node_count != page.node_count) {
            throw dfile_protocol_error("DFile file-header node count changed between pages");
        }

        for (const auto& record : page.files) {
            auto existing = states.find(record.file_id);
            if (existing != states.end()) {
                if (existing->second.size != record.size || existing->second.name != record.name) {
                    throw dfile_protocol_error(
                        "DFile file metadata changed between header pages");
                }
                continue;
            }
            states.emplace(record.file_id,
                           ReceiveFileState(record.file_id, record.size, record.name, block_size,
                                            impl_->target_directory));
        }

        std::vector<int32_t> page_ids;
        page_ids.reserve(page.files.size());
        for (const auto& f : page.files) {
            page_ids.push_back(f.file_id);
        }
        std::sort(page_ids.begin(), page_ids.end());
        impl_->send_to(
            encode_frame(KIND_HEADER_ACK, 0, SESSION_ID, trans_id, build_id_list(page_ids)), from);

        if (states.size() == static_cast<std::size_t>(node_count.value_or(0))) {
            break;
        }
    }

    // 3) Data blocks into per-file temp streams.
    for (auto& [id, state] : states) {
        (void)id;
        state.open();
    }

    uint64_t data_phase_started = now_ms();
    uint64_t inactivity_deadline = impl_->timeout_ms > 0
                                       ? data_phase_started + static_cast<uint64_t>(impl_->timeout_ms)
                                       : (std::numeric_limits<uint64_t>::max)();
    bool received_any_data = false;
    uint64_t last_missing_ack_ms = 0;
    uint64_t last_gap_check_ms = data_phase_started;

    auto all_complete = [&states]() {
        for (const auto& [id, state] : states) {
            (void)id;
            if (!state.complete()) return false;
        }
        return true;
    };

    while (!all_complete()) {
        bool ready = wait_readable(impl_->socket.handle, 50);
        if (!ready) {
            uint64_t now = now_ms();
            if (now >= inactivity_deadline) {
                throw dfile_timeout_error("DFile UDP receive timed out");
            }
            if ((received_any_data || (now - data_phase_started) > 400) &&
                (now - last_missing_ack_ms) >= 50) {
                sockaddr_in selected = impl_->selected_peer();
                impl_->send_missing_data_ack(trans_id, states, mtu, selected);
                last_missing_ack_ms = now;
            }
            continue;
        }

        auto [datagram, from] = impl_->receive_from();
        impl_->ensure_peer(from);
        if (datagram.size() < FRAME_HEADER_SIZE) {
            throw dfile_protocol_error("DFile data datagram is truncated");
        }
        if (impl_->timeout_ms > 0) {
            inactivity_deadline = now_ms() + static_cast<uint64_t>(impl_->timeout_ms);
        }

        uint8_t kind = datagram[0];
        if (is_ignored_receive_kind(kind)) continue;
        if (kind == KIND_SETTING) {
            impl_->send_to(build_setting_reply(mtu, CONN_TYPE_UDP), from);
            continue;
        }
        if (kind == KIND_HEADER) {
            DfileFrame header_frame = decode_frame(datagram, trans_id, SESSION_ID);
            DfileHeaderPage header_page = parse_header_page(header_frame.payload);
            std::vector<int32_t> header_ids;
            header_ids.reserve(header_page.files.size());
            for (const auto& f : header_page.files) {
                header_ids.push_back(f.file_id);
            }
            std::sort(header_ids.begin(), header_ids.end());
            impl_->send_to(encode_frame(KIND_HEADER_ACK, 0, SESSION_ID, trans_id,
                                        build_id_list(header_ids)),
                           from);
            continue;
        }
        if (kind != KIND_DATA) {
            throw dfile_protocol_error("Expected a DFile data frame (gotKind=" +
                                       std::to_string(kind) + " len=" +
                                       std::to_string(datagram.size()) + ")");
        }

        uint8_t flag = datagram[1];
        uint32_t session_id = get_u16_be(datagram.data(), 2);
        uint16_t frame_trans_id = get_u16_be(datagram.data(), 4);
        std::size_t payload_len = get_u16_be(datagram.data(), 6);
        if (datagram.size() != FRAME_HEADER_SIZE + payload_len) {
            throw dfile_protocol_error("DFile frame length field disagrees with its datagram");
        }
        if (session_id != SESSION_ID) {
            throw dfile_protocol_error("DFile peer returned a different session");
        }
        if (frame_trans_id != trans_id) {
            throw dfile_protocol_error("DFile peer returned a different transaction");
        }

        store_data_block(datagram.data() + FRAME_HEADER_SIZE,
                         datagram.size() - FRAME_HEADER_SIZE, states, block_size);
        received_any_data = true;

        uint64_t now = now_ms();
        if ((flag & 3) == 3 && !all_complete() && (now - last_missing_ack_ms) >= 50) {
            sockaddr_in selected = impl_->selected_peer();
            impl_->send_missing_data_ack(trans_id, states, mtu, selected);
            last_missing_ack_ms = now;
            last_gap_check_ms = now;
        }

        if ((now - last_gap_check_ms) >= 150) {
            last_gap_check_ms = now;
            if ((now - last_missing_ack_ms) >= 50 && has_gaps_below_highest_received(states)) {
                sockaddr_in selected = impl_->selected_peer();
                impl_->send_missing_data_ack(trans_id, states, mtu, selected);
                last_missing_ack_ms = now;
            }
        }
    }

    // 4) Finalize each file (temp -> atomic move) and compute SHA-256.
    std::set<std::string> reserved;
    std::vector<DfileReceivedFile> results;
    std::vector<int32_t> done_ids;
    results.reserve(states.size());
    done_ids.reserve(states.size());
    for (auto& [file_id, state] : states) {
        done_ids.push_back(file_id);
        results.push_back(finalize_file(state, reserved));
    }

    // 5) Completion list, then tolerant type-7 wait.
    std::vector<uint8_t> done_payload = build_id_list(done_ids);
    if (done_payload.size() + FRAME_HEADER_SIZE > static_cast<std::size_t>(mtu)) {
        throw dfile_protocol_error("File ID list exceeds the negotiated MTU");
    }
    sockaddr_in peer = impl_->selected_peer();
    impl_->send_to(encode_frame(KIND_DONE, 0, SESSION_ID, trans_id, done_payload), peer);

    impl_->wait_for_finish(trans_id);

    DfileReceiveResult res;
    res.trans_id = trans_id;
    res.files = std::move(results);
    res.protocol_complete = true;
    return res;
}

}  // namespace protocol
}  // namespace fenxiang
