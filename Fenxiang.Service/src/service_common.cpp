#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "fenxiang/service/service_common.h"

#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace service {

namespace {

namespace fs = std::filesystem;

constexpr std::uintmax_t MAX_LOG_BYTES = 2ULL * 1024ULL * 1024ULL;

std::mutex& log_path_mutex() {
    static std::mutex m;
    return m;
}

std::optional<std::string>& log_override_path() {
    static std::optional<std::string> path;
    return path;
}

std::mutex& log_file_mutex() {
    static std::mutex m;
    return m;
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

std::string get_local_app_data_utf8() {
    DWORD len = ::GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
    if (len == 0) return {};
    std::wstring buf(static_cast<std::size_t>(len), L'\0');
    DWORD got = ::GetEnvironmentVariableW(L"LOCALAPPDATA", buf.data(), len);
    if (got == 0 || got >= len) return {};
    buf.resize(static_cast<std::size_t>(got));
    return utf8_from_wide(buf);
}

fs::path resolve_log_path(const std::optional<std::string>& explicit_path) {
    if (explicit_path.has_value() && !explicit_path->empty()) {
        return fs::path(wide_from_utf8(*explicit_path));
    }
    {
        std::lock_guard<std::mutex> lk(log_path_mutex());
        if (log_override_path().has_value() && !log_override_path()->empty()) {
            return fs::path(wide_from_utf8(*log_override_path()));
        }
    }
    std::string local = get_local_app_data_utf8();
    return fs::path(wide_from_utf8(local)) / L"Fenxiang" / L"startup.log";
}

const char* default_type_name(ServiceEngineError::Kind kind) noexcept {
    switch (kind) {
        case ServiceEngineError::Kind::Cancelled:
            return "OperationCanceledException";
        case ServiceEngineError::Kind::Timeout:
            return "TimeoutException";
        case ServiceEngineError::Kind::InvalidOperation:
            return "InvalidOperationException";
        case ServiceEngineError::Kind::ObjectDisposed:
            return "ObjectDisposedException";
        case ServiceEngineError::Kind::Argument:
            return "ArgumentException";
        case ServiceEngineError::Kind::ArgumentOutOfRange:
            return "ArgumentOutOfRangeException";
        case ServiceEngineError::Kind::InvalidData:
            return "InvalidDataException";
        case ServiceEngineError::Kind::Io:
            return "IOException";
        case ServiceEngineError::Kind::FileNotFound:
            return "FileNotFoundException";
        case ServiceEngineError::Kind::Unauthorized:
            return "UnauthorizedAccessException";
        case ServiceEngineError::Kind::Network:
            return "SocketException";
        case ServiceEngineError::Kind::Radio:
            return "RadioException";
        case ServiceEngineError::Kind::Dtcp:
            return "DtcpException";
        case ServiceEngineError::Kind::Dfile:
            return "DfileException";
        case ServiceEngineError::Kind::Protocol:
            return "ProtocolException";
        case ServiceEngineError::Kind::Auth:
            return "AuthException";
        case ServiceEngineError::Kind::Identity:
            return "IdentityException";
        case ServiceEngineError::Kind::Internal:
            return "Exception";
    }
    return "Exception";
}

const char* protocol_type_name(fenxiang::protocol::ProtocolError::Kind kind) noexcept {
    using K = fenxiang::protocol::ProtocolError::Kind;
    switch (kind) {
        case K::Ccmp:
            return "CcmpException";
        case K::Incomplete:
            return "CcmpIncompleteFrameException";
        case K::Unsupported:
            return "UnsupportedControlExchangeException";
        case K::Argument:
            return "ArgumentException";
        case K::Crypto:
            return "CryptographicException";
        case K::OutOfRange:
            return "ArgumentOutOfRangeException";
        case K::Dtcp:
            return "DtcpException";
        case K::DtcpCodec:
            return "DtcpCodecException";
        case K::DtcpProtocol:
            return "DtcpProtocolException";
        case K::DtcpState:
            return "DtcpStateException";
        case K::DtcpEof:
            return "DtcpEofException";
        case K::DtcpTimeout:
            return "DtcpTimeoutException";
        case K::DtcpPeerRejected:
            return "DtcpPeerRejectedException";
        case K::Dfile:
            return "DfileException";
        case K::DfileProtocol:
            return "DfileProtocolException";
        case K::DfileSetting:
            return "DfileSettingException";
        case K::DfileState:
            return "DfileStateException";
        case K::DfileTimeout:
            return "DfileTimeoutException";
        case K::DfileTransport:
            return "DfileTransportException";
        case K::DfileSecurity:
            return "DfileSecurityException";
        case K::DfileFileNotFound:
            return "FileNotFoundException";
        case K::DfileIo:
            return "IOException";
    }
    return "ProtocolException";
}

bool is_dtcp_kind(fenxiang::protocol::ProtocolError::Kind kind) noexcept {
    using K = fenxiang::protocol::ProtocolError::Kind;
    return kind == K::Dtcp || kind == K::DtcpCodec || kind == K::DtcpProtocol ||
           kind == K::DtcpState || kind == K::DtcpEof || kind == K::DtcpTimeout ||
           kind == K::DtcpPeerRejected;
}

bool is_dfile_kind(fenxiang::protocol::ProtocolError::Kind kind) noexcept {
    using K = fenxiang::protocol::ProtocolError::Kind;
    return kind == K::Dfile || kind == K::DfileProtocol || kind == K::DfileSetting ||
           kind == K::DfileState || kind == K::DfileTimeout || kind == K::DfileTransport ||
           kind == K::DfileSecurity || kind == K::DfileFileNotFound || kind == K::DfileIo;
}

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

}  // namespace

const char* crate_version() noexcept {
    return "0.5.0";
}

// ---------------------------------------------------------------------------
// CancellationToken
// ---------------------------------------------------------------------------

struct CancellationToken::Inner {
    std::atomic<bool> cancelled{false};
    std::mutex mutex;
    std::condition_variable cv;
    std::vector<std::weak_ptr<Inner>> children;

    void cancel() noexcept {
        if (cancelled.exchange(true, std::memory_order_seq_cst)) {
            return;
        }
        std::vector<std::shared_ptr<Inner>> live_children;
        {
            std::lock_guard<std::mutex> lk(mutex);
            for (const auto& weak : children) {
                if (auto locked = weak.lock()) {
                    live_children.push_back(std::move(locked));
                }
            }
            children.clear();
        }
        cv.notify_all();
        for (const auto& child : live_children) {
            child->cancel();
        }
    }
};

CancellationToken::CancellationToken() : inner_(std::make_shared<Inner>()) {}

CancellationToken::CancellationToken(std::shared_ptr<Inner> inner) noexcept
    : inner_(std::move(inner)) {}

CancellationToken CancellationToken::none() noexcept {
    return CancellationToken(std::shared_ptr<Inner>{});
}

bool CancellationToken::is_none() const noexcept {
    return inner_ == nullptr;
}

bool CancellationToken::is_cancelled() const noexcept {
    return inner_ != nullptr && inner_->cancelled.load(std::memory_order_seq_cst);
}

void CancellationToken::cancel() const noexcept {
    if (inner_ != nullptr) {
        inner_->cancel();
    }
}

CancellationToken CancellationToken::child() const {
    CancellationToken child_token;
    if (inner_ != nullptr) {
        {
            std::lock_guard<std::mutex> lk(inner_->mutex);
            inner_->children.push_back(child_token.inner_);
        }
        if (inner_->cancelled.load(std::memory_order_seq_cst)) {
            child_token.cancel();
        }
    }
    return child_token;
}

void CancellationToken::wait() const {
    if (inner_ == nullptr) {
        for (;;) {
            std::this_thread::sleep_for(std::chrono::hours(24));
        }
    }
    std::unique_lock<std::mutex> lk(inner_->mutex);
    inner_->cv.wait(lk, [this]() { return inner_->cancelled.load(std::memory_order_seq_cst); });
}

bool CancellationToken::wait_for(std::chrono::milliseconds timeout) const {
    if (inner_ == nullptr) {
        if (timeout.count() > 0) {
            std::this_thread::sleep_for(timeout);
        }
        return false;
    }
    std::unique_lock<std::mutex> lk(inner_->mutex);
    return inner_->cv.wait_for(
        lk, timeout, [this]() { return inner_->cancelled.load(std::memory_order_seq_cst); });
}

// ---------------------------------------------------------------------------
// Startup log & UTC timestamp
// ---------------------------------------------------------------------------

std::string timestamp_o() {
    auto now = std::chrono::system_clock::now();
    auto ns_total =
        std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
    int64_t total_seconds = ns_total >= 0 ? ns_total / 1'000'000'000LL
                                          : ((ns_total - 999'999'999LL) / 1'000'000'000LL);
    int64_t sub_ns = ns_total - total_seconds * 1'000'000'000LL;

    int64_t days = total_seconds >= 0 ? total_seconds / 86400LL
                                      : ((total_seconds - 86399LL) / 86400LL);
    int64_t seconds_of_day = total_seconds - days * 86400LL;
    int64_t hour = seconds_of_day / 3600LL;
    int64_t minute = (seconds_of_day % 3600LL) / 60LL;
    int64_t second = seconds_of_day % 60LL;

    int64_t z = days + 719468LL;
    int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    uint64_t doe = static_cast<uint64_t>(z - era * 146097LL);
    uint64_t yoe = (doe - doe / 1460ULL + doe / 36524ULL - doe / 146096ULL) / 365ULL;
    int64_t y = static_cast<int64_t>(yoe) + era * 400LL;
    uint64_t doy = doe - (365ULL * yoe + yoe / 4ULL - yoe / 100ULL);
    uint64_t mp = (5ULL * doy + 2ULL) / 153ULL;
    uint64_t d = doy - (153ULL * mp + 2ULL) / 5ULL + 1ULL;
    uint64_t m = mp < 10ULL ? mp + 3ULL : mp - 9ULL;
    if (m <= 2ULL) y += 1;
    int64_t fraction7 = sub_ns / 100LL;

    char buf[64]{};
    std::snprintf(buf, sizeof(buf), "%04lld-%02llu-%02lluT%02lld:%02lld:%02lld.%07lld+00:00",
                  static_cast<long long>(y), static_cast<unsigned long long>(m),
                  static_cast<unsigned long long>(d), static_cast<long long>(hour),
                  static_cast<long long>(minute), static_cast<long long>(second),
                  static_cast<long long>(fraction7));
    return std::string(buf);
}

void use_startup_log_path(const std::string& path) {
    std::lock_guard<std::mutex> lk(log_path_mutex());
    log_override_path() = path;
}

bool clear_startup_log(const std::optional<std::string>& explicit_path) {
    fs::path path = resolve_log_path(explicit_path);
    std::lock_guard<std::mutex> lk(log_file_mutex());
    std::error_code ec;
    if (!fs::exists(path, ec)) {
        return true;
    }
    HANDLE h = ::CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                             TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return ::GetLastError() == ERROR_FILE_NOT_FOUND;
    }
    ::CloseHandle(h);
    return true;
}

void startup_log_write(const std::string& event_tag) noexcept {
    try {
        fs::path path = resolve_log_path(std::nullopt);
        if (path.has_parent_path()) {
            std::error_code ec;
            fs::create_directories(path.parent_path(), ec);
        }
        std::string line = timestamp_o() + " " + event_tag + "\n";
        std::lock_guard<std::mutex> lk(log_file_mutex());
        std::error_code ec;
        if (fs::exists(path, ec)) {
            std::uintmax_t sz = fs::file_size(path, ec);
            if (!ec && sz > MAX_LOG_BYTES) {
                HANDLE h_trunc = ::CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                                               nullptr, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                               nullptr);
                if (h_trunc != INVALID_HANDLE_VALUE) {
                    ::CloseHandle(h_trunc);
                }
            }
        }
        HANDLE h = ::CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                                 OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            (void)::WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
            ::CloseHandle(h);
        }
    } catch (...) {
        // Never fail the caller.
    }
}

// ---------------------------------------------------------------------------
// ServiceEngineError
// ---------------------------------------------------------------------------

ServiceEngineError::ServiceEngineError(Kind kind, const std::string& message)
    : std::runtime_error(message),
      kind_(kind),
      type_name_(default_type_name(kind)),
      message_(message) {}

ServiceEngineError ServiceEngineError::cancelled() {
    return ServiceEngineError(Kind::Cancelled, "The operation was canceled.");
}
ServiceEngineError ServiceEngineError::timeout(const std::string& message) {
    return ServiceEngineError(Kind::Timeout, message);
}
ServiceEngineError ServiceEngineError::invalid_operation(const std::string& message) {
    return ServiceEngineError(Kind::InvalidOperation, message);
}
ServiceEngineError ServiceEngineError::object_disposed(const std::string& message) {
    return ServiceEngineError(Kind::ObjectDisposed, message);
}
ServiceEngineError ServiceEngineError::argument(const std::string& message) {
    return ServiceEngineError(Kind::Argument, message);
}
ServiceEngineError ServiceEngineError::argument_out_of_range(const std::string& message) {
    return ServiceEngineError(Kind::ArgumentOutOfRange, message);
}
ServiceEngineError ServiceEngineError::invalid_data(const std::string& message) {
    return ServiceEngineError(Kind::InvalidData, message);
}
ServiceEngineError ServiceEngineError::io(const std::string& message) {
    return ServiceEngineError(Kind::Io, message);
}
ServiceEngineError ServiceEngineError::file_not_found(const std::string& message) {
    return ServiceEngineError(Kind::FileNotFound, message);
}
ServiceEngineError ServiceEngineError::unauthorized(const std::string& message) {
    return ServiceEngineError(Kind::Unauthorized, message);
}
ServiceEngineError ServiceEngineError::network(const std::string& message) {
    return ServiceEngineError(Kind::Network, message);
}
ServiceEngineError ServiceEngineError::auth(const std::string& message) {
    return ServiceEngineError(Kind::Auth, message);
}
ServiceEngineError ServiceEngineError::identity(const std::string& message) {
    return ServiceEngineError(Kind::Identity, message);
}
ServiceEngineError ServiceEngineError::internal(const std::string& message) {
    return ServiceEngineError(Kind::Internal, message);
}

ServiceEngineError ServiceEngineError::from_radio(const fenxiang::radio::RadioError& error) {
    ServiceEngineError e(Kind::Radio, error.message());
    e.radio_reason_ = error.reason();
    return e;
}

ServiceEngineError ServiceEngineError::from_protocol(const fenxiang::protocol::ProtocolError& error) {
    Kind k = Kind::Protocol;
    if (is_dtcp_kind(error.kind())) {
        k = Kind::Dtcp;
    } else if (is_dfile_kind(error.kind())) {
        k = Kind::Dfile;
    }
    ServiceEngineError e(k, error.what());
    e.type_name_ = protocol_type_name(error.kind());
    e.protocol_kind_ = error.kind();
    return e;
}

ServiceEngineError ServiceEngineError::from_auth(const fenxiang::AuthError& error) {
    return ServiceEngineError(Kind::Auth, error.what());
}

ServiceEngineError ServiceEngineError::from_identity(const fenxiang::IdentityError& error) {
    return ServiceEngineError(Kind::Identity, error.what());
}

std::string safe_error_code(const ServiceEngineError& error) {
    using K = ServiceEngineError::Kind;
    using PK = fenxiang::protocol::ProtocolError::Kind;
    switch (error.kind()) {
        case K::Radio:
            if (error.radio_reason().has_value()) {
                return "radio_" + ascii_lower(fenxiang::radio::to_string(*error.radio_reason()));
            }
            return "radio_unknown";
        case K::Protocol:
            if (error.protocol_kind().has_value()) {
                switch (*error.protocol_kind()) {
                    case PK::Unsupported:
                        return "protocol_rejected";
                    case PK::Ccmp:
                    case PK::Incomplete:
                        return "protocol_invalid";
                    case PK::Crypto:
                        return "crypto_failed";
                    default:
                        break;
                }
            }
            return "internal_error";
        case K::Dfile:
            return "dfile_failed";
        case K::Dtcp:
            return "dtcp_failed";
        case K::Network:
            return "network_failed";
        case K::Cancelled:
        case K::Timeout:
            return "timeout";
        default:
            return "internal_error";
    }
}

}  // namespace service
}  // namespace fenxiang
