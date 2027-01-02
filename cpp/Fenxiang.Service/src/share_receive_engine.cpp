#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include "fenxiang/service/share_receive_engine.h"

#include "fenxiang/auth.h"
#include "fenxiang/config.h"
#include "fenxiang/identity.h"
#include "fenxiang/protocol/ble_adv.h"
#include "fenxiang/protocol/ccmp.h"
#include "fenxiang/protocol/control_crypto.h"
#include "fenxiang/protocol/dfile.h"
#include "fenxiang/protocol/dtcp.h"
#include "fenxiang/protocol/error.h"
#include "fenxiang/protocol/handshake.h"
#include "fenxiang/protocol/p2p_codec.h"
#include "fenxiang/protocol/socket_exchange.h"
#include "fenxiang/radio/adaptive_ble.h"
#include "fenxiang/radio/ble_gatt_server.h"
#include "fenxiang/radio/bluetooth_adapter.h"
#include "fenxiang/radio/error.h"
#include "fenxiang/radio/wifi_direct.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

namespace fenxiang {
namespace service {

namespace {

namespace fs = std::filesystem;

constexpr auto GO_START_TIMEOUT = std::chrono::seconds(25);
constexpr auto CHANNEL_ACCEPT_TIMEOUT = std::chrono::seconds(60);
constexpr auto PREVIEW_WAIT_TIMEOUT = std::chrono::seconds(60);
constexpr auto ADVERTISING_KEEPALIVE_INTERVAL = std::chrono::seconds(45);
constexpr int32_t DTCP_READ_TIMEOUT_MS = 60'000;
constexpr int32_t DFILE_READ_TIMEOUT_MS = 60'000;
constexpr auto UDP_PORT_WAIT_TIMEOUT = std::chrono::seconds(30);
constexpr int64_t GO_IDLE_TIMEOUT_MS = 45'000;
constexpr int64_t POST_TRANSFER_GO_GRACE_MS = 4'000;

bool ensure_wsa_startup() {
    static const bool ok = [] {
        WSADATA data{};
        return ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ok;
}

std::wstring wide_from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string trim_copy(const std::string& s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) b++;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) e--;
    return s.substr(b, e - b);
}

int64_t now_ms() noexcept {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

std::vector<uint8_t> random_bytes(std::size_t len) {
    std::vector<uint8_t> out(len);
    if (len > 0) {
        NTSTATUS st = ::BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(len),
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st != 0) {
            throw ServiceEngineError::internal("BCryptGenRandom failed");
        }
    }
    return out;
}

std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key,
                                 const std::vector<uint8_t>& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                      BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        throw ServiceEngineError::auth("BCryptOpenAlgorithmProvider(HMAC) failed");
    }
    std::vector<uint8_t> out(32);
    NTSTATUS st = ::BCryptCreateHash(alg, &hash, nullptr, 0, const_cast<PUCHAR>(key.data()),
                                     static_cast<ULONG>(key.size()), 0);
    if (st == 0) {
        if (!data.empty()) {
            st = ::BCryptHashData(hash, const_cast<PUCHAR>(data.data()),
                                  static_cast<ULONG>(data.size()), 0);
        }
        if (st == 0) {
            st = ::BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
        }
        ::BCryptDestroyHash(hash);
    }
    ::BCryptCloseAlgorithmProvider(alg, 0);
    if (st != 0) {
        throw ServiceEngineError::auth("HMAC-SHA256 failed");
    }
    return out;
}

std::vector<uint8_t> transform_summary(const std::vector<uint8_t>& mac6,
                                       const fenxiang::AuthKeyBundle& keys) {
    if (mac6.size() != 6) {
        throw ServiceEngineError::auth("Summary input must contain exactly six MAC bytes");
    }
    std::vector<uint8_t> mixed(fenxiang::AuthKeyLoader::KEY_LENGTH);
    for (std::size_t i = 0; i < fenxiang::AuthKeyLoader::KEY_LENGTH; i++) {
        mixed[i] = keys.seed1[(i + 3) % 16] ^ keys.seed2[i];
    }
    std::vector<uint8_t> rotated(fenxiang::AuthKeyLoader::KEY_LENGTH);
    for (std::size_t i = 0; i < 5; i++) rotated[i] = mixed[11 + i];
    for (std::size_t i = 0; i < 11; i++) rotated[5 + i] = mixed[i];
    std::vector<uint8_t> root(fenxiang::AuthKeyLoader::KEY_LENGTH);
    for (std::size_t i = 0; i < fenxiang::AuthKeyLoader::KEY_LENGTH; i++) {
        root[i] = rotated[i] ^ keys.auth3[i];
    }
    std::vector<uint8_t> digest = hmac_sha256(root, keys.base_key);
    std::vector<uint8_t> key(digest.begin(), digest.begin() + 16);
    std::vector<uint8_t> iv(digest.begin() + 16, digest.begin() + 32);
    return fenxiang::protocol::aes_cfb128(mac6, key, iv, false);
}

std::string hex_upper(const std::vector<uint8_t>& bytes) {
    static constexpr char HEX[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(HEX[(b >> 4) & 0x0F]);
        out.push_back(HEX[b & 0x0F]);
    }
    return out;
}

bool is_hex_slice(const uint8_t* data, std::size_t len) noexcept {
    for (std::size_t i = 0; i < len; i++) {
        uint8_t b = data[i];
        bool ok = (b >= '0' && b <= '9') || (b >= 'A' && b <= 'F') || (b >= 'a' && b <= 'f');
        if (!ok) return false;
    }
    return true;
}

ServiceEngineError convert_exception(std::exception_ptr ep) {
    try {
        std::rethrow_exception(ep);
    } catch (const ServiceEngineError& e) {
        return e;
    } catch (const fenxiang::AuthError& e) {
        return ServiceEngineError::from_auth(e);
    } catch (const fenxiang::IdentityError& e) {
        return ServiceEngineError::from_identity(e);
    } catch (const fenxiang::protocol::ProtocolError& e) {
        return ServiceEngineError::from_protocol(e);
    } catch (const fenxiang::radio::RadioError& e) {
        return ServiceEngineError::from_radio(e);
    } catch (const std::exception& e) {
        return ServiceEngineError::internal(e.what());
    } catch (...) {
        return ServiceEngineError::internal("Unknown exception");
    }
}

struct OwnedSocket {
    SOCKET handle = INVALID_SOCKET;

    OwnedSocket() noexcept = default;
    explicit OwnedSocket(SOCKET s) noexcept : handle(s) {}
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

    std::uintptr_t release() noexcept {
        SOCKET s = handle;
        handle = INVALID_SOCKET;
        return static_cast<std::uintptr_t>(s);
    }

    void close() noexcept {
        if (handle != INVALID_SOCKET) {
            ::closesocket(handle);
            handle = INVALID_SOCKET;
        }
    }
};

// Thread-safe shared socket holder so stop_go_session can closesocket() to
// wake a blocking accept().
struct SharedSocket {
    std::mutex mutex;
    SOCKET handle = INVALID_SOCKET;
    uint16_t port = 0;

    explicit SharedSocket(SOCKET s = INVALID_SOCKET, uint16_t p = 0) noexcept
        : handle(s), port(p) {}

    ~SharedSocket() { close(); }

    SharedSocket(const SharedSocket&) = delete;
    SharedSocket& operator=(const SharedSocket&) = delete;

    SOCKET get() {
        std::lock_guard<std::mutex> lk(mutex);
        return handle;
    }

    void close() noexcept {
        SOCKET s = INVALID_SOCKET;
        {
            std::lock_guard<std::mutex> lk(mutex);
            s = handle;
            handle = INVALID_SOCKET;
        }
        if (s != INVALID_SOCKET) {
            ::closesocket(s);
        }
    }
};

std::shared_ptr<SharedSocket> bind_tcp_listener(const std::string& ipv4_str) {
    if (!ensure_wsa_startup()) {
        throw ServiceEngineError::network("WSAStartup failed");
    }
    in_addr addr_v4{};
    if (::inet_pton(AF_INET, ipv4_str.c_str(), &addr_v4) != 1) {
        throw ServiceEngineError::invalid_operation("The GO IPv4 address is invalid.");
    }
    SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        throw ServiceEngineError::network("socket() failed: WSA " +
                                          std::to_string(::WSAGetLastError()));
    }
    auto holder = std::make_shared<SharedSocket>(s, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr = addr_v4;
    addr.sin_port = 0;
    if (::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        throw ServiceEngineError::network("bind() failed: WSA " +
                                          std::to_string(::WSAGetLastError()));
    }
    if (::listen(s, SOMAXCONN) == SOCKET_ERROR) {
        throw ServiceEngineError::network("listen() failed: WSA " +
                                          std::to_string(::WSAGetLastError()));
    }
    sockaddr_in bound{};
    int len = sizeof(bound);
    if (::getsockname(s, reinterpret_cast<sockaddr*>(&bound), &len) == SOCKET_ERROR) {
        throw ServiceEngineError::network("getsockname() failed: WSA " +
                                          std::to_string(::WSAGetLastError()));
    }
    holder->port = ::ntohs(bound.sin_port);
    return holder;
}

bool wait_readable_ct(SOCKET s, const CancellationToken& ct) {
    for (;;) {
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(s, &fds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 50'000;
        int rc = ::select(0, &fds, nullptr, nullptr, &tv);
        if (rc > 0) return true;
        if (rc < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAEINTR) continue;
            throw ServiceEngineError::network("WSA select failed: " + std::to_string(err));
        }
    }
}

bool wait_writable_ct(SOCKET s, const CancellationToken& ct) {
    for (;;) {
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(s, &fds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 50'000;
        int rc = ::select(0, nullptr, &fds, nullptr, &tv);
        if (rc > 0) return true;
        if (rc < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAEINTR) continue;
            throw ServiceEngineError::network("WSA select failed: " + std::to_string(err));
        }
    }
}

class TcpControlChannel {
public:
    explicit TcpControlChannel(OwnedSocket sock)
        : socket_(std::move(sock)), decoder_(65536, 128) {}

    std::vector<uint8_t> read(const CancellationToken& ct) {
        if (!pending_.empty()) {
            std::vector<uint8_t> front = std::move(pending_.front());
            pending_.pop_front();
            return front;
        }
        std::array<uint8_t, 4096> buffer{};
        for (;;) {
            wait_readable_ct(socket_.handle, ct);
            int n = ::recv(socket_.handle, reinterpret_cast<char*>(buffer.data()),
                           static_cast<int>(buffer.size()), 0);
            if (n == 0) {
                throw ServiceEngineError::io(
                    "The TCP control channel closed before a complete frame");
            }
            if (n < 0) {
                int err = ::WSAGetLastError();
                if (err == WSAEWOULDBLOCK || err == WSAEINTR) continue;
                throw ServiceEngineError::io("TCP control recv failed: WSA " + std::to_string(err));
            }
            std::vector<uint8_t> chunk(buffer.begin(), buffer.begin() + n);
            auto frames = decoder_.feed(chunk);
            for (const auto& frame : frames) {
                pending_.push_back(fenxiang::protocol::encode_control_frame(frame));
            }
            if (!pending_.empty()) {
                std::vector<uint8_t> front = std::move(pending_.front());
                pending_.pop_front();
                return front;
            }
        }
    }

    void write(const std::vector<uint8_t>& payload, const CancellationToken& ct) {
        std::size_t sent_total = 0;
        while (sent_total < payload.size()) {
            wait_writable_ct(socket_.handle, ct);
            int n = ::send(socket_.handle,
                           reinterpret_cast<const char*>(payload.data() + sent_total),
                           static_cast<int>(payload.size() - sent_total), 0);
            if (n < 0) {
                int err = ::WSAGetLastError();
                if (err == WSAEWOULDBLOCK || err == WSAEINTR) continue;
                throw ServiceEngineError::io("TCP control send failed: WSA " + std::to_string(err));
            }
            if (n == 0) {
                throw ServiceEngineError::io("TCP control socket closed during send");
            }
            sent_total += static_cast<std::size_t>(n);
        }
    }

private:
    OwnedSocket socket_;
    fenxiang::protocol::ControlFrameDecoder decoder_;
    std::deque<std::vector<uint8_t>> pending_;
};

struct ActiveBatch {
    BatchSlot<std::vector<uint8_t>> session;
    BatchSlot<fenxiang::protocol::DtcpPreview> preview;
    BatchSlot<fenxiang::protocol::DfileReceiveResult> dfile;
    BatchSlot<int32_t> udp_port;

    void cancel() {
        session.cancel();
        preview.cancel();
        dfile.cancel();
        udp_port.cancel();
    }
};

struct GoStartWaiter {
    std::mutex mutex;
    std::condition_variable cv;
    std::optional<bool> result;

    void set(bool ok) {
        std::lock_guard<std::mutex> lk(mutex);
        if (!result.has_value()) {
            result = ok;
            cv.notify_all();
        }
    }

    std::optional<bool> wait(const CancellationToken* ct, const CancellationToken* lifetime) {
        std::unique_lock<std::mutex> lk(mutex);
        for (;;) {
            if (result.has_value()) {
                return result;
            }
            if ((ct != nullptr && ct->is_cancelled()) ||
                (lifetime != nullptr && lifetime->is_cancelled())) {
                return std::nullopt;
            }
            cv.wait_for(lk, std::chrono::milliseconds(20));
        }
    }
};

void join_or_detach(std::thread& t) {
    if (!t.joinable()) return;
    if (t.get_id() == std::this_thread::get_id()) {
        t.detach();
    } else {
        t.join();
    }
}

struct ReceiveState {
    bool running = false;
    bool disposed = false;
    std::string status_text = "已停止";
    std::optional<fenxiang::LocalIdentityStore> identity;
    std::optional<fenxiang::AuthKeyBundle> auth3;
    std::optional<std::vector<uint8_t>> summary6;
    std::optional<fenxiang::protocol::ReceiveHandshake> ble_handshake;
    std::optional<fenxiang::protocol::BleAdvertisementConfig> last_adv_config;
    std::optional<fenxiang::AppConfig> active_config;
    std::optional<CancellationToken> lifetime;
    std::thread keepalive_task;
    std::unique_ptr<fenxiang::radio::BleGattShareServer> gatt_server;
    std::unique_ptr<fenxiang::radio::AdaptiveBleAdvertiser> advertiser;
    std::unique_ptr<fenxiang::radio::WifiDirectGoHost> go_host;
    std::optional<fenxiang::radio::WifiDirectGoCredentials> go_credentials;
    std::shared_ptr<SharedSocket> control_listener;
    std::optional<CancellationToken> go_session_token;
    std::shared_ptr<GoStartWaiter> go_start_waiter;
    std::thread go_start_handle;
    int64_t go_generation = 0;
    int64_t active_control_connections = 0;
    int64_t last_go_activity_ms = 0;
    std::thread accept_task;
    std::thread watchdog_task;
    std::vector<std::shared_ptr<SharedSocket>> channel_listeners;
    std::vector<std::thread> channel_tasks;
    std::vector<std::thread> control_tasks;
    std::vector<std::thread> aux_tasks;
    std::shared_ptr<ActiveBatch> active_batch;
    ShareReceiveEngine::FilesReceivedCallback on_files_received;
    ShareReceiveEngine::StatusChangedCallback on_status_changed;
};

}  // namespace

// ---------------------------------------------------------------------------
// Public helpers
// ---------------------------------------------------------------------------

ReceivedBatchResult received_batch_from_result(
    const fenxiang::protocol::DfileReceiveResult& result) {
    ReceivedBatchResult batch;
    batch.trans_id = result.trans_id;
    batch.file_paths.reserve(result.files.size());
    int64_t total = 0;
    for (const auto& file : result.files) {
        batch.file_paths.push_back(file.final_path);
        total += file.size;
    }
    batch.total_bytes = total;
    batch.file_count = batch.file_paths.size();
    return batch;
}

bool is_receive_initial_query(const fenxiang::protocol::CcmpControlFrame& frame) {
    if (frame.header != 0 || frame.metadata.kind != 0 || !frame.metadata.body.empty()) {
        return false;
    }
    try {
        auto records = fenxiang::protocol::decode_records(frame.payload);
        bool has1 = false;
        bool has3 = false;
        bool has5 = false;
        for (const auto& record : records) {
            if (record.kind == 1) has1 = true;
            else if (record.kind == 3) has3 = true;
            else if (record.kind == 5) has5 = true;
        }
        return has1 && has3 && has5;
    } catch (...) {
        return false;
    }
}

std::vector<uint8_t> build_session_token() {
    std::vector<uint8_t> rnd = random_bytes(4);
    uint32_t raw = (static_cast<uint32_t>(rnd[0]) << 24) |
                   (static_cast<uint32_t>(rnd[1]) << 16) |
                   (static_cast<uint32_t>(rnd[2]) << 8) | static_cast<uint32_t>(rnd[3]);
    uint32_t value = 1000u + (raw % 9000u);
    std::string text = std::to_string(value);
    return std::vector<uint8_t>(text.begin(), text.end());
}

std::vector<uint8_t> build_tcp_channel_response(
    const fenxiang::protocol::CcmpControlFrame& request,
    const std::vector<uint8_t>& summary6) {
    if (request.header != 0 || request.metadata.kind != 0 || !request.metadata.body.empty()) {
        throw fenxiang::protocol::unsupported_error(
            "TCP channel request must use plaintext header 0");
    }

    std::vector<fenxiang::protocol::CcmpFrame> incoming;
    try {
        incoming = fenxiang::protocol::decode_records(request.payload);
    } catch (...) {
        throw fenxiang::protocol::unsupported_error("Malformed TCP channel query records");
    }

    const fenxiang::protocol::CcmpFrame* version = nullptr;
    const fenxiang::protocol::CcmpFrame* peer_summary = nullptr;
    const fenxiang::protocol::CcmpFrame* encryption = nullptr;
    for (const auto& rec : incoming) {
        if (rec.kind == 1 && version == nullptr) version = &rec;
        else if (rec.kind == 3 && peer_summary == nullptr) peer_summary = &rec;
        else if (rec.kind == 5 && encryption == nullptr) encryption = &rec;
    }
    if (version == nullptr || peer_summary == nullptr || encryption == nullptr) {
        throw fenxiang::protocol::unsupported_error(
            "TCP channel query missing required 1/3/5 records");
    }

    if (version->body.size() != 1 || version->body[0] < 0x01 || version->body[0] > 0x06 ||
        encryption->body.size() != 1 || encryption->body[0] > 0x02) {
        throw fenxiang::protocol::unsupported_error("TCP version(" + hex_upper(version->body) +
                                                    ") or enc(" + hex_upper(encryption->body) +
                                                    ") unsupported");
    }

    const auto& summary_text = peer_summary->body;
    bool valid_summary = (summary_text.size() == 13 && summary_text[12] == 0x00 &&
                          is_hex_slice(summary_text.data(), 12)) ||
                         (summary_text.size() == 12 &&
                          is_hex_slice(summary_text.data(), 12));
    if (!valid_summary) {
        throw fenxiang::protocol::unsupported_error(
            "TCP peer summary malformed (len=" + std::to_string(summary_text.size()) + ")");
    }

    uint8_t reply_encryption = encryption->body[0];
    std::string hex_sum = hex_upper(summary6);
    std::vector<fenxiang::protocol::CcmpFrame> reply;
    reply.emplace_back(2, std::vector<uint8_t>{0x01});
    reply.emplace_back(4, std::vector<uint8_t>(hex_sum.begin(), hex_sum.end()));
    reply.emplace_back(6, std::vector<uint8_t>{reply_encryption});

    std::vector<uint8_t> payload = fenxiang::protocol::join_frames(reply);
    fenxiang::protocol::CcmpControlFrame out_frame(
        0, fenxiang::protocol::CcmpFrame(0, std::vector<uint8_t>{}), std::move(payload));
    return fenxiang::protocol::encode_control_frame(out_frame);
}

std::string safe_code_receive(const ServiceEngineError& error) {
    return safe_error_code(error);
}

// ---------------------------------------------------------------------------
// ReceiveCore
// ---------------------------------------------------------------------------

class ReceiveCore : public std::enable_shared_from_this<ReceiveCore> {
public:
    explicit ReceiveCore(const std::optional<std::string>& data_directory) {
        if (data_directory.has_value() && !trim_copy(*data_directory).empty()) {
            data_directory_ = *data_directory;
        }
    }

    void start(const fenxiang::AppConfig& config, const CancellationToken& ct) {
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        std::unique_lock<std::mutex> lc_lk(lifecycle_mutex_);
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }

        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (state_.disposed) {
                throw ServiceEngineError::object_disposed("ShareReceiveEngine");
            }
            if (state_.running) {
                throw ServiceEngineError::invalid_operation(
                    "The receive service is already running.");
            }
        }

        std::string key_path =
            config.auth3_key_path.has_value() ? trim_copy(*config.auth3_key_path) : std::string();
        if (key_path.empty()) {
            throw ServiceEngineError::invalid_operation(
                "No external Auth3 key file path is configured");
        }

        try {
            raise_status("正在加载本机身份与密钥");
            fenxiang::LocalIdentityStore identity =
                fenxiang::LocalIdentityStore::load_or_create(data_directory_);
            fenxiang::AuthKeyBundle auth3 = fenxiang::AuthKeyLoader::load_key_bundle(key_path);
            if (ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            std::array<uint8_t, 6> mac6_arr = fenxiang::radio::get_local_bluetooth_mac6();
            if (ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            std::vector<uint8_t> mac6(mac6_arr.begin(), mac6_arr.end());
            std::vector<uint8_t> summary6 = transform_summary(mac6, auth3);

            std::string device_name = fenxiang::AppConfig::sanitize_device_name(
                config.device_name, fenxiang::MAX_DEVICE_NAME_UTF8_BYTES);
            auto adv_config = fenxiang::protocol::build_config(
                summary6, device_name, identity.public_spki(), false);

            CancellationToken lifetime;
            {
                std::lock_guard<std::mutex> lk(state_mutex_);
                state_.identity = std::move(identity);
                state_.auth3 = std::move(auth3);
                state_.summary6 = std::move(summary6);
                state_.last_adv_config = adv_config;
                state_.lifetime = lifetime;
                state_.active_config = config;
            }

            raise_status("正在启动 FE35 GATT 接收服务");
            auto gatt = std::make_unique<fenxiang::radio::BleGattShareServer>();
            std::weak_ptr<ReceiveCore> weak_self = shared_from_this();
            gatt->set_on_write_received(
                [weak_self, lifetime](const std::vector<uint8_t>& packet)
                    -> std::optional<std::vector<uint8_t>> {
                    if (auto self = weak_self.lock()) {
                        return self->on_gatt_write(packet, lifetime);
                    }
                    return std::nullopt;
                });
            try {
                gatt->start();
            } catch (...) {
                gatt->stop();
                gatt->dispose();
                cleanup_failed_start();
                throw;
            }
            {
                std::lock_guard<std::mutex> lk(state_mutex_);
                state_.gatt_server = std::move(gatt);
            }

            raise_status("正在发射 0e50 被动接收广播");
            auto advertiser = std::make_unique<fenxiang::radio::AdaptiveBleAdvertiser>();
            try {
                advertiser->start(adv_config);
            } catch (...) {
                advertiser->stop();
                advertiser->dispose();
                cleanup_failed_start();
                throw;
            }
            startup_log_write(std::string("rx_adv_backend:") + advertiser->backend_name());
            if (auto reason = advertiser->last_fallback_reason()) {
                startup_log_write("rx_adv_fallback:" + *reason);
            }

            auto self = shared_from_this();
            std::thread keepalive_thread([self, lifetime]() {
                self->advertising_keepalive_loop(lifetime);
            });
            {
                std::lock_guard<std::mutex> lk(state_mutex_);
                state_.advertiser = std::move(advertiser);
                state_.running = true;
                state_.keepalive_task = std::move(keepalive_thread);
            }

            raise_status("正在接收（自动接收全部入站分享）");
            startup_log_write("rx_started");
        } catch (const ServiceEngineError&) {
            throw;
        } catch (...) {
            throw convert_exception(std::current_exception());
        }
    }

    void stop() {
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (state_.disposed) {
                return;
            }
        }
        std::lock_guard<std::mutex> lc_lk(lifecycle_mutex_);

        std::thread keepalive;
        std::optional<CancellationToken> lifetime;
        std::shared_ptr<ActiveBatch> batch;
        std::vector<std::thread> aux_threads;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (state_.disposed) {
                return;
            }
            state_.running = false;
            state_.active_config.reset();
            keepalive = std::move(state_.keepalive_task);
            lifetime = state_.lifetime;
            state_.lifetime.reset();
            batch = state_.active_batch;
            state_.active_batch.reset();
            aux_threads = std::move(state_.aux_tasks);
        }

        if (lifetime.has_value()) {
            lifetime->cancel();
        }
        if (batch) {
            batch->cancel();
        }

        cleanup_ble_resources();
        stop_go_session(-1, "service_stop");

        join_or_detach(keepalive);
        for (auto& t : aux_threads) {
            join_or_detach(t);
        }

        cleanup_identity_resources();
        raise_status("已停止");
    }

    void dispose() {
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (state_.disposed) {
                return;
            }
        }
        stop();
        std::lock_guard<std::mutex> lk(state_mutex_);
        state_.disposed = true;
    }

    bool is_running() const {
        std::lock_guard<std::mutex> lk(state_mutex_);
        return state_.running;
    }

    std::string status_text() const {
        std::lock_guard<std::mutex> lk(state_mutex_);
        return state_.status_text;
    }

    void set_on_files_received(ShareReceiveEngine::FilesReceivedCallback handler) {
        std::lock_guard<std::mutex> lk(state_mutex_);
        state_.on_files_received = std::move(handler);
    }

    void set_on_status_changed(ShareReceiveEngine::StatusChangedCallback handler) {
        std::lock_guard<std::mutex> lk(state_mutex_);
        state_.on_status_changed = std::move(handler);
    }

private:
    std::optional<std::string> data_directory_;
    std::mutex lifecycle_mutex_;
    std::mutex ble_mutex_;
    std::mutex go_mutex_;
    mutable std::mutex state_mutex_;
    ReceiveState state_;

    void raise_status(const std::string& text) {
        ShareReceiveEngine::StatusChangedCallback handler;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            state_.status_text = text;
            handler = state_.on_status_changed;
        }
        if (handler) {
            try {
                handler(text);
            } catch (...) {
                // Best-effort status callback.
            }
        }
    }

    void touch_go_activity() {
        std::lock_guard<std::mutex> lk(state_mutex_);
        state_.last_go_activity_ms = now_ms();
    }

    static fenxiang::protocol::ReceiveHandshake new_handshake_from_state(
        const ReceiveState& st) {
        if (!st.identity.has_value()) {
            throw ServiceEngineError::invalid_operation("The receive service is not started.");
        }
        if (!st.auth3.has_value()) {
            throw ServiceEngineError::invalid_operation("Auth3 is not loaded.");
        }
        if (!st.summary6.has_value()) {
            throw ServiceEngineError::invalid_operation("Local summary is not loaded.");
        }
        return fenxiang::protocol::ReceiveHandshake(
            st.identity->private_pkcs8(), st.identity->public_spki(), *st.auth3, *st.summary6,
            true, std::nullopt);
    }

    void cleanup_ble_resources() {
        std::unique_ptr<fenxiang::radio::BleGattShareServer> gatt;
        std::unique_ptr<fenxiang::radio::AdaptiveBleAdvertiser> adv;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            gatt = std::move(state_.gatt_server);
            adv = std::move(state_.advertiser);
        }
        if (gatt) {
            gatt->stop();
            gatt->dispose();
        }
        if (adv) {
            adv->stop();
            adv->dispose();
        }
    }

    void cleanup_identity_resources() {
        std::lock_guard<std::mutex> lk(state_mutex_);
        state_.identity.reset();
        state_.auth3.reset();
        state_.summary6.reset();
        state_.ble_handshake.reset();
        state_.last_adv_config.reset();
    }

    void cleanup_failed_start() {
        std::optional<CancellationToken> lifetime;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            lifetime = state_.lifetime;
            state_.lifetime.reset();
        }
        if (lifetime.has_value()) {
            lifetime->cancel();
        }
        cleanup_ble_resources();
        cleanup_identity_resources();
        std::lock_guard<std::mutex> lk(state_mutex_);
        state_.active_config.reset();
        state_.lifetime.reset();
    }

    void spawn_aux(std::function<void()> fn) {
        std::lock_guard<std::mutex> lk(state_mutex_);
        if (!state_.running || state_.disposed) {
            return;
        }
        state_.aux_tasks.emplace_back(std::move(fn));
    }

    // ---- inbound GATT (BLE) ----------------------------------------------

    std::optional<std::vector<uint8_t>> on_gatt_write(const std::vector<uint8_t>& packet,
                                                      const CancellationToken& ct) {
        if (packet.empty() || ct.is_cancelled()) {
            return std::nullopt;
        }
        startup_log_write("rx_gatt_write");

        std::unique_lock<std::mutex> ble_lk(ble_mutex_);
        if (ct.is_cancelled()) {
            return std::nullopt;
        }

        std::optional<std::vector<uint8_t>> reply;
        bool p2p_query = false;
        std::optional<std::vector<uint8_t>> p2p_context32;

        try {
            fenxiang::protocol::CcmpControlFrame frame(
                0, fenxiang::protocol::CcmpFrame(0, {}), {});
            bool decoded_ok = true;
            try {
                frame = fenxiang::protocol::decode_control_frame(packet);
            } catch (const fenxiang::protocol::ProtocolError& pe) {
                if (pe.kind() == fenxiang::protocol::ProtocolError::Kind::Ccmp ||
                    pe.kind() == fenxiang::protocol::ProtocolError::Kind::Incomplete) {
                    decoded_ok = false;
                } else {
                    throw;
                }
            }

            if (decoded_ok) {
                if (is_receive_initial_query(frame)) {
                    {
                        std::lock_guard<std::mutex> lk(state_mutex_);
                        state_.ble_handshake = new_handshake_from_state(state_);
                    }
                    touch_go_activity();
                    begin_preheat_go();
                }

                std::optional<fenxiang::protocol::ReceiveHandshake> handshake;
                {
                    std::lock_guard<std::mutex> lk(state_mutex_);
                    if (!state_.ble_handshake.has_value()) {
                        state_.ble_handshake = new_handshake_from_state(state_);
                    }
                    handshake = std::move(state_.ble_handshake);
                    state_.ble_handshake.reset();
                }

                if (frame.header == 4 &&
                    (frame.metadata.kind == 2 || frame.metadata.kind == 0)) {
                    p2p_query = true;
                    p2p_context32 = handshake->context32();
                    if (!p2p_context32.has_value()) {
                        std::lock_guard<std::mutex> lk(state_mutex_);
                        state_.ble_handshake = std::move(handshake);
                        return std::nullopt;
                    }
                    (void)handshake->decode_payload(packet);
                } else {
                    std::vector<uint8_t> sender8 = random_bytes(8);
                    try {
                        std::vector<uint8_t> resp = handshake->respond(packet, sender8);
                        std::string phase = handshake->phase();
                        reply = std::move(resp);
                        raise_status("BLE 握手阶段: " + phase);
                        startup_log_write("rx_ble_phase:" + phase);
                    } catch (...) {
                        std::lock_guard<std::mutex> lk(state_mutex_);
                        state_.ble_handshake = std::move(handshake);
                        throw;
                    }
                }

                std::lock_guard<std::mutex> lk(state_mutex_);
                state_.ble_handshake = std::move(handshake);
            }
        } catch (...) {
            ServiceEngineError err = convert_exception(std::current_exception());
            startup_log_write("rx_err:" + err.type_name());
            return std::nullopt;
        }

        ble_lk.unlock();

        if (p2p_query) {
            if (!ensure_go_ready(&ct)) {
                startup_log_write("rx_go_start_failed");
                return std::nullopt;
            }
            std::optional<fenxiang::radio::WifiDirectGoCredentials> credentials;
            std::shared_ptr<SharedSocket> listener;
            {
                std::lock_guard<std::mutex> lk(state_mutex_);
                credentials = state_.go_credentials;
                listener = state_.control_listener;
            }
            if (!credentials.has_value() || !listener || listener->port == 0) {
                startup_log_write("rx_go_start_failed");
                return std::nullopt;
            }
            int port = static_cast<int>(listener->port);
            raise_status("已收到 P2P 查询，回发本机 GO 信息");
            startup_log_write("rx_go_offered");
            std::vector<uint8_t> context =
                p2p_context32.has_value() ? *p2p_context32 : std::vector<uint8_t>{};
            try {
                std::vector<uint8_t> ssid_bytes(credentials->ssid().begin(),
                                                credentials->ssid().end());
                std::vector<uint8_t> pass_bytes(credentials->passphrase().begin(),
                                                credentials->passphrase().end());
                std::vector<uint8_t> mac6(credentials->mac6().begin(),
                                          credentials->mac6().end());
                reply = fenxiang::protocol::encode_go_info_request(
                    ssid_bytes, pass_bytes, mac6, credentials->ipv4(),
                    static_cast<int>(credentials->channel()), port, context, random_bytes(16));
            } catch (...) {
                ServiceEngineError err = convert_exception(std::current_exception());
                startup_log_write("rx_err:" + err.type_name());
                return std::nullopt;
            }
        }

        return reply;
    }

    void begin_preheat_go() {
        auto self = shared_from_this();
        spawn_aux([self]() { (void)self->ensure_go_ready(nullptr); });
    }

    bool ensure_go_ready(const CancellationToken* ct) {
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (state_.go_credentials.has_value() && state_.control_listener != nullptr) {
                state_.last_go_activity_ms = now_ms();
                return true;
            }
        }

        bool disposed = false;
        bool running = false;
        std::optional<CancellationToken> lifetime;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            disposed = state_.disposed;
            running = state_.running;
            lifetime = state_.lifetime;
        }
        if (disposed || !running || !lifetime.has_value()) {
            return false;
        }

        for (;;) {
            std::shared_ptr<GoStartWaiter> existing_waiter;
            {
                std::lock_guard<std::mutex> lk(state_mutex_);
                if (state_.go_credentials.has_value() && state_.control_listener != nullptr) {
                    state_.last_go_activity_ms = now_ms();
                    return true;
                }
                existing_waiter = state_.go_start_waiter;
            }
            if (existing_waiter) {
                auto res = existing_waiter->wait(ct, lifetime ? &(*lifetime) : nullptr);
                return res.value_or(false);
            }

            if (ct != nullptr && ct->is_cancelled()) {
                return false;
            }
            std::unique_lock<std::mutex> go_lk(go_mutex_);
            if (ct != nullptr && ct->is_cancelled()) {
                return false;
            }

            std::shared_ptr<GoStartWaiter> waiter;
            {
                std::lock_guard<std::mutex> lk(state_mutex_);
                if (state_.go_credentials.has_value() && state_.control_listener != nullptr) {
                    state_.last_go_activity_ms = now_ms();
                    return true;
                }
                if (state_.go_start_waiter) {
                    waiter = state_.go_start_waiter;
                } else {
                    if (!state_.active_config.has_value() || !state_.lifetime.has_value()) {
                        return false;
                    }
                    fenxiang::AppConfig cfg = *state_.active_config;
                    CancellationToken life_tok = *state_.lifetime;
                    state_.go_generation += 1;
                    int64_t session_gen = state_.go_generation;
                    CancellationToken session_token = life_tok.child();
                    waiter = std::make_shared<GoStartWaiter>();
                    state_.go_session_token = session_token;
                    state_.go_start_waiter = waiter;

                    auto self = shared_from_this();
                    if (state_.go_start_handle.joinable()) {
                        // Previous completed start thread; detach/join safely.
                        state_.go_start_handle.detach();
                    }
                    state_.go_start_handle = std::thread(
                        [self, session_gen, cfg, session_token, waiter]() {
                            bool ok = self->start_go_session_core(session_gen, cfg, session_token);
                            waiter->set(ok);
                        });
                }
            }
            go_lk.unlock();

            if (waiter) {
                auto res = waiter->wait(ct, lifetime ? &(*lifetime) : nullptr);
                return res.value_or(false);
            }
        }
    }

    bool go_session_stale(const CancellationToken& token, int64_t session_gen) const {
        if (token.is_cancelled()) {
            return true;
        }
        std::lock_guard<std::mutex> lk(state_mutex_);
        return state_.go_generation != session_gen || !state_.running || state_.disposed;
    }

    bool start_go_session_core(int64_t session_gen, const fenxiang::AppConfig& config,
                               const CancellationToken& session_token) {
        if (go_session_stale(session_token, session_gen)) {
            return false;
        }

        auto host = std::make_unique<fenxiang::radio::WifiDirectGoHost>();
        std::optional<fenxiang::radio::WifiDirectGoCredentials> credentials;
        try {
            credentials = host->start(GO_START_TIMEOUT);
        } catch (...) {
            startup_log_write("rx_go_start_err:RadioException");
            host->dispose();
            return false;
        }

        if (go_session_stale(session_token, session_gen)) {
            host->dispose();
            return false;
        }

        startup_log_write("go_backend:" + host->active_backend());

        std::shared_ptr<SharedSocket> listener;
        try {
            listener = bind_tcp_listener(credentials->ipv4());
        } catch (...) {
            startup_log_write("rx_go_start_err:SocketException");
            host->dispose();
            return false;
        }

        bool started = false;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (go_session_stale_locked(session_token, session_gen)) {
                started = false;
            } else {
                state_.go_host = std::move(host);
                state_.go_credentials = std::move(credentials);
                state_.control_listener = listener;
                state_.last_go_activity_ms = now_ms();

                auto self = shared_from_this();
                state_.accept_task = std::thread([self, listener, config, session_gen,
                                                  session_token]() {
                    self->accept_loop(listener, config, session_gen, session_token);
                });
                state_.watchdog_task = std::thread([self, session_gen, session_token]() {
                    self->go_idle_watchdog_loop(session_gen, session_token);
                });
                started = true;
            }
        }

        if (!started && host) {
            host->dispose();
        }

        std::lock_guard<std::mutex> lk(state_mutex_);
        if (state_.go_generation == session_gen) {
            state_.go_start_waiter.reset();
            if (!started) {
                state_.go_session_token.reset();
            }
        }
        return started;
    }

    bool go_session_stale_locked(const CancellationToken& token, int64_t session_gen) const {
        if (token.is_cancelled()) return true;
        return state_.go_generation != session_gen || !state_.running || state_.disposed;
    }

    // ---- inbound TCP control connections --------------------------------

    void accept_loop(const std::shared_ptr<SharedSocket>& listener,
                     const fenxiang::AppConfig& config, int64_t go_generation,
                     const CancellationToken& ct) {
        for (;;) {
            if (ct.is_cancelled()) {
                return;
            }
            SOCKET sock = listener->get();
            if (sock == INVALID_SOCKET) {
                return;
            }
            fd_set fds;
            FD_ZERO(&fds);
            FD_SET(sock, &fds);
            timeval tv{};
            tv.tv_sec = 0;
            tv.tv_usec = 50'000;
            int rc = ::select(0, &fds, nullptr, nullptr, &tv);
            if (rc < 0) {
                return;
            }
            if (rc == 0) {
                continue;
            }
            sockaddr_in peer{};
            int peer_len = sizeof(peer);
            SOCKET client = ::accept(sock, reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (client == INVALID_SOCKET) {
                int err = ::WSAGetLastError();
                if (err == WSAEINTR || err == WSAEWOULDBLOCK) continue;
                return;
            }

            OwnedSocket accepted(client);
            auto self = shared_from_this();
            {
                std::lock_guard<std::mutex> lk(state_mutex_);
                state_.active_control_connections += 1;
                state_.last_go_activity_ms = now_ms();
                state_.control_tasks.emplace_back(
                    [self, s = std::move(accepted), config, go_generation, ct]() mutable {
                        self->handle_control_connection(std::move(s), config, go_generation, ct);
                    });
            }
            startup_log_write("rx_tcp_accepted");
        }
    }

    void handle_control_connection(OwnedSocket stream, const fenxiang::AppConfig& config,
                                   int64_t go_generation, const CancellationToken& ct) {
        try {
            sockaddr_in peer{};
            int peer_len = sizeof(peer);
            if (::getpeername(stream.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len) == 0 &&
                peer.sin_family == AF_INET) {
                TcpControlChannel channel(std::move(stream));
                bool channel_query_replied = false;

                for (int index = 0; index < 8; index++) {
                    if (ct.is_cancelled()) break;
                    std::vector<uint8_t> raw = channel.read(ct);
                    auto frame = fenxiang::protocol::decode_control_frame(raw);
                    touch_go_activity();

                    if (frame.header == 33) {
                        startup_log_write("rx_ap_disconnect");
                        schedule_advertising_refresh();
                        schedule_go_shutdown_after_transfer(go_generation);
                        break;
                    }

                    if (frame.header == 4) {
                        handle_socket_request(channel, raw, config, ct);
                        continue;
                    }

                    if (frame.header != 0 || frame.metadata.kind != 0 ||
                        !frame.metadata.body.empty()) {
                        throw ServiceEngineError::from_protocol(
                            fenxiang::protocol::unsupported_error(
                                "Only the captured plaintext TCP channel query is supported"));
                    }

                    if (channel_query_replied) {
                        throw ServiceEngineError::from_protocol(
                            fenxiang::protocol::unsupported_error("Repeated TCP channel query"));
                    }

                    std::vector<uint8_t> summary6;
                    {
                        std::lock_guard<std::mutex> lk(state_mutex_);
                        if (!state_.summary6.has_value()) {
                            throw ServiceEngineError::invalid_operation(
                                "Local summary is not loaded.");
                        }
                        summary6 = *state_.summary6;
                    }
                    std::vector<uint8_t> reply = build_tcp_channel_response(frame, summary6);
                    channel.write(reply, ct);
                    channel_query_replied = true;
                    startup_log_write("rx_tcp_query_ok");
                    raise_status("TCP 通道查询已应答");
                }
            }
        } catch (...) {
            ServiceEngineError err = convert_exception(std::current_exception());
            if (!err.is_cancelled() && !ct.is_cancelled()) {
                startup_log_write("rx_err:" + err.type_name() + ":" + err.message());
                raise_status("控制连接结束: " + safe_code_receive(err));
            }
        }

        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (state_.active_control_connections > 0) {
                state_.active_control_connections -= 1;
            }
            state_.last_go_activity_ms = now_ms();
        }
        schedule_go_shutdown_after_transfer(go_generation);
    }

    void handle_socket_request(TcpControlChannel& channel, const std::vector<uint8_t>& raw,
                               const fenxiang::AppConfig& config, const CancellationToken& ct) {
        fenxiang::AuthKeyBundle auth3;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (!state_.auth3.has_value()) {
                throw ServiceEngineError::invalid_operation("Auth3 is not loaded.");
            }
            auth3 = *state_.auth3;
        }

        fenxiang::protocol::SocketRequest request;
        {
            auto responder = fenxiang::protocol::SocketRequestResponder::with_options(
                auth3, std::nullopt, std::nullopt, true);
            request = responder.consume_request(raw);
        }

        std::string tag(request.tag.begin(), request.tag.end());
        bool is_command = false;
        if (tag == "DTCP:Cmd") {
            is_command = true;
        } else if (tag == "DTCP:Data") {
            is_command = false;
        } else {
            throw ServiceEngineError::from_protocol(fenxiang::protocol::unsupported_error(
                "Socket request tag is not DTCP:Cmd or DTCP:Data"));
        }

        startup_log_write(is_command ? "rx_socket_cmd" : "rx_socket_data");

        std::shared_ptr<ActiveBatch> batch;
        if (is_command) {
            batch = replace_active_batch();
        } else {
            batch = get_active_batch();
            if (!batch) {
                throw ServiceEngineError::from_protocol(
                    fenxiang::protocol::unsupported_error("DTCP:Data arrived before DTCP:Cmd"));
            }
        }

        auto listener = create_channel_listener();
        int port = static_cast<int>(listener->port);

        auto self = shared_from_this();
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            state_.channel_tasks.emplace_back([self, listener, is_command, batch, config, ct]() {
                self->accept_channel(listener, is_command, batch, config, ct);
            });
        }

        auto responder = fenxiang::protocol::SocketRequestResponder::with_options(
            auth3, std::nullopt, std::nullopt, true);
        std::vector<uint8_t> ready = responder.build_ready_reply(request, port, "plaintext");
        channel.write(ready, ct);
        raise_status(is_command ? "DTCP 命令端口已下发" : "DTCP 数据端口已下发");
    }

    std::shared_ptr<SharedSocket> create_channel_listener() {
        std::string ipv4;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (!state_.go_credentials.has_value()) {
                throw ServiceEngineError::invalid_operation(
                    "The Wi-Fi Direct GO is not running.");
            }
            ipv4 = state_.go_credentials->ipv4();
        }
        auto listener = bind_tcp_listener(ipv4);
        std::lock_guard<std::mutex> lk(state_mutex_);
        state_.channel_listeners.push_back(listener);
        return listener;
    }

    // ---- inbound business channels ---------------------------------------

    void accept_channel(const std::shared_ptr<SharedSocket>& listener, bool is_command,
                        const std::shared_ptr<ActiveBatch>& batch,
                        const fenxiang::AppConfig& config, const CancellationToken& ct) {
        try {
            auto deadline = std::chrono::steady_clock::now() + CHANNEL_ACCEPT_TIMEOUT;
            OwnedSocket stream;
            for (;;) {
                if (ct.is_cancelled()) {
                    throw ServiceEngineError::cancelled();
                }
                SOCKET sock = listener->get();
                if (sock == INVALID_SOCKET) {
                    throw ServiceEngineError::cancelled();
                }
                auto now = std::chrono::steady_clock::now();
                if (now >= deadline) {
                    throw ServiceEngineError::cancelled();
                }
                auto remaining =
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
                auto slice = (std::min)(remaining, std::chrono::milliseconds(50));
                fd_set fds;
                FD_ZERO(&fds);
                FD_SET(sock, &fds);
                timeval tv{};
                tv.tv_sec = static_cast<long>(slice.count() / 1000);
                tv.tv_usec = static_cast<long>((slice.count() % 1000) * 1000);
                int rc = ::select(0, &fds, nullptr, nullptr, &tv);
                if (rc < 0) {
                    int err = ::WSAGetLastError();
                    if (err == WSAEINTR) continue;
                    throw ServiceEngineError::io("Channel accept select failed: WSA " +
                                                 std::to_string(err));
                }
                if (rc == 0) continue;

                sockaddr_in peer{};
                int peer_len = sizeof(peer);
                SOCKET client = ::accept(sock, reinterpret_cast<sockaddr*>(&peer), &peer_len);
                if (client == INVALID_SOCKET) {
                    int err = ::WSAGetLastError();
                    if (err == WSAEINTR || err == WSAEWOULDBLOCK) continue;
                    throw ServiceEngineError::io("Channel accept failed: WSA " +
                                                 std::to_string(err));
                }
                stream = OwnedSocket(client);
                break;
            }

            startup_log_write(is_command ? "rx_dtcp_cmd_accepted" : "rx_dtcp_data_accepted");
            if (is_command) {
                run_command_channel(std::move(stream), batch, ct);
            } else {
                run_data_channel(std::move(stream), batch, config, ct);
            }
        } catch (...) {
            ServiceEngineError err = convert_exception(std::current_exception());
            batch->cancel();
            if (!err.is_cancelled() && err.kind() != ServiceEngineError::Kind::Timeout &&
                !ct.is_cancelled()) {
                std::string detail;
                if (err.kind() == ServiceEngineError::Kind::Dtcp ||
                    err.kind() == ServiceEngineError::Kind::Dfile) {
                    detail = ":" + err.message();
                }
                startup_log_write("rx_err:" + err.type_name() + detail);
                raise_status("接收通道失败: " + safe_code_receive(err));
            }
        }

        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            auto& vec = state_.channel_listeners;
            vec.erase(std::remove(vec.begin(), vec.end(), listener), vec.end());
        }
        listener->close();
    }

    void run_command_channel(OwnedSocket stream, const std::shared_ptr<ActiveBatch>& batch,
                             const CancellationToken& ct) {
        auto receiver = fenxiang::protocol::DtcpCommandReceiver::with_read_timeout(
            stream.release(), DTCP_READ_TIMEOUT_MS);
        (void)receiver.respond_version(fenxiang::protocol::DTCP_VERSION_600_LINE);
        startup_log_write("rx_dtcp_ver_ok");
        std::vector<uint8_t> session = receiver.send_session(build_session_token());
        startup_log_write("rx_dtcp_sess_sent");
        batch->session.try_set(std::move(session));
        raise_status("DTCP 命令通道已建立，等待文件预览");

        (void)batch->preview.wait_with_timeout(PREVIEW_WAIT_TIMEOUT, ct);

        receiver.acknowledge_preview();
        startup_log_write("rx_dtcp_confirm");
        (void)receiver.receive_dfile_request();
        int32_t udp_port = batch->udp_port.wait_with_timeout(UDP_PORT_WAIT_TIMEOUT, ct);
        receiver.send_dfile_negotiate(udp_port);
        receiver.send_dfile_start_ok();
        startup_log_write("rx_dfile_negotiated");
        raise_status("DFile 接收已应答，等待数据传输");

        (void)batch->dfile.wait(ct);

        receiver.send_dfile_percent100();
        try {
            receiver.send_dfile_finish_ok();
        } catch (...) {
            // Best-effort post-percent finish notification.
        }
        receiver.try_respond_to_peer_finish(1500);
        raise_status("已发送 DfilePercent#100");

        clear_batch(batch);
    }

    void run_data_channel(OwnedSocket stream, const std::shared_ptr<ActiveBatch>& batch,
                          const fenxiang::AppConfig& config, const CancellationToken& ct) {
        std::string ipv4;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (!state_.go_credentials.has_value()) {
                throw ServiceEngineError::invalid_operation(
                    "The Wi-Fi Direct GO is not running.");
            }
            ipv4 = state_.go_credentials->ipv4();
        }

        if (!ensure_wsa_startup()) {
            throw ServiceEngineError::network("WSAStartup failed");
        }
        in_addr local_addr{};
        if (::inet_pton(AF_INET, ipv4.c_str(), &local_addr) != 1) {
            throw ServiceEngineError::invalid_operation("The GO IPv4 address is invalid.");
        }
        SOCKET udp_raw = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (udp_raw == INVALID_SOCKET) {
            throw ServiceEngineError::network("UDP socket() failed: WSA " +
                                              std::to_string(::WSAGetLastError()));
        }
        OwnedSocket udp_guard(udp_raw);
        sockaddr_in bind_addr{};
        bind_addr.sin_family = AF_INET;
        bind_addr.sin_addr = local_addr;
        bind_addr.sin_port = 0;
        if (::bind(udp_raw, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) ==
            SOCKET_ERROR) {
            throw ServiceEngineError::io("UDP bind() failed: WSA " +
                                         std::to_string(::WSAGetLastError()));
        }
        sockaddr_in bound{};
        int bound_len = sizeof(bound);
        if (::getsockname(udp_raw, reinterpret_cast<sockaddr*>(&bound), &bound_len) ==
            SOCKET_ERROR) {
            throw ServiceEngineError::io("UDP getsockname() failed: WSA " +
                                         std::to_string(::WSAGetLastError()));
        }
        int32_t udp_port = static_cast<int32_t>(::ntohs(bound.sin_port));
        batch->udp_port.try_set(udp_port);

        std::vector<uint8_t> session = batch->session.wait_with_timeout(PREVIEW_WAIT_TIMEOUT, ct);

        auto data_receiver = fenxiang::protocol::DtcpDataReceiver::with_read_timeout(
            stream.release(), DTCP_READ_TIMEOUT_MS);
        auto frame = data_receiver.receive_preview(session);
        batch->preview.try_set(frame.preview);
        raise_status("已收到文件预览，开始自动接收全部文件");

        std::string target_directory = config.save_directory;
        std::error_code ec;
        fs::create_directories(fs::path(wide_from_utf8(target_directory)), ec);
        if (ec) {
            throw ServiceEngineError::io(ec.message());
        }

        fenxiang::protocol::DfileUdpReceiver receiver(
            udp_guard.release(), target_directory, DFILE_READ_TIMEOUT_MS, 5000);
        fenxiang::protocol::DfileReceiveResult result = receiver.receive_files();
        batch->dfile.try_set(result);
        publish_batch(result);
    }

    void publish_batch(const fenxiang::protocol::DfileReceiveResult& result) {
        startup_log_write("rx_dfile_done");
        touch_go_activity();
        schedule_advertising_refresh();
        int64_t generation = 0;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            generation = state_.go_generation;
        }
        schedule_go_shutdown_after_transfer(generation);

        ReceivedBatchResult batch = received_batch_from_result(result);
        raise_status("已自动接收 " + std::to_string(batch.file_count) + " 个文件");

        ShareReceiveEngine::FilesReceivedCallback handler;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            handler = state_.on_files_received;
        }
        if (handler) {
            try {
                handler(std::move(batch));
            } catch (...) {
                // Best-effort notification callback.
            }
        }
    }

    // ---- batch bookkeeping -----------------------------------------------

    std::shared_ptr<ActiveBatch> replace_active_batch() {
        auto batch = std::make_shared<ActiveBatch>();
        std::shared_ptr<ActiveBatch> previous;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            previous = std::move(state_.active_batch);
            state_.active_batch = batch;
        }
        if (previous) {
            previous->cancel();
        }
        return batch;
    }

    std::shared_ptr<ActiveBatch> get_active_batch() const {
        std::lock_guard<std::mutex> lk(state_mutex_);
        return state_.active_batch;
    }

    void clear_batch(const std::shared_ptr<ActiveBatch>& batch) {
        std::lock_guard<std::mutex> lk(state_mutex_);
        if (state_.active_batch == batch) {
            state_.active_batch.reset();
        }
    }

    // ---- teardown --------------------------------------------------------

    void schedule_go_shutdown_after_transfer(int64_t generation) {
        std::optional<CancellationToken> token;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            token = state_.lifetime;
        }
        if (!token.has_value()) {
            return;
        }
        auto self = shared_from_this();
        CancellationToken tok = *token;
        spawn_aux([self, generation, tok]() {
            if (tok.wait_for(std::chrono::milliseconds(POST_TRANSFER_GO_GRACE_MS))) {
                return;
            }
            bool should_stop = false;
            {
                std::lock_guard<std::mutex> lk(self->state_mutex_);
                if (self->state_.running && !self->state_.disposed &&
                    self->state_.go_generation == generation &&
                    self->state_.active_control_connections == 0 &&
                    self->state_.active_batch == nullptr &&
                    (now_ms() - self->state_.last_go_activity_ms >= POST_TRANSFER_GO_GRACE_MS)) {
                    should_stop = true;
                }
            }
            if (should_stop) {
                self->stop_go_session(generation, "transfer_done");
            }
        });
    }

    void go_idle_watchdog_loop(int64_t generation, const CancellationToken& session_ct) {
        for (;;) {
            if (session_ct.wait_for(std::chrono::seconds(2)) || session_ct.is_cancelled()) {
                return;
            }
            int action = 0;
            {
                std::lock_guard<std::mutex> lk(state_mutex_);
                if (state_.go_generation != generation || !state_.running || state_.disposed) {
                    action = 2;
                } else if (state_.active_control_connections != 0 ||
                           state_.active_batch != nullptr) {
                    action = 1;
                } else if (now_ms() - state_.last_go_activity_ms < GO_IDLE_TIMEOUT_MS) {
                    action = 1;
                } else {
                    action = 0;
                }
            }
            if (action == 2) return;
            if (action == 1) continue;
            stop_go_session(generation, "idle_timeout");
            return;
        }
    }

    void stop_go_session(int64_t expected_generation, const std::string& reason) {
        const bool force = expected_generation < 0;
        std::lock_guard<std::mutex> go_lk(go_mutex_);

        std::optional<CancellationToken> session_token;
        std::shared_ptr<GoStartWaiter> start_waiter;
        std::thread start_handle;
        std::thread accept_task;
        std::thread watchdog_task;
        std::shared_ptr<SharedSocket> control_listener;
        std::unique_ptr<fenxiang::radio::WifiDirectGoHost> host;
        std::vector<std::shared_ptr<SharedSocket>> channel_listeners;
        std::vector<std::thread> channel_tasks;
        std::vector<std::thread> control_tasks;

        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (!force) {
                bool has_active = (state_.go_host != nullptr ||
                                   state_.control_listener != nullptr ||
                                   state_.go_start_waiter != nullptr);
                if (state_.go_generation != expected_generation ||
                    state_.active_control_connections != 0 || state_.active_batch != nullptr ||
                    !has_active) {
                    return;
                }
            }

            bool had_session = (state_.go_host != nullptr ||
                                state_.control_listener != nullptr ||
                                state_.go_start_waiter != nullptr ||
                                state_.go_session_token.has_value());
            if (!had_session) {
                return;
            }

            state_.go_generation += 1;
            state_.go_credentials.reset();
            session_token = std::move(state_.go_session_token);
            state_.go_session_token.reset();
            start_waiter = std::move(state_.go_start_waiter);
            start_handle = std::move(state_.go_start_handle);
            accept_task = std::move(state_.accept_task);
            watchdog_task = std::move(state_.watchdog_task);
            control_listener = std::move(state_.control_listener);
            host = std::move(state_.go_host);
            channel_listeners = std::move(state_.channel_listeners);
            channel_tasks = std::move(state_.channel_tasks);
            control_tasks = std::move(state_.control_tasks);
        }

        if (session_token.has_value()) {
            session_token->cancel();
        }
        if (start_waiter) {
            start_waiter->set(false);
        }
        if (control_listener) {
            control_listener->close();
        }
        for (const auto& listener : channel_listeners) {
            if (listener) listener->close();
        }
        if (host) {
            host->stop();
            host->dispose();
        }

        join_or_detach(accept_task);
        if (reason != "idle_timeout") {
            join_or_detach(watchdog_task);
        } else {
            if (watchdog_task.joinable()) {
                watchdog_task.detach();
            }
        }
        join_or_detach(start_handle);
        for (auto& t : channel_tasks) {
            join_or_detach(t);
        }
        for (auto& t : control_tasks) {
            join_or_detach(t);
        }

        startup_log_write("rx_go_stopped:" + reason);
        bool still_running = false;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            still_running = state_.running && !state_.disposed;
        }
        if (still_running) {
            raise_status("正在接收（自动接收全部入站分享）");
        }
    }

    // ---- helpers ---------------------------------------------------------

    void advertising_keepalive_loop(const CancellationToken& ct) {
        for (;;) {
            if (ct.wait_for(ADVERTISING_KEEPALIVE_INTERVAL) || ct.is_cancelled()) {
                return;
            }
            {
                std::lock_guard<std::mutex> lk(state_mutex_);
                if (!state_.running || state_.disposed) {
                    return;
                }
                if (state_.active_batch != nullptr) {
                    continue;
                }
            }

            std::unique_lock<std::mutex> lc_lk(lifecycle_mutex_, std::try_to_lock);
            if (!lc_lk.owns_lock()) {
                continue;
            }
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (!state_.running || state_.disposed || !state_.last_adv_config.has_value()) {
                return;
            }
            if (state_.active_batch != nullptr) {
                continue;
            }
            bool kept_alive =
                state_.advertiser ? state_.advertiser->try_keepalive() : false;
            if (!kept_alive) {
                if (state_.advertiser) {
                    state_.advertiser->dispose();
                    state_.advertiser.reset();
                }
                auto next = std::make_unique<fenxiang::radio::AdaptiveBleAdvertiser>();
                try {
                    next->start(*state_.last_adv_config);
                    state_.advertiser = std::move(next);
                    startup_log_write("rx_adv_keepalive_rebuilt");
                } catch (...) {
                    next->dispose();
                }
            }
        }
    }

    void schedule_advertising_refresh() {
        std::optional<CancellationToken> tok;
        {
            std::lock_guard<std::mutex> lk(state_mutex_);
            tok = state_.lifetime;
        }
        if (!tok.has_value()) {
            return;
        }
        auto self = shared_from_this();
        CancellationToken life = *tok;
        spawn_aux([self, life]() {
            if (life.wait_for(std::chrono::milliseconds(300))) {
                return;
            }
            std::unique_lock<std::mutex> lc_lk(self->lifecycle_mutex_, std::try_to_lock);
            if (!lc_lk.owns_lock()) {
                return;
            }
            std::lock_guard<std::mutex> lk(self->state_mutex_);
            if (!self->state_.running || self->state_.disposed ||
                !self->state_.last_adv_config.has_value()) {
                return;
            }
            bool kept_alive =
                self->state_.advertiser ? self->state_.advertiser->try_keepalive() : false;
            if (kept_alive) {
                startup_log_write("rx_adv_refreshed");
            } else {
                if (self->state_.advertiser) {
                    self->state_.advertiser->dispose();
                    self->state_.advertiser.reset();
                }
                auto next = std::make_unique<fenxiang::radio::AdaptiveBleAdvertiser>();
                try {
                    next->start(*self->state_.last_adv_config);
                    self->state_.advertiser = std::move(next);
                    startup_log_write("rx_adv_refreshed");
                } catch (...) {
                    next->dispose();
                }
            }
        });
    }
};

// ---------------------------------------------------------------------------
// ShareReceiveEngine
// ---------------------------------------------------------------------------

struct ShareReceiveEngine::Impl {
    std::shared_ptr<ReceiveCore> core;

    explicit Impl(const std::optional<std::string>& data_directory)
        : core(std::make_shared<ReceiveCore>(data_directory)) {}

    ~Impl() {
        if (core) {
            core->dispose();
        }
    }
};

ShareReceiveEngine::ShareReceiveEngine(const std::optional<std::string>& data_directory)
    : impl_(std::make_unique<Impl>(data_directory)) {}

ShareReceiveEngine::~ShareReceiveEngine() = default;
ShareReceiveEngine::ShareReceiveEngine(ShareReceiveEngine&&) noexcept = default;
ShareReceiveEngine& ShareReceiveEngine::operator=(ShareReceiveEngine&&) noexcept = default;

bool ShareReceiveEngine::is_running() const {
    return impl_->core->is_running();
}

std::string ShareReceiveEngine::status_text() const {
    return impl_->core->status_text();
}

void ShareReceiveEngine::set_on_files_received(FilesReceivedCallback handler) {
    impl_->core->set_on_files_received(std::move(handler));
}

void ShareReceiveEngine::set_on_status_changed(StatusChangedCallback handler) {
    impl_->core->set_on_status_changed(std::move(handler));
}

void ShareReceiveEngine::start(const fenxiang::AppConfig& config, const CancellationToken& ct) {
    impl_->core->start(config, ct);
}

void ShareReceiveEngine::stop() {
    impl_->core->stop();
}

void ShareReceiveEngine::dispose() {
    impl_->core->dispose();
}

}  // namespace service
}  // namespace fenxiang
