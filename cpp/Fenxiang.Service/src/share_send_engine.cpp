#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include "fenxiang/service/share_send_engine.h"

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
#include "fenxiang/radio/ble_gatt_client.h"
#include "fenxiang/radio/ble_scanner.h"
#include "fenxiang/radio/bluetooth_adapter.h"
#include "fenxiang/radio/error.h"
#include "fenxiang/radio/wifi_direct.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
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
#include <utility>
#include <vector>

namespace fenxiang {
namespace service {

namespace {

namespace fs = std::filesystem;

constexpr auto WAKE_DELAY = std::chrono::milliseconds(400);
constexpr auto DEFAULT_SCAN_TIMEOUT = std::chrono::seconds(8);
constexpr auto GO_START_TIMEOUT = std::chrono::seconds(90);
constexpr auto GATT_CONNECT_TIMEOUT = std::chrono::seconds(30);
constexpr auto BLE_EXCHANGE_TIMEOUT = std::chrono::seconds(30);
constexpr auto TCP_ACCEPT_TIMEOUT = std::chrono::seconds(60);
constexpr auto DTCP_OPERATION_TIMEOUT = std::chrono::seconds(60);
constexpr auto DTCP_600_FIXED_PORT_TIMEOUT = std::chrono::seconds(30);
constexpr auto DFILE_PERCENT_TIMEOUT = std::chrono::seconds(300);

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

std::string trim_copy(const std::string& s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) b++;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) e--;
    return s.substr(b, e - b);
}

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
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

void emit_status(const ShareSendEngine::StatusCallback& on_status, const std::string& message) {
    if (on_status) {
        on_status(message);
    }
}

void delay_ct(std::chrono::milliseconds duration, const CancellationToken& ct) {
    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }
    if (ct.wait_for(duration)) {
        throw ServiceEngineError::cancelled();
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

struct AdvertiserGuard {
    std::optional<fenxiang::radio::AdaptiveBleAdvertiser> adv;
    ~AdvertiserGuard() {
        if (adv.has_value()) {
            adv->stop();
            adv->dispose();
        }
    }
};

struct GattClientGuard {
    std::optional<fenxiang::radio::BleGattShareClient> client;
    ~GattClientGuard() {
        if (client.has_value()) {
            client->dispose();
        }
    }
};

struct GoHostGuard {
    std::optional<fenxiang::radio::WifiDirectGoHost> host;
    ~GoHostGuard() {
        if (host.has_value()) {
            host->dispose();
        }
    }
};

struct SessionMaterial {
    fenxiang::LocalIdentityStore identity;
    fenxiang::AuthKeyBundle auth3;
    std::vector<uint8_t> summary6;
};

SessionMaterial load_material(const std::optional<std::string>& data_directory,
                              const fenxiang::AppConfig& config, const CancellationToken& ct) {
    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }
    fenxiang::LocalIdentityStore identity =
        fenxiang::LocalIdentityStore::load_or_create(data_directory);
    std::string key_path =
        config.auth3_key_path.has_value() ? trim_copy(*config.auth3_key_path) : std::string();
    std::error_code ec;
    if (key_path.empty() || !fs::is_regular_file(fs::path(wide_from_utf8(key_path)), ec) || ec) {
        std::vector<std::string> candidates;
        if (data_directory.has_value() && !trim_copy(*data_directory).empty()) {
            candidates.push_back(fenxiang::SharedDataPaths::auth_key_path(*data_directory));
        }
        candidates.push_back(fenxiang::SharedDataPaths::auth_key_path(
            fenxiang::SharedDataPaths::default_program_data_dir()));
        for (const auto& cand : candidates) {
            if (!cand.empty() && fs::is_regular_file(fs::path(wide_from_utf8(cand)), ec) && !ec) {
                key_path = cand;
                break;
            }
        }
    }
    if (key_path.empty()) {
        throw ServiceEngineError::invalid_operation(
            "No external Auth3 key file path is configured");
    }
    fenxiang::AuthKeyBundle auth3 = fenxiang::AuthKeyLoader::load_key_bundle(key_path);
    std::array<uint8_t, 6> mac6_arr = fenxiang::radio::get_local_bluetooth_mac6();
    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }
    std::vector<uint8_t> mac6(mac6_arr.begin(), mac6_arr.end());
    std::vector<uint8_t> summary6 = transform_summary(mac6, auth3);
    return SessionMaterial{std::move(identity), std::move(auth3), std::move(summary6)};
}

fenxiang::protocol::BleAdvertisementConfig build_advertisement(
    const SessionMaterial& material, const fenxiang::AppConfig& config, bool active_wake) {
    std::string device_name = fenxiang::AppConfig::sanitize_device_name(
        config.device_name, fenxiang::MAX_DEVICE_NAME_UTF8_BYTES);
    return fenxiang::protocol::build_config(material.summary6, device_name,
                                            material.identity.public_spki(), active_wake);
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
        if (rc > 0) {
            return true;
        }
        if (rc < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAEINTR) {
                continue;
            }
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
        if (rc > 0) {
            return true;
        }
        if (rc < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAEINTR) {
                continue;
            }
            throw ServiceEngineError::network("WSA select failed: " + std::to_string(err));
        }
    }
}

class TcpControlChannel {
public:
    explicit TcpControlChannel(SOCKET socket)
        : socket_(socket), decoder_(65536, 128) {}

    std::vector<uint8_t> read(const CancellationToken& ct) {
        if (!pending_.empty()) {
            std::vector<uint8_t> front = std::move(pending_.front());
            pending_.pop_front();
            return front;
        }
        std::array<uint8_t, 4096> buffer{};
        for (;;) {
            wait_readable_ct(socket_, ct);
            int n = ::recv(socket_, reinterpret_cast<char*>(buffer.data()),
                           static_cast<int>(buffer.size()), 0);
            if (n == 0) {
                throw ServiceEngineError::io(
                    "The TCP control channel closed before a complete frame");
            }
            if (n < 0) {
                int err = ::WSAGetLastError();
                if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
                    continue;
                }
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
            wait_writable_ct(socket_, ct);
            int n = ::send(socket_,
                           reinterpret_cast<const char*>(payload.data() + sent_total),
                           static_cast<int>(payload.size() - sent_total), 0);
            if (n < 0) {
                int err = ::WSAGetLastError();
                if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
                    continue;
                }
                throw ServiceEngineError::io("TCP control send failed: WSA " + std::to_string(err));
            }
            if (n == 0) {
                throw ServiceEngineError::io("TCP control socket closed during send");
            }
            sent_total += static_cast<std::size_t>(n);
        }
    }

private:
    SOCKET socket_;
    fenxiang::protocol::ControlFrameDecoder decoder_;
    std::deque<std::vector<uint8_t>> pending_;
};

bool looks_like_gc_reply(const std::vector<uint8_t>& packet) {
    try {
        auto frame = fenxiang::protocol::decode_control_frame(packet);
        return frame.header == 4;
    } catch (...) {
        return false;
    }
}

bool is_direct_mode_two_result(const std::vector<uint8_t>& packet) {
    auto frame = fenxiang::protocol::decode_control_frame(packet);
    return frame.header == 4 && frame.metadata.kind == 2;
}

int32_t open_business_port(TcpControlChannel& channel, const fenxiang::AuthKeyBundle& auth3,
                           const std::optional<std::vector<uint8_t>>& context32,
                           const std::vector<uint8_t>& tag, const CancellationToken& ct) {
    auto exchange = fenxiang::protocol::SocketRequestExchange::with_options(
        auth3, fenxiang::protocol::EA1_CANDIDATE_UNVERIFIED, std::nullopt, context32);
    std::vector<uint8_t> request = exchange.build_request(tag, "plaintext");
    channel.write(request, ct);
    std::vector<uint8_t> first = channel.read(ct);
    fenxiang::protocol::SocketReady ready;
    if (is_direct_mode_two_result(first)) {
        ready = exchange.consume_ready(first);
    } else {
        (void)exchange.consume_ack(first);
        std::vector<uint8_t> second = channel.read(ct);
        ready = exchange.consume_ready(second);
    }
    if (ready.port < 1 || ready.port > 65535) {
        throw ServiceEngineError::from_protocol(
            fenxiang::protocol::dtcp_protocol_error("The published business port is invalid"));
    }
    return ready.port;
}

OwnedSocket bind_tcp_listener(const in_addr& local_addr, uint16_t& out_port) {
    if (!ensure_wsa_startup()) {
        throw ServiceEngineError::network("WSAStartup failed");
    }
    SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        throw ServiceEngineError::network("socket() failed: WSA " +
                                          std::to_string(::WSAGetLastError()));
    }
    OwnedSocket guard(s);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr = local_addr;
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
    out_port = ::ntohs(bound.sin_port);
    return guard;
}

std::pair<OwnedSocket, sockaddr_in> accept_with_timeout(SOCKET listener,
                                                        std::chrono::milliseconds timeout,
                                                        const CancellationToken& ct) {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            throw ServiceEngineError::timeout("The phone TCP accept timed out");
        }
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        auto slice = std::min(remaining, std::chrono::milliseconds(50));

        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(listener, &fds);
        timeval tv{};
        tv.tv_sec = static_cast<long>(slice.count() / 1000);
        tv.tv_usec = static_cast<long>((slice.count() % 1000) * 1000);
        int rc = ::select(0, &fds, nullptr, nullptr, &tv);
        if (rc < 0) {
            int err = ::WSAGetLastError();
            if (err == WSAEINTR) continue;
            throw ServiceEngineError::io("TCP accept select failed: WSA " + std::to_string(err));
        }
        if (rc == 0) {
            continue;
        }
        sockaddr_in peer{};
        int peer_len = sizeof(peer);
        SOCKET client = ::accept(listener, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        if (client == INVALID_SOCKET) {
            int err = ::WSAGetLastError();
            if (err == WSAEINTR || err == WSAEWOULDBLOCK) continue;
            throw ServiceEngineError::io("TCP accept failed: WSA " + std::to_string(err));
        }
        return {OwnedSocket(client), peer};
    }
}

OwnedSocket connect_bound_tcp(const in_addr& local_addr, const sockaddr_in& peer_addr,
                              uint16_t port, const CancellationToken& ct) {
    if (!ensure_wsa_startup()) {
        throw ServiceEngineError::network("WSAStartup failed");
    }
    SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        throw ServiceEngineError::network("socket() failed: WSA " +
                                          std::to_string(::WSAGetLastError()));
    }
    OwnedSocket guard(s);

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr = local_addr;
    bind_addr.sin_port = 0;
    if (::bind(s, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) ==
        SOCKET_ERROR) {
        throw ServiceEngineError::io("bind() failed: WSA " + std::to_string(::WSAGetLastError()));
    }

    u_long nonblocking = 1;
    if (::ioctlsocket(s, FIONBIO, &nonblocking) != 0) {
        throw ServiceEngineError::network("ioctlsocket(FIONBIO=1) failed: WSA " +
                                          std::to_string(::WSAGetLastError()));
    }

    sockaddr_in target = peer_addr;
    target.sin_family = AF_INET;
    target.sin_port = ::htons(port);
    int rc = ::connect(s, reinterpret_cast<const sockaddr*>(&target), sizeof(target));
    if (rc == SOCKET_ERROR) {
        int err = ::WSAGetLastError();
        if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
            throw ServiceEngineError::network("connect() failed: WSA " + std::to_string(err));
        }
        auto deadline = std::chrono::steady_clock::now() + DTCP_600_FIXED_PORT_TIMEOUT;
        for (;;) {
            if (ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                throw ServiceEngineError::timeout("The DTCP business socket connect timed out");
            }
            auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
            auto slice = std::min(remaining, std::chrono::milliseconds(50));
            fd_set write_fds;
            fd_set except_fds;
            FD_ZERO(&write_fds);
            FD_ZERO(&except_fds);
            FD_SET(s, &write_fds);
            FD_SET(s, &except_fds);
            timeval tv{};
            tv.tv_sec = static_cast<long>(slice.count() / 1000);
            tv.tv_usec = static_cast<long>((slice.count() % 1000) * 1000);
            int sel = ::select(0, nullptr, &write_fds, &except_fds, &tv);
            if (sel < 0) {
                int sel_err = ::WSAGetLastError();
                if (sel_err == WSAEINTR) continue;
                throw ServiceEngineError::network("connect select failed: WSA " +
                                                  std::to_string(sel_err));
            }
            if (sel == 0) continue;

            int so_error = 0;
            int opt_len = sizeof(so_error);
            if (::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_error),
                             &opt_len) == SOCKET_ERROR) {
                throw ServiceEngineError::network("getsockopt(SO_ERROR) failed: WSA " +
                                                  std::to_string(::WSAGetLastError()));
            }
            if (so_error != 0) {
                throw ServiceEngineError::network("connect failed: WSA " +
                                                  std::to_string(so_error));
            }
            break;
        }
    }

    u_long blocking = 0;
    if (::ioctlsocket(s, FIONBIO, &blocking) != 0) {
        throw ServiceEngineError::network("ioctlsocket(FIONBIO=0) failed: WSA " +
                                          std::to_string(::WSAGetLastError()));
    }
    return guard;
}

OwnedSocket bind_connected_udp(const in_addr& local_addr, const sockaddr_in& peer_addr,
                               uint16_t port) {
    if (!ensure_wsa_startup()) {
        throw ServiceEngineError::network("WSAStartup failed");
    }
    SOCKET s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        throw ServiceEngineError::network("UDP socket() failed: WSA " +
                                          std::to_string(::WSAGetLastError()));
    }
    OwnedSocket guard(s);
    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr = local_addr;
    bind_addr.sin_port = 0;
    if (::bind(s, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) ==
        SOCKET_ERROR) {
        throw ServiceEngineError::io("UDP bind() failed: WSA " +
                                     std::to_string(::WSAGetLastError()));
    }
    sockaddr_in target = peer_addr;
    target.sin_family = AF_INET;
    target.sin_port = ::htons(port);
    if (::connect(s, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) == SOCKET_ERROR) {
        throw ServiceEngineError::network("UDP connect() failed: WSA " +
                                          std::to_string(::WSAGetLastError()));
    }
    return guard;
}

std::string ipv4_to_string(const in_addr& addr) {
    char buf[INET_ADDRSTRLEN]{};
    const char* p = ::inet_ntop(AF_INET, &addr, buf, sizeof(buf));
    return p != nullptr ? std::string(p) : std::string();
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

}  // namespace

// ---------------------------------------------------------------------------
// SendResult
// ---------------------------------------------------------------------------

SendResult SendResult::success(std::string target_summary_hex, std::size_t file_count,
                                 int64_t total_bytes) {
    SendResult r;
    r.ok = true;
    r.target_summary_hex = std::move(target_summary_hex);
    r.file_count = file_count;
    r.total_bytes = total_bytes;
    r.dfile_percent100 = true;
    r.stage = "done";
    r.error_code = std::nullopt;
    return r;
}

SendResult SendResult::failure(std::string target_summary_hex, std::size_t file_count,
                                 int64_t total_bytes, bool dfile_percent100,
                                 const std::string& stage, const std::string& error_code) {
    SendResult r;
    r.ok = false;
    r.target_summary_hex = std::move(target_summary_hex);
    r.file_count = file_count;
    r.total_bytes = total_bytes;
    r.dfile_percent100 = dfile_percent100;
    r.stage = stage;
    r.error_code = error_code;
    return r;
}

// ---------------------------------------------------------------------------
// classify_error
// ---------------------------------------------------------------------------

std::string classify_error(const ServiceEngineError& err) {
    using K = ServiceEngineError::Kind;
    using PK = fenxiang::protocol::ProtocolError::Kind;
    switch (err.kind()) {
        case K::FileNotFound:
            return "file_not_found";
        case K::Unauthorized:
            return "file_unreadable";
        case K::Radio:
            if (err.radio_reason().has_value()) {
                return "radio_" + ascii_lower(fenxiang::radio::to_string(*err.radio_reason()));
            }
            return "radio_unknown";
        case K::Dfile:
            if (err.protocol_kind().has_value()) {
                switch (*err.protocol_kind()) {
                    case PK::DfileTimeout:
                        return "dfile_timeout";
                    case PK::DfileProtocol:
                        return "dfile_protocol";
                    case PK::DfileFileNotFound:
                        return "file_not_found";
                    default:
                        break;
                }
            }
            return "dfile_failed";
        case K::Dtcp:
            if (err.protocol_kind().has_value()) {
                switch (*err.protocol_kind()) {
                    case PK::DtcpTimeout:
                        return "dtcp_timeout";
                    case PK::DtcpPeerRejected:
                        return "peer_rejected";
                    default:
                        break;
                }
            }
            return "dtcp_failed";
        case K::Network:
            return "network_failed";
        case K::Protocol:
            if (err.protocol_kind().has_value()) {
                switch (*err.protocol_kind()) {
                    case PK::Unsupported:
                        return "protocol_rejected";
                    case PK::Ccmp:
                    case PK::Incomplete:
                        return "protocol_invalid";
                    case PK::Crypto:
                        return "crypto_failed";
                    case PK::Argument:
                        return "internal_error";
                    default:
                        break;
                }
            }
            return "internal_error";
        case K::Cancelled:
        case K::Timeout:
            return "timeout";
        default:
            return "internal_error";
    }
}

// ---------------------------------------------------------------------------
// ShareSendEngine::Impl
// ---------------------------------------------------------------------------

struct ShareSendEngine::Impl {
    std::optional<std::string> data_directory;

    explicit Impl(const std::optional<std::string>& dir) {
        if (dir.has_value() && !trim_copy(*dir).empty()) {
            data_directory = *dir;
        }
    }
};

ShareSendEngine::ShareSendEngine(const std::optional<std::string>& data_directory)
    : impl_(std::make_unique<Impl>(data_directory)) {}

ShareSendEngine::~ShareSendEngine() = default;
ShareSendEngine::ShareSendEngine(ShareSendEngine&&) noexcept = default;
ShareSendEngine& ShareSendEngine::operator=(ShareSendEngine&&) noexcept = default;

const std::optional<std::string>& ShareSendEngine::data_directory() const noexcept {
    return impl_->data_directory;
}

std::vector<fenxiang::radio::DiscoveredShareDevice> ShareSendEngine::discover(
    const fenxiang::AppConfig& config, std::chrono::milliseconds scan_timeout,
    const CancellationToken& ct) const {
    if (scan_timeout.count() <= 0) {
        throw ServiceEngineError::argument_out_of_range(
            "Scan window must be a positive duration (Parameter 'scanTimeout')");
    }
    try {
        SessionMaterial material = load_material(impl_->data_directory, config, ct);
        AdvertiserGuard adv_guard;
        auto advert = build_advertisement(material, config, true);
        adv_guard.adv.emplace();
        adv_guard.adv->start(advert);
        startup_log_write(std::string("tx_adv_backend:") + adv_guard.adv->backend_name());

        delay_ct(WAKE_DELAY, ct);

        fenxiang::radio::BleShareScanner scanner;
        std::atomic<bool> cancel_flag{false};
        std::thread cancel_watcher([&ct, &cancel_flag]() {
            while (!cancel_flag.load(std::memory_order_relaxed)) {
                if (ct.is_cancelled()) {
                    cancel_flag.store(true, std::memory_order_seq_cst);
                    break;
                }
                if (ct.wait_for(std::chrono::milliseconds(25))) {
                    cancel_flag.store(true, std::memory_order_seq_cst);
                    break;
                }
            }
        });
        std::vector<fenxiang::radio::DiscoveredShareDevice> devices;
        try {
            devices = scanner.scan_with_timeout(scan_timeout, true, &cancel_flag);
        } catch (...) {
            cancel_flag.store(true, std::memory_order_seq_cst);
            cancel_watcher.join();
            throw;
        }
        cancel_flag.store(true, std::memory_order_seq_cst);
        cancel_watcher.join();
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        return devices;
    } catch (const ServiceEngineError&) {
        throw;
    } catch (...) {
        throw convert_exception(std::current_exception());
    }
}

PreparedFiles ShareSendEngine::prepare_files(const std::vector<std::string>& file_paths) {
    if (file_paths.empty()) {
        throw ServiceEngineError::argument(
            "At least one file is required (Parameter 'filePaths')");
    }
    if (file_paths.size() > fenxiang::protocol::MAX_FILES) {
        throw ServiceEngineError::argument(
            "At most 500 files are supported (Parameter 'filePaths')");
    }

    PreparedFiles prepared;
    prepared.preview_files.reserve(file_paths.size());
    prepared.resolved_paths.reserve(file_paths.size());
    int64_t total_bytes = 0;

    for (std::size_t index = 0; index < file_paths.size(); index++) {
        const std::string& raw = file_paths[index];
        if (trim_copy(raw).empty()) {
            throw ServiceEngineError::argument(
                "A file path is empty (Parameter 'filePaths')");
        }

        std::wstring raw_w = wide_from_utf8(raw);
        if (raw_w.empty()) {
            throw ServiceEngineError::argument(
                "A file path could not be decoded as UTF-8 (Parameter 'filePaths')");
        }
        std::error_code ec;
        fs::path full_path = fs::absolute(fs::path(raw_w), ec);
        if (ec) {
            throw ServiceEngineError::argument(ec.message());
        }
        std::string full_utf8 = utf8_from_wide(full_path.wstring());

        fs::file_status st = fs::status(full_path, ec);
        if (ec) {
            if (ec == std::errc::no_such_file_or_directory) {
                throw ServiceEngineError::file_not_found(full_utf8);
            }
            if (ec == std::errc::permission_denied) {
                throw ServiceEngineError::unauthorized(full_utf8);
            }
            throw ServiceEngineError::io(ec.message());
        }
        if (fs::is_directory(st)) {
            throw ServiceEngineError::argument(
                "Directory entries are not supported (Parameter 'filePaths')");
        }
        std::uintmax_t raw_size = fs::file_size(full_path, ec);
        if (ec) {
            throw ServiceEngineError::io(ec.message());
        }
        if (raw_size > static_cast<std::uintmax_t>(fenxiang::protocol::MAX_DFILE_FILE_SIZE)) {
            throw ServiceEngineError::argument(
                "File size is outside the DFile range (Parameter 'filePaths')");
        }
        int64_t length = static_cast<int64_t>(raw_size);

        // Readability probe; the sender re-opens the file itself.
        HANDLE h = ::CreateFileW(
            full_path.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            DWORD err = ::GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                throw ServiceEngineError::file_not_found(full_utf8);
            }
            if (err == ERROR_ACCESS_DENIED) {
                throw ServiceEngineError::unauthorized(full_utf8);
            }
            throw ServiceEngineError::io("Failed to open file: Win32 error " +
                                         std::to_string(err));
        }
        ::CloseHandle(h);

        std::string name = utf8_from_wide(full_path.filename().wstring());
        std::vector<uint8_t> name_bytes(name.begin(), name.end());
        if (name_bytes.empty() || name_bytes.size() > fenxiang::protocol::MAX_NAME_BYTES) {
            throw ServiceEngineError::argument(
                "File name is invalid for DFile (Parameter 'filePaths')");
        }

        total_bytes += length;
        if (total_bytes > fenxiang::protocol::MAX_DFILE_FILE_SIZE) {
            throw ServiceEngineError::argument(
                "Batch size is outside the DFile range (Parameter 'filePaths')");
        }

        fenxiang::protocol::PreviewFile pf;
        pf.file_id = static_cast<int32_t>(index + 1);
        pf.name = std::move(name_bytes);
        std::string src = "/ShareLab/" + name;
        pf.source_path.assign(src.begin(), src.end());
        pf.size = length;

        prepared.preview_files.push_back(std::move(pf));
        prepared.resolved_paths.push_back(std::move(full_utf8));
    }

    prepared.total_bytes = total_bytes;
    return prepared;
}

SendResult ShareSendEngine::send_files(
    const fenxiang::AppConfig& config, const std::vector<std::string>& file_paths,
    const fenxiang::radio::DiscoveredShareDevice* explicit_target,
    const StatusCallback& on_status, const CancellationToken& ct) const {
    std::string initial_summary =
        explicit_target != nullptr ? explicit_target->summary_hex : std::string();

    PreparedFiles prepared;
    try {
        prepared = prepare_files(file_paths);
    } catch (...) {
        return SendResult::failure(initial_summary, 0, 0, false, "validate", "file_invalid");
    }

    const std::size_t file_count = prepared.preview_files.size();
    const int64_t total_bytes = prepared.total_bytes;

    std::string stage = "prepare";
    bool percent100 = false;
    std::string target_summary = initial_summary;

    AdvertiserGuard adv_guard;
    GattClientGuard gatt_guard;
    GoHostGuard go_guard;
    OwnedSocket listener_guard;

    try {
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        emit_status(on_status, "加载本机身份、Auth3 与蓝牙地址");
        SessionMaterial material = load_material(impl_->data_directory, config, ct);
        const std::vector<uint8_t> private_pkcs8 = material.identity.private_pkcs8();
        const std::vector<uint8_t> public_spki = material.identity.public_spki();

        stage = "wake";
        auto advert = build_advertisement(material, config, true);
        adv_guard.adv.emplace();
        adv_guard.adv->start(advert);
        startup_log_write(std::string("tx_adv_backend:") + adv_guard.adv->backend_name());
        emit_status(on_status, "已启动 0e90 主动唤醒广播");

        fenxiang::radio::DiscoveredShareDevice target;
        if (explicit_target != nullptr) {
            target_summary = explicit_target->summary_hex;
            target = *explicit_target;
        } else {
            stage = "scan";
            delay_ct(WAKE_DELAY, ct);

            fenxiang::radio::BleShareScanner scanner;
            std::atomic<bool> cancel_flag{false};
            std::thread cancel_watcher([&ct, &cancel_flag]() {
                while (!cancel_flag.load(std::memory_order_relaxed)) {
                    if (ct.is_cancelled()) {
                        cancel_flag.store(true, std::memory_order_seq_cst);
                        break;
                    }
                    if (ct.wait_for(std::chrono::milliseconds(25))) {
                        cancel_flag.store(true, std::memory_order_seq_cst);
                        break;
                    }
                }
            });
            std::vector<fenxiang::radio::DiscoveredShareDevice> devices;
            try {
                devices = scanner.scan_with_timeout(DEFAULT_SCAN_TIMEOUT, true, &cancel_flag);
            } catch (...) {
                cancel_flag.store(true, std::memory_order_seq_cst);
                cancel_watcher.join();
                throw;
            }
            cancel_flag.store(true, std::memory_order_seq_cst);
            cancel_watcher.join();
            if (ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }

            const std::size_t all_count = devices.size();
            std::vector<fenxiang::radio::DiscoveredShareDevice> matches;
            for (const auto& device : devices) {
                if (device.has_fe35) {
                    matches.push_back(device);
                }
            }
            startup_log_write("tx_scan:fe35=" + std::to_string(matches.size()) +
                              ",all=" + std::to_string(all_count));
            if (matches.empty() && all_count == 1) {
                matches = devices;
            }
            if (matches.size() != 1) {
                const char* code = matches.empty() ? "target_not_found" : "target_ambiguous";
                return SendResult::failure(std::string(), file_count, total_bytes, false, "scan",
                                           code);
            }
            target = std::move(matches[0]);
            target_summary = target.summary_hex;
            emit_status(on_status, "已选定唯一 FE35 目标 " + target_summary);
        }

        stage = "wifi_direct";
        emit_status(on_status, "并行启动 Wi-Fi Direct GO 与 BLE 连接");
        go_guard.host.emplace();
        gatt_guard.client.emplace();

        std::optional<fenxiang::radio::WifiDirectGoCredentials> go_creds;
        std::exception_ptr go_err;
        std::thread go_thread([&]() {
            try {
                if (ct.is_cancelled()) {
                    throw ServiceEngineError::cancelled();
                }
                go_creds = go_guard.host->start(GO_START_TIMEOUT);
                if (ct.is_cancelled()) {
                    throw ServiceEngineError::cancelled();
                }
            } catch (...) {
                go_err = std::current_exception();
            }
        });

        std::vector<uint8_t> context32;
        std::exception_ptr ble_err;
        std::string ble_stage = "wifi_direct";
        try {
            if (ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            gatt_guard.client->connect_device(target, GATT_CONNECT_TIMEOUT);
            if (ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            adv_guard.adv->stop();
            emit_status(on_status, "BLE 已连接，唤醒广播已停止");

            ble_stage = "ble_handshake";
            fenxiang::protocol::SendHandshake handshake(
                private_pkcs8, public_spki, material.auth3, material.summary6, true, std::nullopt);

            auto exch = [&](const std::vector<uint8_t>& req) {
                if (ct.is_cancelled()) throw ServiceEngineError::cancelled();
                auto rep = gatt_guard.client->exchange(req, BLE_EXCHANGE_TIMEOUT);
                if (ct.is_cancelled()) throw ServiceEngineError::cancelled();
                return rep;
            };

            (void)handshake.consume_initial_response(exch(handshake.initial_query()));
            (void)handshake.consume_version_response(
                exch(handshake.version_offer(std::vector<uint8_t>{0x04})));
            (void)handshake.consume_peer_public(exch(handshake.local_public_key_message()));
            (void)handshake.consume_challenge_response(exch(handshake.challenge_message()));

            if (!handshake.context32().has_value()) {
                throw ServiceEngineError::from_protocol(
                    fenxiang::protocol::unsupported_error("BLE handshake produced no context32"));
            }
            context32 = *handshake.context32();
            emit_status(on_status, "BLE 四步握手完成");
        } catch (...) {
            ble_err = std::current_exception();
        }

        go_thread.join();
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        if (go_err != nullptr) {
            std::rethrow_exception(go_err);
        }
        if (ble_err != nullptr) {
            stage = ble_stage;
            std::rethrow_exception(ble_err);
        }
        const auto& go = *go_creds;

        stage = "wifi_direct";
        startup_log_write("go_backend:" + go_guard.host->active_backend());

        stage = "tcp_listen";
        in_addr local_ipv4{};
        if (::inet_pton(AF_INET, go.ipv4().c_str(), &local_ipv4) != 1) {
            throw ServiceEngineError::argument("The GO IPv4 address is invalid");
        }
        uint16_t listener_port = 0;
        listener_guard = bind_tcp_listener(local_ipv4, listener_port);

        stage = "ble_p2p";
        std::vector<uint8_t> notify_request = fenxiang::protocol::encode_notify_start_p2p_request(
            material.summary6, context32, random_bytes(16));
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        std::vector<uint8_t> gc_reply =
            gatt_guard.client->exchange(notify_request, BLE_EXCHANGE_TIMEOUT);
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        if (gc_reply.empty()) {
            throw ServiceEngineError::from_protocol(fenxiang::protocol::unsupported_error(
                "NotifyPeerToStartP2P received an empty GC reply"));
        }
        (void)looks_like_gc_reply(gc_reply);

        std::vector<uint8_t> ssid_bytes(go.ssid().begin(), go.ssid().end());
        std::vector<uint8_t> pass_bytes(go.passphrase().begin(), go.passphrase().end());
        std::vector<uint8_t> go_mac6(go.mac6().begin(), go.mac6().end());
        std::vector<uint8_t> go_info_request = fenxiang::protocol::encode_go_info_request(
            ssid_bytes, pass_bytes, go_mac6, go.ipv4(), static_cast<int>(go.channel()),
            static_cast<int>(listener_port), context32, random_bytes(16));
        gatt_guard.client->write_only(go_info_request);
        emit_status(on_status, "GoInfo 已下发，等待手机接入 TCP");

        stage = "tcp_accept";
        auto [control_stream, remote_addr] =
            accept_with_timeout(listener_guard.handle, TCP_ACCEPT_TIMEOUT, ct);
        if (remote_addr.sin_family != AF_INET) {
            throw ServiceEngineError::from_protocol(
                fenxiang::protocol::unsupported_error("The phone TCP peer is not IPv4"));
        }

        stage = "tcp_handshake";
        TcpControlChannel channel(control_stream.handle);
        fenxiang::protocol::SendHandshake tcp_handshake(
            private_pkcs8, public_spki, material.auth3, material.summary6, true, std::nullopt);

        auto tcp_exch = [&](const std::vector<uint8_t>& req) {
            channel.write(req, ct);
            return channel.read(ct);
        };

        (void)tcp_handshake.consume_initial_response(tcp_exch(tcp_handshake.initial_query()));
        (void)tcp_handshake.consume_version_response(
            tcp_exch(tcp_handshake.version_offer(std::vector<uint8_t>{0x04})));
        (void)tcp_handshake.consume_peer_public(
            tcp_exch(tcp_handshake.local_public_key_message()));
        (void)tcp_handshake.consume_challenge_response(
            tcp_exch(tcp_handshake.challenge_message()));

        if (!tcp_handshake.context32().has_value()) {
            throw ServiceEngineError::from_protocol(
                fenxiang::protocol::unsupported_error("TCP handshake produced no context32"));
        }
        std::optional<std::vector<uint8_t>> tcp_context = tcp_handshake.context32();
        emit_status(on_status, "TCP 四步握手完成");

        stage = "socket_ports";
        const std::string cmd_tag = "DTCP:Cmd";
        const std::string data_tag = "DTCP:Data";
        int32_t cmd_port = open_business_port(
            channel, material.auth3, tcp_context,
            std::vector<uint8_t>(cmd_tag.begin(), cmd_tag.end()), ct);
        int32_t data_port = open_business_port(
            channel, material.auth3, tcp_context,
            std::vector<uint8_t>(data_tag.begin(), data_tag.end()), ct);

        stage = "dtcp";
        OwnedSocket cmd_sock =
            connect_bound_tcp(local_ipv4, remote_addr, static_cast<uint16_t>(cmd_port), ct);
        auto command = fenxiang::protocol::DtcpCommandSender::with_options(
            cmd_sock.release(), true, fenxiang::protocol::DTCP_VERSION_600_LINE, true, true,
            static_cast<int32_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(DTCP_OPERATION_TIMEOUT)
                    .count()));
        (void)command.exchange_version();
        startup_log_write("tx_dtcp_ver");
        std::vector<uint8_t> session = command.receive_session();
        startup_log_write("tx_dtcp_sess");

        OwnedSocket data_sock =
            connect_bound_tcp(local_ipv4, remote_addr, static_cast<uint16_t>(data_port), ct);

        std::string sanitized_name = fenxiang::AppConfig::sanitize_device_name(
            config.device_name, fenxiang::MAX_DEVICE_NAME_UTF8_BYTES);
        std::vector<uint8_t> preview = fenxiang::protocol::build_preview(
            std::vector<uint8_t>(sanitized_name.begin(), sanitized_name.end()),
            prepared.preview_files, std::nullopt);

        fenxiang::protocol::DtcpDataSender data_sender(data_sock.release(), session);
        data_sender.send_preview(preview);
        startup_log_write("tx_dtcp_preview_sent");
        command.receive_preview_ok();
        startup_log_write("tx_dtcp_preview_ok");
        command.receive_confirm();
        startup_log_write("tx_dtcp_confirm");
        (void)command.send_dfile_request();
        int32_t dfile_port = command.receive_start_ok();
        if (dfile_port != fenxiang::protocol::DTCP_600_FIXED_DFILE_PORT) {
            throw ServiceEngineError::from_protocol(fenxiang::protocol::dtcp_protocol_error(
                "DTCP-600 did not pin the DFile port to 63127"));
        }
        startup_log_write("tx_dtcp_start_ok");

        stage = "dfile";
        emit_status(on_status, "开始 DFile UDP 文件传输");
        OwnedSocket udp_sock =
            bind_connected_udp(local_ipv4, remote_addr, static_cast<uint16_t>(dfile_port));
        std::string peer_ip = ipv4_to_string(remote_addr.sin_addr);
        fenxiang::protocol::DfileUdpSender dfile_sender(
            udp_sock.release(), peer_ip, 20000,
            [](const std::string& tag) { startup_log_write(tag); });
        fenxiang::protocol::DfileSendResult dfile =
            dfile_sender.send_files(prepared.resolved_paths, 1);
        if (!dfile.protocol_complete) {
            throw ServiceEngineError::from_protocol(
                fenxiang::protocol::dfile_protocol_error("DFile batch did not complete"));
        }
        startup_log_write("tx_dfile_done");

        stage = "dfile_percent";
        emit_status(on_status, "等待手机确认 DfilePercent#100");
        command.wait_for_dfile_percent100(DFILE_PERCENT_TIMEOUT);
        percent100 = command.dfile_percent100_received();
        if (!percent100) {
            throw ServiceEngineError::from_protocol(fenxiang::protocol::dtcp_protocol_error(
                "The phone did not report DfilePercent#100"));
        }
        startup_log_write("tx_percent_100");

        emit_status(on_status, "发送完成");
        return SendResult::success(target_summary, file_count, total_bytes);
    } catch (...) {
        ServiceEngineError err = convert_exception(std::current_exception());
        if (err.is_cancelled() && ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        std::string code = classify_error(err);
        startup_log_write("tx_ble_err:" + stage + ":" + err.type_name() + ":" + code);
        if (err.kind() == ServiceEngineError::Kind::Dfile ||
            err.kind() == ServiceEngineError::Kind::Dtcp) {
            startup_log_write("tx_err:" + stage + ":" + err.type_name() + ":" + err.message());
        }
        emit_status(on_status, "发送失败: " + code);
        return SendResult::failure(target_summary, file_count, total_bytes, percent100, stage,
                                   code);
    }
}

}  // namespace service
}  // namespace fenxiang
