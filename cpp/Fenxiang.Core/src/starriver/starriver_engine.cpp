#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "fenxiang/starriver/starriver_engine.h"
#include "fenxiang/starriver/network_filter.h"
#include "starriver_engine_internal.h"
#include "../lan/lan_internal.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace fenxiang {
namespace starriver {

namespace fs = std::filesystem;

namespace {

using Clock = std::chrono::steady_clock;
using fenxiang::lan::detail::JsonNode;
using fenxiang::lan::detail::JsonParser;
using fenxiang::lan::detail::find_member;
using fenxiang::lan::detail::node_int64;
using fenxiang::lan::detail::node_string;
using fenxiang::lan::detail::parse_i64_invariant;

const uint8_t kPeerMetaAckBytes[] = "META_DEVICE_INFO_ACK\0";

bool ensure_wsa_startup() {
    static const bool ok = [] {
        WSADATA data{};
        return ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ok;
}

std::string wsa_error_string(int err) {
    return "WSA error " + std::to_string(err);
}

int64_t elapsed_ms_since(Clock::time_point t) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count();
}

double elapsed_secs_since(Clock::time_point t) {
    return std::chrono::duration<double>(Clock::now() - t).count();
}

void sleep_ms(uint64_t ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

void sleep_with_cancel(uint64_t ms, const CancellationToken& ct) {
    const Clock::time_point sw = Clock::now();
    while (static_cast<uint64_t>(elapsed_ms_since(sw)) < ms) {
        if (ct.is_cancelled()) {
            throw operation_canceled_error("The operation was canceled.");
        }
        sleep_ms(5);
    }
    if (ct.is_cancelled()) {
        throw operation_canceled_error("The operation was canceled.");
    }
}

class SocketGuard {
public:
    SocketGuard() = default;
    explicit SocketGuard(SOCKET s) : sock_(s) {}
    ~SocketGuard() { reset(); }

    SocketGuard(const SocketGuard&) = delete;
    SocketGuard& operator=(const SocketGuard&) = delete;

    SocketGuard(SocketGuard&& other) noexcept : sock_(other.release()) {}
    SocketGuard& operator=(SocketGuard&& other) noexcept {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }

    SOCKET get() const { return sock_; }
    explicit operator bool() const { return sock_ != INVALID_SOCKET; }

    SOCKET release() {
        SOCKET s = sock_;
        sock_ = INVALID_SOCKET;
        return s;
    }

    void reset(SOCKET s = INVALID_SOCKET) {
        if (sock_ != INVALID_SOCKET) {
            ::closesocket(sock_);
        }
        sock_ = s;
    }

private:
    SOCKET sock_ = INVALID_SOCKET;
};

std::string extract_ipv4(const sockaddr_storage& ss) {
    char buf[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
        if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    } else if (ss.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        const uint8_t* b = sin6->sin6_addr.s6_addr;
        const bool is_v4_mapped =
            (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 &&
             b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 && b[10] == 0xFF && b[11] == 0xFF);
        if (is_v4_mapped) {
            struct in_addr v4{};
            std::memcpy(&v4, b + 12, 4);
            if (::inet_ntop(AF_INET, &v4, buf, sizeof(buf)) != nullptr) {
                return std::string(buf);
            }
        }
        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    }
    return "0.0.0.0";
}

std::string peer_ip_of(SOCKET s) {
    sockaddr_storage ss{};
    int len = sizeof(ss);
    if (::getpeername(s, reinterpret_cast<sockaddr*>(&ss), &len) == 0) {
        return extract_ipv4(ss);
    }
    return "0.0.0.0";
}

std::string local_ip_of(SOCKET s) {
    sockaddr_storage ss{};
    int len = sizeof(ss);
    if (::getsockname(s, reinterpret_cast<sockaddr*>(&ss), &len) == 0) {
        return extract_ipv4(ss);
    }
    return "0.0.0.0";
}

void tune_tcp_stream(SOCKET s) {
    BOOL nodelay = TRUE;
    ::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay),
                 sizeof(nodelay));
    int buf_sz = 4 * 1024 * 1024;
    ::setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf_sz), sizeof(buf_sz));
    ::setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf_sz), sizeof(buf_sz));
    BOOL keepalive = TRUE;
    ::setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&keepalive),
                 sizeof(keepalive));
    u_long nonblock = 1;
    ::ioctlsocket(s, FIONBIO, &nonblock);
}

SOCKET bind_tcp_listener(const std::string& ip, int32_t port, uint16_t& out_port) {
    if (!ensure_wsa_startup()) {
        throw io_error("WSAStartup failed");
    }
    SocketGuard sock(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (!sock) {
        throw io_error(wsa_error_string(::WSAGetLastError()));
    }
    BOOL reuse = TRUE;
    ::setsockopt(sock.get(), SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
                 sizeof(reuse));
    int buf_sz = 4 * 1024 * 1024;
    ::setsockopt(sock.get(), SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf_sz),
                 sizeof(buf_sz));
    ::setsockopt(sock.get(), SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf_sz),
                 sizeof(buf_sz));
    BOOL keepalive = TRUE;
    ::setsockopt(sock.get(), SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&keepalive),
                 sizeof(keepalive));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (::inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        addr.sin_addr.s_addr = INADDR_ANY;
    }

    if (::bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) ==
        SOCKET_ERROR) {
        throw io_error(wsa_error_string(::WSAGetLastError()));
    }
    if (::listen(sock.get(), 32) == SOCKET_ERROR) {
        throw io_error(wsa_error_string(::WSAGetLastError()));
    }
    u_long nonblock = 1;
    if (::ioctlsocket(sock.get(), FIONBIO, &nonblock) == SOCKET_ERROR) {
        throw io_error(wsa_error_string(::WSAGetLastError()));
    }

    sockaddr_in bound{};
    int bound_len = sizeof(bound);
    if (::getsockname(sock.get(), reinterpret_cast<sockaddr*>(&bound), &bound_len) ==
        SOCKET_ERROR) {
        throw io_error(wsa_error_string(::WSAGetLastError()));
    }
    out_port = ntohs(bound.sin_port);
    return sock.release();
}

JsonNode parse_json_object(const std::string& text) {
    JsonNode root;
    JsonParser parser(text);
    if (!parser.parse(root)) {
        throw json_error("Invalid JSON payload.");
    }
    if (root.type != JsonNode::Type::Object) {
        throw json_error("The JSON value could not be converted to Object.");
    }
    return root;
}

// =========================================================================
// BufferedTcpChannel
// =========================================================================

class BufferedTcpChannel {
public:
    static BufferedTcpChannel from_accepted(SOCKET s) {
        tune_tcp_stream(s);
        std::string pip = peer_ip_of(s);
        std::string lip = local_ip_of(s);
        return BufferedTcpChannel(s, std::move(pip), std::move(lip));
    }

    static BufferedTcpChannel connect(const std::string& ip, int32_t port, uint64_t timeout_ms,
                                      const CancellationToken& ct) {
        if (!ensure_wsa_startup()) {
            throw io_error("WSAStartup failed");
        }
        if (ct.is_cancelled()) {
            throw operation_canceled_error("The operation was canceled.");
        }

        sockaddr_storage ss{};
        int ss_len = 0;
        sockaddr_in v4{};
        sockaddr_in6 v6{};
        if (::inet_pton(AF_INET, ip.c_str(), &v4.sin_addr) == 1) {
            v4.sin_family = AF_INET;
            v4.sin_port = htons(static_cast<uint16_t>(port));
            std::memcpy(&ss, &v4, sizeof(v4));
            ss_len = sizeof(v4);
        } else if (::inet_pton(AF_INET6, ip.c_str(), &v6.sin6_addr) == 1) {
            v6.sin6_family = AF_INET6;
            v6.sin6_port = htons(static_cast<uint16_t>(port));
            std::memcpy(&ss, &v6, sizeof(v6));
            ss_len = sizeof(v6);
        } else {
            throw argument_error("Invalid IP address: " + ip);
        }

        SocketGuard sock(::socket(ss.ss_family, SOCK_STREAM, IPPROTO_TCP));
        if (!sock) {
            throw io_error(wsa_error_string(::WSAGetLastError()));
        }
        u_long nonblock = 1;
        ::ioctlsocket(sock.get(), FIONBIO, &nonblock);

        int rc = ::connect(sock.get(), reinterpret_cast<const sockaddr*>(&ss), ss_len);
        if (rc == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
                throw io_error(wsa_error_string(err));
            }
            const Clock::time_point sw = Clock::now();
            while (true) {
                if (ct.is_cancelled()) {
                    throw operation_canceled_error("The operation was canceled.");
                }
                const int64_t elapsed = elapsed_ms_since(sw);
                if (elapsed >= static_cast<int64_t>(timeout_ms)) {
                    throw timeout_error("连接超时");
                }
                const int64_t rem = static_cast<int64_t>(timeout_ms) - elapsed;
                const int wait_ms = static_cast<int>(std::min<int64_t>(rem, 25));

                WSAPOLLFD pfd{};
                pfd.fd = sock.get();
                pfd.events = POLLWRNORM;
                int prc = ::WSAPoll(&pfd, 1, wait_ms);
                if (prc > 0 && (pfd.revents & (POLLWRNORM | POLLERR | POLLHUP)) != 0) {
                    int so_err = 0;
                    int opt_len = sizeof(so_err);
                    if (::getsockopt(sock.get(), SOL_SOCKET, SO_ERROR,
                                     reinterpret_cast<char*>(&so_err), &opt_len) == SOCKET_ERROR) {
                        throw io_error(wsa_error_string(::WSAGetLastError()));
                    }
                    if (so_err != 0) {
                        throw io_error(wsa_error_string(so_err));
                    }
                    break;
                }
                if (prc == SOCKET_ERROR) {
                    throw io_error(wsa_error_string(::WSAGetLastError()));
                }
            }
        }

        SOCKET raw = sock.release();
        tune_tcp_stream(raw);
        std::string lip = local_ip_of(raw);
        return BufferedTcpChannel(raw, ip, std::move(lip));
    }

    ~BufferedTcpChannel() { close_socket(); }

    BufferedTcpChannel(const BufferedTcpChannel&) = delete;
    BufferedTcpChannel& operator=(const BufferedTcpChannel&) = delete;

    BufferedTcpChannel(BufferedTcpChannel&& other) noexcept
        : sock_(other.sock_),
          buf_(std::move(other.buf_)),
          head_(other.head_),
          tail_(other.tail_),
          peer_ip_(std::move(other.peer_ip_)),
          local_ip_(std::move(other.local_ip_)),
          is_eof_(other.is_eof_) {
        other.sock_ = INVALID_SOCKET;
        other.head_ = 0;
        other.tail_ = 0;
        other.is_eof_ = true;
    }

    BufferedTcpChannel& operator=(BufferedTcpChannel&& other) noexcept {
        if (this != &other) {
            close_socket();
            sock_ = other.sock_;
            buf_ = std::move(other.buf_);
            head_ = other.head_;
            tail_ = other.tail_;
            peer_ip_ = std::move(other.peer_ip_);
            local_ip_ = std::move(other.local_ip_);
            is_eof_ = other.is_eof_;
            other.sock_ = INVALID_SOCKET;
            other.head_ = 0;
            other.tail_ = 0;
            other.is_eof_ = true;
        }
        return *this;
    }

    const std::string& peer_ip() const { return peer_ip_; }
    const std::string& local_ip() const { return local_ip_; }
    bool is_eof() const { return is_eof_; }

    size_t pending_count() const { return tail_ >= head_ ? (tail_ - head_) : 0; }

    void write_all(const uint8_t* data, size_t len, const CancellationToken& ct) {
        size_t sent = 0;
        while (sent < len) {
            if (ct.is_cancelled()) {
                throw operation_canceled_error("The operation was canceled.");
            }
            if (sock_ == INVALID_SOCKET) {
                throw io_error("Socket closed");
            }
            const int chunk =
                static_cast<int>(std::min<size_t>(len - sent, size_t{1024} * 1024));
            int n = ::send(sock_, reinterpret_cast<const char*>(data + sent), chunk, 0);
            if (n > 0) {
                sent += static_cast<size_t>(n);
                continue;
            }
            if (n == 0) {
                throw io_error("Connection closed during send");
            }
            int err = ::WSAGetLastError();
            if (err == WSAEWOULDBLOCK) {
                WSAPOLLFD pfd{};
                pfd.fd = sock_;
                pfd.events = POLLWRNORM;
                int prc = ::WSAPoll(&pfd, 1, 50);
                if (prc == SOCKET_ERROR) {
                    throw io_error(wsa_error_string(::WSAGetLastError()));
                }
                continue;
            }
            throw io_error(wsa_error_string(err));
        }
    }

    void write_vec(const std::vector<uint8_t>& data, const CancellationToken& ct) {
        if (!data.empty()) {
            write_all(data.data(), data.size(), ct);
        }
    }

    bool has_queued_or_socket_data() {
        if (pending_count() > 0) return true;
        if (is_eof_ || sock_ == INVALID_SOCKET) return false;
        ensure_writable(65536);
        int n = try_read_into_tail();
        return n > 0;
    }

    size_t fill_pending(int64_t timeout_ms, const CancellationToken& ct) {
        if (is_eof_ || sock_ == INVALID_SOCKET) return 0;
        ensure_writable(65536);
        {
            int n = try_read_into_tail();
            if (n >= 0) return static_cast<size_t>(n);
            if (timeout_ms <= 0) return 0;
        }

        const Clock::time_point deadline =
            Clock::now() + std::chrono::milliseconds(timeout_ms);
        while (Clock::now() < deadline && !ct.is_cancelled()) {
            const int64_t rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    deadline - Clock::now())
                                    .count();
            if (rem <= 0) break;
            const int wait_ms = static_cast<int>(std::min<int64_t>(rem, 250));
            WSAPOLLFD pfd{};
            pfd.fd = sock_;
            pfd.events = POLLRDNORM;
            int prc = ::WSAPoll(&pfd, 1, wait_ms);
            if (prc == SOCKET_ERROR) {
                is_eof_ = true;
                return 0;
            }
            if (prc > 0) {
                ensure_writable(65536);
                int n = try_read_into_tail();
                if (n >= 0) return static_cast<size_t>(n);
            }
        }
        return 0;
    }

    std::optional<std::vector<uint8_t>> try_read_frame(int64_t timeout_ms,
                                                       const CancellationToken& ct) {
        const Clock::time_point sw = Clock::now();
        while (true) {
            if (pending_count() >= FRAME_HEADER_SIZE) {
                std::vector<uint8_t> hdr_slice(buf_.begin() + static_cast<std::ptrdiff_t>(head_),
                                               buf_.begin() +
                                                   static_cast<std::ptrdiff_t>(head_ + FRAME_HEADER_SIZE));
                FrameHeader hdr = frame_decode(hdr_slice);
                const size_t total = FRAME_HEADER_SIZE + static_cast<size_t>(hdr.len);
                if (pending_count() >= total) {
                    std::vector<uint8_t> frame(
                        buf_.begin() + static_cast<std::ptrdiff_t>(head_),
                        buf_.begin() + static_cast<std::ptrdiff_t>(head_ + total));
                    head_ += total;
                    return frame;
                }
            }
            const int64_t rem = timeout_ms - elapsed_ms_since(sw);
            if (rem <= 0 || is_eof_) return std::nullopt;
            if (fill_pending(rem, ct) == 0) return std::nullopt;
        }
    }

    std::vector<uint8_t> read_frame(int64_t timeout_ms, const CancellationToken& ct) {
        auto frame = try_read_frame(timeout_ms, ct);
        if (frame.has_value()) return std::move(*frame);
        throw timeout_error(is_eof_ ? "连接被对端关闭" : "等待协议帧超时");
    }

    std::optional<std::vector<uint8_t>> try_read_dfile(int64_t timeout_ms,
                                                       const CancellationToken& ct) {
        const Clock::time_point sw = Clock::now();
        while (true) {
            if (pending_count() >= 8) {
                const size_t sz = (static_cast<size_t>(buf_[head_ + 6]) << 8) |
                                  static_cast<size_t>(buf_[head_ + 7]);
                const size_t total = 8 + sz;
                if (pending_count() >= total) {
                    std::vector<uint8_t> frame(
                        buf_.begin() + static_cast<std::ptrdiff_t>(head_),
                        buf_.begin() + static_cast<std::ptrdiff_t>(head_ + total));
                    head_ += total;
                    return frame;
                }
            }
            const int64_t rem = timeout_ms - elapsed_ms_since(sw);
            if (rem <= 0 || is_eof_) return std::nullopt;
            if (fill_pending(rem, ct) == 0) return std::nullopt;
        }
    }

    size_t try_read_dfile_into(std::span<uint8_t> destination, int64_t timeout_ms,
                               const CancellationToken& ct) {
        const Clock::time_point sw = Clock::now();
        while (true) {
            if (pending_count() >= 8) {
                const size_t total = 8 + ((static_cast<size_t>(buf_[head_ + 6]) << 8) |
                                          static_cast<size_t>(buf_[head_ + 7]));
                if (pending_count() >= total) {
                    if (destination.size() < total) {
                        throw invalid_data_error("DFile frame too large: " +
                                                 std::to_string(total));
                    }
                    std::memcpy(destination.data(), buf_.data() + head_, total);
                    head_ += total;
                    return total;
                }
            }
            if (is_eof_) return 0;
            const bool has_partial_frame = pending_count() > 0;

            if (timeout_ms <= 0) {
                if (fill_pending(0, ct) == 0) return 0;
                continue;
            }

            if (has_partial_frame) {
                const int64_t effective_budget = std::max<int64_t>(timeout_ms, 100);
                Clock::time_point idle_sw = Clock::now();
                while (true) {
                    if (pending_count() >= 8) {
                        const size_t total =
                            8 + ((static_cast<size_t>(buf_[head_ + 6]) << 8) |
                                 static_cast<size_t>(buf_[head_ + 7]));
                        if (pending_count() >= total) {
                            if (destination.size() < total) {
                                throw invalid_data_error("DFile frame too large: " +
                                                         std::to_string(total));
                            }
                            std::memcpy(destination.data(), buf_.data() + head_, total);
                            head_ += total;
                            return total;
                        }
                    }
                    if (is_eof_) return 0;
                    const int64_t idle_rem = timeout_ms - elapsed_ms_since(idle_sw);
                    const int64_t budget_rem = effective_budget - elapsed_ms_since(sw);
                    if (idle_rem <= 0 || budget_rem <= 0) return 0;
                    if (fill_pending(std::min(idle_rem, budget_rem), ct) == 0) return 0;
                    idle_sw = Clock::now();
                }
            }

            const int64_t rem = timeout_ms - elapsed_ms_since(sw);
            if (rem <= 0) return 0;
            if (fill_pending(rem, ct) == 0) return 0;
        }
    }

    std::optional<std::pair<uint32_t, std::vector<uint8_t>>> try_pop_bytes_frame(
        const std::vector<uint8_t>& byte_key) {
        constexpr size_t kPrefix = 16;
        constexpr size_t kMaxSize = 8 * 1024 * 1024;
        if (pending_count() < kPrefix) return std::nullopt;
        const uint8_t* head = buf_.data() + head_;
        const uint32_t magic = detail::load32le(head);
        const uint32_t seq = detail::load32le(head + 4);
        const size_t size = static_cast<size_t>(detail::load32le(head + 12));
        if (magic != FRAME_MAGIC_WORD || size < 13 || size > kMaxSize) {
            char hex_buf[16];
            std::snprintf(hex_buf, sizeof(hex_buf), "0x%08X", magic);
            throw invalid_data_error("Bad byte channel frame magic=" + std::string(hex_buf) +
                                     " size=" + std::to_string(size));
        }
        if (pending_count() < kPrefix + size) return std::nullopt;
        const size_t nonce_start = head_ + kPrefix;
        std::vector<uint8_t> nonce(buf_.begin() + static_cast<std::ptrdiff_t>(nonce_start),
                                   buf_.begin() + static_cast<std::ptrdiff_t>(nonce_start + 12));
        std::vector<uint8_t> sealed(
            buf_.begin() + static_cast<std::ptrdiff_t>(nonce_start + 12),
            buf_.begin() + static_cast<std::ptrdiff_t>(head_ + kPrefix + size));
        std::vector<uint8_t> plain = aes256_gcm_decrypt12(byte_key, nonce, sealed, {});
        head_ += kPrefix + size;
        return std::make_pair(seq, std::move(plain));
    }

    std::optional<std::pair<uint32_t, std::vector<uint8_t>>> try_read_bytes_frame(
        const std::vector<uint8_t>& byte_key, int64_t timeout_ms,
        const CancellationToken& ct) {
        const Clock::time_point sw = Clock::now();
        while (true) {
            if (auto item = try_pop_bytes_frame(byte_key)) return item;
            const int64_t rem = timeout_ms - elapsed_ms_since(sw);
            if (rem <= 0 || is_eof_) return std::nullopt;
            if (fill_pending(rem, ct) == 0) return std::nullopt;
        }
    }

    void graceful_close(uint64_t drain_ms) {
        if (sock_ == INVALID_SOCKET) return;
        ::shutdown(sock_, SD_SEND);
        const Clock::time_point sw = Clock::now();
        char dump[4096];
        while (static_cast<uint64_t>(elapsed_ms_since(sw)) < drain_ms) {
            WSAPOLLFD pfd{};
            pfd.fd = sock_;
            pfd.events = POLLRDNORM;
            int prc = ::WSAPoll(&pfd, 1, 30);
            if (prc <= 0) break;
            int n = ::recv(sock_, dump, sizeof(dump), 0);
            if (n <= 0) break;
        }
        close_socket();
    }

private:
    BufferedTcpChannel(SOCKET s, std::string peer_ip, std::string local_ip)
        : sock_(s),
          buf_(2 * 1024 * 1024),
          peer_ip_(std::move(peer_ip)),
          local_ip_(std::move(local_ip)) {}

    void close_socket() {
        if (sock_ != INVALID_SOCKET) {
            ::closesocket(sock_);
            sock_ = INVALID_SOCKET;
        }
    }

    void ensure_writable(size_t min_free) {
        if (head_ == tail_) {
            head_ = 0;
            tail_ = 0;
            return;
        }
        if (buf_.size() - tail_ < min_free) {
            const size_t count = pending_count();
            std::memmove(buf_.data(), buf_.data() + head_, count);
            head_ = 0;
            tail_ = count;
            if (buf_.size() - tail_ < min_free) {
                const size_t new_size = std::max(buf_.size() * 2, tail_ + min_free);
                buf_.resize(new_size);
            }
        }
    }

    int try_read_into_tail() {
        const int avail = static_cast<int>(
            std::min<size_t>(buf_.size() - tail_, static_cast<size_t>(INT32_MAX)));
        int n = ::recv(sock_, reinterpret_cast<char*>(buf_.data() + tail_), avail, 0);
        if (n > 0) {
            tail_ += static_cast<size_t>(n);
            return n;
        }
        if (n == 0) {
            is_eof_ = true;
            return 0;
        }
        int err = ::WSAGetLastError();
        if (err == WSAEWOULDBLOCK) return -1;
        is_eof_ = true;
        return 0;
    }

    SOCKET sock_ = INVALID_SOCKET;
    std::vector<uint8_t> buf_;
    size_t head_ = 0;
    size_t tail_ = 0;
    std::string peer_ip_;
    std::string local_ip_;
    bool is_eof_ = false;
};

// =========================================================================
// Receive session helpers
// =========================================================================

struct ReceiveSession {
    int32_t file_count = 0;
    int32_t folder_count = 0;
    int64_t total_bytes = 0;
    std::vector<uint8_t> session_key;
    std::string peer_ip;
    std::string peer_name;
    bool peer_apple = false;
    bool accepted = true;
    bool data_channel_connected = false;
};

struct ActivePart {
    std::optional<std::vector<uint8_t>> clip;
    std::unique_ptr<std::ofstream> file;
    std::string part_path;

    ~ActivePart() { cleanup(); }

    void cleanup() {
        file.reset();
        clip.reset();
        if (!part_path.empty()) {
            std::error_code ec;
            fs::remove(detail::fs_path_from_utf8(part_path), ec);
            part_path.clear();
        }
    }
};

struct RecvState {
    std::vector<std::tuple<uint16_t, int64_t, std::string>> expected_files;
    std::vector<std::pair<uint16_t, std::string>> empty_files;
    std::vector<uint16_t> done_ids;
    std::vector<std::string> saved;
    std::optional<std::string> clip_text;
    int32_t total_expected = 0;
    int32_t base_done = 0;
    int32_t done_count = 0;
    int32_t manifest_count = 0;
    bool pending_more = false;
    bool settings_seen = false;
    bool header_seen = false;
    std::optional<uint16_t> active_trans;
    std::optional<uint16_t> active_file_id;
    ActivePart part;
    std::string active_final_path;
    std::string active_name;
    int64_t active_declared = 0;
    int64_t active_written = 0;
    bool done_sent = false;
    std::optional<Clock::time_point> done_at;
    bool done_acked = false;
    int64_t total_received = 0;
    Clock::time_point sw_total;
    std::optional<Clock::time_point> sw_transfer;
    int64_t transfer_elapsed_ms = 0;
    std::optional<Clock::time_point> last_progress_emit;
    Clock::time_point last_activity;
    std::optional<Clock::time_point> last_eco_send;
    bool preview_acked = false;
    bool tag10_replied = false;
    bool meta_sent = false;
    std::optional<uint64_t> my_meta_seq;
    std::optional<uint64_t> peer_meta_seq;
    uint32_t eco_byte_seq = 1;

    explicit RecvState(int32_t file_count)
        : total_expected(file_count), sw_total(Clock::now()), last_activity(Clock::now()) {}

    void cleanup_active_part() { part.cleanup(); }

    void materialize_empty_files(const std::string& dest_dir) {
        std::vector<std::pair<uint16_t, std::string>> empty = std::move(empty_files);
        empty_files.clear();
        for (const auto& [eid, ename] : empty) {
            if (detail::is_clipboard_file_name(ename)) {
                done_ids.push_back(eid);
                done_count += 1;
                continue;
            }
            const std::string target = detail::resolve_safe_destination(dest_dir, ename);
            const fs::path wtarget = detail::fs_path_from_utf8(target);
            if (wtarget.has_parent_path()) {
                std::error_code ec;
                fs::create_directories(wtarget.parent_path(), ec);
                if (ec) throw io_error(ec.message());
            }
            {
                std::ofstream ofs(wtarget, std::ios::binary | std::ios::trunc);
                if (!ofs.is_open()) {
                    throw io_error("Failed to create empty file: " + target);
                }
            }
            saved.push_back(target);
            done_ids.push_back(eid);
            done_count += 1;
        }
    }
};

void finish_transaction(RecvState& st, BufferedTcpChannel& file_chan, DFileCipher cipher,
                        StarRiverPeerKind peer_kind, const std::vector<uint8_t>& file_key,
                        const ReceiveSession& session, uint16_t tr,
                        const CancellationToken& cancel) {
    std::vector<uint8_t> pl(st.done_ids.size() * 2);
    for (size_t i = 0; i < st.done_ids.size(); i++) {
        detail::store16be(pl.data() + i * 2, st.done_ids[i]);
    }
    const std::vector<uint8_t> done_pkt = assemble_dfile_packet(6, 0, 0, tr, pl);
    const std::vector<uint8_t> sealed = dfile_seal_control(cipher, peer_kind, file_key, done_pkt);
    file_chan.write_vec(sealed, cancel);
    st.done_sent = true;
    st.done_at = Clock::now();

    const bool more = (st.total_expected == 0)
                          ? (session.total_bytes > 0 && st.total_received < session.total_bytes)
                          : (st.done_count < st.total_expected);
    if (more) {
        st.pending_more = true;
        st.expected_files.clear();
        st.empty_files.clear();
        st.done_ids.clear();
        st.header_seen = false;
        st.active_trans.reset();
        st.done_sent = false;
        st.done_at.reset();
        st.done_acked = false;
        st.base_done = st.done_count;
    }
}

struct ThreadGuard {
    CancellationToken cancel;
    SocketGuard* extra_sock = nullptr;
    std::vector<std::thread> threads;

    explicit ThreadGuard(CancellationToken c) : cancel(std::move(c)) {}
    ~ThreadGuard() { stop_all(); }

    ThreadGuard(const ThreadGuard&) = delete;
    ThreadGuard& operator=(const ThreadGuard&) = delete;

    void stop_all() {
        cancel.cancel();
        if (extra_sock != nullptr) {
            extra_sock->reset();
        }
        for (std::thread& t : threads) {
            if (t.joinable()) t.join();
        }
        threads.clear();
    }
};

struct WorkerEntry {
    std::shared_ptr<std::atomic<bool>> done;
    std::thread thread;
};

}  // namespace

struct StarRiverEngine::Impl : public std::enable_shared_from_this<Impl> {
    StarRiverIdentity identity;
    std::string display_name;
    std::function<std::string()> get_receive_dir;
    std::function<std::optional<std::string>(const std::string&)> resolve_peer_name;
    std::function<void(const std::string&)> on_clipboard_received;

    std::mutex cb_mutex;
    std::function<bool(StarRiverIncomingOffer)> incoming_offer_cb;
    std::vector<std::function<void(StarRiverTransferProgress)>> progress_cbs;
    std::vector<std::function<void(std::string, std::string, StarRiverReceiveResult)>>
        receive_completed_cbs;
    std::vector<std::function<void(std::string, std::string)>> receive_failed_cbs;
    std::vector<std::function<void(std::string)>> log_cbs;

    std::mutex state_mutex;
    SOCKET listen_sock = INVALID_SOCKET;
    std::atomic<int32_t> listen_port{0};
    std::optional<CancellationToken> cancel;
    std::thread accept_thread;
    std::vector<WorkerEntry> workers;

    Impl(StarRiverIdentity id, std::string name, std::function<std::string()> get_dir,
         std::function<std::optional<std::string>(const std::string&)> resolve_name,
         std::function<void(const std::string&)> on_clip)
        : identity(std::move(id)),
          display_name(std::move(name)),
          get_receive_dir(std::move(get_dir)),
          resolve_peer_name(std::move(resolve_name)),
          on_clipboard_received(std::move(on_clip)) {}

    ~Impl() { stop(); }

    void log(const std::string& message) {
        std::vector<std::function<void(std::string)>> handlers;
        {
            std::lock_guard<std::mutex> lk(cb_mutex);
            handlers = log_cbs;
        }
        for (const auto& h : handlers) {
            try {
                h(message);
            } catch (...) {
            }
        }
    }

    void progress(const StarRiverTransferProgress& p) {
        std::vector<std::function<void(StarRiverTransferProgress)>> handlers;
        {
            std::lock_guard<std::mutex> lk(cb_mutex);
            handlers = progress_cbs;
        }
        for (const auto& h : handlers) {
            try {
                h(p);
            } catch (...) {
            }
        }
    }

    void receive_completed(const std::string& peer_name, const std::string& peer_ip,
                           const StarRiverReceiveResult& result) {
        std::vector<std::function<void(std::string, std::string, StarRiverReceiveResult)>>
            handlers;
        {
            std::lock_guard<std::mutex> lk(cb_mutex);
            handlers = receive_completed_cbs;
        }
        for (const auto& h : handlers) {
            try {
                h(peer_name, peer_ip, result);
            } catch (...) {
            }
        }
    }

    void receive_failed(const std::string& stage, const std::string& error_type) {
        std::vector<std::function<void(std::string, std::string)>> handlers;
        {
            std::lock_guard<std::mutex> lk(cb_mutex);
            handlers = receive_failed_cbs;
        }
        for (const auto& h : handlers) {
            try {
                h(stage, error_type);
            } catch (...) {
            }
        }
    }

    void reap_finished_workers_locked() {
        for (auto it = workers.begin(); it != workers.end();) {
            if (it->done->load(std::memory_order_acquire)) {
                if (it->thread.joinable()) it->thread.join();
                it = workers.erase(it);
            } else {
                ++it;
            }
        }
    }

    void stop() {
        std::thread accept_to_join;
        std::vector<WorkerEntry> workers_to_join;
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            if (cancel.has_value()) {
                cancel->cancel();
                cancel.reset();
            }
            if (listen_sock != INVALID_SOCKET) {
                ::closesocket(listen_sock);
                listen_sock = INVALID_SOCKET;
            }
            listen_port.store(0, std::memory_order_seq_cst);
            accept_to_join = std::move(accept_thread);
            workers_to_join = std::move(workers);
            workers.clear();
        }
        if (accept_to_join.joinable()) {
            accept_to_join.join();
        }
        for (auto& w : workers_to_join) {
            if (w.thread.joinable()) {
                w.thread.join();
            }
        }
    }

    ReceiveSession accept_handshake(BufferedTcpChannel& channel, const std::string& fallback_name,
                                    const CancellationToken& ct) {
        bool peer_apple = false;
        uint32_t auth_rounds = 0;
        while (true) {
            const std::vector<uint8_t> opening = channel.read_frame(25000, ct);
            const FrameHeader hdr = frame_decode(opening);
            const uint32_t mod = hdr.module;
            size_t body_len = opening.size() - FRAME_HEADER_SIZE;
            if (body_len > 0 && opening.back() == 0) {
                body_len -= 1;
            }
            const std::string json_text(
                reinterpret_cast<const char*>(opening.data() + FRAME_HEADER_SIZE), body_len);
            const JsonNode root = parse_json_object(json_text);
            const auto code = node_int64(find_member(root, "CODE"));
            if (code.has_value() && *code == 4) {
                const auto pkg = node_string(find_member(root, "PKG_NAME"));
                if (pkg.has_value() && *pkg == "com.huawei.nearby") {
                    peer_apple = true;
                }
                break;
            }
            if (find_member(root, "AUTH_START_STATE") != nullptr || mod == 1) {
                log("[5684探针] 忽略华为账号认证帧 #" + std::to_string(auth_rounds + 1) +
                    " (mod=" + std::to_string(mod) + ")");
                auth_rounds += 1;
                if (auth_rounds > 6) {
                    throw invalid_operation_error("认证帧轮次过多");
                }
                continue;
            }
            throw invalid_operation_error("不支持的开场请求 (mod=" + std::to_string(mod) + ")");
        }

        // Send Opening ACK (mod=8, seq=0, flags=1)
        std::string id_lower = identity.identity_v2();
        for (char& c : id_lower) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        std::string ack_json =
            "{\"CODE\":4,\"DEVICE_ID\":\"" + id_lower + "\",\"PEER_NETWORK_ID\":\"" + id_lower +
            "\",\"API_VERSION\":2,\"PKG_NAME\":\"" + std::string(PKG_NAME) +
            "\",\"SRC_BUS_NAME\":\"" + std::string(PKG_NAME) + "\",\"DST_BUS_NAME\":\"" +
            std::string(AUTH_BUS_NAME) + "\",\"REQ_ID\":\"0\",\"MTU_SIZE\":39968,\"ROUTE_TYPE\":2}";
        ack_json.push_back('\0');
        const std::vector<uint8_t> ack_frame = frame_encode(
            8, 0, 1, std::vector<uint8_t>(ack_json.begin(), ack_json.end()), false);
        channel.write_vec(ack_frame, ct);

        // Stage 2: Capability Request -> Reply Tag 3 -> Tag 1 = ""
        const std::vector<uint8_t> cap_frame = channel.read_frame(15000, ct);
        const Envelope cap_env = open_envelope_with_meta(cap_frame);
        if (cap_env.mode != 0) {
            throw invalid_data_error("Bad capability mode");
        }
        (void)require_tlv(cap_env.body, 2);
        const std::vector<uint8_t> cap_reply = tlv_encode(3, tlv_encode(1, {}));
        const std::vector<uint8_t> cap_reply_frame =
            seal_handshake_envelope(identity.device_hash_bytes(), cap_reply, 0);
        channel.write_vec(cap_reply_frame, ct);

        // Stage 3: Public Key Exchange (Peer Tag 6->1, Reply Tag 6->2)
        const std::vector<uint8_t> pub_frame = channel.read_frame(15000, ct);
        const Envelope pub_env = open_envelope_with_meta(pub_frame);
        if (pub_env.mode != 0) {
            throw invalid_data_error("Bad pubkey mode");
        }
        const std::vector<uint8_t> peer_der = require_tlv(require_tlv(pub_env.body, 6), 1);

        const std::vector<uint8_t> my_pub_tlv =
            tlv_encode(6, tlv_encode(2, identity.public_der()));
        const std::vector<uint8_t> my_pub_frame =
            seal_handshake_envelope(identity.device_hash_bytes(), my_pub_tlv, 0);
        channel.write_vec(my_pub_frame, ct);

        // Stage 4: RSA-OAEP Challenge
        const std::vector<uint8_t> chal_frame = channel.read_frame(15000, ct);
        const Envelope chal_env = open_envelope_with_meta(chal_frame);
        if (chal_env.mode != 3) {
            throw invalid_data_error("Bad challenge mode");
        }
        const std::vector<uint8_t> chal_plain =
            rsa_oaep_decrypt(identity.private_pkcs8(), chal_env.body, false);
        const std::vector<uint8_t> chal48 = require_tlv(require_tlv(chal_plain, 6), 3);
        if (chal48.size() != 48) {
            throw invalid_data_error("Challenge length " + std::to_string(chal48.size()) +
                                     " != 48");
        }
        const std::vector<uint8_t> session_key = detail::random_bytes(32);
        const std::vector<uint8_t> key32(chal48.begin() + 16, chal48.end());
        const std::vector<uint8_t> nonce16(chal48.begin(), chal48.begin() + 16);
        const std::vector<uint8_t> enc_session =
            aes256_gcm_encrypt16(key32, nonce16, session_key);
        const std::vector<uint8_t> chal_reply_plain = tlv_encode(6, tlv_encode(4, enc_session));
        const std::vector<uint8_t> chal_reply_ct =
            rsa_oaep_encrypt(peer_der, chal_reply_plain, false);
        const std::vector<uint8_t> chal_reply_frame =
            seal_rsa_envelope(identity.device_hash_bytes(), chal_reply_ct, 0);
        channel.write_vec(chal_reply_frame, ct);

        // Stage 5: Encrypted Offer (Tag 7)
        const std::vector<uint8_t> offer_frame = channel.read_frame(24000, ct);
        const std::vector<uint8_t> offer_plain =
            open_encrypted_channel_frame(offer_frame, session_key);
        const std::vector<uint8_t> offer_tlv = require_tlv(offer_plain, 7);

        int32_t tag3 = 0;
        int32_t tag6 = 0;
        int32_t folders = 0;
        int64_t total_bytes = 0;
        std::string sender_name = fallback_name;
        for (const auto& [t, v] : tlv_list(offer_tlv, 64)) {
            const std::string s = detail::utf8_lossy(v);
            switch (t) {
                case 2:
                    if (!fenxiang::lan::detail::trim(s).empty()) sender_name = s;
                    break;
                case 3:
                    tag3 = static_cast<int32_t>(parse_i64_invariant(s).value_or(0));
                    break;
                case 4:
                    total_bytes = parse_i64_invariant(s).value_or(0);
                    break;
                case 5:
                    folders = static_cast<int32_t>(parse_i64_invariant(s).value_or(0));
                    break;
                case 6:
                    tag6 = static_cast<int32_t>(parse_i64_invariant(s).value_or(0));
                    break;
                default: break;
            }
        }
        const int32_t file_count = std::max(tag3, tag6);
        log("[5684接收] 握手成功! 来自=" + sender_name + " 文件数=" + std::to_string(file_count) +
            " 大小=" + format_bytes(total_bytes));

        ReceiveSession session;
        session.file_count = file_count;
        session.folder_count = folders;
        session.total_bytes = total_bytes;
        session.session_key = session_key;
        session.peer_ip = channel.peer_ip();
        session.peer_name = std::move(sender_name);
        session.peer_apple = peer_apple;
        session.accepted = true;
        session.data_channel_connected = false;
        return session;
    }

    StarRiverReceiveResult run_receive_session(BufferedTcpChannel& control,
                                               ReceiveSession& session,
                                               const CancellationToken& ct) {
        const std::vector<uint8_t> key = session.session_key;
        const std::string local_ip = control.local_ip();
        const std::string verdict = session.accepted ? "user_confirm" : "user_reject";
        const std::vector<uint8_t> verdict_plain =
            tlv_encode(1, tlv_encode(1, detail::ascii_bytes(verdict)));
        const std::vector<uint8_t> verdict_frame =
            seal_encrypted_frame(identity.device_hash_bytes(), key, verdict_plain, 6);

        if (!session.accepted) {
            try {
                control.write_vec(verdict_frame, ct);
            } catch (...) {
            }
            return StarRiverReceiveResult{};
        }

        control.write_vec(verdict_frame, ct);

        const std::string dest_dir = get_receive_dir ? get_receive_dir() : ".";
        {
            std::error_code ec;
            fs::create_directories(detail::fs_path_from_utf8(dest_dir), ec);
            if (ec) throw io_error(ec.message());
        }

        SocketGuard byte_listener;
        SocketGuard file_listener;
        std::optional<BufferedTcpChannel> byte_chan;
        std::optional<BufferedTcpChannel> file_chan;
        uint16_t file_port = 0;
        std::optional<std::vector<uint8_t>> byte_key;
        std::optional<std::vector<uint8_t>> file_key;
        std::vector<uint8_t> dfile_frame_buf(70000);
        std::vector<uint8_t> dfile_payload_buf;
        std::vector<uint8_t> plain_chunk_buf(70000);

        DFileCipher cipher =
            session.peer_apple ? DFileCipher::ChaCha20Poly1305 : DFileCipher::Aes128Gcm;
        StarRiverPeerKind peer_kind =
            session.peer_apple ? StarRiverPeerKind::Apple : StarRiverPeerKind::Harmony;

        RecvState st(session.file_count);

        while (!ct.is_cancelled()) {
            if (st.done_acked && !st.pending_more && !st.expected_files.empty() &&
                (st.done_count - st.base_done) >= static_cast<int32_t>(st.expected_files.size())) {
                break;
            }
            if (elapsed_secs_since(st.last_activity) > 20.0) {
                throw timeout_error("传输中断（空闲超时，已收 " +
                                    format_bytes(st.total_received) + "）");
            }

            bool progressed = false;
            size_t drained = 0;

            if (!byte_chan.has_value() && byte_listener) {
                SOCKET accepted = ::accept(byte_listener.get(), nullptr, nullptr);
                if (accepted != INVALID_SOCKET) {
                    byte_chan.emplace(BufferedTcpChannel::from_accepted(accepted));
                    byte_listener.reset();
                    progressed = true;
                    st.last_activity = Clock::now();
                }
            }
            if (!file_chan.has_value() && file_listener) {
                SOCKET accepted = ::accept(file_listener.get(), nullptr, nullptr);
                if (accepted != INVALID_SOCKET) {
                    file_chan.emplace(BufferedTcpChannel::from_accepted(accepted));
                    session.data_channel_connected = true;
                    file_listener.reset();
                    progressed = true;
                    st.last_activity = Clock::now();
                }
            }

            // 1. Drain DFile data channel
            if (file_chan.has_value() && file_key.has_value()) {
                const Clock::time_point drain_sw = Clock::now();
                while (drained < 2048 && elapsed_ms_since(drain_sw) < 150) {
                    const size_t df_len = file_chan->try_read_dfile_into(
                        std::span<uint8_t>(dfile_frame_buf), drained == 0 ? 15 : 0, ct);
                    if (df_len == 0) {
                        if (file_chan->is_eof()) {
                            const bool done_now =
                                !st.pending_more && !st.expected_files.empty() &&
                                (st.done_count - st.base_done) >=
                                    static_cast<int32_t>(st.expected_files.size());
                            if (!done_now) {
                                throw io_error("对端关闭了文件通道");
                            }
                        }
                        break;
                    }
                    drained += 1;
                    progressed = true;
                    st.last_activity = Clock::now();

                    std::vector<uint8_t> hdr_vec(dfile_frame_buf.begin(),
                                                 dfile_frame_buf.begin() + 8);
                    const DFilePacketHeader hdr = parse_dfile_header(hdr_vec);
                    dfile_payload_buf.assign(
                        dfile_frame_buf.begin() + 8,
                        dfile_frame_buf.begin() + static_cast<std::ptrdiff_t>(8 + hdr.size));
                    const std::vector<uint8_t>& fkey = *file_key;

                    if (hdr.kind == 8 && !st.settings_seen) {
                        const auto caps = settings_cipher_caps(dfile_payload_buf);
                        const auto negotiated =
                            negotiate_cipher(caps, peer_kind, dfile_payload_buf);
                        cipher = negotiated.first;
                        peer_kind = negotiated.second;
                        file_chan->write_vec(build_receiver_settings(65485, true), ct);
                        file_chan->write_vec(build_congest_frame(), ct);
                        st.settings_seen = true;
                    } else if (hdr.kind == 11) {
                        // CONGEST
                    } else if (hdr.kind == 1 && st.settings_seen) {
                        const std::vector<uint8_t> inner_plain = dfile_open_control(
                            cipher, fkey, hdr.kind, hdr.flags, hdr.session, hdr.trans,
                            dfile_payload_buf);
                        std::vector<uint8_t> mdata;
                        if (inner_plain.size() > 8) {
                            mdata.assign(inner_plain.begin() + 8, inner_plain.end());
                        }
                        if (!st.header_seen) {
                            st.pending_more = false;
                            st.done_acked = false;
                            st.done_sent = false;
                            st.done_at.reset();
                            st.base_done = st.done_count;
                            st.manifest_count =
                                (mdata.size() >= 2)
                                    ? static_cast<int32_t>(detail::load16be(mdata.data()))
                                    : 0;
                            st.active_trans = hdr.trans;
                            st.header_seen = true;
                        }
                        detail::merge_manifest(st.expected_files, st.empty_files, mdata);
                        const size_t got = st.expected_files.size() + st.empty_files.size();
                        if (st.manifest_count == 0 || got >= static_cast<size_t>(st.manifest_count)) {
                            std::vector<uint8_t> id_buf(got * 2);
                            size_t idx = 0;
                            for (const auto& e : st.expected_files) {
                                detail::store16be(id_buf.data() + idx, std::get<0>(e));
                                idx += 2;
                            }
                            for (const auto& e : st.empty_files) {
                                detail::store16be(id_buf.data() + idx, e.first);
                                idx += 2;
                            }
                            const std::vector<uint8_t> ack_pkt =
                                assemble_dfile_packet(2, 0, 0, hdr.trans, id_buf);
                            const std::vector<uint8_t> sealed =
                                dfile_seal_control(cipher, peer_kind, fkey, ack_pkt);
                            file_chan->write_vec(sealed, ct);
                            if (st.expected_files.empty() && !st.empty_files.empty()) {
                                st.materialize_empty_files(dest_dir);
                                finish_transaction(st, *file_chan, cipher, peer_kind, fkey,
                                                   session, hdr.trans, ct);
                            }
                        }
                    } else if (hdr.kind == 4 && st.header_seen && st.active_trans == hdr.trans) {
                        if (!st.sw_transfer.has_value()) {
                            st.sw_transfer = Clock::now();
                        }
                        auto [fid, _seq, content_len] = dfile_parse_chunk_into(
                            cipher, fkey, dfile_payload_buf,
                            std::span<uint8_t>(plain_chunk_buf));
                        (void)_seq;
                        if (st.active_file_id != fid) {
                            st.cleanup_active_part();
                            st.active_file_id = fid;
                            int64_t entry_size = 0;
                            std::string entry_name;
                            for (const auto& e : st.expected_files) {
                                if (std::get<0>(e) == fid) {
                                    entry_size = std::get<1>(e);
                                    entry_name = std::get<2>(e);
                                    break;
                                }
                            }
                            st.active_declared = entry_size;
                            st.active_name = entry_name.empty()
                                                 ? ("file-" + std::to_string(fid) + ".bin")
                                                 : entry_name;
                            st.active_written = 0;
                            if (detail::is_clipboard_file_name(st.active_name)) {
                                st.part.clip.emplace();
                            } else {
                                st.active_final_path =
                                    detail::resolve_safe_destination(dest_dir, st.active_name);
                                const fs::path wfinal =
                                    detail::fs_path_from_utf8(st.active_final_path);
                                if (wfinal.has_parent_path()) {
                                    std::error_code ec;
                                    fs::create_directories(wfinal.parent_path(), ec);
                                    if (ec) throw io_error(ec.message());
                                }
                                st.part.part_path = st.active_final_path + ".part";
                                auto ofs = std::make_unique<std::ofstream>(
                                    detail::fs_path_from_utf8(st.part.part_path),
                                    std::ios::binary | std::ios::trunc);
                                if (!ofs->is_open()) {
                                    throw io_error("Failed to create part file: " +
                                                   st.part.part_path);
                                }
                                st.part.file = std::move(ofs);
                            }
                        }

                        if (st.part.clip.has_value()) {
                            if (st.part.clip->size() + content_len <= 4 * 1024 * 1024) {
                                st.part.clip->insert(
                                    st.part.clip->end(), plain_chunk_buf.begin(),
                                    plain_chunk_buf.begin() +
                                        static_cast<std::ptrdiff_t>(content_len));
                            }
                        } else if (st.part.file) {
                            st.part.file->write(
                                reinterpret_cast<const char*>(plain_chunk_buf.data()),
                                static_cast<std::streamsize>(content_len));
                            if (!*st.part.file) {
                                throw io_error("Failed writing part file");
                            }
                        }
                        st.active_written += static_cast<int64_t>(content_len);
                        st.total_received += static_cast<int64_t>(content_len);

                        const bool emit =
                            !st.last_progress_emit.has_value() ||
                            elapsed_ms_since(*st.last_progress_emit) >= 200;
                        if (emit) {
                            st.last_progress_emit = Clock::now();
                            const double elapsed =
                                std::max(0.05, elapsed_secs_since(st.sw_total));
                            const double speed_mbps =
                                static_cast<double>(st.total_received) / 1048576.0 / elapsed;
                            StarRiverTransferProgress p;
                            p.direction = "recv";
                            p.peer_name = session.peer_name;
                            p.peer_ip = session.peer_ip;
                            p.current_file = st.active_name;
                            p.bytes_transferred = st.total_received;
                            p.total_bytes = std::max(session.total_bytes, st.total_received);
                            p.speed_mbps = speed_mbps;
                            p.completed = false;
                            p.success = true;
                            p.status_message = "正在接收 " + st.active_name;
                            progress(p);
                        }

                        const bool complete =
                            st.active_declared > 0 && st.active_written >= st.active_declared;
                        if (hdr.flags == 3 || complete) {
                            const uint16_t fin_id = st.active_file_id.value_or(1);
                            if (st.part.clip.has_value()) {
                                const std::vector<uint8_t> raw_text = std::move(*st.part.clip);
                                st.part.clip.reset();
                                const std::string decoded =
                                    detail::decode_clipboard_bytes(raw_text);
                                if (!fenxiang::lan::detail::trim(decoded).empty()) {
                                    st.clip_text = decoded;
                                    if (on_clipboard_received) {
                                        try {
                                            on_clipboard_received(decoded);
                                        } catch (...) {
                                        }
                                    }
                                }
                                st.done_count += 1;
                            } else if (st.part.file) {
                                st.part.file->flush();
                                st.part.file.reset();
                                const std::string& final_path = st.active_final_path;
                                std::error_code ec_exists;
                                const std::string target =
                                    fs::exists(detail::fs_path_from_utf8(final_path), ec_exists)
                                        ? detail::ensure_unique_path(final_path)
                                        : final_path;
                                std::error_code ec_ren;
                                fs::rename(detail::fs_path_from_utf8(st.part.part_path),
                                           detail::fs_path_from_utf8(target), ec_ren);
                                if (ec_ren) throw io_error(ec_ren.message());
                                st.part.part_path.clear();
                                st.saved.push_back(target);
                                st.done_count += 1;
                            }
                            st.done_ids.push_back(fin_id);
                            st.active_file_id.reset();
                            st.active_name.clear();
                            st.active_declared = 0;

                            if ((st.done_count - st.base_done) >=
                                std::max<int32_t>(1, static_cast<int32_t>(st.expected_files.size()))) {
                                st.materialize_empty_files(dest_dir);
                                if (st.sw_transfer.has_value()) {
                                    st.transfer_elapsed_ms = std::max<int64_t>(
                                        1, elapsed_ms_since(*st.sw_transfer));
                                }
                                finish_transaction(st, *file_chan, cipher, peer_kind, fkey,
                                                   session, hdr.trans, ct);
                            }
                        }
                    } else if (hdr.kind == 9) {
                        throw operation_canceled_error("对端中止了传输");
                    } else if (hdr.kind == 7 && st.done_sent) {
                        (void)dfile_open_control(cipher, fkey, hdr.kind, hdr.flags, hdr.session,
                                                 hdr.trans, dfile_payload_buf);
                        st.done_acked = true;
                    }
                }
            }

            // 2. Poll Byte channel
            if (byte_chan.has_value()) {
                const bool eco_due =
                    st.preview_acked && byte_key.has_value() &&
                    (!st.last_eco_send.has_value() ||
                     elapsed_ms_since(*st.last_eco_send) >= 1000);
                if (eco_due) {
                    st.last_eco_send = Clock::now();
                    const double pct = static_cast<double>(st.total_received) * 100.0 /
                                       static_cast<double>(std::max<int64_t>(1, session.total_bytes));
                    char pct_buf[64];
                    std::snprintf(pct_buf, sizeof(pct_buf), "dfileRecvPercent#%.6f", pct);
                    try {
                        const std::vector<uint8_t> plain =
                            tlv_encode(1, tlv_encode(9, detail::ascii_bytes(pct_buf)));
                        const std::vector<uint8_t> env = seal_encrypted_frame(
                            identity.device_hash_bytes(), key, plain, st.eco_byte_seq);
                        const uint32_t bseq = st.eco_byte_seq;
                        st.eco_byte_seq += 1;
                        const std::vector<uint8_t> env_body(
                            env.begin() + FRAME_HEADER_SIZE, env.end());
                        const std::vector<uint8_t> bf = bytes_frame(*byte_key, env_body, bseq);
                        byte_chan->write_vec(bf, ct);
                    } catch (...) {
                    }
                }

                const bool byte_has_data = byte_chan->has_queued_or_socket_data();
                if (drained > 0 && !byte_has_data) {
                    // only touch the byte channel when data is actually queued
                } else if (!byte_key.has_value()) {
                    const auto raw = byte_chan->try_read_frame(
                        drained > 0 ? 0 : (byte_has_data ? 2 : 0), ct);
                    if (raw.has_value()) {
                        progressed = true;
                        st.last_activity = Clock::now();
                        const std::vector<uint8_t> wrapped =
                            frame_encode(CHANNEL_MODULE, 0, 0, *raw, false);
                        const auto [hdr, plain] = parse_channel_frame(wrapped, key);
                        const std::string jtext =
                            detail::trim_trailing_nul(plain.data(), plain.size());
                        const JsonNode root = parse_json_object(jtext);
                        const auto code = node_int64(find_member(root, "CODE"));
                        const auto bus = node_string(find_member(root, "BUS_NAME"));
                        if (code != 1 || bus != "IShareReceiverBytesSession") {
                            throw invalid_data_error("不支持的 byte 通道请求");
                        }
                        const auto sk_str = node_string(find_member(root, "SESSION_KEY"));
                        if (!sk_str.has_value()) {
                            throw invalid_operation_error(
                                "The given key was not present in the dictionary.");
                        }
                        byte_key = detail::base64_decode(*sk_str);

                        std::string resp_json;
                        if (session.peer_apple) {
                            resp_json =
                                "{\"API_VERSION\":2,\"CODE\":1,\"DEVICE_ID\":\"\","
                                "\"MTU_SIZE\":4194304,\"PKG_NAME\":\"" +
                                std::string(PKG_NAME) + "\",\"TRANS_CAPABILITY\":0}";
                        } else {
                            resp_json =
                                "{\"CODE\":1,\"API_VERSION\":2,\"MTU_SIZE\":1048576,"
                                "\"DEVICE_ID\":\"" +
                                identity.device_hash_sha256_hex() + "\",\"PKG_NAME\":\"" +
                                std::string(PKG_NAME) +
                                "\",\"TRANS_CAPABILITY\":0,\"AUTH_STATE\":\"\"}";
                        }
                        resp_json.push_back('\0');
                        const std::vector<uint8_t> ack_wire = seal_channel_frame(
                            key, std::make_tuple(hdr.f0, 6u, hdr.f2, hdr.f3 | 1u, 0u),
                            std::vector<uint8_t>(resp_json.begin(), resp_json.end()), 0);
                        byte_chan->write_all(ack_wire.data() + FRAME_HEADER_SIZE,
                                             ack_wire.size() - FRAME_HEADER_SIZE, ct);
                    }
                } else {
                    std::optional<std::pair<uint32_t, std::vector<uint8_t>>> res;
                    try {
                        res = byte_chan->try_read_bytes_frame(
                            *byte_key, drained > 0 ? 0 : (byte_has_data ? 2 : 0), ct);
                    } catch (...) {
                    }
                    if (res.has_value()) {
                        progressed = true;
                        st.last_activity = Clock::now();
                        bool handled_as_list = false;
                        try {
                            const std::vector<uint8_t> raw_env =
                                frame_encode(ENVELOPE_MODULE, 0, 0, res->second, true);
                            const std::vector<uint8_t> dec =
                                open_encrypted_channel_frame(raw_env, key);
                            if (dec.size() >= 1000) {
                                const auto tlvs = tlv_list(dec, 64);
                                if (tlvs.size() == 1 && tlvs[0].first == 8 &&
                                    tlvs[0].second.size() > 500) {
                                    handled_as_list = true;
                                    st.preview_acked = true;
                                    const std::vector<uint8_t> ok_body = tlv_encode(
                                        1, tlv_encode(8, detail::ascii_bytes("previewOK")));
                                    const std::vector<uint8_t> ok_frame = seal_encrypted_frame(
                                        identity.device_hash_bytes(), key, ok_body, 0);
                                    try {
                                        control.write_vec(ok_frame, ct);
                                    } catch (...) {
                                    }
                                }
                            }
                        } catch (...) {
                        }
                        if (!handled_as_list && !st.preview_acked) {
                            const std::vector<uint8_t> ok_body =
                                tlv_encode(1, tlv_encode(8, detail::ascii_bytes("previewOK")));
                            const std::vector<uint8_t> ok_frame = seal_encrypted_frame(
                                identity.device_hash_bytes(), key, ok_body, 0);
                            const std::vector<uint8_t> ok_env(
                                ok_frame.begin() + FRAME_HEADER_SIZE, ok_frame.end());
                            const std::vector<uint8_t> bf = bytes_frame(*byte_key, ok_env, 0);
                            byte_chan->write_vec(bf, ct);
                            st.preview_acked = true;
                        }
                    }
                }
            }

            if (st.done_acked && !st.pending_more && !st.expected_files.empty() &&
                (st.done_count - st.base_done) >= static_cast<int32_t>(st.expected_files.size())) {
                break;
            }

            // 3. Poll Control channel
            const bool ctl_has_data = control.has_queued_or_socket_data();
            const auto ctl_frame =
                (drained == 0 || ctl_has_data)
                    ? control.try_read_frame(drained > 0 ? 0 : (ctl_has_data ? 2 : 0), ct)
                    : std::nullopt;
            if (!ctl_frame.has_value() && control.is_eof()) {
                const bool done_now =
                    !st.pending_more && !st.expected_files.empty() &&
                    (st.done_count - st.base_done) >=
                        static_cast<int32_t>(st.expected_files.size());
                if (!done_now) {
                    throw io_error("对端关闭了控制通道");
                }
                break;
            }
            if (ctl_frame.has_value()) {
                progressed = true;
                st.last_activity = Clock::now();
                const uint32_t mod = detail::load32le(ctl_frame->data() + 4);
                if (mod == 9) {
                    const std::vector<uint8_t> body =
                        open_encrypted_channel_frame(*ctl_frame, key);
                    for (const auto& [tag, val] : tlv_list(body, 64)) {
                        if (tag == 4) {
                            const std::vector<uint8_t> reply = detail::build_tag5_reply(local_ip);
                            const std::vector<uint8_t> frame = seal_encrypted_frame(
                                identity.device_hash_bytes(), key, reply, 0);
                            control.write_vec(frame, ct);
                        } else if (tag == 10 && !st.tag10_replied) {
                            st.tag10_replied = true;
                            const auto addr = tlv_get(val, 1).value_or(std::vector<uint8_t>{});
                            const std::vector<uint8_t> reply = tlv_encode(10, tlv_encode(1, addr));
                            const std::vector<uint8_t> frame = seal_encrypted_frame(
                                identity.device_hash_bytes(), key, reply, 0);
                            control.write_vec(frame, ct);
                            if (!st.meta_sent && session.peer_apple) {
                                st.meta_sent = true;
                                const uint64_t mseq = detail::random_u64();
                                st.my_meta_seq = mseq;
                                const std::string info = detail::build_meta_info_json(
                                    display_name, identity.device_hash_sha256_hex(), true);
                                const std::vector<uint8_t> info_frame = seal_channel_frame(
                                    key, std::make_tuple(detail::PEER_META_FRAME, 5u, mseq, 0u, 0u),
                                    std::vector<uint8_t>(info.begin(), info.end()), 0);
                                control.write_vec(info_frame, ct);
                                const std::vector<uint8_t> ack_frame = seal_channel_frame(
                                    key,
                                    std::make_tuple(detail::PEER_META_ACK_FRAME, 5u, mseq, 0u, 0u),
                                    std::vector<uint8_t>(kPeerMetaAckBytes,
                                                         kPeerMetaAckBytes +
                                                             sizeof(kPeerMetaAckBytes) - 1),
                                    0);
                                control.write_vec(ack_frame, ct);
                            }
                        } else if (tag == 1) {
                            for (const auto& [unused_t, cmd_bytes] : tlv_list(val, 64)) {
                                (void)unused_t;
                                const std::string cmd = detail::ascii_string(cmd_bytes);
                                if (cmd == "senderCancel" && byte_chan.has_value() &&
                                    byte_key.has_value()) {
                                    try {
                                        const std::vector<uint8_t> ack_p = tlv_encode(
                                            1, tlv_encode(3, detail::ascii_bytes("senderCancelACK")));
                                        const std::vector<uint8_t> env = seal_encrypted_frame(
                                            identity.device_hash_bytes(), key, ack_p,
                                            st.eco_byte_seq);
                                        const uint32_t bseq = st.eco_byte_seq;
                                        st.eco_byte_seq += 1;
                                        const std::vector<uint8_t> env_body(
                                            env.begin() + FRAME_HEADER_SIZE, env.end());
                                        const std::vector<uint8_t> bf =
                                            bytes_frame(*byte_key, env_body, bseq);
                                        byte_chan->write_vec(bf, ct);
                                    } catch (...) {
                                    }
                                }
                                if (cmd == "senderCancel" || cmd == "receiverCancel" ||
                                    cmd == "user_reject") {
                                    throw operation_canceled_error("对方取消了本次传输");
                                }
                            }
                        }
                    }
                    continue;
                }

                if (ctl_frame->size() == FRAME_HEADER_SIZE) continue;

                std::pair<ChannelHeader, std::vector<uint8_t>> parsed;
                try {
                    parsed = parse_channel_frame(*ctl_frame, key);
                } catch (...) {
                    continue;
                }
                const ChannelHeader& chdr = parsed.first;
                const std::vector<uint8_t>& plain = parsed.second;

                if (chdr.f0 == detail::PEER_META_FRAME) {
                    const bool repeated = (st.peer_meta_seq == chdr.f2);
                    st.peer_meta_seq = chdr.f2;
                    if (st.my_meta_seq.has_value()) {
                        if (repeated) {
                            const std::vector<uint8_t> ack_frame = seal_channel_frame(
                                key,
                                std::make_tuple(detail::PEER_META_ACK_FRAME, 5u, *st.my_meta_seq,
                                                0u, 0u),
                                std::vector<uint8_t>(kPeerMetaAckBytes,
                                                     kPeerMetaAckBytes +
                                                         sizeof(kPeerMetaAckBytes) - 1),
                                0);
                            control.write_vec(ack_frame, ct);
                        }
                    } else {
                        const uint64_t mseq = detail::random_u64();
                        st.my_meta_seq = mseq;
                        st.meta_sent = true;
                        const std::string info = detail::build_meta_info_json(
                            display_name, identity.device_hash_sha256_hex(), true);
                        const std::vector<uint8_t> info_frame = seal_channel_frame(
                            key, std::make_tuple(detail::PEER_META_FRAME, 5u, mseq, 0u, 0u),
                            std::vector<uint8_t>(info.begin(), info.end()), 0);
                        control.write_vec(info_frame, ct);
                        const std::vector<uint8_t> ack_frame = seal_channel_frame(
                            key, std::make_tuple(detail::PEER_META_ACK_FRAME, 5u, mseq, 0u, 0u),
                            std::vector<uint8_t>(kPeerMetaAckBytes,
                                                 kPeerMetaAckBytes + sizeof(kPeerMetaAckBytes) - 1),
                            0);
                        control.write_vec(ack_frame, ct);
                    }
                    continue;
                }
                if (chdr.f0 == detail::PEER_META_ACK_FRAME) continue;

                JsonNode root;
                try {
                    const std::string jtext =
                        detail::trim_trailing_nul(plain.data(), plain.size());
                    root = parse_json_object(jtext);
                } catch (...) {
                    continue;
                }

                if (chdr.f0 == detail::CHANNEL_BYTES && chdr.f1 == 16 && chdr.f3 == 0) {
                    const auto code = node_int64(find_member(root, "CODE"));
                    if (code == 3) {
                        uint16_t bport = 0;
                        byte_listener.reset(bind_tcp_listener(local_ip, 0, bport));
                        std::string p2p_reply = "{\"CODE\":3,\"P2P_IP\":\"" + local_ip +
                                                "\",\"P2P_PORT\":" + std::to_string(bport) +
                                                ",\"PROTOCOL_TYPE\":4}";
                        p2p_reply.push_back('\0');
                        const std::vector<uint8_t> frame = seal_channel_frame(
                            key, std::make_tuple(chdr.f0, 16u, chdr.f2, 1u, 0u),
                            std::vector<uint8_t>(p2p_reply.begin(), p2p_reply.end()), 0);
                        control.write_vec(frame, ct);
                    }
                } else if (chdr.f0 == detail::CHANNEL_BYTES && chdr.f1 == 17 && chdr.f3 == 0) {
                    const auto code = node_int64(find_member(root, "CODE"));
                    if (code == 1538) {
                        if (file_chan.has_value() || file_listener) {
                            const int64_t peer_ch =
                                node_int64(find_member(root, "MY_CHANNEL_ID")).value_or(0);
                            std::string rep =
                                "{\"MY_CHANNEL_ID\":1,\"PEER_CHANNEL_ID\":" +
                                std::to_string(peer_ch) + ",\"P2P_PORT\":" +
                                std::to_string(file_port) + ",\"MY_IP\":\"" + local_ip +
                                "\",\"CODE\":1538,\"STREAM_TYPE\":255,\"PKG_NAME\":\"" +
                                std::string(PKG_NAME) +
                                "\",\"BUSINESS_TYPE\":3,\"API_VERSION\":0,\"TRANS_CAPABILITY\":0,"
                                "\"UDP_CHANNEL_CAPABILITY\":0}";
                            rep.push_back('\0');
                            const std::vector<uint8_t> frame = seal_channel_frame(
                                key, std::make_tuple(chdr.f0, 17u, chdr.f2, 1u, 0u),
                                std::vector<uint8_t>(rep.begin(), rep.end()), 0);
                            control.write_vec(frame, ct);
                        } else {
                            const auto sk = node_string(find_member(root, "SESSION_KEY"));
                            if (!sk.has_value()) {
                                throw invalid_operation_error(
                                    "The given key was not present in the dictionary.");
                            }
                            file_key = detail::base64_decode(*sk);
                            file_listener.reset(bind_tcp_listener(local_ip, 0, file_port));
                            std::string rep =
                                "{\"MY_CHANNEL_ID\":1,\"P2P_PORT\":" + std::to_string(file_port) +
                                ",\"MY_IP\":\"" + local_ip +
                                "\",\"CODE\":1538,\"STREAM_TYPE\":255,\"PKG_NAME\":\"" +
                                std::string(PKG_NAME) +
                                "\",\"BUSINESS_TYPE\":3,\"API_VERSION\":0,\"TRANS_CAPABILITY\":0,"
                                "\"UDP_CHANNEL_CAPABILITY\":0}";
                            rep.push_back('\0');
                            const std::vector<uint8_t> frame = seal_channel_frame(
                                key, std::make_tuple(chdr.f0, 17u, chdr.f2, 1u, 0u),
                                std::vector<uint8_t>(rep.begin(), rep.end()), 0);
                            control.write_vec(frame, ct);
                        }
                    }
                }
            }

            if (!st.pending_more && st.done_count > 0 &&
                (st.done_count - st.base_done) >=
                    std::max<int32_t>(1, static_cast<int32_t>(st.expected_files.size())) &&
                !st.active_file_id.has_value()) {
                if (st.done_acked || !st.done_at.has_value() ||
                    elapsed_ms_since(*st.done_at) >= 600) {
                    break;
                }
            }

            if (!progressed) {
                sleep_ms(1);
            }
        }

        if (st.done_count == 0) {
            throw invalid_operation_error("未接收到任何文件");
        }

        const uint64_t close_drain = st.done_acked ? 20 : 400;
        if (file_chan.has_value()) file_chan->graceful_close(close_drain);
        if (byte_chan.has_value()) byte_chan->graceful_close(20);
        control.graceful_close(20);

        StarRiverReceiveResult res;
        res.saved_files = std::move(st.saved);
        res.total_bytes = st.total_received;
        res.clipboard_text = std::move(st.clip_text);
        res.elapsed_ms = std::max<int64_t>(1, elapsed_ms_since(st.sw_total));
        res.transfer_ms = st.transfer_elapsed_ms;
        res.cipher = detail::dfile_cipher_name(cipher);
        return res;
    }

    void handle_incoming_client(SOCKET raw_sock, CancellationToken ct) {
        BufferedTcpChannel channel = BufferedTcpChannel::from_accepted(raw_sock);
        const std::string peer_ip = channel.peer_ip();
        std::string peer_name = peer_ip;
        if (resolve_peer_name) {
            try {
                if (auto resolved = resolve_peer_name(peer_ip)) {
                    peer_name = *resolved;
                }
            } catch (...) {
            }
        }

        bool handshake_done = false;
        bool data_channel_connected = false;
        try {
            log("[5684接收] 收到连接: " + peer_name + " (" + peer_ip + ")");
            ReceiveSession session = accept_handshake(channel, peer_name, ct);
            handshake_done = true;
            peer_name = session.peer_name;

            StarRiverIncomingOffer offer;
            offer.session_id = detail::random_hex(4);
            offer.peer_ip = peer_ip;
            offer.peer_name = peer_name;
            offer.file_count = session.file_count;
            offer.folder_count = session.folder_count;
            offer.total_bytes = session.total_bytes;
            offer.peer_apple = session.peer_apple;

            std::function<bool(StarRiverIncomingOffer)> offer_handler;
            {
                std::lock_guard<std::mutex> lk(cb_mutex);
                offer_handler = incoming_offer_cb;
            }
            bool accepted = true;
            if (offer_handler) {
                accepted = offer_handler(offer);
            }
            session.accepted = accepted;

            StarRiverReceiveResult result;
            try {
                result = run_receive_session(channel, session, ct);
                data_channel_connected = session.data_channel_connected;
            } catch (...) {
                data_channel_connected = session.data_channel_connected;
                throw;
            }

            if (!accepted) {
                log("[5684接收] 已拒绝来自 " + peer_name + " 的分享");
                return;
            }

            std::string summary;
            if (!result.saved_files.empty()) {
                summary = "已接收 " + std::to_string(result.saved_files.size()) + " 个文件 (" +
                          format_bytes(result.total_bytes) + ") · 来自 " + peer_name;
            } else if (result.clipboard_text.has_value()) {
                const size_t utf16_len = detail::utf8_to_wide(*result.clipboard_text).size();
                summary = "已同步剪贴板 (" + std::to_string(utf16_len) + " 字) · 来自 " +
                          peer_name;
            } else {
                summary = "接收完成 · 来自 " + peer_name;
            }
            log("[5684接收] " + summary);

            StarRiverTransferProgress prog;
            prog.direction = "recv";
            prog.peer_name = peer_name;
            prog.peer_ip = peer_ip;
            prog.current_file =
                result.saved_files.empty() ? std::string() : result.saved_files.front();
            prog.bytes_transferred = result.total_bytes;
            prog.total_bytes = result.total_bytes;
            prog.speed_mbps = 0.0;
            prog.completed = true;
            prog.success = true;
            prog.status_message = summary;
            progress(prog);

            receive_completed(peer_name, peer_ip, result);
        } catch (const StarRiverError& err) {
            if (handshake_done) {
                log("[5684接收] 失败 (" + peer_name + "): " + err.what());
                StarRiverTransferProgress prog;
                prog.direction = "recv";
                prog.peer_name = peer_name;
                prog.peer_ip = peer_ip;
                prog.completed = true;
                prog.success = false;
                prog.status_message = std::string("接收失败: ") + err.what();
                progress(prog);

                const std::string stage = data_channel_connected ? "transfer" : "data_connect";
                receive_failed(stage, err.exception_name());
            } else {
                log("[5684探针] 连接结束 (" + peer_name + "): " + err.what());
                if (!(channel.is_eof() &&
                      std::strcmp(err.exception_name(), "TimeoutException") == 0)) {
                    receive_failed("handshake", err.exception_name());
                }
            }
        } catch (const std::exception& ex) {
            if (handshake_done) {
                log("[5684接收] 失败 (" + peer_name + "): " + ex.what());
                receive_failed(data_channel_connected ? "transfer" : "data_connect",
                               "InvalidOperationException");
            } else {
                log("[5684探针] 连接结束 (" + peer_name + "): " + ex.what());
                receive_failed("handshake", "InvalidOperationException");
            }
        }
    }

    void accept_loop(CancellationToken ct) {
        while (!ct.is_cancelled()) {
            SOCKET ls = INVALID_SOCKET;
            {
                std::lock_guard<std::mutex> lk(state_mutex);
                ls = listen_sock;
                reap_finished_workers_locked();
            }
            if (ls == INVALID_SOCKET) break;

            WSAPOLLFD pfd{};
            pfd.fd = ls;
            pfd.events = POLLRDNORM;
            int prc = ::WSAPoll(&pfd, 1, 50);
            if (prc <= 0) {
                if (prc == SOCKET_ERROR) break;
                continue;
            }

            sockaddr_storage remote{};
            int remote_len = sizeof(remote);
            SOCKET client = ::accept(ls, reinterpret_cast<sockaddr*>(&remote), &remote_len);
            if (client == INVALID_SOCKET) {
                int err = ::WSAGetLastError();
                if (err == WSAEWOULDBLOCK) continue;
                break;
            }

            const std::string addr = extract_ipv4(remote);
            if (addr != "127.0.0.1" && addr != "::1") {
                const std::vector<PhysicalSubnet> subnets = get_active_physical_subnets(16);
                if (!is_from_local_subnet(addr, subnets)) {
                    log("[5684服务] 拒绝非局域网连接: " + addr);
                    ::closesocket(client);
                    continue;
                }
            }

            auto done_flag = std::make_shared<std::atomic<bool>>(false);
            auto self = shared_from_this();
            std::thread worker([self, client, ct, done_flag]() {
                self->handle_incoming_client(client, ct);
                done_flag->store(true, std::memory_order_release);
            });
            std::unique_lock<std::mutex> lk(state_mutex);
            if (ct.is_cancelled()) {
                lk.unlock();
                if (worker.joinable()) worker.join();
                break;
            }
            workers.push_back(WorkerEntry{std::move(done_flag), std::move(worker)});
        }
    }

    static void send_meta(std::mutex& ch_mutex, BufferedTcpChannel& ch,
                          const std::vector<uint8_t>& key, const std::string& display_name_arg,
                          const std::string& node_id, StarRiverPeerKind kind,
                          std::optional<ChannelHeader> peer_hdr, uint64_t& seq,
                          const CancellationToken& ct) {
        const uint64_t inner_seq =
            (kind == StarRiverPeerKind::Harmony && peer_hdr.has_value()) ? peer_hdr->f2
                                                                         : detail::random_u64();
        const ChannelHeader info_hdr =
            (kind == StarRiverPeerKind::Harmony && peer_hdr.has_value())
                ? *peer_hdr
                : ChannelHeader{detail::PEER_META_FRAME, 5u, inner_seq, 0u, 0u};
        const std::string info = detail::build_meta_info_json(
            display_name_arg, node_id, kind == StarRiverPeerKind::Apple);
        const uint64_t s1 = seq++;
        const std::vector<uint8_t> frame1 = seal_channel_frame(
            key, std::make_tuple(info_hdr.f0, info_hdr.f1, info_hdr.f2, info_hdr.f3, info_hdr.f4),
            std::vector<uint8_t>(info.begin(), info.end()), s1);
        {
            std::lock_guard<std::mutex> lk(ch_mutex);
            ch.write_vec(frame1, ct);
        }
        const uint64_t s2 = seq++;
        const std::vector<uint8_t> frame2 = seal_channel_frame(
            key, std::make_tuple(detail::PEER_META_ACK_FRAME, 5u, inner_seq, 0u, 0u),
            std::vector<uint8_t>(kPeerMetaAckBytes,
                                 kPeerMetaAckBytes + sizeof(kPeerMetaAckBytes) - 1),
            s2);
        {
            std::lock_guard<std::mutex> lk(ch_mutex);
            ch.write_vec(frame2, ct);
        }
    }

    static void wait_for_preview_ok_with_flag(std::mutex& byte_mutex, BufferedTcpChannel& byte_chan,
                                              const std::vector<uint8_t>& byte_key,
                                              const std::vector<uint8_t>& session_key,
                                              const std::atomic<bool>& preview_ok_flag,
                                              int64_t timeout_ms, const CancellationToken& ct) {
        const Clock::time_point sw = Clock::now();
        while (elapsed_ms_since(sw) < timeout_ms && !ct.is_cancelled()) {
            if (preview_ok_flag.load(std::memory_order_seq_cst)) return;
            std::optional<std::pair<uint32_t, std::vector<uint8_t>>> bf;
            try {
                std::lock_guard<std::mutex> lk(byte_mutex);
                bf = byte_chan.try_read_bytes_frame(byte_key, 100, ct);
            } catch (...) {
            }
            if (bf.has_value()) {
                try {
                    const std::vector<uint8_t> raw =
                        frame_encode(ENVELOPE_MODULE, 0, 0, bf->second, true);
                    const std::vector<uint8_t> body =
                        open_encrypted_channel_frame(raw, session_key);
                    for (const auto& [t, v] : tlv_list(body, 64)) {
                        if (t != 1) continue;
                        for (const auto& [ft, fv] : tlv_list(v, 64)) {
                            if (ft == 8 && detail::ascii_string(fv) == "previewOK") {
                                return;
                            }
                        }
                    }
                } catch (...) {
                }
            }
        }
    }

    int64_t send_dfile_batch(BufferedTcpChannel& file_chan, const std::vector<uint8_t>& file_key,
                             DFileCipher cipher, StarRiverPeerKind peer_kind, uint16_t trans_no,
                             const std::vector<detail::OutgoingItem>& batch,
                             const std::string& peer_name, const std::string& peer_ip,
                             int64_t prior_sent, int64_t grand_total, Clock::time_point sw_total,
                             const CancellationToken& ct) {
        if (peer_kind == StarRiverPeerKind::Apple) {
            file_chan.write_vec(build_congest_frame(), ct);
        }

        std::vector<DFileManifestEntry> entries;
        entries.reserve(batch.size());
        for (const auto& f : batch) {
            DFileManifestEntry e;
            e.id = f.id;
            e.size = static_cast<uint64_t>(f.size);
            e.rel_path = f.rel_path;
            entries.push_back(std::move(e));
        }
        for (const auto& mpkt : dfile_build_manifest_packets(entries, trans_no)) {
            const std::vector<uint8_t> sealed =
                dfile_seal_control(cipher, peer_kind, file_key, mpkt);
            file_chan.write_vec(sealed, ct);
        }

        std::set<uint16_t> sent_ids;
        std::set<uint16_t> done_ids;
        int64_t batch_written = 0;
        Clock::time_point last_activity = Clock::now();
        std::optional<Clock::time_point> last_emit;
        std::vector<uint8_t> read_buf(DFILE_MAX_CONTENT);
        std::vector<uint8_t> chunk_buf;
        constexpr size_t kFlushThreshold = 512 * 1024;
        std::vector<uint8_t> batch_buf(kFlushThreshold + 70000);

        while (!ct.is_cancelled()) {
            if (elapsed_secs_since(last_activity) > 60.0) {
                throw timeout_error("等待接收端 DFile 响应超时");
            }
            const auto wf = file_chan.try_read_dfile(15, ct);
            if (!wf.has_value()) continue;
            last_activity = Clock::now();
            const DFilePacketHeader hdr = parse_dfile_header(*wf);
            const std::vector<uint8_t> pl(
                wf->begin() + 8, wf->begin() + static_cast<std::ptrdiff_t>(8 + hdr.size));

            if (hdr.kind == 11 || hdr.kind == 5) continue;
            if (hdr.kind == 9) throw operation_canceled_error("接收端中止了本次传输");
            if (hdr.kind == 22) {
                sleep_with_cancel(20, ct);
                continue;
            }
            if (hdr.kind == 13) {
                sleep_with_cancel(50, ct);
                continue;
            }

            if (hdr.kind == 2 || hdr.kind == 3) {
                const std::vector<uint8_t> inner_plain = dfile_open_control(
                    cipher, file_key, hdr.kind, hdr.flags, hdr.session, hdr.trans, pl);
                for (uint16_t id : detail::parse_ids(inner_plain)) {
                    if (!sent_ids.insert(id).second) continue;
                    const detail::OutgoingItem* item = nullptr;
                    for (const auto& candidate : batch) {
                        if (candidate.id == id) {
                            item = &candidate;
                            break;
                        }
                    }
                    if (item == nullptr) continue;

                    std::ifstream ifs(detail::fs_path_from_utf8(item->full_path), std::ios::binary);
                    if (!ifs.is_open()) {
                        throw io_error("Failed to open source file: " + item->full_path);
                    }
                    uint32_t chunk_seq = 0;
                    int64_t offset = 0;
                    size_t batch_pos = 0;
                    while (offset < item->size) {
                        ifs.read(reinterpret_cast<char*>(read_buf.data()),
                                 static_cast<std::streamsize>(read_buf.size()));
                        const std::streamsize got = ifs.gcount();
                        if (got <= 0) break;
                        const size_t n = static_cast<size_t>(got);
                        offset += static_cast<int64_t>(n);
                        const uint8_t dflag =
                            (offset >= item->size) ? uint8_t{3}
                                                   : (chunk_seq == 0 ? uint8_t{0} : uint8_t{1});
                        chunk_buf.assign(read_buf.begin(),
                                         read_buf.begin() + static_cast<std::ptrdiff_t>(n));
                        const size_t pkt_len = dfile_build_data_block_into(
                            cipher, file_key, chunk_buf, chunk_seq, dflag, item->id, hdr.trans,
                            std::span<uint8_t>(batch_buf.data() + batch_pos,
                                               batch_buf.size() - batch_pos));
                        chunk_seq += 1;
                        batch_pos += pkt_len;
                        batch_written += static_cast<int64_t>(n);

                        if (batch_pos >= kFlushThreshold) {
                            file_chan.write_all(batch_buf.data(), batch_pos, ct);
                            batch_pos = 0;
                            last_activity = Clock::now();
                        }
                        const bool emit =
                            !last_emit.has_value() || elapsed_ms_since(*last_emit) >= 180;
                        if (emit) {
                            last_emit = Clock::now();
                            const int64_t now_sent = prior_sent + batch_written;
                            const double elapsed = std::max(0.05, elapsed_secs_since(sw_total));
                            const double mbps =
                                static_cast<double>(now_sent) / 1048576.0 / elapsed;
                            StarRiverTransferProgress p;
                            p.direction = "send";
                            p.peer_name = peer_name;
                            p.peer_ip = peer_ip;
                            p.current_file = item->name;
                            p.bytes_transferred = now_sent;
                            p.total_bytes = grand_total;
                            p.speed_mbps = mbps;
                            p.completed = false;
                            p.success = true;
                            p.status_message = "正在发送 " + item->name;
                            progress(p);
                        }
                    }
                    if (batch_pos > 0) {
                        file_chan.write_all(batch_buf.data(), batch_pos, ct);
                    }
                }
            } else if (hdr.kind == 6) {
                const std::vector<uint8_t> inner_plain = dfile_open_control(
                    cipher, file_key, hdr.kind, hdr.flags, hdr.session, hdr.trans, pl);
                for (uint16_t id : detail::parse_ids(inner_plain)) {
                    done_ids.insert(id);
                }
                const std::vector<uint8_t> ack = dfile_seal_control(
                    cipher, peer_kind, file_key, assemble_dfile_packet(7, 0, 0, hdr.trans, {}));
                if (done_ids.size() >= batch.size()) {
                    for (int i = 0; i < 3; i++) {
                        try {
                            file_chan.write_vec(ack, ct);
                        } catch (...) {
                            if (i > 0) break;
                            throw;
                        }
                        if (i < 2) sleep_with_cancel(15, ct);
                    }
                    return batch_written;
                } else {
                    try {
                        file_chan.write_vec(ack, ct);
                    } catch (...) {
                    }
                }
            }
        }
        throw operation_canceled_error("发送已取消");
    }

    StarRiverSendResult send_files(const std::string& peer_ip, int32_t peer_port,
                                   const std::string& peer_name,
                                   const std::vector<std::string>& paths,
                                   const CancellationToken& ct) {
        auto [files, top_dirs] = detail::collect_outgoing_files(paths);
        if (files.empty()) {
            throw invalid_operation_error("没有可发送的文件");
        }
        int64_t total_bytes = 0;
        std::vector<std::string> names;
        names.reserve(files.size());
        for (const auto& f : files) {
            total_bytes += f.size;
            names.push_back(f.name);
        }

        log("[5684发送] 连接 " + peer_name + " (" + peer_ip + ":" + std::to_string(peer_port) +
            ")，" + std::to_string(files.size()) + " 个文件 (" + format_bytes(total_bytes) + ")");
        {
            StarRiverTransferProgress p;
            p.direction = "send";
            p.peer_name = peer_name;
            p.peer_ip = peer_ip;
            p.current_file = files[0].name;
            p.bytes_transferred = 0;
            p.total_bytes = total_bytes;
            p.speed_mbps = 0.0;
            p.completed = false;
            p.success = true;
            p.status_message = "正在连接 " + peer_name + "...";
            progress(p);
        }

        auto control_mutex = std::make_shared<std::mutex>();
        auto control = std::make_shared<BufferedTcpChannel>(
            BufferedTcpChannel::connect(peer_ip, peer_port, 8000, ct));
        const std::string local_ip = control->local_ip();

        // 1. Opening Payload (CODE=4)
        std::string open_json =
            "{\"CODE\":4,\"DEVICE_ID\":\"" + identity.identity_v2() +
            "\",\"PEER_NETWORK_ID\":\"" + identity.identity_v2() + "\",\"PKG_NAME\":\"" +
            std::string(PKG_NAME) + "\",\"SRC_BUS_NAME\":\"" + std::string(AUTH_BUS_NAME) +
            "\",\"DST_BUS_NAME\":\"" + std::string(AUTH_BUS_NAME) +
            "\",\"REQ_ID\":\"0\",\"API_VERSION\":2,\"MTU_SIZE\":39968,\"ROUTE_TYPE\":2}";
        open_json.push_back('\0');
        control->write_vec(
            frame_encode(8, 1, 0, std::vector<uint8_t>(open_json.begin(), open_json.end()), false),
            ct);

        const std::vector<uint8_t> open_ack = control->read_frame(10000, ct);
        const FrameHeader ack_hdr = frame_decode(open_ack);
        if (ack_hdr.module != 8 || ack_hdr.flags != 1) {
            throw invalid_operation_error("对方拒绝建立认证通道（可能正忙）");
        }
        int32_t peer_route_type = 0;
        try {
            const std::string ack_text = detail::trim_trailing_nul(
                open_ack.data() + FRAME_HEADER_SIZE, open_ack.size() - FRAME_HEADER_SIZE);
            const JsonNode ack_doc = parse_json_object(ack_text);
            if (auto rt = node_int64(find_member(ack_doc, "ROUTE_TYPE"))) {
                peer_route_type = static_cast<int32_t>(*rt);
            }
        } catch (...) {
        }
        const bool is_apple = (peer_route_type == 2);
        const StarRiverPeerKind peer_kind =
            is_apple ? StarRiverPeerKind::Apple : StarRiverPeerKind::Harmony;

        // 2. Capability Frame
        std::vector<uint8_t> cap_fields;
        if (is_apple) {
            cap_fields = detail::concat_bytes({
                tlv_encode(1, {}),
                tlv_encode(5, detail::ascii_bytes("TRUE")),
                tlv_encode(6, detail::ascii_bytes("ENABLE")),
            });
        } else {
            cap_fields = detail::concat_bytes({
                tlv_encode(1, detail::ascii_bytes("1")),
                tlv_encode(2, detail::ascii_bytes("1.0.0")),
                tlv_encode(3, detail::ascii_bytes("10.0")),
                tlv_encode(4, detail::ascii_bytes("AMD64")),
            });
        }
        {
            const std::vector<uint8_t> frame = seal_handshake_envelope(
                identity.device_hash_bytes(), tlv_encode(2, cap_fields), 2);
            control->write_vec(frame, ct);
        }

        std::vector<uint8_t> cap_resp = control->read_frame(12000, ct);
        const bool cap_is_probe = (envelope_mode(cap_resp) == std::optional<uint8_t>(2));
        if (!cap_is_probe) {
            const Envelope env = open_envelope_with_meta(cap_resp);
            const auto ctlvs = tlv_list(env.body, 64);
            bool has_tag3 = false;
            bool is_next_recv = false;
            for (const auto& [t, v] : ctlvs) {
                if (t == 3) has_tag3 = true;
                if (t == 1 && detail::ascii_string(v).find("next_recv") != std::string::npos) {
                    is_next_recv = true;
                }
            }
            if (env.mode != 0 || (!has_tag3 && !is_next_recv)) {
                throw invalid_operation_error("对方未回应能力协商");
            }
            if (is_next_recv) {
                const Clock::time_point p_sw = Clock::now();
                bool got_probe = false;
                while (elapsed_ms_since(p_sw) < 8000) {
                    if (auto pf = control->try_read_frame(200, ct)) {
                        if (envelope_mode(*pf) == std::optional<uint8_t>(2)) {
                            cap_resp = std::move(*pf);
                            got_probe = true;
                            break;
                        }
                    }
                }
                if (!got_probe) {
                    throw invalid_operation_error("对方正忙，请稍后重试");
                }
            }
        }

        // 3. Public Key Exchange
        {
            const std::vector<uint8_t> pub_frame = seal_handshake_envelope(
                identity.device_hash_bytes(),
                tlv_encode(6, tlv_encode(1, identity.public_der())), 3);
            control->write_vec(pub_frame, ct);
        }
        std::vector<uint8_t> peer_pub_resp;
        while (true) {
            std::vector<uint8_t> f = control->read_frame(15000, ct);
            if (envelope_mode(f) == std::optional<uint8_t>(2)) continue;
            peer_pub_resp = std::move(f);
            break;
        }
        const Envelope pub_env = open_envelope_with_meta(peer_pub_resp);
        if (pub_env.mode != 0) {
            throw invalid_data_error("Bad peer pubkey envelope");
        }
        const std::vector<uint8_t> peer_der = require_tlv(require_tlv(pub_env.body, 6), 2);

        // 4. RSA-OAEP Challenge
        const bool mgf_sha1 = !is_apple && (detail::parse_secure_version(cap_resp) == 1);
        const std::vector<uint8_t> nonce16 = detail::random_bytes(16);
        const std::vector<uint8_t> chal_key32 = detail::random_bytes(32);
        const std::vector<uint8_t> chal48 = detail::concat_bytes({nonce16, chal_key32});
        const std::vector<uint8_t> chal_plain = tlv_encode(6, tlv_encode(3, chal48));
        const std::vector<uint8_t> chal_ct = rsa_oaep_encrypt(peer_der, chal_plain, mgf_sha1);
        control->write_vec(seal_rsa_envelope(identity.device_hash_bytes(), chal_ct, 4), ct);

        const std::vector<uint8_t> chal_resp = control->read_frame(10000, ct);
        const Envelope resp_env = open_envelope_with_meta(chal_resp);
        if (resp_env.mode != 3) {
            throw invalid_data_error("期望 RSA 挑战回应");
        }
        const std::vector<uint8_t> chal_resp_dec =
            rsa_oaep_decrypt(identity.private_pkcs8(), resp_env.body, mgf_sha1);
        const std::vector<uint8_t> enc_session = require_tlv(require_tlv(chal_resp_dec, 6), 4);
        const std::vector<uint8_t> session_key =
            aes256_gcm_decrypt16(chal_key32, nonce16, enc_session);
        if (session_key.size() != 32) {
            throw invalid_data_error("会话密钥长度异常");
        }
        log("[5684发送-S4] 握手完成 routeType=" + std::to_string(peer_route_type) +
            " isApple=" + detail::cs_bool(is_apple) + " mgfSha1=" + detail::cs_bool(mgf_sha1));

        // 5. Send Tag 7 Offer
        const std::vector<uint8_t> offer_tlv =
            detail::build_offer_tlv(names, total_bytes, display_name, is_apple, top_dirs);
        const std::vector<uint8_t> offer_frame =
            seal_encrypted_frame(identity.device_hash_bytes(), session_key, offer_tlv, 5);
        control->write_vec(offer_frame, ct);
        log("[5684发送-S5] Offer 已发 (" + std::to_string(files.size()) + " files, " +
            std::to_string(total_bytes) + "B)");
        {
            StarRiverTransferProgress p;
            p.direction = "send";
            p.peer_name = peer_name;
            p.peer_ip = peer_ip;
            p.current_file = files[0].name;
            p.bytes_transferred = 0;
            p.total_bytes = total_bytes;
            p.speed_mbps = 0.0;
            p.completed = false;
            p.success = true;
            p.status_message = "等待 " + peer_name + " 接受...";
            progress(p);
        }

        // 6. Wait for user_confirm & negotiate byte + file channels
        uint64_t seq = 6;
        bool exchange_sent = false;
        bool meta_sent = false;
        bool preview_sent_early = false;
        bool code3_sent = false;
        bool file_req_sent = false;
        std::shared_ptr<std::mutex> byte_mutex;
        std::shared_ptr<BufferedTcpChannel> byte_chan;
        std::optional<std::vector<uint8_t>> byte_key;
        std::optional<std::vector<uint8_t>> file_key;
        SocketGuard dummy_sock;
        ThreadGuard dummy_guard(ct);
        dummy_guard.extra_sock = &dummy_sock;

        const Clock::time_point wait_sw = Clock::now();
        while (elapsed_ms_since(wait_sw) < 120000 && !ct.is_cancelled()) {
            const auto wf = control->try_read_frame(200, ct);
            if (!wf.has_value()) {
                if (control->is_eof()) {
                    throw io_error("对端关闭了连接");
                }
                continue;
            }
            const uint32_t mod = detail::load32le(wf->data() + 4);
            if (mod == 9) {
                std::vector<uint8_t> body;
                try {
                    body = open_encrypted_channel_frame(*wf, session_key);
                } catch (const std::exception& ex) {
                    log("[5684发送-RX9-ERR] len=" + std::to_string(wf->size()) + ": " +
                        ex.what());
                    continue;
                }
                const auto tlvs9 = tlv_list(body, 64);
                std::string tags_str;
                for (size_t i = 0; i < tlvs9.size(); i++) {
                    if (i > 0) tags_str.push_back(',');
                    tags_str += std::to_string(tlvs9[i].first);
                }
                log("[5684发送-RX9] tags=[" + tags_str + "]");
                for (const auto& [tag, val] : tlvs9) {
                    if (tag == 1) {
                        for (const auto& [unused_t, cmd_bytes] : tlv_list(val, 64)) {
                            (void)unused_t;
                            const std::string cmd = detail::ascii_string(cmd_bytes);
                            if (cmd == "user_reject" || cmd == "receiverCancel") {
                                throw operation_canceled_error("对方拒绝了本次分享");
                            }
                            if (cmd == "user_confirm") {
                                log("[5684发送-S6] 对方已点击接收 (user_confirm)");
                                StarRiverTransferProgress p;
                                p.direction = "send";
                                p.peer_name = peer_name;
                                p.peer_ip = peer_ip;
                                p.current_file = files[0].name;
                                p.bytes_transferred = 0;
                                p.total_bytes = total_bytes;
                                p.speed_mbps = 0.0;
                                p.completed = false;
                                p.success = true;
                                p.status_message = "正在发送...";
                                progress(p);

                                if (!exchange_sent) {
                                    const std::vector<uint8_t> f1 = seal_encrypted_frame(
                                        identity.device_hash_bytes(), session_key,
                                        detail::build_tag4_offer(local_ip), seq++);
                                    control->write_vec(f1, ct);
                                    const std::vector<uint8_t> f2 = seal_encrypted_frame(
                                        identity.device_hash_bytes(), session_key,
                                        detail::build_tag10_addr(local_ip), seq++);
                                    control->write_vec(f2, ct);
                                    exchange_sent = true;
                                }
                                if (is_apple && !meta_sent) {
                                    send_meta(*control_mutex, *control, session_key, display_name,
                                              identity.node_id(), peer_kind, std::nullopt, seq, ct);
                                    meta_sent = true;
                                }
                            }
                        }
                    } else if (tag == 4) {
                        const std::vector<uint8_t> frame = seal_encrypted_frame(
                            identity.device_hash_bytes(), session_key,
                            detail::build_tag5_reply(local_ip), seq++);
                        control->write_vec(frame, ct);
                    } else if (tag == 10) {
                        const std::vector<uint8_t> frame = seal_encrypted_frame(
                            identity.device_hash_bytes(), session_key,
                            detail::build_tag10_addr(local_ip), seq++);
                        control->write_vec(frame, ct);
                    }
                }
                continue;
            }

            std::pair<ChannelHeader, std::vector<uint8_t>> parsed;
            try {
                parsed = parse_channel_frame(*wf, session_key);
            } catch (const std::exception& ex) {
                if (mod == 21 && wf->size() >= FRAME_HEADER_SIZE + 29) {
                    try {
                        std::vector<uint8_t> n12(
                            wf->begin() + FRAME_HEADER_SIZE,
                            wf->begin() + FRAME_HEADER_SIZE + 12);
                        std::vector<uint8_t> sealed(
                            wf->begin() + FRAME_HEADER_SIZE + 12, wf->end());
                        std::vector<uint8_t> p_fallback =
                            aes256_gcm_decrypt12(session_key, n12, sealed, {});
                        log("[5684发送-RX21-HDRLESS] 解密无内层头帧 len=" +
                            std::to_string(p_fallback.size()));
                        parsed.first = ChannelHeader{detail::CHANNEL_BYTES, 16u, 0u, 1u,
                                                     static_cast<uint32_t>(p_fallback.size())};
                        parsed.second = std::move(p_fallback);
                    } catch (...) {
                        log("[5684发送-RX21-ERR] mod=" + std::to_string(mod) +
                            " len=" + std::to_string(wf->size()) + ": " + ex.what());
                        continue;
                    }
                } else {
                    log("[5684发送-RX21-ERR] mod=" + std::to_string(mod) +
                        " len=" + std::to_string(wf->size()) + ": " + ex.what());
                    continue;
                }
            }

            const ChannelHeader& chdr = parsed.first;
            const std::vector<uint8_t>& plain = parsed.second;
            {
                const size_t plen = std::min<size_t>(120, plain.size());
                std::string p_preview = detail::utf8_lossy(plain.data(), plen);
                for (char& c : p_preview) {
                    if (c == '\0') c = ' ';
                }
                char hbuf[64];
                std::snprintf(hbuf, sizeof(hbuf), "(0x%08X,%u,%llu,0x%X)", chdr.f0, chdr.f1,
                              static_cast<unsigned long long>(chdr.f2), chdr.f3);
                log("[5684发送-RX21] hdr=" + std::string(hbuf) + " plain=" + p_preview);
            }

            if (chdr.f0 == detail::PEER_META_FRAME) {
                if (!is_apple || !meta_sent) {
                    send_meta(*control_mutex, *control, session_key, display_name,
                              identity.node_id(), peer_kind, chdr, seq, ct);
                    meta_sent = true;
                    log("[5684发送-S6b] 已回复 META_INFO + META_ACK");
                }
                continue;
            }
            if (chdr.f0 == detail::PEER_META_ACK_FRAME && !code3_sent) {
                uint16_t dummy_port = 0;
                dummy_sock.reset(bind_tcp_listener(local_ip, 0, dummy_port));
                SOCKET ds = dummy_sock.get();
                CancellationToken ct_dummy = ct;
                dummy_guard.threads.emplace_back([ds, ct_dummy]() {
                    while (!ct_dummy.is_cancelled()) {
                        WSAPOLLFD pfd{};
                        pfd.fd = ds;
                        pfd.events = POLLRDNORM;
                        int prc = ::WSAPoll(&pfd, 1, 50);
                        if (prc < 0) break;
                        if (prc == 0) continue;
                        SOCKET c = ::accept(ds, nullptr, nullptr);
                        if (c == INVALID_SOCKET) {
                            if (::WSAGetLastError() == WSAEWOULDBLOCK) continue;
                            break;
                        }
                        ::closesocket(c);
                    }
                });
                std::string c3 = "{\"CODE\":3,\"P2P_IP\":\"" + local_ip + "\",\"P2P_PORT\":" +
                                 std::to_string(dummy_port) + ",\"PROTOCOL_TYPE\":4}";
                c3.push_back('\0');
                const std::vector<uint8_t> frame = seal_channel_frame(
                    session_key,
                    std::make_tuple(detail::CHANNEL_BYTES, 16u, detail::random_u64(), 0u, 0u),
                    std::vector<uint8_t>(c3.begin(), c3.end()), seq++);
                control->write_vec(frame, ct);
                code3_sent = true;
                log("[5684发送-S6c] 已发 CODE=3 (P2P=" + local_ip + ":" +
                    std::to_string(dummy_port) + ")");
                continue;
            }

            JsonNode root;
            try {
                const std::string jtext = detail::trim_trailing_nul(plain.data(), plain.size());
                root = parse_json_object(jtext);
            } catch (const std::exception& ex) {
                log(std::string("[5684发送-JSON-ERR] ") + ex.what());
                continue;
            }

            if (chdr.f0 == detail::CHANNEL_BYTES && chdr.f1 == 16 && chdr.f3 == 1) {
                const std::string bip = node_string(find_member(root, "P2P_IP")).value_or("");
                const int32_t bport =
                    static_cast<int32_t>(node_int64(find_member(root, "P2P_PORT")).value_or(0));
                log("[5684发送-S6d] 连接预览通道 " + bip + ":" + std::to_string(bport));
                byte_mutex = std::make_shared<std::mutex>();
                byte_chan = std::make_shared<BufferedTcpChannel>(
                    BufferedTcpChannel::connect(bip, bport, 8000, ct));
                const std::vector<uint8_t> bk = detail::random_bytes(32);
                byte_key = bk;
                const std::vector<uint8_t> bhs = detail::build_byte_handshake(
                    session_key, identity.identity_v2(), identity.node_id(), bk, peer_kind);
                byte_chan->write_vec(bhs, ct);
                const std::vector<uint8_t> raw_ack = byte_chan->read_frame(8000, ct);
                const std::vector<uint8_t> wrapped_ack =
                    frame_encode(CHANNEL_MODULE, 0, 0, raw_ack, false);
                const auto [bhdr, unused_bplain] = parse_channel_frame(wrapped_ack, session_key);
                (void)unused_bplain;
                if (bhdr.f1 != 6) {
                    throw invalid_operation_error("byte 通道握手被拒绝");
                }
                {
                    char fbuf[32];
                    std::snprintf(fbuf, sizeof(fbuf), "0x%X", bhdr.f3);
                    log("[5684发送-S6e] 预览通道握手成功 (flags=" + std::string(fbuf) +
                        ")，发送 CODE=1538");
                }

                if (is_apple && !preview_sent_early) {
                    const std::vector<uint8_t> pv_body = detail::build_preview_payload(files);
                    const std::vector<uint8_t> pv_inner = encrypted_envelope(
                        identity.device_hash_bytes(), session_key, pv_body);
                    const std::vector<uint8_t> bf = bytes_frame(bk, pv_inner, 0);
                    byte_chan->write_vec(bf, ct);
                    preview_sent_early = true;
                }

                const std::vector<uint8_t> fk = detail::random_bytes(32);
                file_key = fk;
                const std::vector<uint8_t> f_req = detail::build_file_channel_request(
                    local_ip, identity.identity_v2(), identity.node_id(), fk, peer_kind);
                const std::vector<uint8_t> frame = seal_channel_frame(
                    session_key,
                    std::make_tuple(detail::CHANNEL_BYTES, 17u, detail::random_u64(), 0u, 0u),
                    f_req, seq++);
                control->write_vec(frame, ct);
                file_req_sent = true;
                continue;
            }

            if (chdr.f0 == detail::CHANNEL_BYTES && chdr.f1 == 17 && chdr.f3 == 1 &&
                file_req_sent) {
                const std::string fip = node_string(find_member(root, "MY_IP")).value_or("");
                const int32_t fport =
                    static_cast<int32_t>(node_int64(find_member(root, "P2P_PORT")).value_or(0));
                log("[5684发送-S7] 连接文件通道 " + fip + ":" + std::to_string(fport));
                BufferedTcpChannel file_chan =
                    BufferedTcpChannel::connect(fip, fport, 8000, ct);

                const size_t chunk_size = DFILE_MAX_CONTENT;
                const uint16_t frame_size = static_cast<uint16_t>(
                    std::min<size_t>(UINT16_MAX, chunk_size + DFRAME_OVERHEAD));
                file_chan.write_vec(build_sender_settings(peer_kind, frame_size), ct);

                const auto set_resp = file_chan.try_read_dfile(10000, ct);
                if (!set_resp.has_value()) {
                    throw timeout_error("对端未回应 DFile settings");
                }
                const DFilePacketHeader shdr = parse_dfile_header(*set_resp);
                if (shdr.kind != 8) {
                    throw invalid_data_error("DFile settings 异常 kind=" +
                                             std::to_string(shdr.kind));
                }
                const std::vector<uint8_t> spl(
                    set_resp->begin() + 8,
                    set_resp->begin() + static_cast<std::ptrdiff_t>(8 + shdr.size));
                const auto peer_caps = settings_cipher_caps(spl);
                const auto [cipher, negotiated_kind] =
                    negotiate_cipher(peer_caps, peer_kind, spl);
                const int32_t enc_hdr =
                    (spl.size() >= 92) ? static_cast<int32_t>(spl[91]) : -1;
                {
                    char cbuf[32];
                    std::snprintf(cbuf, sizeof(cbuf), "0x%X", peer_caps.value_or(0));
                    log("[5684发送-S8] DFile settings len=" + std::to_string(spl.size()) +
                        " encHdr=" + std::to_string(enc_hdr) + " caps=" + std::string(cbuf) +
                        " -> cipher=" + detail::dfile_cipher_name(cipher) +
                        " kind=" + detail::peer_kind_name(negotiated_kind));
                }

                CancellationToken watch_cancel;
                auto preview_ok_flag = std::make_shared<std::atomic<bool>>(false);
                auto peer_done_100 = std::make_shared<std::atomic<bool>>(false);
                auto peer_closed_flag = std::make_shared<std::atomic<bool>>(false);
                auto peer_cancelled = std::make_shared<std::atomic<bool>>(false);
                ThreadGuard watchers(watch_cancel);

                // Background control watch
                {
                    auto id_copy = identity;
                    watchers.threads.emplace_back([control_mutex, control, session_key, id_copy,
                                                   local_ip, watch_cancel, ct, preview_ok_flag,
                                                   peer_closed_flag, peer_cancelled, seq]() mutable {
                        uint64_t ctl_seq = seq;
                        while (!watch_cancel.is_cancelled() && !ct.is_cancelled()) {
                            std::optional<std::vector<uint8_t>> cf;
                            bool eof_now = false;
                            try {
                                std::lock_guard<std::mutex> lk(*control_mutex);
                                cf = control->try_read_frame(100, watch_cancel);
                                eof_now = control->is_eof();
                            } catch (...) {
                                peer_closed_flag->store(true, std::memory_order_seq_cst);
                                break;
                            }
                            if (!cf.has_value()) {
                                if (eof_now) {
                                    peer_closed_flag->store(true, std::memory_order_seq_cst);
                                    break;
                                }
                                continue;
                            }
                            const uint32_t cmod = detail::load32le(cf->data() + 4);
                            if (cmod == 0x15u) {
                                if (cf->size() >= 28 &&
                                    detail::load32le(cf->data() + 24) == detail::CHANNEL_BYTES) {
                                    const uint64_t s = ctl_seq++;
                                    try {
                                        const std::vector<uint8_t> ack =
                                            frame_encode(0x15u, s, 0, {}, false);
                                        std::lock_guard<std::mutex> lk(*control_mutex);
                                        control->write_vec(ack, watch_cancel);
                                    } catch (...) {
                                    }
                                }
                                continue;
                            }
                            if (cmod != 9u) continue;
                            try {
                                const std::vector<uint8_t> cb =
                                    open_encrypted_channel_frame(*cf, session_key);
                                for (const auto& [t, v] : tlv_list(cb, 64)) {
                                    if (t == 4) {
                                        const uint64_t s = ctl_seq++;
                                        const std::vector<uint8_t> frame = seal_encrypted_frame(
                                            id_copy.device_hash_bytes(), session_key,
                                            detail::build_tag5_reply(local_ip), s);
                                        std::lock_guard<std::mutex> lk(*control_mutex);
                                        control->write_vec(frame, watch_cancel);
                                    } else if (t == 10) {
                                        const uint64_t s = ctl_seq++;
                                        const std::vector<uint8_t> frame = seal_encrypted_frame(
                                            id_copy.device_hash_bytes(), session_key,
                                            detail::build_tag10_addr(local_ip), s);
                                        std::lock_guard<std::mutex> lk(*control_mutex);
                                        control->write_vec(frame, watch_cancel);
                                    } else if (t == 1) {
                                        for (const auto& [unused_ct, cv] : tlv_list(v, 64)) {
                                            (void)unused_ct;
                                            const std::string cs = detail::ascii_string(cv);
                                            if (cs == "previewOK") {
                                                preview_ok_flag->store(true,
                                                                       std::memory_order_seq_cst);
                                            } else if (cs == "user_reject" ||
                                                       cs == "receiverCancel" ||
                                                       cs == "senderCancel") {
                                                peer_cancelled->store(true,
                                                                      std::memory_order_seq_cst);
                                                watch_cancel.cancel();
                                            }
                                        }
                                    }
                                }
                            } catch (...) {
                            }
                        }
                    });
                }

                // Preview exchange on byte channel
                const std::vector<uint8_t>& bk = *byte_key;
                if (!preview_sent_early) {
                    const std::vector<uint8_t> pv_body = detail::build_preview_payload(files);
                    const std::vector<uint8_t> pv_inner = encrypted_envelope(
                        identity.device_hash_bytes(), session_key, pv_body);
                    const std::vector<uint8_t> bf = bytes_frame(bk, pv_inner, 0);
                    std::lock_guard<std::mutex> lk(*byte_mutex);
                    byte_chan->write_vec(bf, ct);
                }
                wait_for_preview_ok_with_flag(*byte_mutex, *byte_chan, bk, session_key,
                                              *preview_ok_flag, is_apple ? 1000 : 12000,
                                              watch_cancel);
                log(std::string("[5684发送-S9] 预览已确认，开始 DFile 传输 (") +
                    detail::dfile_cipher_name(cipher) + ")");

                // Background byte watch
                {
                    auto self = shared_from_this();
                    watchers.threads.emplace_back([self, byte_mutex, byte_chan, bk, session_key,
                                                   watch_cancel, ct, peer_done_100]() {
                        while (!watch_cancel.is_cancelled() && !ct.is_cancelled()) {
                            std::optional<std::pair<uint32_t, std::vector<uint8_t>>> bf;
                            bool eof_now = false;
                            try {
                                std::lock_guard<std::mutex> lk(*byte_mutex);
                                bf = byte_chan->try_read_bytes_frame(bk, 150, watch_cancel);
                                eof_now = byte_chan->is_eof();
                            } catch (...) {
                                break;
                            }
                            if (!bf.has_value()) {
                                if (eof_now) break;
                                continue;
                            }
                            try {
                                const std::vector<uint8_t> raw =
                                    frame_encode(ENVELOPE_MODULE, 0, 0, bf->second, true);
                                const std::vector<uint8_t> body =
                                    open_encrypted_channel_frame(raw, session_key);
                                for (const auto& [t, v] : tlv_list(body, 64)) {
                                    if (t != 1) continue;
                                    for (const auto& [ft, fv] : tlv_list(v, 64)) {
                                        const std::string s = detail::utf8_lossy(fv);
                                        if (ft == 9) {
                                            std::optional<std::string> rest;
                                            const std::string p1 = "dfileRecvPercent#";
                                            const std::string p2 = "fileRecvPercent#";
                                            if (s.rfind(p1, 0) == 0) {
                                                rest = s.substr(p1.size());
                                            } else if (s.rfind(p2, 0) == 0) {
                                                rest = s.substr(p2.size());
                                            }
                                            if (rest.has_value()) {
                                                try {
                                                    const double pct = std::stod(
                                                        fenxiang::lan::detail::trim(*rest));
                                                    if (pct >= 100.0) {
                                                        peer_done_100->store(
                                                            true, std::memory_order_seq_cst);
                                                    }
                                                } catch (...) {
                                                }
                                            }
                                        } else if (ft == 10) {
                                            self->log("[5684发送-对端报错] " + s);
                                        }
                                    }
                                }
                            } catch (...) {
                            }
                        }
                    });
                }

                // Stream files in batches of up to 100
                int64_t total_sent = 0;
                const Clock::time_point send_sw = Clock::now();
                std::optional<StarRiverError> batch_error;
                uint16_t trans_no = 0;
                size_t offset = 0;
                while (offset < files.size()) {
                    if (trans_no > 0) {
                        try {
                            sleep_with_cancel(400, watch_cancel);
                        } catch (const StarRiverError& e) {
                            batch_error = e;
                            break;
                        }
                    }
                    trans_no += 1;
                    const size_t batch_end = std::min(offset + 100, files.size());
                    std::vector<detail::OutgoingItem> batch(
                        files.begin() + static_cast<std::ptrdiff_t>(offset),
                        files.begin() + static_cast<std::ptrdiff_t>(batch_end));
                    for (size_t i = 0; i < batch.size(); i++) {
                        batch[i].id = static_cast<uint16_t>(i + 1);
                    }
                    try {
                        total_sent += send_dfile_batch(
                            file_chan, *file_key, cipher, negotiated_kind, trans_no, batch,
                            peer_name, peer_ip, total_sent, total_bytes, send_sw, watch_cancel);
                    } catch (const StarRiverError& e) {
                        batch_error = e;
                        break;
                    }
                    offset += 100;
                }

                watchers.stop_all();
                dummy_guard.stop_all();

                if (batch_error.has_value()) {
                    throw *batch_error;
                }
                if (peer_cancelled->load(std::memory_order_seq_cst)) {
                    throw operation_canceled_error("对方取消了接收");
                }

                file_chan.graceful_close(1000);
                const int64_t wait_ms = is_apple ? 1500 : 8000;
                const Clock::time_point wait_sw2 = Clock::now();
                while (!peer_done_100->load(std::memory_order_seq_cst) &&
                       !peer_closed_flag->load(std::memory_order_seq_cst) &&
                       elapsed_ms_since(wait_sw2) < wait_ms && !ct.is_cancelled()) {
                    sleep_ms(10);
                }

                if (byte_chan) {
                    byte_chan->graceful_close(200);
                }
                control->graceful_close(300);

                const std::string done_msg = "已发送 " + std::to_string(files.size()) +
                                             " 个文件 (" + format_bytes(total_sent) + ") -> " +
                                             peer_name;
                log("[5684发送-S10] " + done_msg);
                const double elapsed = std::max(0.05, elapsed_secs_since(send_sw));
                const double speed = static_cast<double>(total_sent) / 1048576.0 / elapsed;
                {
                    StarRiverTransferProgress p;
                    p.direction = "send";
                    p.peer_name = peer_name;
                    p.peer_ip = peer_ip;
                    p.current_file = files.back().name;
                    p.bytes_transferred = total_sent;
                    p.total_bytes = total_bytes;
                    p.speed_mbps = speed;
                    p.completed = true;
                    p.success = true;
                    p.status_message = done_msg;
                    progress(p);
                }
                StarRiverSendResult res;
                res.sent_files = std::move(names);
                res.total_bytes = total_sent;
                res.elapsed_ms = std::max<int64_t>(1, elapsed_ms_since(send_sw));
                return res;
            }
        }
        dummy_guard.stop_all();
        throw timeout_error("等待对方接受超时");
    }
};

// =========================================================================
// StarRiverEngine public methods
// =========================================================================

StarRiverEngine::StarRiverEngine(
    StarRiverIdentity identity, const std::string& display_name,
    std::function<std::string()> get_receive_dir,
    std::function<std::optional<std::string>(const std::string&)> resolve_peer_name,
    std::function<void(const std::string&)> on_clipboard_received) {
    const std::string trimmed = fenxiang::lan::detail::trim(display_name);
    const std::string name = trimmed.empty() ? detail::default_computer_name() : trimmed;
    impl_ = std::make_shared<Impl>(std::move(identity), name, std::move(get_receive_dir),
                                   std::move(resolve_peer_name),
                                   std::move(on_clipboard_received));
}

void StarRiverEngine::on_incoming_offer(std::function<bool(StarRiverIncomingOffer)> handler) {
    std::lock_guard<std::mutex> lk(impl_->cb_mutex);
    impl_->incoming_offer_cb = std::move(handler);
}

void StarRiverEngine::on_progress_changed(
    std::function<void(StarRiverTransferProgress)> handler) {
    std::lock_guard<std::mutex> lk(impl_->cb_mutex);
    impl_->progress_cbs.push_back(std::move(handler));
}

void StarRiverEngine::on_receive_completed(
    std::function<void(std::string, std::string, StarRiverReceiveResult)> handler) {
    std::lock_guard<std::mutex> lk(impl_->cb_mutex);
    impl_->receive_completed_cbs.push_back(std::move(handler));
}

void StarRiverEngine::on_receive_failed(
    std::function<void(std::string, std::string)> handler) {
    std::lock_guard<std::mutex> lk(impl_->cb_mutex);
    impl_->receive_failed_cbs.push_back(std::move(handler));
}

void StarRiverEngine::on_log_message(std::function<void(std::string)> handler) {
    std::lock_guard<std::mutex> lk(impl_->cb_mutex);
    impl_->log_cbs.push_back(std::move(handler));
}

int32_t StarRiverEngine::listen_port() const {
    return impl_->listen_port.load(std::memory_order_seq_cst);
}

int32_t StarRiverEngine::start_server(int32_t preferred_port, const std::string& bind_ip) {
    uint16_t actual_port = 0;
    SOCKET raw = INVALID_SOCKET;
    {
        std::lock_guard<std::mutex> lk(impl_->state_mutex);
        if (impl_->listen_sock != INVALID_SOCKET) {
            return impl_->listen_port.load(std::memory_order_seq_cst);
        }
        try {
            raw = bind_tcp_listener(bind_ip, preferred_port, actual_port);
        } catch (const StarRiverError&) {
            raw = bind_tcp_listener(bind_ip, 0, actual_port);
        }
        impl_->listen_sock = raw;
        impl_->listen_port.store(static_cast<int32_t>(actual_port), std::memory_order_seq_cst);
        CancellationToken ct;
        impl_->cancel = ct;
        auto self = impl_;
        impl_->accept_thread = std::thread([self, ct]() { self->accept_loop(ct); });
    }
    impl_->log("[5684服务] TCP 监听 " + bind_ip + ":" + std::to_string(actual_port) + " 已就绪");
    return static_cast<int32_t>(actual_port);
}

void StarRiverEngine::stop_server() {
    impl_->stop();
}

StarRiverSendResult StarRiverEngine::send_files(const std::string& peer_ip, int32_t peer_port,
                                                const std::string& peer_name,
                                                const std::vector<std::string>& paths,
                                                const CancellationToken& ct) {
    return impl_->send_files(peer_ip, peer_port, peer_name, paths, ct);
}

std::future<StarRiverSendResult> StarRiverEngine::send_files_async(
    const std::string& peer_ip, int32_t peer_port, const std::string& peer_name,
    const std::vector<std::string>& paths, const CancellationToken& ct) {
    auto self = impl_;
    return std::async(std::launch::async,
                      [self, peer_ip, peer_port, peer_name, paths, ct]() {
                          return self->send_files(peer_ip, peer_port, peer_name, paths, ct);
                      });
}

}  // namespace starriver
}  // namespace fenxiang
