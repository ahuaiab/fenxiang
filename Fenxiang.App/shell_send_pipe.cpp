#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include "shell_send_pipe.h"

#include "fenxiang/config.h"

#include <atomic>
#include <cctype>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <queue>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace fenxiang {
namespace app {

namespace {

namespace fs = std::filesystem;

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                  nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr,
                          nullptr);
    return s;
}

std::string trim_copy(const std::string& s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) b++;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) e--;
    return s.substr(b, e - b);
}

std::string random_hex_token(std::size_t bytes) {
    std::vector<uint8_t> buf(bytes, 0);
    if (::BCryptGenRandom(nullptr, buf.data(), static_cast<ULONG>(buf.size()),
                          BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        uint64_t seed = static_cast<uint64_t>(::GetTickCount64()) ^
                        (static_cast<uint64_t>(::GetCurrentProcessId()) << 32);
        for (std::size_t i = 0; i < bytes; i++) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            buf[i] = static_cast<uint8_t>(seed >> 56);
        }
    }
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes * 2);
    for (uint8_t b : buf) {
        out.push_back(HEX[(b >> 4) & 0xF]);
        out.push_back(HEX[b & 0xF]);
    }
    return out;
}

std::optional<std::string> extract_json_string(const std::string& json, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    std::size_t pos = json.find(needle);
    if (pos == std::string::npos) return std::nullopt;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return std::nullopt;
    pos++;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) pos++;
    if (pos >= json.size() || json[pos] != '"') return std::nullopt;
    pos++;
    std::string out;
    while (pos < json.size() && json[pos] != '"') {
        if (json[pos] == '\\' && pos + 1 < json.size()) {
            pos++;
            out.push_back(json[pos]);
        } else {
            out.push_back(json[pos]);
        }
        pos++;
    }
    return out;
}

std::optional<int32_t> extract_json_int(const std::string& json, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    std::size_t pos = json.find(needle);
    if (pos == std::string::npos) return std::nullopt;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return std::nullopt;
    pos++;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) pos++;
    std::size_t end = pos;
    if (end < json.size() && (json[end] == '-' || json[end] == '+')) end++;
    while (end < json.size() && std::isdigit(static_cast<unsigned char>(json[end]))) end++;
    if (end == pos) return std::nullopt;
    try {
        return std::stoi(json.substr(pos, end - pos));
    } catch (...) {
        return std::nullopt;
    }
}

struct WsaScope {
    bool ok = false;
    WsaScope() {
        WSADATA wsa{};
        ok = (::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    }
    ~WsaScope() {
        if (ok) ::WSACleanup();
    }
};

bool send_all(SOCKET s, const char* data, std::size_t len) {
    std::size_t sent = 0;
    while (sent < len) {
        int n = ::send(s, data + sent, static_cast<int>(len - sent), 0);
        if (n <= 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

}  // namespace

std::string ShellSendPipe::descriptor_path() {
    fs::path p(utf8_to_wide(fenxiang::AppConfigStore::default_app_data_dir()));
    p /= utf8_to_wide(SHELL_IPC_DESCRIPTOR_FILE_NAME);
    return wide_to_utf8(p.wstring());
}

std::optional<ShellIpcDescriptor> ShellSendPipe::read_descriptor() {
    return read_descriptor_at(descriptor_path());
}

std::optional<ShellIpcDescriptor> ShellSendPipe::read_descriptor_at(
    const std::string& desc_path) {
    std::ifstream ifs(fs::path(utf8_to_wide(desc_path)), std::ios::binary);
    if (!ifs) return std::nullopt;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    const std::string json = oss.str();

    auto port = extract_json_int(json, "port");
    auto token = extract_json_string(json, "token");
    auto pid = extract_json_int(json, "pid");
    if (!port.has_value() || *port < 1 || *port > 65535) return std::nullopt;
    if (!token.has_value() || trim_copy(*token).empty()) return std::nullopt;

    ShellIpcDescriptor d;
    d.port = *port;
    d.token = *token;
    d.pid = pid.value_or(0);
    return d;
}

void ShellSendPipe::delete_descriptor_if_owned(const std::string& token) {
    delete_descriptor_if_owned_at(descriptor_path(), token);
}

void ShellSendPipe::delete_descriptor_if_owned_at(const std::string& desc_path,
                                                  const std::string& token) {
    auto existing = read_descriptor_at(desc_path);
    if (existing.has_value() && existing->token == token) {
        std::error_code ec;
        fs::remove(fs::path(utf8_to_wide(desc_path)), ec);
    }
}

bool ShellSendPipe::try_deliver(const std::vector<std::string>& paths, uint64_t timeout_ms) {
    return try_deliver_at(descriptor_path(), paths, timeout_ms);
}

bool ShellSendPipe::try_deliver_at(const std::string& desc_path,
                                   const std::vector<std::string>& paths, uint64_t timeout_ms) {
    if (paths.empty()) return false;
    auto desc = read_descriptor_at(desc_path);
    if (!desc.has_value()) return false;

    WsaScope wsa;
    if (!wsa.ok) return false;

    SOCKET sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return false;

    // Non-blocking connect with timeout.
    u_long nonblocking = 1;
    ::ioctlsocket(sock, FIONBIO, &nonblocking);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(desc->port));
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    int rc = ::connect(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    if (rc == SOCKET_ERROR) {
        if (::WSAGetLastError() != WSAEWOULDBLOCK) {
            ::closesocket(sock);
            return false;
        }
        WSAPOLLFD pfd{};
        pfd.fd = sock;
        pfd.events = POLLWRNORM;
        int wait_ms = static_cast<int>(std::max<uint64_t>(timeout_ms, 1));
        int pr = ::WSAPoll(&pfd, 1, wait_ms);
        if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
            ::closesocket(sock);
            return false;
        }
        int so_err = 0;
        int so_len = sizeof(so_err);
        if (::getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &so_len) !=
                0 ||
            so_err != 0) {
            ::closesocket(sock);
            return false;
        }
    }

    // Back to blocking with 1s read/write timeout.
    nonblocking = 0;
    ::ioctlsocket(sock, FIONBIO, &nonblocking);
    DWORD io_timeout = 1000;
    ::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&io_timeout),
                 sizeof(io_timeout));
    ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&io_timeout),
                 sizeof(io_timeout));

    std::string payload = desc->token + "\n";
    for (const auto& p : paths) {
        if (!trim_copy(p).empty()) {
            payload += p;
            payload.push_back('\n');
        }
    }

    bool ok = send_all(sock, payload.data(), payload.size());
    if (ok) {
        ::shutdown(sock, SD_SEND);
        std::string ack;
        char ch = 0;
        while (ack.size() < 64) {
            int n = ::recv(sock, &ch, 1, 0);
            if (n <= 0) break;
            if (ch == '\n') break;
            if (ch != '\r') ack.push_back(ch);
        }
        ok = (ack == "OK");
    }

    ::closesocket(sock);
    return ok;
}

// ---------------------------------------------------------------------------
// ShellSendIpcServer
// ---------------------------------------------------------------------------

struct ShellSendIpcServer::Impl {
    std::string desc_path;
    std::string token;
    uint16_t port = 0;
    std::chrono::milliseconds debounce{SHELL_IPC_DEBOUNCE_WINDOW_MS};
    BatchCallback on_batch;

    bool wsa_started = false;
    SOCKET listener = INVALID_SOCKET;
    std::atomic<bool> stop{false};
    std::atomic<bool> disposed{false};

    std::mutex queue_mutex;
    std::condition_variable queue_cv;
    std::vector<std::string> queue_items;
    bool queue_closed = false;

    std::thread accept_thread;
    std::thread worker_thread;

    void handle_client(SOCKET client) {
        DWORD io_timeout = 1000;
        ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&io_timeout),
                     sizeof(io_timeout));
        ::setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&io_timeout),
                     sizeof(io_timeout));

        std::string data;
        char buf[4096];
        for (;;) {
            int n = ::recv(client, buf, sizeof(buf), 0);
            if (n <= 0) break;
            data.append(buf, static_cast<std::size_t>(n));
            if (data.size() > 1024 * 1024) break;
        }

        std::istringstream iss(data);
        std::string token_line;
        if (!std::getline(iss, token_line)) {
            ::closesocket(client);
            return;
        }
        while (!token_line.empty() && (token_line.back() == '\r' || token_line.back() == '\n')) {
            token_line.pop_back();
        }
        if (token_line != token) {
            ::closesocket(client);
            return;
        }

        std::vector<std::string> paths;
        std::string line;
        while (std::getline(iss, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            if (!line.empty()) paths.push_back(std::move(line));
        }

        if (!paths.empty()) {
            {
                std::lock_guard<std::mutex> lk(queue_mutex);
                queue_items.insert(queue_items.end(), std::make_move_iterator(paths.begin()),
                                   std::make_move_iterator(paths.end()));
            }
            queue_cv.notify_one();
        }

        const char ack[] = "OK\n";
        (void)send_all(client, ack, sizeof(ack) - 1);
        ::closesocket(client);
    }

    void accept_loop() {
        while (!stop.load(std::memory_order_seq_cst)) {
            WSAPOLLFD pfd{};
            pfd.fd = listener;
            pfd.events = POLLRDNORM;
            int pr = ::WSAPoll(&pfd, 1, 50);
            if (pr <= 0) continue;
            if (stop.load(std::memory_order_seq_cst)) break;
            SOCKET client = ::accept(listener, nullptr, nullptr);
            if (client == INVALID_SOCKET) continue;
            std::thread([this, client]() { handle_client(client); }).detach();
        }
    }

    void debounce_loop() {
        for (;;) {
            std::vector<std::string> pending;
            {
                std::unique_lock<std::mutex> lk(queue_mutex);
                queue_cv.wait(lk, [this]() { return !queue_items.empty() || queue_closed; });
                if (queue_items.empty() && queue_closed) return;
                pending.swap(queue_items);

                // Wait for the debounce window to settle; reset timer if more paths arrive.
                for (;;) {
                    bool arrived = queue_cv.wait_for(
                        lk, debounce, [this]() { return !queue_items.empty() || queue_closed; });
                    if (!arrived) break;
                    if (!queue_items.empty()) {
                        pending.insert(pending.end(),
                                       std::make_move_iterator(queue_items.begin()),
                                       std::make_move_iterator(queue_items.end()));
                        queue_items.clear();
                    }
                    if (queue_closed) break;
                }
            }
            if (!pending.empty() && on_batch) {
                on_batch(std::move(pending));
            }
        }
    }

    void dispose() noexcept {
        if (disposed.exchange(true, std::memory_order_seq_cst)) return;
        stop.store(true, std::memory_order_seq_cst);
        if (listener != INVALID_SOCKET) {
            ::closesocket(listener);
            listener = INVALID_SOCKET;
        }
        if (accept_thread.joinable()) accept_thread.join();
        {
            std::lock_guard<std::mutex> lk(queue_mutex);
            queue_closed = true;
        }
        queue_cv.notify_all();
        if (worker_thread.joinable()) worker_thread.join();
        ShellSendPipe::delete_descriptor_if_owned_at(desc_path, token);
        if (wsa_started) {
            ::WSACleanup();
            wsa_started = false;
        }
    }

    ~Impl() { dispose(); }
};

ShellSendIpcServer::ShellSendIpcServer(BatchCallback on_batch)
    : ShellSendIpcServer(ShellSendPipe::descriptor_path(),
                         std::chrono::milliseconds(SHELL_IPC_DEBOUNCE_WINDOW_MS),
                         std::move(on_batch)) {}

ShellSendIpcServer::ShellSendIpcServer(const std::string& descriptor_path,
                                       std::chrono::milliseconds debounce,
                                       BatchCallback on_batch)
    : impl_(std::make_unique<Impl>()) {
    impl_->desc_path = descriptor_path;
    impl_->debounce = debounce;
    impl_->on_batch = std::move(on_batch);

    WSADATA wsa{};
    if (::WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        throw std::runtime_error("WSAStartup failed");
    }
    impl_->wsa_started = true;

    SOCKET sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        throw std::runtime_error("Failed to create ShellSendIpcServer socket");
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (::bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
        ::listen(sock, SOMAXCONN) == SOCKET_ERROR) {
        ::closesocket(sock);
        throw std::runtime_error("Failed to bind/listen ShellSendIpcServer");
    }

    sockaddr_in bound{};
    int bound_len = sizeof(bound);
    if (::getsockname(sock, reinterpret_cast<sockaddr*>(&bound), &bound_len) == SOCKET_ERROR) {
        ::closesocket(sock);
        throw std::runtime_error("getsockname failed");
    }

    impl_->listener = sock;
    impl_->port = ntohs(bound.sin_port);
    impl_->token = random_hex_token(16);

    const fs::path p(utf8_to_wide(descriptor_path));
    std::error_code ec;
    if (p.has_parent_path()) {
        fs::create_directories(p.parent_path(), ec);
    }
    std::ostringstream oss;
    oss << "{\"port\":" << impl_->port << ",\"token\":\"" << impl_->token
        << "\",\"pid\":" << ::GetCurrentProcessId() << "}";
    {
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            throw std::runtime_error("Failed to write shell IPC descriptor");
        }
        const std::string json = oss.str();
        ofs.write(json.data(), static_cast<std::streamsize>(json.size()));
    }

    impl_->worker_thread = std::thread([p = impl_.get()]() { p->debounce_loop(); });
    impl_->accept_thread = std::thread([p = impl_.get()]() { p->accept_loop(); });
}

ShellSendIpcServer::~ShellSendIpcServer() = default;
ShellSendIpcServer::ShellSendIpcServer(ShellSendIpcServer&&) noexcept = default;
ShellSendIpcServer& ShellSendIpcServer::operator=(ShellSendIpcServer&&) noexcept = default;

uint16_t ShellSendIpcServer::port() const noexcept {
    return impl_ ? impl_->port : 0;
}

const std::string& ShellSendIpcServer::token() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->token : empty;
}

const std::string& ShellSendIpcServer::descriptor_path() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->desc_path : empty;
}

void ShellSendIpcServer::dispose() noexcept {
    if (impl_) impl_->dispose();
}

}  // namespace app
}  // namespace fenxiang
