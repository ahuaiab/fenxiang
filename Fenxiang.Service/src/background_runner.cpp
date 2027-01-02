#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "fenxiang/service/background_runner.h"

#include "fenxiang/config.h"
#include "fenxiang/ipc.h"
#include "fenxiang/radio/bluetooth_adapter.h"
#include "fenxiang/radio/modem/route_manager.h"
#include "fenxiang/radio/modem/wifi_direct_gc.h"
#include "fenxiang/radio/modem/wlan_low_latency.h"
#include "fenxiang/radio/network_profile.h"
#include "fenxiang/service/modem_share_engine.h"
#include "fenxiang/service/service_installer.h"
#include "fenxiang/service/share_receive_engine.h"
#include "fenxiang/service/share_send_engine.h"
#include "fenxiang/service/user_session_notifier.h"
#include "fenxiang/starriver/network_filter.h"
#include "fenxiang/starriver/starriver_crypto.h"
#include "fenxiang/starriver/starriver_discovery.h"
#include "fenxiang/starriver/starriver_engine.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_set>
#include <utility>

namespace fenxiang {
namespace service {

namespace {

namespace fs = std::filesystem;

constexpr auto NETWORK_DEBOUNCE = std::chrono::milliseconds(1000);
constexpr auto SEND_DEBOUNCE = std::chrono::milliseconds(400);
constexpr auto TRAY_ALIVE_WINDOW = std::chrono::seconds(10);
constexpr auto LAN_TX_SCAN_WAIT = std::chrono::milliseconds(1500);
constexpr auto LAN_TX_POLL_INTERVAL = std::chrono::milliseconds(150);
constexpr std::size_t MAX_SUBNETS = 16;

std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string wide_to_utf8(std::wstring_view s) {
    if (s.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0,
                                  nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr,
                          nullptr);
    return out;
}

std::string trim_copy(std::string_view s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) b++;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) e--;
    return std::string(s.substr(b, e - b));
}

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool equals_ignore_ascii_case(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); i++) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string current_exe_path_utf8() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return {};
        if (len < buf.size() - 1) {
            buf.resize(len);
            return wide_to_utf8(buf);
        }
        buf.resize(buf.size() * 2);
    }
}

std::string computer_name_utf8() {
    wchar_t buf[256] = {};
    DWORD len = static_cast<DWORD>(std::size(buf));
    if (::GetComputerNameW(buf, &len) && len > 0) {
        return wide_to_utf8(std::wstring_view(buf, len));
    }
    return {};
}

std::string file_name_of(const std::string& path) {
    try {
        fs::path p(utf8_to_wide(path));
        return wide_to_utf8(p.filename().wstring());
    } catch (...) {
        return {};
    }
}

std::string subnet_signature() {
    const auto subnets = fenxiang::starriver::get_active_physical_subnets(MAX_SUBNETS);
    std::vector<std::string> parts;
    parts.reserve(subnets.size());
    for (const auto& s : subnets) {
        parts.push_back(s.local_ip + "/" + s.subnet_mask);
    }
    std::sort(parts.begin(), parts.end());
    std::string out;
    for (std::size_t i = 0; i < parts.size(); i++) {
        if (i > 0) out.push_back(',');
        out += parts[i];
    }
    return out;
}

void write_ipc_descriptor(const std::string& ipc_path, const std::string& pipe_name,
                          const std::string& token, const std::string& mode) {
    try {
        const fs::path p(utf8_to_wide(ipc_path));
        std::error_code ec;
        if (p.has_parent_path()) {
            fs::create_directories(p.parent_path(), ec);
        }
        const DWORD pid = ::GetCurrentProcessId();
        std::ostringstream oss;
        oss << "{\"pipeName\":\"" << json_escape(pipe_name) << "\",\"token\":\""
            << json_escape(token) << "\",\"pid\":" << pid << ",\"mode\":\"" << json_escape(mode)
            << "\"}";
        const std::string payload = oss.str();

        fs::path tmp = p;
        tmp += L".tmp";
        {
            std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
            if (!ofs) return;
            ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
            ofs.flush();
        }
        ::MoveFileExW(tmp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    } catch (...) {
    }
}

void remove_ipc_descriptor(const std::string& ipc_path) {
    try {
        std::error_code ec;
        fs::remove(fs::path(utf8_to_wide(ipc_path)), ec);
    } catch (...) {
    }
}

// ---------------------------------------------------------------------------
// Lightweight UDP 5684 StarRiver Discovery Runner (built atop starriver_discovery.h)
// ---------------------------------------------------------------------------

class StarRiverDiscoveryRunner {
public:
    using TraceCallback = std::function<void(const std::string&)>;

    StarRiverDiscoveryRunner(fenxiang::starriver::StarRiverIdentity identity,
                             std::string display_name, int32_t tcp_port,
                             TraceCallback on_trace = {})
        : identity_(std::move(identity)),
          display_name_(std::move(display_name)),
          tcp_port_(tcp_port),
          on_trace_(std::move(on_trace)) {}

    ~StarRiverDiscoveryRunner() { stop(); }

    StarRiverDiscoveryRunner(const StarRiverDiscoveryRunner&) = delete;
    StarRiverDiscoveryRunner& operator=(const StarRiverDiscoveryRunner&) = delete;

    void start() {
        if (running_.exchange(true)) return;
        WSADATA wsa{};
        wsa_started_ = (::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

        SOCKET sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (sock == INVALID_SOCKET) {
            running_.store(false);
            return;
        }

        BOOL reuse = TRUE;
        ::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
                     sizeof(reuse));
        BOOL broadcast = TRUE;
        ::setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&broadcast),
                     sizeof(broadcast));
        DWORD rcv_timeout = 250;
        ::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcv_timeout),
                     sizeof(rcv_timeout));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        addr.sin_port = htons(fenxiang::starriver::PORT);
        if (::bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
            // Fall back to an ephemeral port if UDP 5684 is already bound (e.g. by another
            // instance) so active broadcasts can still discover peers.
            addr.sin_port = 0;
            if (::bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) ==
                SOCKET_ERROR) {
                ::closesocket(sock);
                running_.store(false);
                return;
            }
        }

        try_join_multicast_groups(sock);

        {
            std::lock_guard<std::mutex> lk(sock_mutex_);
            sock_ = sock;
        }

        recv_thread_ = std::thread([this]() { recv_loop(); });
        broadcast_thread_ = std::thread([this]() { broadcast_loop(); });
    }

    void stop() {
        if (!running_.exchange(false)) return;
        {
            std::lock_guard<std::mutex> lk(sock_mutex_);
            if (sock_ != INVALID_SOCKET) {
                ::closesocket(sock_);
                sock_ = INVALID_SOCKET;
            }
        }
        if (recv_thread_.joinable()) recv_thread_.join();
        if (broadcast_thread_.joinable()) broadcast_thread_.join();
        if (wsa_started_) {
            ::WSACleanup();
            wsa_started_ = false;
        }
    }

    void trigger_scan() {
        scan_requested_.store(true, std::memory_order_release);
    }

    void refresh_network_bindings() {
        fenxiang::starriver::invalidate_cache();
        SOCKET sock = INVALID_SOCKET;
        {
            std::lock_guard<std::mutex> lk(sock_mutex_);
            sock = sock_;
        }
        if (sock != INVALID_SOCKET) {
            try_join_multicast_groups(sock);
        }
        {
            std::lock_guard<std::mutex> lk(answer_mutex_);
            last_answer_utc_.clear();
        }
        scan_requested_.store(true, std::memory_order_release);
    }

    std::vector<fenxiang::starriver::StarRiverPeer> get_online_peers() const {
        std::lock_guard<std::mutex> lk(peers_mutex_);
        std::vector<fenxiang::starriver::StarRiverPeer> out;
        for (const auto& [id, peer] : peers_) {
            if (peer.is_online()) {
                out.push_back(peer);
            }
        }
        return out;
    }

    std::optional<std::string> get_peer_name_by_host(const std::string& ip) const {
        std::lock_guard<std::mutex> lk(peers_mutex_);
        for (const auto& [id, peer] : peers_) {
            if (equals_ignore_ascii_case(peer.host, ip) && !peer.name.empty()) {
                return peer.name;
            }
        }
        return std::nullopt;
    }

private:
    static void try_join_multicast_groups(SOCKET sock) {
        if (sock == INVALID_SOCKET) return;
        ip_mreq mreq{};
        ::inet_pton(AF_INET, "224.0.0.1", &mreq.imr_multiaddr);
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
        ::setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, reinterpret_cast<const char*>(&mreq),
                     sizeof(mreq));

        const auto subnets = fenxiang::starriver::get_active_physical_subnets(MAX_SUBNETS);
        for (const auto& nic : subnets) {
            in_addr local{};
            if (::inet_pton(AF_INET, nic.local_ip.c_str(), &local) == 1) {
                ip_mreq nic_mreq{};
                nic_mreq.imr_multiaddr = mreq.imr_multiaddr;
                nic_mreq.imr_interface = local;
                ::setsockopt(sock, IPPROTO_IP, IP_DROP_MEMBERSHIP,
                             reinterpret_cast<const char*>(&nic_mreq), sizeof(nic_mreq));
                ::setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                             reinterpret_cast<const char*>(&nic_mreq), sizeof(nic_mreq));
            }
        }
    }

    void send_to_port5684(SOCKET sock, const std::string& ip_str, const std::vector<uint8_t>& data) {
        if (sock == INVALID_SOCKET || data.empty()) return;
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(fenxiang::starriver::PORT);
        if (::inet_pton(AF_INET, ip_str.c_str(), &dst.sin_addr) == 1) {
            ::sendto(sock, reinterpret_cast<const char*>(data.data()), static_cast<int>(data.size()),
                     0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        }
    }

    void send_beacons_all_subnets(bool send_query) {
        SOCKET sock = INVALID_SOCKET;
        {
            std::lock_guard<std::mutex> lk(sock_mutex_);
            sock = sock_;
        }
        if (sock == INVALID_SOCKET) return;

        const auto subnets = fenxiang::starriver::get_active_physical_subnets(MAX_SUBNETS);
        for (const auto& sub : subnets) {
            const auto beacon = fenxiang::starriver::build_discovery_beacon(
                sub.local_ip, tcp_port_, identity_.identity_v2(), display_name_, true);
            send_to_port5684(sock, sub.broadcast_ip, beacon);
            if (send_query) {
                const auto query = fenxiang::starriver::build_harmony_query(
                    sub.local_ip, tcp_port_, identity_.identity_v2(), display_name_);
                send_to_port5684(sock, sub.broadcast_ip, query);
            }
        }
    }

    void prune_stale_peers() {
        const auto cutoff = std::chrono::system_clock::now() - std::chrono::seconds(20);
        std::lock_guard<std::mutex> lk(peers_mutex_);
        for (auto it = peers_.begin(); it != peers_.end();) {
            if (it->second.last_seen_utc < cutoff) {
                it = peers_.erase(it);
            } else {
                ++it;
            }
        }
    }

    void broadcast_loop() {
        bool has_broadcast = false;
        auto last_broadcast = std::chrono::steady_clock::now();
        bool has_query = false;
        auto last_query = std::chrono::steady_clock::now();

        while (running_.load(std::memory_order_acquire)) {
            const bool force = scan_requested_.exchange(false, std::memory_order_acq_rel);
            const auto now = std::chrono::steady_clock::now();
            if (force || !has_broadcast ||
                std::chrono::duration_cast<std::chrono::milliseconds>(now - last_broadcast)
                        .count() >= 900) {
                bool peers_empty = false;
                {
                    std::lock_guard<std::mutex> lk(peers_mutex_);
                    peers_empty = peers_.empty();
                }
                const auto query_interval_ms = peers_empty ? 1500 : 8000;
                const bool due_query =
                    force || !has_query ||
                    std::chrono::duration_cast<std::chrono::milliseconds>(now - last_query)
                            .count() >= query_interval_ms;

                send_beacons_all_subnets(due_query);
                last_broadcast = now;
                has_broadcast = true;
                if (due_query) {
                    last_query = now;
                    has_query = true;
                }
                prune_stale_peers();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
        }
    }

    void recv_loop() {
        std::vector<uint8_t> buf(65535);
        while (running_.load(std::memory_order_acquire)) {
            SOCKET sock = INVALID_SOCKET;
            {
                std::lock_guard<std::mutex> lk(sock_mutex_);
                sock = sock_;
            }
            if (sock == INVALID_SOCKET) break;

            sockaddr_in from{};
            int from_len = sizeof(from);
            int n = ::recvfrom(sock, reinterpret_cast<char*>(buf.data()),
                               static_cast<int>(buf.size()), 0,
                               reinterpret_cast<sockaddr*>(&from), &from_len);
            if (n <= 0) continue;

            char ip_buf[INET_ADDRSTRLEN] = {};
            if (!::inet_ntop(AF_INET, &from.sin_addr, ip_buf, sizeof(ip_buf))) continue;
            const std::string host(ip_buf);

            std::vector<uint8_t> pkt(buf.begin(), buf.begin() + n);
            if (!fenxiang::starriver::is_discovery_packet(pkt)) continue;

            const auto subnets = fenxiang::starriver::get_active_physical_subnets(MAX_SUBNETS);
            const auto parsed =
                fenxiang::starriver::try_parse_discovery_beacon(pkt, host, subnets);
            if (!parsed.has_value()) continue;
            if (!parsed->peer.id.empty() &&
                equals_ignore_ascii_case(parsed->peer.id, identity_.identity_v2())) {
                continue;
            }

            if (parsed->confirmable) {
                const std::vector<uint8_t> ack = {
                    0x60, 0x00, static_cast<uint8_t>((parsed->message_id >> 8) & 0xFF),
                    static_cast<uint8_t>(parsed->message_id & 0xFF)};
                send_to_port5684(sock, host, ack);
            }

            const std::string key_lower =
                ascii_lower(parsed->peer.id.empty() ? parsed->peer.host : parsed->peer.id);
            bool is_new = false;
            {
                std::lock_guard<std::mutex> lk(peers_mutex_);
                auto peer_copy = parsed->peer;
                peer_copy.last_seen_utc = std::chrono::system_clock::now();
                is_new = (peers_.find(key_lower) == peers_.end());
                peers_[key_lower] = std::move(peer_copy);

                for (auto it = peers_.begin(); it != peers_.end();) {
                    if (it->first != key_lower &&
                        equals_ignore_ascii_case(it->second.host, parsed->peer.host)) {
                        it = peers_.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            if (is_new && on_trace_) {
                on_trace_("lan_peer_found:kind=" + parsed->peer.kind + ",accepts=" +
                          (parsed->peer.accepts ? "1" : "0"));
            }

            bool should_answer = false;
            {
                const auto now = std::chrono::steady_clock::now();
                std::lock_guard<std::mutex> lk(answer_mutex_);
                auto it = last_answer_utc_.find(host);
                if (it == last_answer_utc_.end() ||
                    std::chrono::duration_cast<std::chrono::milliseconds>(now - it->second)
                            .count() >= 2000) {
                    last_answer_utc_[host] = now;
                    should_answer = true;
                }
            }
            if (should_answer) {
                for (const auto& sub : subnets) {
                    if (fenxiang::starriver::is_same_subnet(host, sub.local_ip, sub.subnet_mask)) {
                        const auto answer = fenxiang::starriver::build_discovery_beacon(
                            sub.local_ip, tcp_port_, identity_.identity_v2(), display_name_, false);
                        send_to_port5684(sock, host, answer);
                        break;
                    }
                }
            }
        }
    }

    fenxiang::starriver::StarRiverIdentity identity_;
    std::string display_name_;
    int32_t tcp_port_ = 0;
    TraceCallback on_trace_;
    std::atomic<bool> running_{false};
    std::atomic<bool> scan_requested_{false};
    bool wsa_started_ = false;
    mutable std::mutex sock_mutex_;
    SOCKET sock_ = INVALID_SOCKET;
    mutable std::mutex peers_mutex_;
    std::map<std::string, fenxiang::starriver::StarRiverPeer> peers_;
    mutable std::mutex answer_mutex_;
    std::map<std::string, std::chrono::steady_clock::time_point> last_answer_utc_;
    std::thread recv_thread_;
    std::thread broadcast_thread_;
};

}  // namespace

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

CommandRoute route_command(std::string_view command) noexcept {
    if (command == "status") return CommandRoute::Status;
    if (command == "reload") return CommandRoute::Reload;
    if (command == "discover") return CommandRoute::Discover;
    if (command == "send") return CommandRoute::Send;
    if (command == "enqueue_send") return CommandRoute::EnqueueSend;
    if (command == "clear_log") return CommandRoute::ClearLog;
    if (command == "modem_connect") return CommandRoute::ModemConnect;
    if (command == "modem_disconnect") return CommandRoute::ModemDisconnect;
    if (command == "modem_bind_start") return CommandRoute::ModemBindStart;
    if (command == "modem_bind_pin") return CommandRoute::ModemBindPin;
    if (command == "modem_bind_cancel") return CommandRoute::ModemBindCancel;
    if (command == "modem_unbind") return CommandRoute::ModemUnbind;
    return CommandRoute::Unknown;
}

bool should_pause_receive_for_lan(bool single_broadcast_prefer_lan, bool has_lan_engine,
                                  bool has_lan_discovery,
                                  std::size_t active_physical_subnets) noexcept {
    return single_broadcast_prefer_lan && has_lan_engine && has_lan_discovery &&
           active_physical_subnets > 0;
}

ReceiveStartDecision decide_receive_start(bool single_broadcast_prefer_lan, bool has_lan_engine,
                                          bool has_lan_discovery,
                                          std::size_t active_physical_subnets,
                                          bool has_usable_key) noexcept {
    if (should_pause_receive_for_lan(single_broadcast_prefer_lan, has_lan_engine,
                                     has_lan_discovery, active_physical_subnets)) {
        return ReceiveStartDecision::PauseForLan;
    }
    if (!has_usable_key) {
        return ReceiveStartDecision::SkipNoKey;
    }
    return ReceiveStartDecision::Start;
}

AutoTransportDecision decide_auto_transport_mode(bool auto_mode, bool has_usable_key,
                                                 bool has_bluetooth_ble,
                                                 bool has_wlan_adapter,
                                                 bool offline_rx_supported) noexcept {
    if (!auto_mode) {
        return AutoTransportDecision::DualChannel;
    }
    if (!has_usable_key) {
        return AutoTransportDecision::LanFallbackNoKey;
    }
    if (!has_bluetooth_ble) {
        return AutoTransportDecision::LanFallbackNoBluetooth;
    }
    if (!has_wlan_adapter) {
        return AutoTransportDecision::LanFallbackNoWlan;
    }
    if (!offline_rx_supported) {
        return AutoTransportDecision::LanFallbackUnsupported;
    }
    return AutoTransportDecision::OfflineDirectOnly;
}

std::string format_lan_tx_done(std::size_t file_count, int64_t total_bytes, int64_t elapsed_ms) {
    const int64_t tx_ms = std::max<int64_t>(elapsed_ms, 1);
    const double tx_mb = static_cast<double>(total_bytes) / 1048576.0;
    const double tx_mbps = tx_mb / (static_cast<double>(tx_ms) / 1000.0);
    char buf[160];
    std::snprintf(buf, sizeof(buf), "lan_tx_done:files=%zu,mb=%.2f,ms=%lld,mbps=%.1f", file_count,
                  tx_mb, static_cast<long long>(tx_ms), tx_mbps);
    return std::string(buf);
}

std::string format_lan_rx_done(std::size_t file_count, int64_t total_bytes, int64_t elapsed_ms,
                               int64_t transfer_ms, std::string_view cipher) {
    const int64_t rx_ms = std::max<int64_t>(elapsed_ms, 1);
    const int64_t xfer_ms = transfer_ms > 0 ? transfer_ms : rx_ms;
    const double rx_mb = static_cast<double>(total_bytes) / 1048576.0;
    const double rx_mbps = rx_mb / (static_cast<double>(xfer_ms) / 1000.0);
    const std::string trimmed_cipher = trim_copy(cipher);
    const char* cipher_cstr = trimmed_cipher.empty() ? "unknown" : trimmed_cipher.c_str();
    char buf[224];
    std::snprintf(buf, sizeof(buf),
                  "lan_rx_done:files=%zu,mb=%.2f,ms=%lld,xfer_ms=%lld,mbps=%.1f,cipher=%s",
                  file_count, rx_mb, static_cast<long long>(rx_ms),
                  static_cast<long long>(xfer_ms), rx_mbps, cipher_cstr);
    return std::string(buf);
}

std::vector<std::string> collect_valid_files(
    const std::optional<std::vector<std::string>>& files) {
    std::vector<std::string> valid;
    if (!files.has_value()) return valid;

    std::unordered_set<std::string> seen;
    for (const auto& raw : *files) {
        if (trim_copy(raw).empty()) continue;
        std::error_code ec;
        fs::path full = fs::absolute(fs::path(utf8_to_wide(raw)), ec);
        if (ec) continue;
        if (!fs::is_regular_file(full, ec) || ec) continue;
        std::string full_text = wide_to_utf8(full.wstring());
        std::string key = ascii_lower(full_text);
        if (seen.insert(std::move(key)).second) {
            valid.push_back(std::move(full_text));
        }
    }
    return valid;
}

// ---------------------------------------------------------------------------
// BackgroundRunner::Impl
// ---------------------------------------------------------------------------

struct RunnerState {
    fenxiang::AppConfig config = fenxiang::AppConfig::defaults();
    std::shared_ptr<ShareReceiveEngine> rx;
    std::shared_ptr<ModemShareEngine> modem;
    std::optional<fenxiang::starriver::StarRiverIdentity> lan_identity;
    std::shared_ptr<fenxiang::starriver::StarRiverEngine> lan_engine;
    std::shared_ptr<StarRiverDiscoveryRunner> lan_discovery;
    bool sending = false;
    int64_t received_sequence = 0;
    int64_t send_event_sequence = 0;
    int64_t modem_disconnect_sequence = 0;
    std::optional<std::chrono::steady_clock::time_point> last_tray_client_seen_utc;
    std::optional<fenxiang::ServiceReceivedBatch> last_received_batch;
    std::optional<fenxiang::ServiceSendEvent> last_send_event;
    std::optional<fenxiang::ServiceModemDisconnectEvent> last_modem_disconnect;
    std::string status_text = "后台服务已启动";
    std::vector<std::string> pending_paths;
    std::unordered_set<std::string> pending_set;
    int64_t queue_generation = 0;
    std::optional<std::string> active_ipc_token;
};

struct BackgroundRunner::Impl : std::enable_shared_from_this<BackgroundRunner::Impl> {
    std::string data_dir;
    std::string ipc_pipe_name;
    std::string ipc_mode;

    mutable std::mutex state_mutex;
    RunnerState state;

    std::mutex radio_gate;
    CancellationToken lifetime;
    std::mutex trace_mutex;

    std::atomic<int64_t> network_change_generation{0};
    std::atomic<bool> modem_connecting{false};
    std::atomic<bool> deferred_network_change{false};

    std::mutex workers_mutex;
    std::vector<std::thread> workers;

    Impl(std::string dir, std::string pipe, std::string mode)
        : data_dir(std::move(dir)), ipc_pipe_name(std::move(pipe)), ipc_mode(std::move(mode)) {}

    ~Impl() {
        lifetime.cancel();
        join_workers();
    }

    void track_worker(std::thread t) {
        std::lock_guard<std::mutex> lk(workers_mutex);
        workers.push_back(std::move(t));
    }

    void join_workers() {
        std::vector<std::thread> local;
        {
            std::lock_guard<std::mutex> lk(workers_mutex);
            local.swap(workers);
        }
        for (auto& t : local) {
            if (t.joinable()) t.join();
        }
    }

    std::string log_path() const {
        try {
            return fenxiang::SharedDataPaths::service_log_path(data_dir);
        } catch (...) {
            return wide_to_utf8((fs::path(utf8_to_wide(data_dir)) / L"service.log").wstring());
        }
    }

    void write_trace(const std::string& tag) {
        const std::string line = timestamp_o() + " " + tag + "\n";
        std::lock_guard<std::mutex> lk(trace_mutex);
        try {
            const fs::path p(utf8_to_wide(log_path()));
            std::error_code ec;
            if (p.has_parent_path()) {
                fs::create_directories(p.parent_path(), ec);
            }
            std::ofstream ofs(p, std::ios::binary | std::ios::app);
            if (ofs) {
                ofs.write(line.data(), static_cast<std::streamsize>(line.size()));
            }
        } catch (...) {
        }
    }

    bool clear_trace_log() {
        std::lock_guard<std::mutex> lk(trace_mutex);
        try {
            const fs::path p(utf8_to_wide(log_path()));
            std::error_code ec;
            if (!fs::exists(p, ec)) return true;
            std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
            return static_cast<bool>(ofs);
        } catch (...) {
            return false;
        }
    }

    fenxiang::AppConfig config_snapshot() const {
        std::lock_guard<std::mutex> lk(state_mutex);
        return state.config;
    }

    void set_status_text(const std::string& text) {
        std::lock_guard<std::mutex> lk(state_mutex);
        state.status_text = text;
    }

    void set_sending(bool sending) {
        std::lock_guard<std::mutex> lk(state_mutex);
        state.sending = sending;
    }

    bool has_lan_channel() const {
        std::lock_guard<std::mutex> lk(state_mutex);
        return state.lan_engine != nullptr && state.lan_discovery != nullptr;
    }

    bool has_usable_key_for_runner(const fenxiang::AppConfig& cfg) const {
        if (has_usable_key(cfg)) return true;
        std::error_code ec;
        const std::string local_key = fenxiang::SharedDataPaths::auth_key_path(data_dir);
        if (!local_key.empty() && fs::is_regular_file(fs::path(utf8_to_wide(local_key)), ec) &&
            !ec) {
            return true;
        }
        const std::string prog_key = fenxiang::SharedDataPaths::auth_key_path(
            fenxiang::SharedDataPaths::default_program_data_dir());
        return !prog_key.empty() && fs::is_regular_file(fs::path(utf8_to_wide(prog_key)), ec) &&
               !ec;
    }

    static bool has_usable_key(const fenxiang::AppConfig& cfg) {
        if (!cfg.auth3_key_path.has_value()) return false;
        const std::string trimmed = trim_copy(*cfg.auth3_key_path);
        if (trimmed.empty()) return false;
        std::error_code ec;
        return fs::is_regular_file(fs::path(utf8_to_wide(trimmed)), ec) && !ec;
    }

    static std::string resolve_receive_directory(const fenxiang::AppConfig& cfg) {
        if (trim_copy(cfg.save_directory).empty()) {
            return fenxiang::AppConfig::default_save_directory();
        }
        return cfg.save_directory;
    }

    static std::size_t active_subnet_count() {
        return fenxiang::starriver::get_active_physical_subnets(MAX_SUBNETS).size();
    }

    void load_config() {
        fenxiang::AppConfigStore store(data_dir);
        fenxiang::AppConfig loaded = store.load();
        if (!has_usable_key(loaded)) {
            std::error_code ec;
            const std::string local_key = fenxiang::SharedDataPaths::auth_key_path(data_dir);
            const std::string prog_key = fenxiang::SharedDataPaths::auth_key_path(
                fenxiang::SharedDataPaths::default_program_data_dir());
            for (const auto& cand : {local_key, prog_key}) {
                if (!cand.empty() && fs::is_regular_file(fs::path(utf8_to_wide(cand)), ec) &&
                    !ec) {
                    loaded.auth3_key_path = cand;
                    break;
                }
            }
        }
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            state.config = std::move(loaded);
            state.status_text = "后台服务已启动";
        }
    }

    // ---- ModemConnectGuard RAII ------------------------------------------

    struct ModemConnectGuard {
        std::shared_ptr<Impl> owner;
        explicit ModemConnectGuard(std::shared_ptr<Impl> p) : owner(std::move(p)) {
            owner->modem_connecting.store(true, std::memory_order_seq_cst);
        }
        ~ModemConnectGuard() {
            owner->modem_connecting.store(false, std::memory_order_seq_cst);
            if (owner->deferred_network_change.exchange(false, std::memory_order_seq_cst)) {
                owner->on_network_changed();
            }
        }
    };

    // ---- Receive / LAN callbacks -----------------------------------------

    void on_files_received(const ReceivedBatchResult& batch) {
        std::string save_dir;
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            save_dir = state.config.save_directory;
            state.received_sequence += 1;
            fenxiang::ServiceReceivedBatch rec;
            rec.sequence = state.received_sequence;
            rec.file_count = static_cast<int32_t>(batch.file_count);
            rec.total_bytes = batch.total_bytes;
            rec.save_directory = save_dir;
            rec.first_file_name =
                batch.file_paths.empty() ? std::string() : file_name_of(batch.file_paths[0]);
            state.last_received_batch = std::move(rec);
        }
        write_trace("rx_batch_done:" + std::to_string(batch.file_count));
        const std::string body =
            (batch.file_count == 1 && !batch.file_paths.empty())
                ? file_name_of(batch.file_paths[0])
                : ("已自动接收 " + std::to_string(batch.file_count) + " 个文件");
        const std::string open_target =
            !batch.file_paths.empty() ? batch.file_paths[0] : save_dir;
        UserSessionNotifier::try_notify("Fenxiang — 已自动接收", body, open_target, false);
    }

    void on_lan_receive_completed(const fenxiang::starriver::StarRiverReceiveResult& result) {
        write_trace(format_lan_rx_done(result.saved_files.size(), result.total_bytes,
                                       result.elapsed_ms, result.transfer_ms, result.cipher));
        const std::string save_dir = resolve_receive_directory(config_snapshot());
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            state.received_sequence += 1;
            fenxiang::ServiceReceivedBatch rec;
            rec.sequence = state.received_sequence;
            rec.file_count = static_cast<int32_t>(result.saved_files.size());
            rec.total_bytes = result.total_bytes;
            rec.save_directory = save_dir;
            rec.first_file_name =
                result.saved_files.empty() ? std::string() : file_name_of(result.saved_files[0]);
            state.last_received_batch = std::move(rec);
        }
        const std::string body =
            (result.saved_files.size() == 1)
                ? file_name_of(result.saved_files[0])
                : ("已自动接收 " + std::to_string(result.saved_files.size()) + " 个文件");
        const std::string open_target =
            !result.saved_files.empty() ? result.saved_files[0] : save_dir;
        UserSessionNotifier::try_notify("Fenxiang — 已自动接收", body, open_target, false);
    }

    void on_lan_receive_failed(const std::string& stage, const std::string& error_type) {
        write_trace("lan_rx_err:" + stage + ":" + error_type);
        if (stage != "handshake") {
            set_status_text("局域网接收失败: " + error_type);
        }
    }

    void on_modem_session_disconnected(const ModemSessionSummary& summary) {
        const int64_t rx_bytes = std::max<int64_t>(summary.rx_bytes, 0);
        const int64_t tx_bytes = std::max<int64_t>(summary.tx_bytes, 0);
        const int64_t total_bytes = rx_bytes + tx_bytes;

        int64_t sequence = 0;
        bool tray_alive = false;
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            state.modem_disconnect_sequence += 1;
            sequence = state.modem_disconnect_sequence;
            fenxiang::ServiceModemDisconnectEvent ev;
            ev.sequence = sequence;
            ev.rx_bytes = rx_bytes;
            ev.tx_bytes = tx_bytes;
            ev.duration_seconds =
                std::chrono::duration_cast<std::chrono::seconds>(summary.duration).count();
            ev.peer_device_name = summary.peer_device_name;
            ev.reason = summary.reason;
            state.last_modem_disconnect = std::move(ev);

            if (state.last_tray_client_seen_utc.has_value()) {
                const auto elapsed =
                    std::chrono::steady_clock::now() - *state.last_tray_client_seen_utc;
                tray_alive = elapsed <= TRAY_ALIVE_WINDOW;
            }
        }

        if (tray_alive) {
            write_trace("modem_disconnect_notify_ipc:seq=" + std::to_string(sequence) +
                        ",total_kb=" + std::to_string(total_bytes / 1024));
            return;
        }

        const std::string body = format_traffic_notification(rx_bytes, tx_bytes);
        UserSessionNotifier::try_notify("通信共享已断开", body, std::nullopt, true);
        write_trace("modem_disconnect_notify_fallback:total_kb=" +
                    std::to_string(total_bytes / 1024));
    }

    // ---- LAN channel lifecycle -------------------------------------------

    void start_lan_channel() {
        stop_lan_channel();
        const auto cfg = config_snapshot();
        const std::string display_name = fenxiang::AppConfig::sanitize_device_name(
            cfg.device_name, fenxiang::MAX_DEVICE_NAME_UTF8_BYTES);
        const std::string identity_path = wide_to_utf8(
            (fs::path(utf8_to_wide(data_dir)) / L"keys" / L"starriver_id.pem").wstring());

        try {
            auto identity = fenxiang::starriver::StarRiverIdentity::load_or_create(identity_path);

            std::weak_ptr<Impl> weak_self = weak_from_this();
            auto get_receive_dir = [weak_self]() -> std::string {
                if (auto self = weak_self.lock()) {
                    return resolve_receive_directory(self->config_snapshot());
                }
                return fenxiang::AppConfig::default_save_directory();
            };
            auto resolve_peer_name = [weak_self](const std::string& ip) -> std::optional<std::string> {
                if (auto self = weak_self.lock()) {
                    std::shared_ptr<StarRiverDiscoveryRunner> disc;
                    {
                        std::lock_guard<std::mutex> lk(self->state_mutex);
                        disc = self->state.lan_discovery;
                    }
                    if (disc) return disc->get_peer_name_by_host(ip);
                }
                return std::nullopt;
            };

            auto engine = std::make_shared<fenxiang::starriver::StarRiverEngine>(
                identity, display_name, std::move(get_receive_dir), std::move(resolve_peer_name),
                [](const std::string&) {});

            engine->on_incoming_offer([](fenxiang::starriver::StarRiverIncomingOffer) { return true; });
            engine->on_receive_completed(
                [weak_self](std::string, std::string,
                            fenxiang::starriver::StarRiverReceiveResult res) {
                    if (auto self = weak_self.lock()) {
                        self->on_lan_receive_completed(res);
                    }
                });
            engine->on_receive_failed([weak_self](std::string stage, std::string err_type) {
                if (auto self = weak_self.lock()) {
                    self->on_lan_receive_failed(stage, err_type);
                }
            });

            const int32_t port =
                engine->start_server(static_cast<int32_t>(fenxiang::starriver::PORT));
            auto discovery = std::make_shared<StarRiverDiscoveryRunner>(
                identity, display_name, port, [weak_self](const std::string& tag) {
                    if (auto self = weak_self.lock()) self->write_trace(tag);
                });
            discovery->start();

            {
                std::lock_guard<std::mutex> lk(state_mutex);
                state.lan_identity = std::move(identity);
                state.lan_engine = std::move(engine);
                state.lan_discovery = std::move(discovery);
            }
            write_trace("lan_started:" + std::to_string(port));
        } catch (const fenxiang::starriver::StarRiverError& err) {
            write_trace(std::string("lan_start_err:") + err.exception_name());
            stop_lan_channel();
        } catch (...) {
            write_trace("lan_start_err:Exception");
            stop_lan_channel();
        }
    }

    void stop_lan_channel() {
        std::shared_ptr<StarRiverDiscoveryRunner> discovery;
        std::shared_ptr<fenxiang::starriver::StarRiverEngine> engine;
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            discovery = std::move(state.lan_discovery);
            engine = std::move(state.lan_engine);
            state.lan_identity.reset();
        }
        if (engine) {
            engine->stop_server();
        }
        if (discovery) {
            discovery->stop();
        }
    }

    // ---- BLE Receive lifecycle -------------------------------------------

    bool try_start_receive(const CancellationToken& ct) {
        auto engine = std::make_shared<ShareReceiveEngine>(data_dir);
        std::weak_ptr<Impl> weak_self = weak_from_this();
        engine->set_on_files_received([weak_self](ReceivedBatchResult batch) {
            if (auto self = weak_self.lock()) {
                self->on_files_received(batch);
            }
        });
        engine->set_on_status_changed([weak_self](std::string text) {
            if (auto self = weak_self.lock()) {
                self->set_status_text(text);
            }
        });

        try {
            engine->start(config_snapshot(), ct);
            const std::string status = engine->status_text();
            {
                std::lock_guard<std::mutex> lk(state_mutex);
                state.rx = std::move(engine);
            }
            set_status_text(status);
            return true;
        } catch (const ServiceEngineError& err) {
            engine->stop();
            engine->dispose();
            if (ct.is_cancelled() && err.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            write_trace("rx_failed:" + err.type_name());
            return false;
        } catch (...) {
            engine->stop();
            engine->dispose();
            write_trace("rx_failed:Exception");
            return false;
        }
    }

    void start_receive(const CancellationToken& ct) {
        const auto cfg = config_snapshot();
        const bool has_lan = has_lan_channel();
        const std::size_t subnets = active_subnet_count();
        const auto decision = decide_receive_start(cfg.single_broadcast_prefer_lan, has_lan,
                                                   has_lan, subnets, has_usable_key_for_runner(cfg));
        switch (decision) {
            case ReceiveStartDecision::PauseForLan:
                write_trace("rx_paused:single_broadcast_lan");
                set_status_text("局域网高速接收已就绪");
                return;
            case ReceiveStartDecision::SkipNoKey:
                write_trace("rx_skipped:no_key");
                set_status_text("未配置 Auth3 密钥文件，后台接收未启动");
                return;
            case ReceiveStartDecision::Start:
                break;
        }
        if (!try_start_receive(ct)) {
            set_status_text("后台接收启动失败");
        }
    }

    void configure_channels(const CancellationToken& ct, bool force_restart) {
        const auto cfg = config_snapshot();
        const bool auto_mode = true;
        const bool has_key = has_usable_key_for_runner(cfg);
        const bool has_bt = fenxiang::radio::is_bluetooth_available();
        const bool has_wlan =
            fenxiang::radio::modem::ModemWifiDirectGcClient::try_get_primary_wlan_adapter()
                .has_value();

        const auto decision =
            decide_auto_transport_mode(auto_mode, has_key, has_bt, has_wlan, true);

        bool rx_running = false;
        bool lan_running = false;
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            rx_running = (state.rx != nullptr && state.rx->is_running());
            lan_running = (state.lan_engine != nullptr && state.lan_discovery != nullptr);
        }

        if (decision == AutoTransportDecision::OfflineDirectOnly) {
            if (lan_running) {
                stop_lan_channel();
            }
            if (force_restart && rx_running) {
                stop_receive();
                rx_running = false;
            }
            if (rx_running || try_start_receive(ct)) {
                if (force_restart || !rx_running) {
                    write_trace("transport_auto:offline_direct_only");
                }
                set_status_text("离线直连已就绪");
                return;
            }

            // Offline receive failed on this hardware/driver -> fall back to LAN discovery.
            if (!lan_running || force_restart) {
                start_lan_channel();
            }
            write_trace("transport_auto:lan_fallback:unsupported");
            set_status_text("局域网通道已自动启用");
            return;
        }

        if (decision == AutoTransportDecision::DualChannel) {
            if (!lan_running || force_restart) {
                start_lan_channel();
            }
            if (force_restart && rx_running) {
                stop_receive();
                rx_running = false;
            }
            if (has_key) {
                if (!rx_running) {
                    (void)try_start_receive(ct);
                }
                if (force_restart || !rx_running || !lan_running) {
                    write_trace("transport_dual_channel");
                }
                set_status_text("离线直连与局域网双通道已就绪");
            } else {
                if (rx_running) {
                    stop_receive();
                }
                set_status_text("局域网通道已就绪（未配置密钥）");
            }
            return;
        }

        // Auto mode fallback to LAN due to missing key / Bluetooth / WLAN.
        if (rx_running) {
            stop_receive();
        }
        if (!lan_running || force_restart) {
            start_lan_channel();
        }
        const char* reason = "unknown";
        if (decision == AutoTransportDecision::LanFallbackNoKey) reason = "no_key";
        else if (decision == AutoTransportDecision::LanFallbackNoBluetooth) reason = "no_bt";
        else if (decision == AutoTransportDecision::LanFallbackNoWlan) reason = "no_wlan";
        if (force_restart || !lan_running || rx_running) {
            write_trace(std::string("transport_auto:lan_fallback:") + reason);
        }
        set_status_text("局域网通道已自动启用");
    }

    void stop_receive() {
        std::shared_ptr<ShareReceiveEngine> engine;
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            engine = std::move(state.rx);
        }
        if (!engine) return;
        engine->stop();
        engine->dispose();
        set_status_text("后台接收已暂停");
    }

    // ---- Send lifecycle --------------------------------------------------

    void record_send_event(const SendResult& result) {
        std::lock_guard<std::mutex> lk(state_mutex);
        state.send_event_sequence += 1;
        fenxiang::ServiceSendEvent ev;
        ev.sequence = state.send_event_sequence;
        ev.ok = result.ok;
        ev.stage = result.stage;
        ev.error_code = result.error_code;
        ev.sent_files = static_cast<int32_t>(result.file_count);
        ev.total_bytes = result.total_bytes;
        ev.message = result.ok
                         ? ("已发送 " + std::to_string(result.file_count) + " 个文件")
                         : ("发送失败: " + result.error_code.value_or("unknown"));
        state.last_send_event = std::move(ev);
    }

    static fenxiang::ServiceSendSummary to_summary(const SendResult& result) {
        fenxiang::ServiceSendSummary s;
        s.ok = result.ok;
        s.target_summary_hex = result.target_summary_hex;
        s.file_count = static_cast<int32_t>(result.file_count);
        s.total_bytes = result.total_bytes;
        s.dfile_percent100 = result.dfile_percent100;
        s.stage = result.stage;
        s.error_code = result.error_code;
        return s;
    }

    SendResult execute_send(const std::vector<std::string>& files,
                            std::optional<int32_t> accept_timeout_seconds,
                            const CancellationToken& ct) {
        set_sending(true);
        write_trace("tx_start");

        CancellationToken linked = ct.child();
        CancellationToken timer_stop;
        std::thread timeout_thread;
        if (accept_timeout_seconds.has_value() && *accept_timeout_seconds > 0) {
            const int32_t secs = *accept_timeout_seconds;
            timeout_thread = std::thread([secs, linked, timer_stop]() {
                if (!timer_stop.wait_for(std::chrono::seconds(secs))) {
                    linked.cancel();
                }
            });
        }

        auto finish_guard = [&]() {
            timer_stop.cancel();
            if (timeout_thread.joinable()) timeout_thread.join();
            set_sending(false);
        };

        try {
            std::shared_ptr<fenxiang::starriver::StarRiverEngine> lan_engine;
            std::shared_ptr<StarRiverDiscoveryRunner> lan_discovery;
            {
                std::lock_guard<std::mutex> lk(state_mutex);
                lan_engine = state.lan_engine;
                lan_discovery = state.lan_discovery;
            }

            if (lan_engine && lan_discovery) {
                try {
                    auto get_accepting = [&]() {
                        std::vector<fenxiang::starriver::StarRiverPeer> out;
                        for (auto& p : lan_discovery->get_online_peers()) {
                            if (p.accepts) out.push_back(std::move(p));
                        }
                        return out;
                    };

                    auto peers = get_accepting();
                    if (peers.empty()) {
                        lan_discovery->trigger_scan();
                        const auto deadline = std::chrono::steady_clock::now() + LAN_TX_SCAN_WAIT;
                        while (std::chrono::steady_clock::now() < deadline) {
                            if (linked.wait_for(LAN_TX_POLL_INTERVAL)) {
                                throw ServiceEngineError::cancelled();
                            }
                            peers = get_accepting();
                            if (!peers.empty()) break;
                        }
                    }

                    std::optional<fenxiang::starriver::StarRiverPeer> target;
                    for (const auto& p : peers) {
                        if (equals_ignore_ascii_case(p.kind, "phone")) {
                            target = p;
                            break;
                        }
                    }
                    if (!target.has_value() && !peers.empty()) {
                        target = peers.front();
                    }

                    if (target.has_value()) {
                        write_trace("lan_tx_start");
                        set_status_text("正在通过局域网高速发送...");

                        fenxiang::starriver::CancellationToken star_ct;
                        CancellationToken bridge_stop;
                        std::thread bridge([linked, star_ct, bridge_stop]() {
                            while (!bridge_stop.is_cancelled()) {
                                if (linked.is_cancelled()) {
                                    star_ct.cancel();
                                    return;
                                }
                                bridge_stop.wait_for(std::chrono::milliseconds(25));
                            }
                        });

                        fenxiang::starriver::StarRiverSendResult lan_res;
                        try {
                            lan_res = lan_engine->send_files(target->host, target->port,
                                                             target->name, files, star_ct);
                        } catch (...) {
                            bridge_stop.cancel();
                            if (bridge.joinable()) bridge.join();
                            throw;
                        }
                        bridge_stop.cancel();
                        if (bridge.joinable()) bridge.join();

                        SendResult sr;
                        sr.ok = true;
                        sr.file_count = lan_res.sent_files.size();
                        sr.total_bytes = lan_res.total_bytes;
                        sr.dfile_percent100 = true;
                        sr.stage = "lan";

                        record_send_event(sr);
                        write_trace(format_lan_tx_done(lan_res.sent_files.size(),
                                                       lan_res.total_bytes, lan_res.elapsed_ms));
                        UserSessionNotifier::try_notify(
                            "Fenxiang — 发送成功",
                            "已发送 " + std::to_string(lan_res.sent_files.size()) + " 个文件",
                            std::nullopt, false);
                        set_status_text("发送完成");
                        finish_guard();
                        return sr;
                    } else {
                        write_trace("lan_tx_no_peer");
                    }
                } catch (const ServiceEngineError& err) {
                    if (err.is_cancelled()) throw;
                    write_trace("lan_tx_fallback:" + err.type_name());
                } catch (const fenxiang::starriver::StarRiverError& err) {
                    write_trace(std::string("lan_tx_fallback:") + err.exception_name());
                } catch (...) {
                    write_trace("lan_tx_fallback:Exception");
                }
            }

            ShareSendEngine engine(data_dir);
            std::weak_ptr<Impl> weak_self = weak_from_this();
            const SendResult result = engine.send_files(
                config_snapshot(), files, nullptr,
                [weak_self](const std::string& text) {
                    if (auto self = weak_self.lock()) {
                        self->set_status_text(text);
                    }
                },
                linked);

            record_send_event(result);
            write_trace(result.ok ? "tx_done:ok"
                                  : ("tx_done:" + result.stage + ":" +
                                     result.error_code.value_or("failed")));
            UserSessionNotifier::try_notify(
                result.ok ? "Fenxiang — 发送成功" : "Fenxiang — 发送失败",
                result.ok ? ("已发送 " + std::to_string(result.file_count) + " 个文件")
                          : ("阶段 " + result.stage + "，代码 " +
                             result.error_code.value_or("unknown")),
                std::nullopt, false);
            set_status_text(result.ok ? "发送完成"
                                      : ("发送失败: " + result.error_code.value_or("unknown")));
            finish_guard();
            return result;
        } catch (const ServiceEngineError& err) {
            finish_guard();
            if (ct.is_cancelled() && err.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            SendResult failed =
                SendResult::failure({}, files.size(), 0, false, "internal", "internal_error");
            record_send_event(failed);
            write_trace("tx_failed:" + err.type_name());
            set_status_text("发送失败: internal_error");
            return failed;
        } catch (...) {
            finish_guard();
            SendResult failed =
                SendResult::failure({}, files.size(), 0, false, "internal", "internal_error");
            record_send_event(failed);
            write_trace("tx_failed:Exception");
            set_status_text("发送失败: internal_error");
            return failed;
        }
    }

    // ---- Command handlers ------------------------------------------------

    fenxiang::ServiceIpcResponse handle_clear_log() {
        if (clear_trace_log()) {
            fenxiang::ServiceIpcResponse resp;
            resp.ok = true;
            return resp;
        }
        return fenxiang::ServiceIpcResponse::failure("clear_log_failed");
    }

    std::shared_ptr<ModemShareEngine> modem_arc() const {
        std::lock_guard<std::mutex> lk(state_mutex);
        return state.modem;
    }

    std::optional<fenxiang::ModemStatusSnapshot> modem_snapshot() const {
        auto m = modem_arc();
        if (!m) return std::nullopt;
        return m->get_snapshot();
    }

    fenxiang::ServiceIpcResponse handle_status() {
        auto msnap = modem_snapshot();
        fenxiang::ServiceStatusSnapshot snap;
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            state.last_tray_client_seen_utc = std::chrono::steady_clock::now();
            const bool rx_running = state.rx != nullptr && state.rx->is_running();
            const bool lan_running = state.lan_engine != nullptr && state.lan_discovery != nullptr;
            snap.running = rx_running || lan_running;
            snap.sending = state.sending;
            snap.has_key = has_usable_key(state.config);
            snap.status_text = state.status_text;
            snap.save_directory = state.config.save_directory;
            snap.device_name = state.config.device_name;
            snap.received_sequence = state.received_sequence;
            snap.last_received_batch = state.last_received_batch;
            snap.send_event_sequence = state.send_event_sequence;
            snap.last_send_event = state.last_send_event;
            snap.modem = std::move(msnap);
            snap.modem_disconnect_sequence = state.modem_disconnect_sequence;
            snap.last_modem_disconnect = state.last_modem_disconnect;
        }
        fenxiang::ServiceIpcResponse resp;
        resp.ok = true;
        resp.status = std::move(snap);
        return resp;
    }

    std::string effective_device_name() const {
        const auto cfg = config_snapshot();
        if (!trim_copy(cfg.device_name).empty()) return cfg.device_name;
        return computer_name_utf8();
    }

    fenxiang::ServiceIpcResponse handle_modem_connect(const CancellationToken& ct) {
        auto modem = modem_arc();
        if (!modem) return fenxiang::ServiceIpcResponse::failure("modem_unavailable");
        ModemConnectGuard guard(shared_from_this());
        try {
            const auto snap = modem->connect(effective_device_name(), true, ct);
            fenxiang::ServiceIpcResponse resp;
            resp.ok = (snap.state == "connected");
            if (!resp.ok) resp.error = "modem_connect_failed";
            resp.modem = snap;
            return resp;
        } catch (...) {
            return fenxiang::ServiceIpcResponse::failure("modem_connect_failed");
        }
    }

    fenxiang::ServiceIpcResponse handle_modem_disconnect() {
        auto modem = modem_arc();
        if (!modem) return fenxiang::ServiceIpcResponse::failure("modem_unavailable");
        int64_t before_seq = 0;
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            state.last_tray_client_seen_utc = std::chrono::steady_clock::now();
            before_seq = state.modem_disconnect_sequence;
        }
        try {
            const auto snap = modem->disconnect(std::nullopt);
            std::optional<fenxiang::ServiceModemDisconnectEvent> disconnect_ev;
            {
                std::lock_guard<std::mutex> lk(state_mutex);
                if (state.modem_disconnect_sequence > before_seq) {
                    disconnect_ev = state.last_modem_disconnect;
                }
            }
            fenxiang::ServiceIpcResponse resp;
            resp.ok = true;
            resp.modem = snap;
            resp.modem_disconnect = std::move(disconnect_ev);
            return resp;
        } catch (...) {
            return fenxiang::ServiceIpcResponse::failure("modem_disconnect_failed");
        }
    }

    fenxiang::ServiceIpcResponse handle_modem_bind_start(const fenxiang::ServiceIpcRequest& req,
                                                         const CancellationToken& ct) {
        auto modem = modem_arc();
        if (!modem) return fenxiang::ServiceIpcResponse::failure("modem_unavailable");
        const int32_t port = req.modem_target_port.value_or(DEFAULT_MODEM_AUTH_PORT);
        try {
            const auto snap =
                modem->start_pin_bind(req.modem_target_ip, port, effective_device_name(), ct);
            fenxiang::ServiceIpcResponse resp;
            resp.ok = (snap.state == "awaiting_pin");
            if (!resp.ok) resp.error = "modem_bind_start_failed";
            resp.modem = snap;
            return resp;
        } catch (...) {
            return fenxiang::ServiceIpcResponse::failure("modem_bind_start_failed");
        }
    }

    fenxiang::ServiceIpcResponse handle_modem_bind_pin(const fenxiang::ServiceIpcRequest& req,
                                                       const CancellationToken& ct) {
        auto modem = modem_arc();
        if (!modem) return fenxiang::ServiceIpcResponse::failure("modem_unavailable");
        try {
            const auto snap = modem->submit_pin(req.modem_pin.value_or(""), ct);
            fenxiang::ServiceIpcResponse resp;
            resp.ok = (snap.bound && snap.state == "idle");
            if (!resp.ok) resp.error = "modem_bind_pin_failed";
            resp.modem = snap;
            return resp;
        } catch (...) {
            return fenxiang::ServiceIpcResponse::failure("modem_bind_pin_failed");
        }
    }

    fenxiang::ServiceIpcResponse handle_modem_bind_cancel() {
        auto modem = modem_arc();
        if (!modem) return fenxiang::ServiceIpcResponse::failure("modem_unavailable");
        fenxiang::ServiceIpcResponse resp;
        resp.ok = true;
        resp.modem = modem->cancel_pin_bind();
        return resp;
    }

    fenxiang::ServiceIpcResponse handle_modem_unbind() {
        auto modem = modem_arc();
        if (!modem) return fenxiang::ServiceIpcResponse::failure("modem_unavailable");
        try {
            fenxiang::ServiceIpcResponse resp;
            resp.ok = true;
            resp.modem = modem->unbind();
            return resp;
        } catch (...) {
            return fenxiang::ServiceIpcResponse::failure("modem_unbind_failed");
        }
    }

    fenxiang::ServiceIpcResponse handle_reload(const CancellationToken& ct) {
        if (ct.is_cancelled()) return fenxiang::ServiceIpcResponse::failure("internal_error");
        std::lock_guard<std::mutex> gate(radio_gate);
        if (ct.is_cancelled()) return fenxiang::ServiceIpcResponse::failure("internal_error");
        write_trace("reload");
        try {
            stop_receive();
            load_config();
            configure_channels(ct, true);
            fenxiang::ServiceIpcResponse resp;
            resp.ok = true;
            return resp;
        } catch (const ServiceEngineError& err) {
            if (ct.is_cancelled() && err.is_cancelled()) {
                return fenxiang::ServiceIpcResponse::failure("internal_error");
            }
            write_trace("reload_failed:" + err.type_name());
            return fenxiang::ServiceIpcResponse::failure("reload_failed");
        } catch (...) {
            write_trace("reload_failed:Exception");
            return fenxiang::ServiceIpcResponse::failure("reload_failed");
        }
    }

    fenxiang::ServiceIpcResponse handle_discover(const fenxiang::ServiceIpcRequest& req,
                                                 const CancellationToken& ct) {
        if (ct.is_cancelled()) return fenxiang::ServiceIpcResponse::failure("internal_error");
        const int32_t timeout_ms = std::clamp(req.scan_timeout_ms.value_or(8000), 1000, 30000);
        std::lock_guard<std::mutex> gate(radio_gate);
        if (ct.is_cancelled()) return fenxiang::ServiceIpcResponse::failure("internal_error");

        stop_receive();
        fenxiang::ServiceIpcResponse resp;
        try {
            ShareSendEngine engine(data_dir);
            const auto devices =
                engine.discover(config_snapshot(), std::chrono::milliseconds(timeout_ms), ct);
            std::vector<fenxiang::ServiceDiscoveredDevice> out;
            out.reserve(devices.size());
            for (const auto& d : devices) {
                fenxiang::ServiceDiscoveredDevice item;
                item.summary_hex = d.summary_hex;
                item.device_name = d.device_name.value_or("");
                item.has_fe35 = d.has_fe35;
                item.best_rssi_dbm = d.best_rssi_dbm;
                item.seen_count = d.seen_count;
                out.push_back(std::move(item));
            }
            resp.ok = true;
            resp.devices = std::move(out);
        } catch (const ServiceEngineError& err) {
            if (ct.is_cancelled() && err.is_cancelled()) {
                resp = fenxiang::ServiceIpcResponse::failure("internal_error");
            } else {
                write_trace("discover_failed:" + err.type_name());
                resp = fenxiang::ServiceIpcResponse::failure("discover_failed");
            }
        } catch (...) {
            write_trace("discover_failed:Exception");
            resp = fenxiang::ServiceIpcResponse::failure("discover_failed");
        }
        try {
            configure_channels(ct, false);
        } catch (...) {
        }
        return resp;
    }

    fenxiang::ServiceIpcResponse handle_send(const fenxiang::ServiceIpcRequest& req,
                                             const CancellationToken& ct) {
        if (!req.files.has_value() || req.files->empty()) {
            return fenxiang::ServiceIpcResponse::failure("file_invalid");
        }
        if (ct.is_cancelled()) return fenxiang::ServiceIpcResponse::failure("internal_error");
        std::lock_guard<std::mutex> gate(radio_gate);
        if (ct.is_cancelled()) return fenxiang::ServiceIpcResponse::failure("internal_error");

        stop_receive();
        fenxiang::ServiceIpcResponse resp;
        try {
            const SendResult sr = execute_send(*req.files, req.accept_timeout_seconds, ct);
            resp.ok = sr.ok;
            if (!sr.ok) resp.error = sr.error_code;
            resp.send_result = to_summary(sr);
        } catch (const ServiceEngineError& err) {
            if (ct.is_cancelled() && err.is_cancelled()) {
                resp = fenxiang::ServiceIpcResponse::failure("internal_error");
            } else {
                write_trace("tx_failed:" + err.type_name());
                resp = fenxiang::ServiceIpcResponse::failure("internal_error");
            }
        } catch (...) {
            write_trace("tx_failed:Exception");
            resp = fenxiang::ServiceIpcResponse::failure("internal_error");
        }
        try {
            configure_channels(ct, false);
        } catch (...) {
        }
        return resp;
    }

    fenxiang::ServiceIpcResponse handle_enqueue(const fenxiang::ServiceIpcRequest& req) {
        const auto valid = collect_valid_files(req.files);
        if (valid.empty()) {
            return fenxiang::ServiceIpcResponse::failure("file_invalid");
        }
        int64_t generation = 0;
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            for (const auto& p : valid) {
                std::string key = ascii_lower(p);
                if (state.pending_set.insert(std::move(key)).second) {
                    state.pending_paths.push_back(p);
                }
            }
            state.queue_generation += 1;
            generation = state.queue_generation;
        }

        std::weak_ptr<Impl> weak_self = weak_from_this();
        track_worker(std::thread([weak_self, generation]() {
            auto self = weak_self.lock();
            if (!self) return;
            if (self->lifetime.wait_for(SEND_DEBOUNCE)) return;
            std::vector<std::string> batch;
            {
                std::lock_guard<std::mutex> lk(self->state_mutex);
                if (generation != self->state.queue_generation ||
                    self->state.pending_paths.empty()) {
                    return;
                }
                batch.swap(self->state.pending_paths);
                self->state.pending_set.clear();
            }
            std::lock_guard<std::mutex> gate(self->radio_gate);
            if (self->lifetime.is_cancelled()) return;
            self->stop_receive();
            try {
                (void)self->execute_send(batch, std::nullopt, self->lifetime);
            } catch (const ServiceEngineError& err) {
                if (!err.is_cancelled()) {
                    self->write_trace("tx_failed:" + err.type_name());
                }
            } catch (...) {
                self->write_trace("tx_failed:Exception");
            }
            try {
                self->configure_channels(self->lifetime, false);
            } catch (...) {
            }
        }));

        fenxiang::ServiceIpcResponse resp;
        resp.ok = true;
        return resp;
    }

    fenxiang::ServiceIpcResponse handle_request(const fenxiang::ServiceIpcRequest& req,
                                                const CancellationToken& ct) {
        switch (route_command(req.command)) {
            case CommandRoute::Status: return handle_status();
            case CommandRoute::Reload: return handle_reload(ct);
            case CommandRoute::Discover: return handle_discover(req, ct);
            case CommandRoute::Send: return handle_send(req, ct);
            case CommandRoute::EnqueueSend: return handle_enqueue(req);
            case CommandRoute::ClearLog: return handle_clear_log();
            case CommandRoute::ModemConnect: return handle_modem_connect(ct);
            case CommandRoute::ModemDisconnect: return handle_modem_disconnect();
            case CommandRoute::ModemBindStart: return handle_modem_bind_start(req, ct);
            case CommandRoute::ModemBindPin: return handle_modem_bind_pin(req, ct);
            case CommandRoute::ModemBindCancel: return handle_modem_bind_cancel();
            case CommandRoute::ModemUnbind: return handle_modem_unbind();
            case CommandRoute::Unknown:
            default: return fenxiang::ServiceIpcResponse::failure("unknown_command");
        }
    }

    // ---- Network change reconciliation -----------------------------------

    void on_network_changed() {
        fenxiang::radio::invalidate_cache();
        fenxiang::starriver::invalidate_cache();
        const int64_t generation =
            network_change_generation.fetch_add(1, std::memory_order_seq_cst) + 1;
        std::weak_ptr<Impl> weak_self = weak_from_this();
        track_worker(std::thread([weak_self, generation]() {
            auto self = weak_self.lock();
            if (!self) return;
            if (self->lifetime.wait_for(NETWORK_DEBOUNCE)) return;
            if (generation != self->network_change_generation.load(std::memory_order_seq_cst)) {
                return;
            }
            self->reconcile_receive_channel(self->lifetime);
        }));
    }

    void reconcile_receive_channel(const CancellationToken& ct) {
        if (ct.is_cancelled()) return;
        std::lock_guard<std::mutex> gate(radio_gate);
        if (ct.is_cancelled()) return;
        try {
            {
                std::lock_guard<std::mutex> lk(state_mutex);
                if (state.sending) return;
            }
            if (modem_connecting.load(std::memory_order_seq_cst)) {
                deferred_network_change.store(true, std::memory_order_seq_cst);
                return;
            }
            configure_channels(ct, false);
            const std::size_t subnets = active_subnet_count();
            std::shared_ptr<StarRiverDiscoveryRunner> discovery;
            {
                std::lock_guard<std::mutex> lk(state_mutex);
                discovery = state.lan_discovery;
            }
            if (discovery && subnets > 0) {
                discovery->refresh_network_bindings();
                write_trace("lan_discovery_refreshed");
            }
        } catch (const ServiceEngineError& err) {
            if (!(ct.is_cancelled() && err.is_cancelled())) {
                write_trace("rx_reconcile_failed:" + err.type_name());
            }
        } catch (...) {
            write_trace("rx_reconcile_failed:Exception");
        }
    }

    // ---- Main run loop ---------------------------------------------------

    void run(const CancellationToken& ct) {
        write_trace("service_start");
        use_startup_log_path(log_path());

        const std::string exe_path = current_exe_path_utf8();
        if (!trim_copy(exe_path).empty()) {
            std::weak_ptr<Impl> weak_fw = weak_from_this();
            std::thread([weak_fw, exe_path]() {
                const bool synced = ServiceInstaller::ensure_firewall_rules(exe_path);
                if (auto self = weak_fw.lock()) {
                    self->write_trace(synced ? "firewall_sync_ok" : "firewall_sync_skipped");
                }
            }).detach();
        }

        std::unique_ptr<fenxiang::ServiceIpcServer> server;
        std::optional<fenxiang::radio::NetworkChangeWatcher> network_watcher;
        std::thread poll_watcher;
        std::string ipc_path;
        std::exception_ptr run_error;

        try {
            const std::size_t cleaned_routes =
                fenxiang::radio::modem::WindowsModemRouteManager::cleanup_stale_routes();
            if (cleaned_routes > 0) {
                write_trace("modem_stale_routes_cleaned:" + std::to_string(cleaned_routes));
            }
            if (fenxiang::radio::modem::ModemWifiDirectGcClient::
                    restore_dhcp_if_stuck_on_p2p_static_ip()) {
                write_trace("modem_stale_gc_static_ip_restored");
            }
            const std::size_t cleaned_profiles =
                fenxiang::radio::modem::ModemWifiDirectGcClient::cleanup_stale_direct_profiles();
            if (cleaned_profiles > 0) {
                write_trace("modem_stale_direct_profiles_cleaned:" +
                            std::to_string(cleaned_profiles));
            }
            fenxiang::radio::modem::WlanLowLatencyGuard::restore_defaults_on_startup(
                [this](const std::string& tag) { write_trace(tag); });

            const std::string trust_path =
                fenxiang::SharedDataPaths::modem_trust_path(data_dir);
            std::weak_ptr<Impl> weak_self = weak_from_this();
            auto modem = std::make_shared<ModemShareEngine>(
                trust_path, [weak_self](const std::string& tag) {
                    if (auto self = weak_self.lock()) self->write_trace(tag);
                });
            modem->on_session_disconnected([weak_self](ModemSessionSummary summary) {
                if (auto self = weak_self.lock()) {
                    self->on_modem_session_disconnected(summary);
                }
            });
            {
                std::lock_guard<std::mutex> lk(state_mutex);
                state.modem = std::move(modem);
            }

            if (ipc_mode == IPC_MODE_EMBEDDED) {
                ipc_path = wide_to_utf8(
                    (fs::path(utf8_to_wide(data_dir)) / L"service_ipc.json").wstring());
            } else {
                ipc_path = fenxiang::SharedDataPaths::ipc_path(data_dir);
            }
            CancellationToken handler_ct = lifetime;
            server = std::make_unique<fenxiang::ServiceIpcServer>(
                ipc_pipe_name,
                [weak_self, handler_ct](const fenxiang::ServiceIpcRequest& req)
                    -> fenxiang::ServiceIpcResponse {
                    if (auto self = weak_self.lock()) {
                        return self->handle_request(req, handler_ct);
                    }
                    return fenxiang::ServiceIpcResponse::failure("internal_error");
                });
            {
                std::lock_guard<std::mutex> lk(state_mutex);
                state.active_ipc_token = server->token();
            }
            write_ipc_descriptor(ipc_path, server->pipe_name(), server->token(), ipc_mode);
            write_trace("ipc_listening");

            load_config();
            fenxiang::starriver::set_excluded_adapter_ids_provider(
                []() { return fenxiang::radio::get_wwan_adapter_ids(); });
            configure_channels(ct, true);

            network_watcher = fenxiang::radio::NetworkChangeWatcher::start([weak_self]() {
                if (auto self = weak_self.lock()) {
                    self->on_network_changed();
                }
            });
            if (!network_watcher.has_value()) {
                write_trace("network_change_poll_fallback");
                CancellationToken poll_lifetime = lifetime;
                poll_watcher = std::thread([weak_self, poll_lifetime, ct]() {
                    std::string last_sig = subnet_signature();
                    while (!poll_lifetime.is_cancelled() && !ct.is_cancelled()) {
                        if (ct.wait_for(std::chrono::seconds(2))) break;
                        if (poll_lifetime.is_cancelled()) break;
                        fenxiang::starriver::invalidate_cache();
                        const std::string sig = subnet_signature();
                        if (sig != last_sig) {
                            last_sig = sig;
                            if (auto self = weak_self.lock()) {
                                self->on_network_changed();
                            }
                        }
                    }
                });
            }

            ct.wait();
        } catch (...) {
            run_error = std::current_exception();
        }

        lifetime.cancel();
        if (poll_watcher.joinable()) poll_watcher.join();
        network_watcher.reset();
        if (server) {
            server->dispose();
            server.reset();
        }
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            state.active_ipc_token.reset();
        }
        if (!ipc_path.empty()) {
            remove_ipc_descriptor(ipc_path);
        }
        join_workers();
        stop_lan_channel();
        fenxiang::starriver::set_excluded_adapter_ids_provider({});
        stop_receive();

        std::shared_ptr<ModemShareEngine> modem;
        {
            std::lock_guard<std::mutex> lk(state_mutex);
            modem = std::move(state.modem);
        }
        if (modem) {
            try {
                (void)modem->disconnect(std::nullopt);
            } catch (...) {
            }
            modem->dispose();
        }
        write_trace("service_stop");

        if (run_error) {
            try {
                std::rethrow_exception(run_error);
            } catch (const ServiceEngineError& err) {
                if (ct.is_cancelled() && err.is_cancelled()) {
                    return;
                }
                write_trace("service_failed:" + err.type_name());
                throw;
            } catch (const std::exception& ex) {
                write_trace("service_failed:Exception");
                throw ServiceEngineError::io(ex.what());
            }
        }
    }
};

// ---------------------------------------------------------------------------
// BackgroundRunner public forwarding
// ---------------------------------------------------------------------------

BackgroundRunner::BackgroundRunner(const std::string& data_dir,
                                   std::optional<std::string> ipc_pipe_name,
                                   std::string ipc_mode) {
    std::error_code ec;
    fs::path full = fs::absolute(fs::path(utf8_to_wide(data_dir)), ec);
    const std::string resolved_dir = ec ? data_dir : wide_to_utf8(full.wstring());

    fs::create_directories(fs::path(utf8_to_wide(resolved_dir)), ec);
    if (ec) {
        throw ServiceEngineError::io("Failed to create data directory: " + ec.message());
    }
    fs::create_directories(fs::path(utf8_to_wide(resolved_dir)) / L"auth", ec);
    fs::create_directories(fs::path(utf8_to_wide(resolved_dir)) / L"keys", ec);

    std::string pipe = ipc_pipe_name.value_or(
        ipc_mode == IPC_MODE_EMBEDDED ? DEFAULT_EMBEDDED_IPC_PIPE : DEFAULT_SERVICE_IPC_PIPE);
    impl_ = std::make_shared<Impl>(resolved_dir, std::move(pipe), std::move(ipc_mode));
}

BackgroundRunner::~BackgroundRunner() = default;
BackgroundRunner::BackgroundRunner(BackgroundRunner&&) noexcept = default;
BackgroundRunner& BackgroundRunner::operator=(BackgroundRunner&&) noexcept = default;

const std::string& BackgroundRunner::data_dir() const {
    return impl_->data_dir;
}

const std::string& BackgroundRunner::ipc_pipe_name() const {
    return impl_->ipc_pipe_name;
}

std::optional<std::string> BackgroundRunner::ipc_token() const {
    std::lock_guard<std::mutex> lk(impl_->state_mutex);
    return impl_->state.active_ipc_token;
}

void BackgroundRunner::run(const CancellationToken& ct) {
    impl_->run(ct);
}

fenxiang::ServiceIpcResponse BackgroundRunner::handle_request(
    const fenxiang::ServiceIpcRequest& request, const CancellationToken& ct) {
    return impl_->handle_request(request, ct);
}

void BackgroundRunner::on_network_changed() {
    impl_->on_network_changed();
}

void BackgroundRunner::reconcile_receive_channel(const CancellationToken& ct) {
    impl_->reconcile_receive_channel(ct);
}

void BackgroundRunner::set_modem_connecting_for_test(bool connecting) noexcept {
    impl_->modem_connecting.store(connecting, std::memory_order_seq_cst);
    if (!connecting &&
        impl_->deferred_network_change.exchange(false, std::memory_order_seq_cst)) {
        impl_->on_network_changed();
    }
}

bool BackgroundRunner::is_modem_connecting_for_test() const noexcept {
    return impl_->modem_connecting.load(std::memory_order_seq_cst);
}

bool BackgroundRunner::is_deferred_network_change_for_test() const noexcept {
    return impl_->deferred_network_change.load(std::memory_order_seq_cst);
}

void ServiceBackgroundRunner::run(const CancellationToken& ct) {
    const std::string data_dir = fenxiang::SharedDataPaths::ensure_created(
        fenxiang::SharedDataPaths::default_program_data_dir());
    BackgroundRunner runner(data_dir, std::nullopt, IPC_MODE_SERVICE);
    runner.run(ct);
}

}  // namespace service
}  // namespace fenxiang
