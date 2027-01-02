#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "fenxiang/lan/discovery_service.h"

#include "fenxiang/lan/error.h"
#include "fenxiang/lan/subnet_enumerator.h"
#include "lan_internal.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace fenxiang {
namespace lan {

namespace detail {

struct DiscoveryServiceState {
    std::string local_device_id;
    std::string local_device_name;
    int32_t port = 0;

    std::mutex running_mutex;
    bool running = false;
    SOCKET socket = INVALID_SOCKET;
    std::thread receive_thread;
    std::thread broadcast_thread;

    std::atomic<bool> cancel{false};
    std::atomic<bool> disposed{false};
    std::atomic<int32_t> message_id{0};

    std::mutex cv_mutex;
    std::condition_variable cv;

    std::mutex peers_mutex;
    std::unordered_map<std::string, LanDiscoveredPeer> peers;

    std::mutex last_unicast_mutex;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> last_unicast_replies;

    std::mutex local_addr_mutex;
    std::unordered_set<std::string> local_addresses;

    std::mutex handler_mutex;
    std::function<void()> peers_changed_handler;
};

}  // namespace detail

namespace {

constexpr int64_t kBroadcastIntervalMilliseconds = 900;
constexpr int64_t kUnicastReplyIntervalMilliseconds = 1500;
constexpr int64_t kPeerLifetimeSeconds = 8;
constexpr int64_t kUnicastReplyPruneSeconds = 60;

bool ensure_wsa_startup() {
    static const bool ok = [] {
        WSADATA data{};
        return ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ok;
}

std::string wsa_error_string(int error) {
    return "WSA error " + std::to_string(error);
}

std::unordered_set<std::string> collect_local_addresses() {
    std::unordered_set<std::string> addresses;
    for (const LanInterfaceInfo& ni : get_physical_lan_interfaces()) {
        addresses.insert(ni.local_address);
    }
    return addresses;
}

bool is_local_address(const std::shared_ptr<detail::DiscoveryServiceState>& state,
                      const std::string& ip) {
    std::lock_guard<std::mutex> lk(state->local_addr_mutex);
    return state->local_addresses.count(ip) != 0;
}

void notify_peers_changed(const std::shared_ptr<detail::DiscoveryServiceState>& state) {
    std::function<void()> handler;
    {
        std::lock_guard<std::mutex> lk(state->handler_mutex);
        handler = state->peers_changed_handler;
    }
    if (handler) handler();
}

void update_peer(const std::shared_ptr<detail::DiscoveryServiceState>& state,
                 const LanDiscoveredPeer& peer) {
    bool changed = false;
    {
        std::lock_guard<std::mutex> lk(state->peers_mutex);
        auto it = state->peers.find(peer.device_id);
        if (it == state->peers.end()) {
            changed = true;
        } else {
            const LanDiscoveredPeer& existing = it->second;
            changed = existing.device_name != peer.device_name ||
                      existing.wlan_ip != peer.wlan_ip || existing.port != peer.port ||
                      existing.device_type != peer.device_type ||
                      existing.capability_bits != peer.capability_bits;
        }
        state->peers[peer.device_id] = peer;
    }
    if (changed) notify_peers_changed(state);
}

void remove_expired_peers(const std::shared_ptr<detail::DiscoveryServiceState>& state) {
    auto now = std::chrono::system_clock::now();
    bool removed_any = false;
    {
        std::lock_guard<std::mutex> lk(state->peers_mutex);
        for (auto it = state->peers.begin(); it != state->peers.end();) {
            if (now - it->second.last_seen_utc > std::chrono::seconds(kPeerLifetimeSeconds)) {
                it = state->peers.erase(it);
                removed_any = true;
            } else {
                ++it;
            }
        }
    }
    if (removed_any) notify_peers_changed(state);
}

void prune_unicast_replies(const std::shared_ptr<detail::DiscoveryServiceState>& state) {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lk(state->last_unicast_mutex);
    for (auto it = state->last_unicast_replies.begin(); it != state->last_unicast_replies.end();) {
        if (now - it->second > std::chrono::seconds(kUnicastReplyPruneSeconds)) {
            it = state->last_unicast_replies.erase(it);
        } else {
            ++it;
        }
    }
}

bool try_reserve_unicast_reply(const std::shared_ptr<detail::DiscoveryServiceState>& state,
                               const std::string& address) {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lk(state->last_unicast_mutex);
    auto it = state->last_unicast_replies.find(address);
    if (it != state->last_unicast_replies.end()) {
        if (now - it->second < std::chrono::milliseconds(kUnicastReplyIntervalMilliseconds)) {
            return false;
        }
    }
    state->last_unicast_replies[address] = now;
    return true;
}

uint16_t next_message_id(const std::shared_ptr<detail::DiscoveryServiceState>& state) {
    int32_t next = state->message_id.fetch_add(1) + 1;
    return static_cast<uint16_t>(next);
}

std::optional<std::string> find_local_address_on_same_subnet(const std::string& remote_address) {
    std::optional<std::array<uint8_t, 4>> remote = detail::parse_ipv4_octets(remote_address);
    if (!remote.has_value()) return std::nullopt;

    for (const LanInterfaceInfo& ni : get_physical_lan_interfaces()) {
        std::optional<std::array<uint8_t, 4>> local = detail::parse_ipv4_octets(ni.local_address);
        std::optional<std::array<uint8_t, 4>> mask = detail::parse_ipv4_octets(ni.subnet_mask);
        if (!local.has_value() || !mask.has_value()) continue;

        bool same_subnet = true;
        for (size_t i = 0; i < 4; i++) {
            if (((*local)[i] & (*mask)[i]) != ((*remote)[i] & (*mask)[i])) {
                same_subnet = false;
                break;
            }
        }
        if (same_subnet) return ni.local_address;
    }
    return std::nullopt;
}

void receive_loop(std::shared_ptr<detail::DiscoveryServiceState> state, SOCKET sock) {
    std::vector<uint8_t> buf(65535);
    while (!state->cancel.load()) {
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(sock, &readfds);
        timeval tv{0, 100000};  // 100 ms poll so the cancel flag is observed promptly.
        int sel = ::select(0, &readfds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;

        sockaddr_in remote{};
        int remote_len = sizeof(remote);
        int n = ::recvfrom(sock, reinterpret_cast<char*>(buf.data()),
                           static_cast<int>(buf.size()), 0,
                           reinterpret_cast<sockaddr*>(&remote), &remote_len);
        if (n <= 0) continue;

        char ip_buf[INET_ADDRSTRLEN];
        const char* ip_cstr = ::inet_ntop(AF_INET, &remote.sin_addr, ip_buf, sizeof(ip_buf));
        if (ip_cstr == nullptr) continue;
        std::string remote_ip(ip_cstr);

        std::vector<uint8_t> datagram(buf.begin(), buf.begin() + n);
        std::optional<ParsedDiscover> parsed = try_parse_discover_packet(datagram, remote_ip);
        if (!parsed.has_value()) continue;

        if (parsed->is_confirmable) {
            std::vector<uint8_t> ack = build_ack_packet(parsed->message_id);
            ::sendto(sock, reinterpret_cast<const char*>(ack.data()),
                     static_cast<int>(ack.size()), 0,
                     reinterpret_cast<const sockaddr*>(&remote), remote_len);
        }

        LanDiscoveredPeer peer = parsed->peer;
        if (peer.device_id == state->local_device_id) continue;
        if (is_local_address(state, remote_ip)) continue;

        update_peer(state, peer);

        if (!try_reserve_unicast_reply(state, remote_ip)) continue;

        std::optional<std::string> local_address = find_local_address_on_same_subnet(remote_ip);
        if (!local_address.has_value()) continue;

        DiscoverOptions options;
        options.listen_port = state->port;
        options.announce_mode = false;
        std::vector<uint8_t> response;
        try {
            response = build_discover_packet(state->local_device_id, state->local_device_name,
                                             *local_address, next_message_id(state), options);
        } catch (...) {
            continue;
        }

        sockaddr_in dest{};
        dest.sin_family = AF_INET;
        dest.sin_port = htons(static_cast<u_short>(state->port));
        if (::inet_pton(AF_INET, remote_ip.c_str(), &dest.sin_addr) != 1) continue;
        ::sendto(sock, reinterpret_cast<const char*>(response.data()),
                 static_cast<int>(response.size()), 0,
                 reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
    }
}

void broadcast_loop(std::shared_ptr<detail::DiscoveryServiceState> state, SOCKET sock) {
    while (!state->cancel.load()) {
        {
            std::unordered_set<std::string> addresses = collect_local_addresses();
            std::lock_guard<std::mutex> lk(state->local_addr_mutex);
            state->local_addresses = std::move(addresses);
        }

        for (const LanInterfaceInfo& ni : get_physical_lan_interfaces()) {
            std::vector<uint8_t> packet;
            try {
                packet = build_discover_packet(state->local_device_id, state->local_device_name,
                                               ni.local_address, next_message_id(state),
                                               DiscoverOptions{});
            } catch (...) {
                continue;
            }

            sockaddr_in dest{};
            dest.sin_family = AF_INET;
            dest.sin_port = htons(static_cast<u_short>(state->port));
            if (::inet_pton(AF_INET, ni.broadcast_address.c_str(), &dest.sin_addr) != 1) continue;
            ::sendto(sock, reinterpret_cast<const char*>(packet.data()),
                     static_cast<int>(packet.size()), 0,
                     reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
        }

        remove_expired_peers(state);
        prune_unicast_replies(state);

        std::unique_lock<std::mutex> lk(state->cv_mutex);
        state->cv.wait_for(lk, std::chrono::milliseconds(kBroadcastIntervalMilliseconds),
                           [&] { return state->cancel.load(); });
    }
}

}  // namespace

LanCoapDiscoveryService::LanCoapDiscoveryService(std::string local_device_id,
                                                 std::string local_device_name, int32_t port)
    : state_(std::make_shared<detail::DiscoveryServiceState>()) {
    if (detail::trim(local_device_id).empty()) {
        throw argument_error("Value cannot be null or whitespace.", "localDeviceId");
    }
    if (detail::trim(local_device_name).empty()) {
        throw argument_error("Value cannot be null or whitespace.", "localDeviceName");
    }
    if (port < 1 || port > 65535) {
        throw argument_out_of_range_error("The port must be between 1 and 65535.", "port",
                                          std::to_string(port));
    }

    state_->local_device_id = std::move(local_device_id);
    state_->local_device_name = std::move(local_device_name);
    state_->port = port;

    std::random_device rd;
    state_->message_id.store(1 + static_cast<int32_t>(rd() % 65534));
}

LanCoapDiscoveryService::~LanCoapDiscoveryService() {
    if (!state_->disposed.exchange(true)) {
        stop();
    }
}

void LanCoapDiscoveryService::set_peers_changed_handler(std::function<void()> handler) {
    std::lock_guard<std::mutex> lk(state_->handler_mutex);
    state_->peers_changed_handler = std::move(handler);
}

void LanCoapDiscoveryService::start() {
    if (state_->disposed.load()) {
        throw object_disposed_error(
            "Cannot access a disposed object.\nObject name: 'LanCoapDiscoveryService'.");
    }
    {
        std::lock_guard<std::mutex> lk(state_->running_mutex);
        if (state_->running) return;
    }

    if (!ensure_wsa_startup()) {
        throw socket_error("WSAStartup failed.");
    }

    SOCKET sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) {
        throw socket_error("socket() failed: " + wsa_error_string(::WSAGetLastError()));
    }

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = INADDR_ANY;
    bind_addr.sin_port = htons(static_cast<u_short>(state_->port));
    if (::bind(sock, reinterpret_cast<sockaddr*>(&bind_addr), sizeof(bind_addr)) == SOCKET_ERROR) {
        int error = ::WSAGetLastError();
        ::closesocket(sock);
        throw socket_error("bind() failed: " + wsa_error_string(error));
    }

    BOOL broadcast = TRUE;
    if (::setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&broadcast),
                     sizeof(broadcast)) == SOCKET_ERROR) {
        int error = ::WSAGetLastError();
        ::closesocket(sock);
        throw socket_error("setsockopt(SO_BROADCAST) failed: " + wsa_error_string(error));
    }

    u_long mode = 1;
    ::ioctlsocket(sock, FIONBIO, &mode);

    std::unique_lock<std::mutex> lk(state_->running_mutex);
    if (state_->disposed.load()) {
        lk.unlock();
        ::closesocket(sock);
        throw object_disposed_error(
            "Cannot access a disposed object.\nObject name: 'LanCoapDiscoveryService'.");
    }
    if (state_->running) {
        lk.unlock();
        ::closesocket(sock);
        return;
    }

    state_->socket = sock;
    state_->running = true;
    state_->cancel = false;

    {
        std::unordered_set<std::string> addresses = collect_local_addresses();
        std::lock_guard<std::mutex> al(state_->local_addr_mutex);
        state_->local_addresses = std::move(addresses);
    }

    state_->receive_thread = std::thread(receive_loop, state_, sock);
    state_->broadcast_thread = std::thread(broadcast_loop, state_, sock);
}

void LanCoapDiscoveryService::stop() {
    SOCKET sock = INVALID_SOCKET;
    {
        std::unique_lock<std::mutex> lk(state_->running_mutex);
        if (!state_->running) return;
        state_->running = false;
        state_->cancel = true;
        sock = state_->socket;
        state_->socket = INVALID_SOCKET;
    }

    state_->cv.notify_all();
    if (state_->receive_thread.joinable()) state_->receive_thread.join();
    if (state_->broadcast_thread.joinable()) state_->broadcast_thread.join();
    if (sock != INVALID_SOCKET) ::closesocket(sock);
}

std::vector<LanDiscoveredPeer> LanCoapDiscoveryService::get_peers_snapshot() const {
    std::vector<LanDiscoveredPeer> out;
    {
        std::lock_guard<std::mutex> lk(state_->peers_mutex);
        out.reserve(state_->peers.size());
        for (const auto& entry : state_->peers) {
            out.push_back(entry.second);
        }
    }
    std::sort(out.begin(), out.end(), [](const LanDiscoveredPeer& a, const LanDiscoveredPeer& b) {
        return a.last_seen_utc > b.last_seen_utc;
    });
    return out;
}

}  // namespace lan
}  // namespace fenxiang
