#pragma once

// Must be included AFTER <winsock2.h>, <ws2tcpip.h>, <mstcpip.h>, <windows.h>, <bcrypt.h>.

#include "fenxiang/service/modem_share_engine.h"

#include "fenxiang/modem/dmodem_protocol.h"
#include "fenxiang/modem/error.h"
#include "fenxiang/modem/modem_crypto.h"
#include "fenxiang/modem/softbus_modem_framing.h"
#include "fenxiang/modem/trust_store.h"
#include "fenxiang/radio/modem/modem_radio.h"
#include "fenxiang/radio/modem/rfcomm_client.h"
#include "fenxiang/radio/modem/route_manager.h"
#include "fenxiang/radio/modem/wifi_direct_gc.h"
#include "fenxiang/radio/modem/wifi_direct_go.h"
#include "fenxiang/radio/modem/wlan_low_latency.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace fenxiang {
namespace service {
namespace modem_internal {

inline constexpr int32_t LOCAL_AUTH_PORT = 39778;
inline constexpr int32_t LOCAL_SESSION_PORT = 40742;
inline constexpr int32_t LOCAL_PROXY_PORT = 40743;
inline constexpr int32_t LOCAL_P2P_AUTH_PORT = 40744;
inline constexpr int32_t LOCAL_ACCESS_USER_SK_ID = 2;
inline constexpr const char* DM_VERSION = "5.1.4";
inline constexpr const char* DEFAULT_PKG_NAME = "dmodem";
inline constexpr const char* DEFAULT_ACCOUNT_ID = "ohosAnonymousUid";
inline constexpr int64_t DEFAULT_TOKEN_ID = 100001;
inline constexpr int32_t DEFAULT_USER_ID = 100;
inline constexpr const char* GO_BIND_ADDRESS_TEXT = "192.168.137.1";
inline constexpr uint32_t TDC_KEEPALIVE_TIME_SECS = 20;
inline constexpr uint32_t TDC_KEEPALIVE_INTERVAL_SECS = 5;
inline constexpr uint32_t TDC_KEEPALIVE_RETRIES = 4;

// ---- Basic utilities ------------------------------------------------------

bool ensure_wsa_startup();
std::string trim_copy(const std::string& s);
const char* csharp_bool(bool value) noexcept;
std::string machine_name();
std::vector<uint8_t> random_bytes(std::size_t length);
int32_t random_i32_range(int32_t start, int32_t end);
int64_t random_i64_range(int64_t start, int64_t end);
int64_t now_ms();

std::string hex_lower(const uint8_t* data, std::size_t len);
std::string hex_lower(const std::vector<uint8_t>& bytes);
std::string hex_upper(const uint8_t* data, std::size_t len);
std::string hex_upper(const std::vector<uint8_t>& bytes);
std::vector<uint8_t> decode_hex(const std::string& text);

std::string base64_encode(const std::vector<uint8_t>& data);
std::vector<uint8_t> base64_decode(const std::string& text);

std::vector<uint8_t> compute_sha256_bytes(const uint8_t* data, std::size_t len);
std::string compute_sha256_lower_hex(const std::string& text);

std::optional<std::string> try_parse_ipv4_canon(const std::string& text);

// ---- Ordered JSON builder & minimal parser --------------------------------

struct J {
    enum class Tag { Str, Int, Bool, Raw };
    Tag tag = Tag::Str;
    std::string str_val;
    int64_t int_val = 0;
    bool bool_val = false;

    static J s(std::string v) {
        J j;
        j.tag = Tag::Str;
        j.str_val = std::move(v);
        return j;
    }
    static J i(int64_t v) {
        J j;
        j.tag = Tag::Int;
        j.int_val = v;
        return j;
    }
    static J b(bool v) {
        J j;
        j.tag = Tag::Bool;
        j.bool_val = v;
        return j;
    }
    static J raw(std::string v) {
        J j;
        j.tag = Tag::Raw;
        j.str_val = std::move(v);
        return j;
    }
};

std::string j_obj(const std::vector<std::pair<std::string, J>>& items);
std::string decode_null_trimmed_utf8(const std::vector<uint8_t>& bytes);
std::optional<std::string> try_get_json_string(const std::string& json, const char* prop);
std::optional<int32_t> try_get_json_int32(const std::string& json, const char* prop);
std::optional<int32_t> try_get_msg_type(const std::vector<uint8_t>& payload);
bool is_heartbeat(const std::vector<uint8_t>& payload);

// ---- Error mapping & tracing ----------------------------------------------

std::string describe_error_for_trace(const ServiceEngineError& err);
std::string describe_connect_error_for_trace(const ServiceEngineError& err);
std::string describe_br_close(const fenxiang::radio::modem::RfcommError& err);

ServiceEngineError map_modem_error(const fenxiang::modem::ModemError& err);
ServiceEngineError map_rfcomm_error(const fenxiang::radio::modem::RfcommError& err);
ServiceEngineError map_go_error(const fenxiang::radio::modem::GoError& err);
ServiceEngineError map_gc_error(const fenxiang::radio::modem::GcError& err);

void delay_ct(std::chrono::milliseconds duration, const CancellationToken& ct);

// Bridges service::CancellationToken into radio::modem::CancelToken cleanly.
struct CancelBridge {
    fenxiang::radio::modem::CancelToken radio_token;
    std::atomic<bool> stop{false};
    std::thread watcher;

    explicit CancelBridge(const CancellationToken& ct);
    ~CancelBridge();

    CancelBridge(const CancelBridge&) = delete;
    CancelBridge& operator=(const CancelBridge&) = delete;
};

// ---- Socket & framing primitives ------------------------------------------

class SharedTcpSocket {
public:
    explicit SharedTcpSocket(SOCKET s = INVALID_SOCKET) noexcept;
    ~SharedTcpSocket();

    SharedTcpSocket(const SharedTcpSocket&) = delete;
    SharedTcpSocket& operator=(const SharedTcpSocket&) = delete;

    SOCKET get() const noexcept;
    bool is_valid() const noexcept;
    bool is_shutdown() const noexcept;
    void shutdown() noexcept;
    void close_now() noexcept;
    std::optional<std::string> local_ipv4_string() const;

private:
    std::atomic<SOCKET> sock_{INVALID_SOCKET};
    std::atomic<bool> shutdown_called_{false};
    mutable std::mutex close_mutex_;
};

enum class StreamReadStatus { Ok, Eof, Cancelled, IoError };

struct StreamReadResult {
    StreamReadStatus status = StreamReadStatus::Ok;
    int32_t wsa_error = 0;

    std::string describe_close() const;
};

void configure_modem_tcp_keepalive(SOCKET s);

std::shared_ptr<SharedTcpSocket> connect_tcp_with_timeout(
    const std::string& target_ip, int32_t target_port, std::chrono::milliseconds timeout,
    const std::optional<std::string>& local_bind_ip, const CancellationToken& ct,
    const char*& out_stage);

std::shared_ptr<SharedTcpSocket> bind_tcp_listener(int32_t port, int32_t& out_wsa_error);

std::shared_ptr<SharedTcpSocket> accept_tcp_nonblocking(SharedTcpSocket& listener,
                                                        const CancellationToken& ct,
                                                        std::optional<std::string>* out_peer_ip = nullptr);

void send_raw_ct(SharedTcpSocket& sock, const uint8_t* data, std::size_t len,
                 const CancellationToken& ct);

StreamReadResult read_exact_ct(SharedTcpSocket& sock, uint8_t* buffer, std::size_t len,
                               const CancellationToken& ct);

bool read_exact_timeout_ct(SharedTcpSocket& sock, uint8_t* buffer, std::size_t len,
                           std::chrono::milliseconds timeout, const CancellationToken& ct);

struct ConnFrame {
    int32_t module = 0;
    int64_t seq = 0;
    int32_t flag = 0;
    std::vector<uint8_t> payload;
};

void send_conn_frame_writer(SharedTcpSocket& sock, int32_t module, int64_t seq, int32_t flag,
                            const std::vector<uint8_t>& payload, const CancellationToken& ct);

void send_dm_msg(SharedTcpSocket& sock, int64_t seq, const std::string& body,
                 const CancellationToken& ct);

std::optional<ConnFrame> read_conn_frame_timed(SharedTcpSocket& sock,
                                               std::optional<std::chrono::milliseconds> timeout,
                                               const CancellationToken& ct);

std::optional<ConnFrame> read_next_dm_msg(SharedTcpSocket& sock,
                                          std::chrono::milliseconds timeout,
                                          const CancellationToken& ct);

std::pair<std::optional<ConnFrame>, std::optional<std::string>> read_conn_frame_detailed(
    SharedTcpSocket& sock, const CancellationToken& ct);

// ---- BgGroup / RemoteCallbackSlot / TdcChannel / InboundSoftBusServer -----

struct BgGroup {
    CancellationToken cancel;
    std::vector<std::thread> threads;
    bool armed = true;

    BgGroup() = default;
    ~BgGroup();

    BgGroup(const BgGroup&) = delete;
    BgGroup& operator=(const BgGroup&) = delete;

    void push(std::thread t);
    void transfer_to(BgGroup& dst) noexcept;
    void stop_and_join();
};

class RemoteCallbackSlot {
public:
    void set(std::function<void()> callback);
    void invoke() const;

private:
    mutable std::mutex mutex_;
    std::function<void()> callback_;
};

class TdcChannel {
public:
    static std::shared_ptr<TdcChannel> open(
        const std::vector<uint8_t>& lnn_session_key, int32_t auth_seq,
        const std::string& local_uuid, const std::string& session_name,
        const std::string& channel_name, const std::string& target_ip, int32_t target_port,
        int32_t route_type, uint32_t open_flags,
        const std::optional<std::string>& local_bind_ip,
        const ModemShareEngine::TraceCallback& trace, const CancellationToken& ct);

    bool is_open() const noexcept;
    std::optional<std::string> last_read_close_reason() const;

    void send_bytes(const std::vector<uint8_t>& plain_payload, const CancellationToken& ct);
    std::optional<std::vector<uint8_t>> read_bytes(const CancellationToken& ct);

    void shutdown();
    void dispose();
    ~TdcChannel();

private:
    TdcChannel(std::shared_ptr<SharedTcpSocket> socket, std::vector<uint8_t> channel_key,
               std::string channel_name, ModemShareEngine::TraceCallback trace);

    void trace_tag(const std::string& tag) const;

    std::shared_ptr<SharedTcpSocket> socket_;
    std::mutex write_mutex_;
    std::mutex read_mutex_;
    std::vector<uint8_t> channel_key_;
    std::string channel_name_;
    ModemShareEngine::TraceCallback trace_;
    std::atomic<int32_t> tx_seq_{0};
    std::atomic<bool> is_open_{true};
    mutable std::mutex close_reason_mutex_;
    std::optional<std::string> last_read_close_reason_;
};

class InboundSoftBusServer {
public:
    InboundSoftBusServer(std::string local_uuid, ModemShareEngine::TraceCallback trace);
    ~InboundSoftBusServer();

    InboundSoftBusServer(const InboundSoftBusServer&) = delete;
    InboundSoftBusServer& operator=(const InboundSoftBusServer&) = delete;

    void start();
    void attach_auth(int32_t auth_seq, const std::vector<uint8_t>& lnn_key);
    void stop();

private:
    void trace_tag(const std::string& tag) const;

    std::string local_uuid_;
    ModemShareEngine::TraceCallback trace_;
    CancellationToken cancel_;
    std::atomic<bool> started_{false};
    std::atomic<int32_t> auth_seq_{0};
    std::mutex key_mutex_;
    std::optional<std::vector<uint8_t>> lnn_key_;
    std::atomic<std::size_t> accept_logged_{0};
    std::atomic<std::size_t> rx_logged_{0};
    std::mutex listeners_mutex_;
    std::vector<std::shared_ptr<SharedTcpSocket>> sockets_;
    std::vector<std::thread> accept_threads_;
    std::vector<std::thread> client_threads_;
};

// ---- Session structures ---------------------------------------------------

struct VerifyP2pReply {
    std::optional<std::string> p2p_ip;
    int32_t p2p_port = 0;
    int32_t err_code = 0;
};

struct ActiveBindSession {
    std::shared_ptr<SharedTcpSocket> tcp;
    std::string peer_ip;
    int32_t peer_port = 0;
    std::string local_udid;
    std::string local_device_name;
    int32_t logical_session_id = 0;
    std::string peer_network_id;
    std::string peer_device_name;

    void dispose() noexcept;
};

struct ActiveModemSession {
    std::string transport_mode;
    std::string local_p2p_ip;
    std::string local_p2p_mac;
    int32_t p2p_interface_index = 0;
    std::string p2p_interface_name;
    std::string peer_p2p_ip;
    std::optional<fenxiang::modem::ModemCellularNetInfo> cell_info;
    std::unique_ptr<fenxiang::radio::modem::ModemWifiDirectGoHost> go_host;
    std::unique_ptr<fenxiang::radio::modem::ModemWifiDirectGcClient> gc_client;
    std::vector<uint8_t> derived_key;
    int32_t auth_seq = 0;
    std::function<int64_t()> next_br_conn_seq;
    std::unique_ptr<InboundSoftBusServer> inbound;
    std::shared_ptr<fenxiang::radio::modem::BluetoothRfcommClient> br_client;
    std::shared_ptr<SharedTcpSocket> lan_stream;
    std::shared_ptr<SharedTcpSocket> p2p_auth_stream;
    std::shared_ptr<TdcChannel> ch_manual;
    std::shared_ptr<TdcChannel> ch_signal;
    std::shared_ptr<TdcChannel> ch_user;
    BgGroup bg_group;
    std::shared_ptr<RemoteCallbackSlot> remote_callback;
    std::mutex low_latency_mutex;
    std::optional<fenxiang::radio::modem::WlanLowLatencyGuard> low_latency_guard;

    void attach_low_latency_guard(
        std::optional<fenxiang::radio::modem::WlanLowLatencyGuard> guard);
    void release_low_latency_guard();
    ~ActiveModemSession();
};

struct DModemHandshakeResult {
    std::shared_ptr<TdcChannel> ch_manual;
    std::shared_ptr<TdcChannel> ch_signal;
    std::shared_ptr<TdcChannel> ch_user;
    std::optional<fenxiang::modem::ModemCellularNetInfo> cell_info;
    std::shared_ptr<RemoteCallbackSlot> remote_callback;
};

struct EngineState {
    std::string state = "idle";
    std::string transport_mode;
    std::string local_p2p_ip;
    std::string peer_p2p_ip;
    std::string peer_device_name;
    std::string dns_summary;
    int32_t mtu = 0;
    int64_t base_rx_bytes = 0;
    int64_t base_tx_bytes = 0;
    int64_t last_observed_rx_delta = 0;
    int64_t last_observed_tx_delta = 0;
    std::optional<std::chrono::steady_clock::time_point> connected_at;
    bool has_baseline_counters = false;
    std::string message = "未连接";
};

// ---- Protocol payload builders & parsers ----------------------------------

std::string build_device_id_json_impl(const std::string& te_cmd, const std::string& local_uuid,
                                      const std::string& local_udid, const std::string& local_ip,
                                      int32_t local_user_id, int32_t peer_access_user_sk_id,
                                      const std::vector<uint8_t>& derived_key,
                                      const std::string& local_account_id);

std::string build_device_info_json_impl(
    int32_t code, const std::string& local_device_name, const std::string& local_udid,
    const std::string& local_uuid, const std::string& local_network_id,
    const std::string& local_ip, const std::string& local_account_id, int32_t local_user_id,
    const std::string& bt_mac, const std::string& p2p_mac, const std::string& hml_mac);

bool verify_normalized_data_true_impl(const std::vector<uint8_t>& derived_key,
                                      const std::string& reply_json);

bool handle_p2p_link_reply(const std::vector<uint8_t>& derived_key,
                           const std::vector<uint8_t>& body,
                           modem_share_helpers::WaitCell<std::string>& cell);

std::optional<fenxiang::modem::P2pGoOffer> handle_p2p_go_offer_reply(
    const std::vector<uint8_t>& derived_key, const std::vector<uint8_t>& body,
    modem_share_helpers::WaitCell<fenxiang::modem::P2pGoOffer>& cell);

std::optional<VerifyP2pReply> handle_verify_p2p_reply(const std::vector<uint8_t>& derived_key,
                                                      const std::vector<uint8_t>& body,
                                                      modem_share_helpers::WaitCell<VerifyP2pReply>& cell);

std::optional<std::vector<uint8_t>> read_next_auth_data_with_timeout(
    SharedTcpSocket& reader, uint32_t expected_data_type, std::optional<int32_t> expected_module,
    std::chrono::milliseconds timeout, const CancellationToken& ct);

void try_send_br_p2p_disconnect(fenxiang::radio::modem::BluetoothRfcommClient& br_client,
                                const std::vector<uint8_t>& derived_key, int32_t auth_seq,
                                const std::string& local_mac, std::atomic<int64_t>& conn_tx_seq);

}  // namespace modem_internal

// ---- ModemShareEngine::Impl -----------------------------------------------

struct ModemShareEngine::Impl : public std::enable_shared_from_this<ModemShareEngine::Impl> {
    fenxiang::modem::ModemTrustStore trust_store;
    TraceCallback trace_cb;
    fenxiang::radio::modem::WindowsModemRouteManager route_manager;
    std::mutex op_lock;
    mutable std::mutex state_mutex;
    mutable modem_internal::EngineState state;
    std::mutex bind_mutex;
    std::unique_ptr<modem_internal::ActiveBindSession> bind_session;
    std::mutex active_mutex;
    std::unique_ptr<modem_internal::ActiveModemSession> active_session;
    std::mutex handlers_mutex;
    std::vector<SessionDisconnectedCallback> disconnected_handlers;
    std::atomic<bool> disposed{false};

    Impl(const std::string& trust_file_path, TraceCallback trace);
    ~Impl();

    void trace(const std::string& tag) const;
    void set_state(const std::string& state_val, const std::string& transport_mode,
                   const std::string& peer_p2p_ip, const std::string& dns_summary, int32_t mtu,
                   const std::string& message);
    void throw_if_disposed() const;
    void dispose_bind_session();
    ModemStatusSnapshot get_snapshot() const;

    ModemStatusSnapshot start_pin_bind(const std::optional<std::string>& peer_ip,
                                       int32_t peer_port, const std::string& local_device_name,
                                       const CancellationToken& ct);
    ModemStatusSnapshot submit_pin(const std::string& pin_code, const CancellationToken& ct);
    ModemStatusSnapshot cancel_pin_bind();
    ModemStatusSnapshot unbind();

    ModemStatusSnapshot connect(const std::string& local_device_name, bool apply_system_route,
                                const CancellationToken& ct);
    ModemStatusSnapshot disconnect(const std::optional<std::string>& reason);
    void disconnect_internal(const std::optional<std::string>& reason);
    void tear_down_session(std::unique_ptr<modem_internal::ActiveModemSession> session,
                           bool send_deactivate);
    void dispose();

    std::unique_ptr<modem_internal::ActiveModemSession> try_connect_via_transport(
        bool use_br, std::unique_ptr<fenxiang::radio::modem::ModemWifiDirectGoHost> go_host,
        const fenxiang::radio::modem::ModemGoInfo& go_info,
        const fenxiang::modem::ModemTrustState& trust, const std::string& local_device_name,
        const std::vector<uint8_t>& derived_key, const std::string& local_uuid,
        const std::string& local_network_id, const CancellationToken& ct);

    std::unique_ptr<modem_internal::ActiveModemSession> try_connect_as_gc_via_br(
        const fenxiang::modem::ModemTrustState& trust, const std::string& local_device_name,
        const std::vector<uint8_t>& derived_key, const std::string& local_uuid,
        const std::string& local_network_id, const CancellationToken& ct);

    std::shared_ptr<modem_internal::SharedTcpSocket> try_complete_p2p_auth_handshake(
        const std::string& go_ip, int32_t go_port, const std::string& local_gc_ip,
        const std::string& local_wlan_mac, const std::string& local_bt_mac,
        const fenxiang::modem::ModemTrustState& trust, const std::string& local_device_name,
        const std::vector<uint8_t>& derived_key, const std::string& local_uuid,
        const std::string& local_network_id, const CancellationToken& ct);

    std::optional<modem_internal::DModemHandshakeResult> run_dmodem_handshake(
        const std::vector<uint8_t>& derived_key, int32_t auth_seq,
        const std::string& local_uuid, const std::string& local_p2p_ip,
        const std::string& signal_ip, int32_t signal_port, int32_t signal_route_type,
        uint32_t signal_open_flags, const std::optional<std::string>& signal_bind,
        const std::optional<std::string>& user_ip, int32_t user_port, int32_t user_route_type,
        uint32_t user_open_flags, const std::optional<std::string>& user_bind,
        modem_internal::BgGroup& bg, const CancellationToken& ct);

    void populate_peer_metadata_over_lan(fenxiang::modem::ModemTrustState& trust,
                                         const CancellationToken& ct);
    std::optional<std::string> try_discover_peer_lan_ip(const std::string& local_device_name,
                                                        std::chrono::milliseconds timeout,
                                                        const CancellationToken& ct);
};

}  // namespace service
}  // namespace fenxiang
