#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include "fenxiang/service/modem_share_engine.h"

#include "modem_share_internal.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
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

uint16_t read_u16_le(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(static_cast<uint32_t>(p[0]) |
                                 (static_cast<uint32_t>(p[1]) << 8));
}

int16_t read_i16_le(const uint8_t* p) noexcept {
    return static_cast<int16_t>(read_u16_le(p));
}

int32_t read_i32_le(const uint8_t* p) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(p[0]) |
                                (static_cast<uint32_t>(p[1]) << 8) |
                                (static_cast<uint32_t>(p[2]) << 16) |
                                (static_cast<uint32_t>(p[3]) << 24));
}

struct RfcommDisposeGuard {
    std::shared_ptr<fenxiang::radio::modem::BluetoothRfcommClient> client;
    explicit RfcommDisposeGuard(
        std::shared_ptr<fenxiang::radio::modem::BluetoothRfcommClient> c)
        : client(std::move(c)) {}
    void disarm() noexcept { client.reset(); }
    ~RfcommDisposeGuard() {
        if (client) {
            client->dispose();
        }
    }
};

struct ChannelShutdownGuard {
    std::vector<std::shared_ptr<modem_internal::TdcChannel>> channels;
    bool armed = true;
    void track(const std::shared_ptr<modem_internal::TdcChannel>& ch) {
        if (ch) {
            channels.push_back(ch);
        }
    }
    void disarm() noexcept { armed = false; }
    ~ChannelShutdownGuard() {
        if (!armed) {
            return;
        }
        for (auto& ch : channels) {
            if (ch) {
                ch->shutdown();
            }
        }
    }
};

void send_p2p_auth_frame(modem_internal::SharedTcpSocket& writer,
                         std::atomic<int64_t>& conn_seq, uint32_t data_type,
                         int32_t auth_module, int64_t auth_seq, int32_t auth_flag,
                         const std::vector<uint8_t>& body, const CancellationToken& ct) {
    const int64_t c_seq = conn_seq.fetch_add(2, std::memory_order_seq_cst) + 2;
    const std::vector<uint8_t> frame = fenxiang::modem::pack_br_auth_frame(
        c_seq, data_type, auth_module, auth_seq, auth_flag, body);
    modem_internal::send_raw_ct(writer, frame.data(), frame.size(), ct);
}

void run_auth_listener_loop(std::shared_ptr<modem_internal::SharedTcpSocket> auth_listener,
                            modem_share_helpers::WaitCell<std::string>* p2p_auth_accepted,
                            CancellationToken bg_cancel) {
    std::vector<std::shared_ptr<modem_internal::SharedTcpSocket>> accepted_socks;
    std::vector<std::thread> drain_threads;
    for (;;) {
        if (bg_cancel.is_cancelled()) {
            break;
        }
        std::optional<std::string> peer_ip;
        auto incoming = modem_internal::accept_tcp_nonblocking(
            *auth_listener, bg_cancel, p2p_auth_accepted != nullptr ? &peer_ip : nullptr);
        if (!incoming) {
            break;
        }
        if (p2p_auth_accepted != nullptr && peer_ip.has_value()) {
            (void)p2p_auth_accepted->try_set(*peer_ip);
        }
        accepted_socks.push_back(incoming);
        drain_threads.emplace_back([incoming, bg_cancel]() {
            while (!bg_cancel.is_cancelled()) {
                if (!modem_internal::read_conn_frame_timed(*incoming, std::nullopt, bg_cancel)
                         .has_value()) {
                    return;
                }
            }
        });
    }
    for (auto& s : accepted_socks) {
        if (s) {
            s->shutdown();
        }
    }
    for (auto& t : drain_threads) {
        if (t.joinable()) {
            t.join();
        }
    }
}

void emit_trace(const ModemShareEngine::TraceCallback& trace, const std::string& tag) {
    if (trace) {
        try {
            trace(tag);
        } catch (...) {
        }
    }
}

}  // namespace

// ===========================================================================
// modem_internal protocol payload builders & handlers
// ===========================================================================

namespace modem_internal {

std::string build_device_id_json_impl(const std::string& te_cmd, const std::string& local_uuid,
                                      const std::string& local_udid, const std::string& local_ip,
                                      int32_t local_user_id, int32_t peer_access_user_sk_id,
                                      const std::vector<uint8_t>& derived_key,
                                      const std::string& local_account_id) {
    const std::string dev_ip_hash = hex_upper(compute_sha256_bytes(
        reinterpret_cast<const uint8_t*>(local_ip.data()), local_ip.size()));
    std::vector<uint8_t> normalized;
    try {
        normalized = fenxiang::modem::SoftBusModemCrypto::encrypt_raw_aes_gcm(
            derived_key, std::vector<uint8_t>{'t', 'r', 'u', 'e'});
    } catch (const fenxiang::modem::ModemError& err) {
        throw map_modem_error(err);
    }
    const std::string normalized_data_hex = hex_upper(normalized);
    return j_obj({
        {"TECmd", J::s(te_cmd)},
        {"TEData", J::s(local_uuid)},
        {"TEDeviceId", J::s(local_udid)},
        {"DataBufSize", J::i(65536)},
        {"softbusVersion", J::i(2)},
        {"authVersion", J::i(3)},
        {"exchangeIdType", J::i(0)},
        {"AuthModule", J::i(0)},
        {"AUTH_START_STATE", J::i(5)},
        {"DevIpHash", J::s(dev_ip_hash)},
        {"isNormalized", J::b(true)},
        {"dmLocalDeviceKeyId", J::i(LOCAL_ACCESS_USER_SK_ID)},
        {"dmRemoteDeviceKeyId", J::i(peer_access_user_sk_id)},
        {"normalizedData", J::s(normalized_data_hex)},
        {"supportInfoCompress", J::s("false")},
        {"USERID", J::i(local_user_id)},
        {"PEER_USERID", J::i(100)},
        {"UDID_SHORT_HASH", J::s(fenxiang::modem::DmHash::get_udid_hash(local_udid))},
        {"accountHash", J::s(compute_sha256_lower_hex(local_account_id))},
    });
}

std::string build_device_info_json_impl(
    int32_t code, const std::string& local_device_name, const std::string& local_udid,
    const std::string& local_uuid, const std::string& local_network_id,
    const std::string& local_ip, const std::string& local_account_id, int32_t local_user_id,
    const std::string& bt_mac, const std::string& p2p_mac, const std::string& hml_mac) {
    return j_obj({
        {"CODE", J::i(code)},
        {"BUS_MAX_VERSION", J::i(2)},
        {"BUS_MIN_VERSION", J::i(1)},
        {"AUTH_PORT", J::i(LOCAL_AUTH_PORT)},
        {"SESSION_PORT", J::i(LOCAL_SESSION_PORT)},
        {"PROXY_PORT", J::i(LOCAL_PROXY_PORT)},
        {"DEV_IP", J::s(local_ip)},
        {"OFFLINE_CODE", J::s(base64_encode(std::vector<uint8_t>(4, 0)))},
        {"DEVICE_NAME", J::s(local_device_name)},
        {"UNIFIED_DEVICE_NAME", J::s(local_device_name)},
        {"DEVICE_TYPE", J::s("PAD")},
        {"DEVICE_UDID", J::s(local_udid)},
        {"UUID", J::s(local_uuid)},
        {"DEVICE_UUID", J::s(local_uuid)},
        {"NETWORK_ID", J::s(local_network_id)},
        {"NODE_ADDR", J::s("127.0.0.1")},
        {"VERSION_TYPE", J::s("LITE")},
        {"SW_VERSION", J::s("5.1.0")},
        {"MASTER_UDID", J::s(local_udid)},
        {"MASTER_WEIGHT", J::i(50)},
        {"CONN_CAP", J::i(303)},
        {"NEW_CONN_CAP", J::i(303)},
        {"STATIC_NET_CAP", J::i(255)},
        {"AUTH_CAP", J::i(0)},
        {"TRANSPORT_PROTOCOL", J::i(1)},
        {"OS_TYPE", J::i(10)},
        {"OS_VERSION", J::s("5.1.0")},
        {"DEVICE_SECURITY_LEVEL", J::i(4)},
        {"REMAIN_POWER", J::i(100)},
        {"IS_CHARGING", J::b(true)},
        {"IS_SCREENON", J::b(true)},
        {"P2P_ROLE", J::i(0)},
        {"ACCOUNT_ID", J::i(0)},
        {"ACCOUNT_UID", J::s(local_account_id)},
        {"USERID", J::i(local_user_id)},
        {"BR_MAC_ADDR", J::s(bt_mac)},
        {"BT_MAC", J::s(bt_mac)},
        {"P2P_MAC_ADDR", J::s(p2p_mac)},
        {"HML_MAC", J::s(hml_mac)},
        {"WIFI_VERSION", J::i(0)},
        {"BLE_VERSION", J::i(0)},
        {"NODE_DATA_CHANGE_FLAG", J::i(1)},
        {"WIFI_BUFF_SIZE", J::i(65536)},
    });
}

bool verify_normalized_data_true_impl(const std::vector<uint8_t>& derived_key,
                                      const std::string& reply_json) {
    const auto nd_hex = try_get_json_string(reply_json, "normalizedData");
    if (!nd_hex.has_value() || trim_copy(*nd_hex).empty()) {
        return false;
    }
    try {
        const std::vector<uint8_t> raw = decode_hex(*nd_hex);
        const std::vector<uint8_t> plain =
            fenxiang::modem::SoftBusModemCrypto::decrypt_raw_aes_gcm(derived_key, raw);
        return std::string(plain.begin(), plain.end()) == "true";
    } catch (...) {
        return false;
    }
}

bool handle_p2p_link_reply(const std::vector<uint8_t>& derived_key,
                           const std::vector<uint8_t>& body,
                           modem_share_helpers::WaitCell<std::string>& cell) {
    try {
        const auto [plain, _unused] =
            fenxiang::modem::SoftBusModemCrypto::decrypt_with_key_index(derived_key, body);
        (void)_unused;
        const std::string text = decode_null_trimmed_utf8(plain);
        const int32_t res = try_get_json_int32(text, "KEY_RESULT").value_or(-1);
        if (res == 0) {
            if (const auto ip = try_get_json_string(text, "KEY_IP")) {
                const std::string trimmed = trim_copy(*ip);
                if (!trimmed.empty()) {
                    return cell.try_set(trimmed);
                }
            }
        }
    } catch (...) {
    }
    return false;
}

std::optional<fenxiang::modem::P2pGoOffer> handle_p2p_go_offer_reply(
    const std::vector<uint8_t>& derived_key, const std::vector<uint8_t>& body,
    modem_share_helpers::WaitCell<fenxiang::modem::P2pGoOffer>& cell) {
    try {
        const auto [plain, _unused] =
            fenxiang::modem::SoftBusModemCrypto::decrypt_with_key_index(derived_key, body);
        (void)_unused;
        const std::string text = decode_null_trimmed_utf8(plain);
        const auto offer = fenxiang::modem::try_parse_p2p_go_offer(text);
        if (offer.has_value()) {
            (void)cell.try_set(*offer);
            return offer;
        }
    } catch (...) {
    }
    return std::nullopt;
}

std::optional<VerifyP2pReply> handle_verify_p2p_reply(
    const std::vector<uint8_t>& derived_key, const std::vector<uint8_t>& body,
    modem_share_helpers::WaitCell<VerifyP2pReply>& cell) {
    try {
        const auto [plain, _unused] =
            fenxiang::modem::SoftBusModemCrypto::decrypt_with_key_index(derived_key, body);
        (void)_unused;
        const std::string text = decode_null_trimmed_utf8(plain);
        VerifyP2pReply reply;
        reply.p2p_ip = try_get_json_string(text, "P2P_IP");
        reply.p2p_port = try_get_json_int32(text, "P2P_PORT").value_or(0);
        reply.err_code = try_get_json_int32(text, "ERR_CODE").value_or(0);
        (void)cell.try_set(reply);
        return reply;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::vector<uint8_t>> read_next_auth_data_with_timeout(
    SharedTcpSocket& reader, uint32_t expected_data_type, std::optional<int32_t> expected_module,
    std::chrono::milliseconds timeout, const CancellationToken& ct) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (rem.count() <= 0) {
            break;
        }
        const auto frame = read_conn_frame_timed(reader, rem, ct);
        if (!frame.has_value()) {
            if (ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            return std::nullopt;
        }
        if (frame->module != fenxiang::modem::MODULE_DEVICE_AUTH) {
            continue;
        }
        const auto unpacked = fenxiang::modem::try_unpack_auth_data(frame->payload);
        if (!unpacked.has_value()) {
            continue;
        }
        const auto& [auth, body] = *unpacked;
        if (auth.data_type != expected_data_type) {
            continue;
        }
        if (expected_module.has_value() && auth.module != *expected_module) {
            continue;
        }
        return body;
    }
    return std::nullopt;
}

void try_send_br_p2p_disconnect(fenxiang::radio::modem::BluetoothRfcommClient& br_client,
                                const std::vector<uint8_t>& derived_key, int32_t auth_seq,
                                const std::string& local_mac, std::atomic<int64_t>& conn_tx_seq) {
    const std::string disc_json =
        fenxiang::modem::build_p2p_disconnect_v1_request_json(local_mac);
    try {
        const std::vector<uint8_t> disc_bytes(disc_json.begin(), disc_json.end());
        const std::vector<uint8_t> enc_disc =
            fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                derived_key, auth_seq, disc_bytes);
        const std::vector<uint8_t> frame = fenxiang::modem::pack_br_auth_frame(
            conn_tx_seq.fetch_add(2, std::memory_order_seq_cst) + 2,
            fenxiang::modem::DATA_TYPE_CONNECTION, fenxiang::modem::MODULE_P2P_LINK, 9, 0,
            enc_disc);
        br_client.send_all(frame);
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    } catch (...) {
    }
    const std::string force_json =
        fenxiang::modem::build_p2p_force_disconnect_v1_request_json(local_mac);
    try {
        const std::vector<uint8_t> force_bytes(force_json.begin(), force_json.end());
        const std::vector<uint8_t> enc_force =
            fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                derived_key, auth_seq, force_bytes);
        const std::vector<uint8_t> frame = fenxiang::modem::pack_br_auth_frame(
            conn_tx_seq.fetch_add(2, std::memory_order_seq_cst) + 2,
            fenxiang::modem::DATA_TYPE_CONNECTION, fenxiang::modem::MODULE_P2P_LINK, 10, 0,
            enc_force);
        br_client.send_all(frame);
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    } catch (...) {
    }
}

}  // namespace modem_internal

// ===========================================================================
// ModemShareEngine::Impl connect / disconnect / session management
// ===========================================================================

ModemStatusSnapshot ModemShareEngine::Impl::connect(const std::string& local_device_name,
                                                    bool apply_system_route,
                                                    const CancellationToken& ct) {
    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }
    std::unique_lock<std::mutex> op_guard(op_lock);
    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }

    throw_if_disposed();
    {
        std::lock_guard<std::mutex> lk(active_mutex);
        if (active_session != nullptr) {
            return get_snapshot();
        }
    }
    dispose_bind_session();

    const auto trust = trust_store.load();
    if (!trust.has_value() ||
        (!trust->is_complete_for_br_connect() && !trust->is_complete_for_lan_connect())) {
        set_state("error", "", "", "", 0, "尚未绑定手机，请先完成一次性连接码绑定。");
        return get_snapshot();
    }

    const std::string trimmed_trust_name = modem_internal::trim_copy(trust->local_device_name);
    const std::string trimmed_arg_name = modem_internal::trim_copy(local_device_name);
    const std::string effective_name = !trimmed_trust_name.empty()
                                           ? trust->local_device_name
                                           : (!trimmed_arg_name.empty()
                                                  ? trimmed_arg_name
                                                  : modem_internal::machine_name());

    const std::vector<uint8_t> pin_session_key =
        modem_internal::decode_hex(trust->pin_session_key_hex);
    std::vector<uint8_t> derived_key;
    try {
        derived_key = fenxiang::modem::DmHash::derive_normalized_lnn_key(
            pin_session_key, trust->local_lnn_cred_id, trust->peer_lnn_cred_id);
    } catch (const fenxiang::modem::ModemError& err) {
        throw modem_internal::map_modem_error(err);
    }
    const std::string local_uuid =
        modem_internal::compute_sha256_lower_hex("fenxiang-uuid-" + trust->local_udid);
    const std::string local_network_id =
        modem_internal::compute_sha256_lower_hex("fenxiang-netid-" + trust->local_udid);

    std::unique_ptr<modem_internal::ActiveModemSession> session;
    try {
        if (trust->is_complete_for_br_connect()) {
            trace("modem_connect_mode:br_gc_primary");
            set_state("connecting", "BR+P2P-GC", "", "", 0,
                      "正在通过纯蓝牙请求手机建立直连热点…");
            session = try_connect_as_gc_via_br(*trust, effective_name, derived_key, local_uuid,
                                               local_network_id, ct);
        } else if (trust->is_complete_for_lan_connect() &&
                   fenxiang::radio::modem::ModemWifiDirectGoHost::is_any_sta_connected()) {
            set_state("connecting", "", "", "", 0, "正在启动 Wi-Fi Direct 通道…");
            auto go_host = std::make_unique<fenxiang::radio::modem::ModemWifiDirectGoHost>();
            std::optional<fenxiang::radio::modem::ModemGoInfo> go_info;
            try {
                modem_internal::CancelBridge bridge(ct);
                auto info = go_host->start(std::chrono::seconds(18), &bridge.radio_token);
                trace("modem_go_started:freq=" + std::to_string(info.frequency_mhz) +
                      ",if=" + std::to_string(info.interface_index));
                go_info = std::move(info);
            } catch (const fenxiang::radio::modem::GoError& err) {
                go_host.reset();
                if (err.kind() == fenxiang::radio::modem::GoError::Kind::Radio &&
                    err.radio_reason().has_value()) {
                    trace(std::string("modem_go_failed:") +
                          fenxiang::radio::to_string(*err.radio_reason()));
                } else {
                    trace("modem_go_failed:" + modem_internal::map_go_error(err).type_name());
                }
            }

            if (go_host && go_info.has_value()) {
                set_state("connecting", "LAN+P2P", "", "", 0, "正在尝试局域网回退连接…");
                session = try_connect_via_transport(false, std::move(go_host), *go_info, *trust,
                                                    effective_name, derived_key, local_uuid,
                                                    local_network_id, ct);
            } else {
                set_state("error", "", "", "", 0, "启动 Wi-Fi Direct 失败，请检查无线网卡状态。");
                return get_snapshot();
            }
        } else {
            set_state("error", "", "", "", 0,
                      "当前未保存蓝牙绑定信息且未连接局域网，请先在同一局域网重新绑定一次。");
            return get_snapshot();
        }
    } catch (const ServiceEngineError& err) {
        if (err.is_cancelled()) {
            set_state("idle", "", "", "", 0, "已取消连接。");
            return get_snapshot();
        }
        trace("modem_connect_failed:" + modem_internal::describe_error_for_trace(err));
        set_state("error", "", "", "", 0,
                  "连接通信共享失败，请确认手机已开启「通信共享」、关闭「个人热点」并保持蓝牙/Wi-Fi 开启。");
        return get_snapshot();
    } catch (...) {
        trace("modem_connect_failed:Exception");
        set_state("error", "", "", "", 0,
                  "连接通信共享失败，请确认手机已开启「通信共享」、关闭「个人热点」并保持蓝牙/Wi-Fi 开启。");
        return get_snapshot();
    }

    if (!session) {
        set_state("error", "", "", "", 0,
                  "连接通信共享失败，请确认手机已开启「通信共享」、关闭「个人热点」并保持蓝牙/Wi-Fi 开启。");
        return get_snapshot();
    }

    const std::vector<std::string> dns_list =
        session->cell_info.has_value() ? session->cell_info->ipv4_dns_servers
                                       : std::vector<std::string>{};
    const int32_t mtu =
        session->cell_info.has_value() ? session->cell_info->mtu : fenxiang::modem::DEFAULT_MTU;
    std::string dns_summary;
    if (dns_list.empty()) {
        dns_summary = "223.5.5.5, 119.29.29.29";
    } else {
        for (std::size_t i = 0; i < dns_list.size(); i++) {
            if (i > 0) {
                dns_summary += ", ";
            }
            dns_summary += dns_list[i];
        }
    }

    if (apply_system_route) {
        try {
            route_manager.apply(session->p2p_interface_index, session->p2p_interface_name,
                                session->peer_p2p_ip, std::optional<std::vector<std::string>>(dns_list),
                                mtu, session->gc_client != nullptr);
            trace("modem_route_applied:mode=" + session->transport_mode +
                  ",mtu=" + std::to_string(mtu) + ",dnsCount=" + std::to_string(dns_list.size()));
        } catch (const fenxiang::radio::modem::RouteError& err) {
            using K = fenxiang::radio::modem::RouteError::Kind;
            trace(std::string("modem_route_failed:") +
                  ((err.kind() == K::Argument || err.kind() == K::ArgumentOutOfRange)
                       ? "ArgumentException"
                       : "InvalidOperationException"));
            tear_down_session(std::move(session), true);
            set_state("error", "", "", "", 0, "配置系统默认路由失败。");
            return get_snapshot();
        }
    }

    session->attach_low_latency_guard(
        fenxiang::radio::modem::WlanLowLatencyGuard::try_acquire(trace_cb));

    int64_t base_rx = 0;
    int64_t base_tx = 0;
    bool has_counters = false;
    if (const auto counters =
            fenxiang::radio::modem::ModemWifiDirectGoHost::try_get_traffic_counters(
                session->local_p2p_ip)) {
        base_rx = counters->first;
        base_tx = counters->second;
        has_counters = true;
    }

    std::weak_ptr<Impl> weak = weak_from_this();
    session->remote_callback->set([weak]() {
        std::thread([weak]() {
            if (auto locked = weak.lock()) {
                if (!locked->disposed.load(std::memory_order_seq_cst)) {
                    (void)locked->disconnect(
                        std::string("P2P 链路已中断，已自动恢复网络"));
                }
            }
        }).detach();
    });

    const std::string transport_mode = session->transport_mode;
    const std::string local_p2p_ip = session->local_p2p_ip;
    const std::string peer_p2p_ip = session->peer_p2p_ip;
    {
        std::lock_guard<std::mutex> lk(active_mutex);
        active_session = std::move(session);
    }
    {
        std::lock_guard<std::mutex> lk(state_mutex);
        state.state = "connected";
        state.transport_mode = transport_mode;
        state.local_p2p_ip = local_p2p_ip;
        state.peer_p2p_ip = peer_p2p_ip;
        state.peer_device_name = trust->peer_device_name;
        state.dns_summary = dns_summary;
        state.mtu = mtu;
        state.base_rx_bytes = base_rx;
        state.base_tx_bytes = base_tx;
        state.last_observed_rx_delta = 0;
        state.last_observed_tx_delta = 0;
        state.connected_at = std::chrono::steady_clock::now();
        state.has_baseline_counters = has_counters;
        state.message = "已连接";
    }
    trace("modem_connected:mode=" + transport_mode + ",mtu=" + std::to_string(mtu));
    return get_snapshot();
}

ModemStatusSnapshot ModemShareEngine::Impl::disconnect(const std::optional<std::string>& reason) {
    std::lock_guard<std::mutex> op_guard(op_lock);
    disconnect_internal(reason);
    return get_snapshot();
}

void ModemShareEngine::Impl::disconnect_internal(const std::optional<std::string>& reason) {
    std::unique_ptr<modem_internal::ActiveModemSession> session;
    {
        std::lock_guard<std::mutex> lk(active_mutex);
        session = std::move(active_session);
    }

    if (!session) {
        route_manager.rollback();
        std::lock_guard<std::mutex> lk(state_mutex);
        if (state.state == "connected" || state.state == "connecting" ||
            state.state == "disconnecting") {
            state.state = "idle";
            state.transport_mode.clear();
            state.local_p2p_ip.clear();
            state.peer_p2p_ip.clear();
            state.dns_summary.clear();
            state.mtu = 0;
            state.has_baseline_counters = false;
            state.message =
                (!reason.has_value() || modem_internal::trim_copy(*reason).empty())
                    ? std::string("未连接")
                    : *reason;
        }
        return;
    }

    std::string peer_name;
    int64_t base_rx = 0;
    int64_t base_tx = 0;
    int64_t last_rx_delta = 0;
    int64_t last_tx_delta = 0;
    bool has_baseline = false;
    std::optional<std::chrono::steady_clock::time_point> connected_at;
    std::string dns_summary;
    int32_t mtu = 0;
    {
        std::lock_guard<std::mutex> lk(state_mutex);
        peer_name = state.peer_device_name;
        base_rx = state.base_rx_bytes;
        base_tx = state.base_tx_bytes;
        last_rx_delta = state.last_observed_rx_delta;
        last_tx_delta = state.last_observed_tx_delta;
        has_baseline = state.has_baseline_counters;
        connected_at = state.connected_at;
        dns_summary = state.dns_summary;
        mtu = state.mtu;
    }

    int64_t final_rx = last_rx_delta;
    int64_t final_tx = last_tx_delta;
    if (has_baseline) {
        auto counters = fenxiang::radio::modem::ModemWifiDirectGoHost::try_get_traffic_counters(
            session->local_p2p_ip);
        if (!counters.has_value()) {
            counters = fenxiang::radio::modem::ModemWifiDirectGoHost::
                try_get_traffic_counters_by_interface_index(session->p2p_interface_index);
        }
        if (counters.has_value()) {
            final_rx = std::max<int64_t>(final_rx, std::max<int64_t>(0, counters->first - base_rx));
            final_tx = std::max<int64_t>(final_tx, std::max<int64_t>(0, counters->second - base_tx));
        }
    }

    const std::chrono::milliseconds duration =
        connected_at.has_value()
            ? std::chrono::duration_cast<std::chrono::milliseconds>(
                  (std::max)(std::chrono::steady_clock::duration::zero(),
                             std::chrono::steady_clock::now() - *connected_at))
            : std::chrono::milliseconds(0);

    set_state("disconnecting", session->transport_mode, session->peer_p2p_ip, dns_summary, mtu,
              "正在断开通信共享并恢复网络…");
    route_manager.rollback();

    ModemSessionSummary summary;
    summary.peer_device_name = std::move(peer_name);
    summary.rx_bytes = final_rx;
    summary.tx_bytes = final_tx;
    summary.duration = duration;
    summary.reason = reason;

    std::vector<SessionDisconnectedCallback> handlers;
    {
        std::lock_guard<std::mutex> lk(handlers_mutex);
        handlers = disconnected_handlers;
    }
    for (const auto& handler : handlers) {
        if (handler) {
            try {
                handler(summary);
            } catch (...) {
            }
        }
    }

    tear_down_session(std::move(session), true);
    trace("modem_disconnected");

    {
        std::lock_guard<std::mutex> lk(state_mutex);
        state.state = "idle";
        state.transport_mode.clear();
        state.local_p2p_ip.clear();
        state.peer_p2p_ip.clear();
        state.peer_device_name.clear();
        state.dns_summary.clear();
        state.mtu = 0;
        state.last_observed_rx_delta = 0;
        state.last_observed_tx_delta = 0;
        state.connected_at.reset();
        state.has_baseline_counters = false;
        state.message = (!reason.has_value() || modem_internal::trim_copy(*reason).empty())
                            ? std::string("已断开通信共享")
                            : *reason;
    }
}

void ModemShareEngine::Impl::tear_down_session(
    std::unique_ptr<modem_internal::ActiveModemSession> session, bool send_deactivate) {
    if (!session) {
        return;
    }
    if (session->remote_callback) {
        session->remote_callback->set(nullptr);
    }

    if (send_deactivate && session->ch_signal && session->ch_signal->is_open()) {
        CancellationToken temp_ct;
        std::atomic<bool> done{false};
        std::thread tmo([temp_ct, &done]() {
            for (int i = 0; i < 16 && !done.load(std::memory_order_acquire); i++) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            if (!done.load(std::memory_order_acquire)) {
                temp_ct.cancel();
            }
        });
        try {
            const auto off = fenxiang::modem::build_cellular_data_request(false);
            session->ch_signal->send_bytes(off, temp_ct);
        } catch (...) {
        }
        done.store(true, std::memory_order_release);
        if (tmo.joinable()) {
            tmo.join();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }

    if (session->gc_client && session->br_client && session->next_br_conn_seq &&
        session->br_client->is_connected()) {
        const std::string disc_json =
            fenxiang::modem::build_p2p_disconnect_v1_request_json(session->local_p2p_mac);
        try {
            const std::vector<uint8_t> disc_bytes(disc_json.begin(), disc_json.end());
            const std::vector<uint8_t> enc_disc =
                fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                    session->derived_key, session->auth_seq, disc_bytes);
            const std::vector<uint8_t> frame = fenxiang::modem::pack_br_auth_frame(
                session->next_br_conn_seq(), fenxiang::modem::DATA_TYPE_CONNECTION,
                fenxiang::modem::MODULE_P2P_LINK, 9, 0, enc_disc);
            session->br_client->send_all(frame);
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        } catch (...) {
        }
        const std::string force_json =
            fenxiang::modem::build_p2p_force_disconnect_v1_request_json(session->local_p2p_mac);
        try {
            const std::vector<uint8_t> force_bytes(force_json.begin(), force_json.end());
            const std::vector<uint8_t> enc_force =
                fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                    session->derived_key, session->auth_seq, force_bytes);
            const std::vector<uint8_t> frame = fenxiang::modem::pack_br_auth_frame(
                session->next_br_conn_seq(), fenxiang::modem::DATA_TYPE_CONNECTION,
                fenxiang::modem::MODULE_P2P_LINK, 10, 0, enc_force);
            session->br_client->send_all(frame);
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        } catch (...) {
        }
    }

    session->release_low_latency_guard();
    session->bg_group.cancel.cancel();
    if (session->ch_user) {
        session->ch_user->dispose();
    }
    if (session->ch_signal) {
        session->ch_signal->dispose();
    }
    if (session->ch_manual) {
        session->ch_manual->dispose();
    }
    if (session->p2p_auth_stream) {
        session->p2p_auth_stream->shutdown();
    }
    if (session->lan_stream) {
        session->lan_stream->shutdown();
    }
    if (session->br_client) {
        session->br_client->dispose();
    }
    session->bg_group.stop_and_join();

    if (session->inbound) {
        session->inbound->stop();
        session->inbound.reset();
    }
    session->p2p_auth_stream.reset();
    session->lan_stream.reset();
    session->ch_user.reset();
    session->ch_signal.reset();
    session->ch_manual.reset();
    session->br_client.reset();
    session->go_host.reset();
    session->gc_client.reset();
}

// ===========================================================================
// Transport connect helpers
// ===========================================================================

std::unique_ptr<modem_internal::ActiveModemSession>
ModemShareEngine::Impl::try_connect_via_transport(
    bool use_br, std::unique_ptr<fenxiang::radio::modem::ModemWifiDirectGoHost> go_host,
    const fenxiang::radio::modem::ModemGoInfo& go_info,
    const fenxiang::modem::ModemTrustState& trust, const std::string& local_device_name,
    const std::vector<uint8_t>& derived_key, const std::string& local_uuid,
    const std::string& local_network_id, const CancellationToken& ct) {
    const std::string transport_label = use_br ? "BR+P2P" : "LAN+P2P";
    try {
        auto inbound =
            std::make_unique<modem_internal::InboundSoftBusServer>(local_uuid, trace_cb);
        int32_t auth_wsa = 0;
        auto auth_listener =
            modem_internal::bind_tcp_listener(modem_internal::LOCAL_P2P_AUTH_PORT, auth_wsa);
        if (!auth_listener) {
            throw ServiceEngineError::io("wsa=" + std::to_string(auth_wsa));
        }

        modem_internal::BgGroup bg;
        inbound->start();

        const int32_t auth_seq =
            modem_internal::random_i32_range(1'000'000, 999'999'999) & ~1;
        modem_share_helpers::WaitCell<std::string> p2p_link_ready;
        modem_share_helpers::WaitCell<std::string> p2p_auth_accepted;
        modem_share_helpers::WaitCell<modem_internal::VerifyP2pReply> verify_p2p;
        std::string peer_p2p_mac =
            modem_internal::trim_copy(trust.peer_p2p_mac).empty()
                ? modem_share_helpers::unknown_mac_address()
                : trust.peer_p2p_mac;
        int32_t peer_sta_session_port = 0;
        std::string peer_sta_ip;
        std::string local_lan_ip = go_info.go_ipv4;

        auto conn_tx_seq = std::make_shared<std::atomic<int64_t>>(0);
        std::shared_ptr<fenxiang::radio::modem::BluetoothRfcommClient> br_client;
        std::unique_ptr<RfcommDisposeGuard> br_guard;
        std::shared_ptr<modem_internal::SharedTcpSocket> lan_sock;

        if (use_br) {
            const auto peer_bt_mac48 =
                fenxiang::modem::ModemTrustState::try_parse_mac48(trust.peer_bt_mac);
            if (!peer_bt_mac48.has_value()) {
                return nullptr;
            }
            const std::string local_bt_mac =
                fenxiang::radio::modem::BluetoothRfcommClient::try_get_local_bluetooth_mac();
            auto client = std::make_shared<fenxiang::radio::modem::BluetoothRfcommClient>();
            br_guard = std::make_unique<RfcommDisposeGuard>(client);
            try {
                modem_internal::CancelBridge bridge(ct);
                client->connect(*peer_bt_mac48, std::chrono::seconds(10), &bridge.radio_token);
            } catch (const fenxiang::radio::modem::RfcommError& err) {
                throw modem_internal::map_rfcomm_error(err);
            }
            trace("modem_br_connected");

            modem_share_helpers::WaitCell<std::vector<uint8_t>> dev_id_cell;
            modem_share_helpers::WaitCell<std::vector<uint8_t>> dev_info_cell;
            modem_share_helpers::WaitCell<bool> close_ack_cell;

            bg.push(std::thread([client, bg_cancel = bg.cancel, dev_id_cell, dev_info_cell,
                                 close_ack_cell, p2p_link_ready, verify_p2p, derived_key,
                                 trace_copy = trace_cb]() mutable {
                for (;;) {
                    if (bg_cancel.is_cancelled()) {
                        break;
                    }
                    std::vector<uint8_t> head;
                    try {
                        head = client->read_exact(
                            static_cast<int32_t>(fenxiang::modem::CONN_HEAD_SIZE));
                    } catch (const fenxiang::radio::modem::RfcommError& err) {
                        if (!bg_cancel.is_cancelled()) {
                            emit_trace(trace_copy, "modem_br_closed:" +
                                                       modem_internal::describe_br_close(err));
                        }
                        break;
                    }
                    const auto conn = fenxiang::modem::try_unpack_conn_header(head);
                    if (!conn.has_value()) {
                        if (!bg_cancel.is_cancelled()) {
                            emit_trace(trace_copy, "modem_br_closed:bad_head");
                        }
                        break;
                    }
                    std::vector<uint8_t> payload;
                    if (conn->len > 0) {
                        try {
                            payload = client->read_exact(static_cast<int32_t>(conn->len));
                        } catch (const fenxiang::radio::modem::RfcommError& err) {
                            if (!bg_cancel.is_cancelled()) {
                                emit_trace(trace_copy,
                                           "modem_br_closed:" +
                                               modem_internal::describe_br_close(err));
                            }
                            break;
                        }
                    }
                    if (conn->module != fenxiang::modem::MODULE_DEVICE_AUTH) {
                        continue;
                    }
                    const auto unpacked = fenxiang::modem::try_unpack_auth_data(payload);
                    if (!unpacked.has_value()) {
                        continue;
                    }
                    const auto& [auth, body] = *unpacked;
                    if (auth.data_type == fenxiang::modem::DATA_TYPE_DEVICE_ID &&
                        auth.module == fenxiang::modem::MODULE_TRUST_ENGINE) {
                        (void)dev_id_cell.try_set(body);
                    } else if (auth.data_type == fenxiang::modem::DATA_TYPE_DEVICE_INFO &&
                               auth.module == fenxiang::modem::MODULE_AUTH_CONNECTION) {
                        (void)dev_info_cell.try_set(body);
                    } else if (auth.data_type == fenxiang::modem::DATA_TYPE_CLOSE_ACK) {
                        (void)close_ack_cell.try_set(true);
                    } else if (auth.module == fenxiang::modem::MODULE_P2P_LINK &&
                               body.size() >= 32) {
                        (void)modem_internal::handle_p2p_link_reply(derived_key, body,
                                                                    p2p_link_ready);
                    } else if (auth.module == fenxiang::modem::MODULE_P2P_LISTEN &&
                               body.size() >= 32) {
                        (void)modem_internal::handle_verify_p2p_reply(derived_key, body,
                                                                      verify_p2p);
                    }
                }
            }));

            const std::string dev_id_json = modem_internal::build_device_id_json_impl(
                "retAuthInfo", local_uuid, trust.local_udid, go_info.go_ipv4,
                trust.local_user_id, trust.peer_access_user_sk_id, derived_key,
                trust.local_account_id);
            std::vector<uint8_t> body(dev_id_json.begin(), dev_id_json.end());
            body.push_back(0);
            const std::vector<uint8_t> id_frame = fenxiang::modem::pack_br_auth_frame(
                conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2,
                fenxiang::modem::DATA_TYPE_DEVICE_ID, fenxiang::modem::MODULE_TRUST_ENGINE,
                auth_seq, 0, body);
            try {
                client->send_all(id_frame);
            } catch (const fenxiang::radio::modem::RfcommError& err) {
                throw modem_internal::map_rfcomm_error(err);
            }

            const auto dev_id_reply =
                dev_id_cell.wait_with_timeout(std::chrono::seconds(8), ct);
            if (!dev_id_reply.has_value() ||
                !modem_internal::verify_normalized_data_true_impl(
                    derived_key, modem_internal::decode_null_trimmed_utf8(*dev_id_reply))) {
                return nullptr;
            }

            const std::string dev_info_json = modem_internal::build_device_info_json_impl(
                5, local_device_name, trust.local_udid, local_uuid, local_network_id,
                go_info.go_ipv4, trust.local_account_id, trust.local_user_id, local_bt_mac,
                go_info.go_mac, modem_share_helpers::unknown_mac_address());
            std::vector<uint8_t> dev_info_bytes(dev_info_json.begin(), dev_info_json.end());
            dev_info_bytes.push_back(0);
            const std::vector<uint8_t> enc_dev_info =
                fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                    derived_key, auth_seq, dev_info_bytes);
            const std::vector<uint8_t> info_frame = fenxiang::modem::pack_br_auth_frame(
                conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2,
                fenxiang::modem::DATA_TYPE_DEVICE_INFO, fenxiang::modem::MODULE_AUTH_CONNECTION,
                auth_seq, 0, enc_dev_info);
            try {
                client->send_all(info_frame);
            } catch (const fenxiang::radio::modem::RfcommError& err) {
                throw modem_internal::map_rfcomm_error(err);
            }

            const auto dev_info_reply =
                dev_info_cell.wait_with_timeout(std::chrono::seconds(8), ct);
            if (!dev_info_reply.has_value()) {
                return nullptr;
            }
            const auto [plain_info, _unused] =
                fenxiang::modem::SoftBusModemCrypto::decrypt_with_key_index(
                    derived_key, *dev_info_reply);
            (void)_unused;
            const std::string peer_dev_info_json =
                modem_internal::decode_null_trimmed_utf8(plain_info);
            if (const auto p2p_mac =
                    modem_internal::try_get_json_string(peer_dev_info_json, "P2P_MAC_ADDR")) {
                peer_p2p_mac = *p2p_mac;
            }
            const std::vector<uint8_t> ack_frame = fenxiang::modem::pack_br_auth_frame(
                conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2,
                fenxiang::modem::DATA_TYPE_CLOSE_ACK, 0, auth_seq, 0,
                std::vector<uint8_t>{0x00});
            try {
                client->send_all(ack_frame);
            } catch (const fenxiang::radio::modem::RfcommError& err) {
                throw modem_internal::map_rfcomm_error(err);
            }
            (void)close_ack_cell.wait_with_timeout(std::chrono::milliseconds(1500), ct);
            br_client = std::move(client);
        } else {
            const char* stage = nullptr;
            std::shared_ptr<modem_internal::SharedTcpSocket> stream;
            try {
                stream = modem_internal::connect_tcp_with_timeout(
                    trust.peer_last_lan_ip, trust.peer_last_lan_port, std::chrono::seconds(5),
                    std::nullopt, ct, stage);
                (void)stage;
            } catch (const ServiceEngineError& e) {
                if (e.kind() == ServiceEngineError::Kind::Timeout) {
                    throw ServiceEngineError::cancelled();
                }
                throw;
            }
            local_lan_ip = stream->local_ipv4_string().value_or("0.0.0.0");
            peer_sta_ip = trust.peer_last_lan_ip;

            const std::string dev_id_json = modem_internal::build_device_id_json_impl(
                "getAuthInfo", local_uuid, trust.local_udid, local_lan_ip, trust.local_user_id,
                trust.peer_access_user_sk_id, derived_key, trust.local_account_id);
            std::vector<uint8_t> body(dev_id_json.begin(), dev_id_json.end());
            body.push_back(0);
            modem_internal::send_conn_frame_writer(
                *stream, fenxiang::modem::MODULE_TRUST_ENGINE, auth_seq, 0, body, ct);

            const auto dev_id_frame =
                modem_internal::read_conn_frame_timed(*stream, std::chrono::seconds(8), ct);
            if (!dev_id_frame.has_value() ||
                dev_id_frame->module != fenxiang::modem::MODULE_TRUST_ENGINE) {
                return nullptr;
            }
            if (!modem_internal::verify_normalized_data_true_impl(
                    derived_key, modem_internal::decode_null_trimmed_utf8(dev_id_frame->payload))) {
                return nullptr;
            }

            const std::string unknown_mac = modem_share_helpers::unknown_mac_address();
            const std::string dev_info_json = modem_internal::build_device_info_json_impl(
                1, local_device_name, trust.local_udid, local_uuid, local_network_id,
                local_lan_ip, trust.local_account_id, trust.local_user_id, unknown_mac,
                unknown_mac, unknown_mac);
            std::vector<uint8_t> dev_info_bytes(dev_info_json.begin(), dev_info_json.end());
            dev_info_bytes.push_back(0);
            const std::vector<uint8_t> enc_dev_info =
                fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                    derived_key, auth_seq, dev_info_bytes);
            modem_internal::send_conn_frame_writer(
                *stream, fenxiang::modem::MODULE_AUTH_CONNECTION, auth_seq, 0, enc_dev_info,
                ct);

            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
            std::optional<modem_internal::ConnFrame> dev_info_frame;
            while (std::chrono::steady_clock::now() < deadline) {
                const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now());
                auto rx_frame = modem_internal::read_conn_frame_timed(*stream, rem, ct);
                if (!rx_frame.has_value()) {
                    break;
                }
                if (rx_frame->module == fenxiang::modem::MODULE_AUTH_CONNECTION) {
                    dev_info_frame = std::move(rx_frame);
                    break;
                }
            }
            if (!dev_info_frame.has_value()) {
                return nullptr;
            }
            const auto [plain_info, _unused] =
                fenxiang::modem::SoftBusModemCrypto::decrypt_with_key_index(
                    derived_key, dev_info_frame->payload);
            (void)_unused;
            const std::string peer_dev_info_json =
                modem_internal::decode_null_trimmed_utf8(plain_info);
            peer_sta_session_port =
                modem_internal::try_get_json_int32(peer_dev_info_json, "SESSION_PORT")
                    .value_or(40741);
            if (const auto p2p_mac =
                    modem_internal::try_get_json_string(peer_dev_info_json, "P2P_MAC_ADDR")) {
                peer_p2p_mac = *p2p_mac;
            }

            bg.push(std::thread([stream, bg_cancel = bg.cancel, p2p_link_ready, verify_p2p,
                                 derived_key]() mutable {
                while (!bg_cancel.is_cancelled()) {
                    const auto rx_frame =
                        modem_internal::read_conn_frame_timed(*stream, std::nullopt, bg_cancel);
                    if (!rx_frame.has_value()) {
                        break;
                    }
                    if (rx_frame->payload.size() < 32) {
                        continue;
                    }
                    if (rx_frame->module == fenxiang::modem::MODULE_P2P_LINK) {
                        (void)modem_internal::handle_p2p_link_reply(
                            derived_key, rx_frame->payload, p2p_link_ready);
                    } else if (rx_frame->module == fenxiang::modem::MODULE_P2P_LISTEN) {
                        (void)modem_internal::handle_verify_p2p_reply(
                            derived_key, rx_frame->payload, verify_p2p);
                    }
                }
            }));
            lan_sock = std::move(stream);
        }

        inbound->attach_auth(auth_seq, derived_key);

        bg.push(std::thread([auth_listener, p2p_auth_accepted, bg_cancel = bg.cancel]() mutable {
            run_auth_listener_loop(std::move(auth_listener), &p2p_auth_accepted, bg_cancel);
        }));

        const std::string p2p_req_json = fenxiang::modem::build_p2p_conn_v1_request_json(
            go_info.go_mac, peer_p2p_mac, go_info.go_ipv4, modem_internal::LOCAL_P2P_AUTH_PORT,
            go_info.ssid, go_info.passphrase, go_info.frequency_mhz);
        const std::vector<uint8_t> p2p_req_bytes(p2p_req_json.begin(), p2p_req_json.end());
        const std::vector<uint8_t> enc_p2p_req =
            fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                derived_key, auth_seq, p2p_req_bytes);
        if (use_br) {
            const std::vector<uint8_t> frame = fenxiang::modem::pack_br_auth_frame(
                conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2,
                fenxiang::modem::DATA_TYPE_CONNECTION, fenxiang::modem::MODULE_P2P_LINK, 1, 0,
                enc_p2p_req);
            try {
                br_client->send_all(frame);
            } catch (const fenxiang::radio::modem::RfcommError& err) {
                throw modem_internal::map_rfcomm_error(err);
            }
        } else {
            modem_internal::send_conn_frame_writer(
                *lan_sock, fenxiang::modem::MODULE_P2P_LINK, 1, 0, enc_p2p_req, ct);
        }

        const auto peer_p2p_ip_opt =
            p2p_link_ready.wait_with_timeout(std::chrono::seconds(10), ct);
        if (!peer_p2p_ip_opt.has_value() ||
            modem_internal::trim_copy(*peer_p2p_ip_opt).empty()) {
            trace("modem_stage_fail:p2p_link_timeout");
            return nullptr;
        }
        const std::string peer_p2p_ip = *peer_p2p_ip_opt;
        trace("modem_p2p_link_ready");

        if (p2p_auth_accepted.wait_with_timeout(std::chrono::seconds(4), ct).has_value()) {
            modem_internal::delay_ct(std::chrono::milliseconds(300), ct);
        }

        const std::string verify_json = fenxiang::modem::build_verify_p2p_request_json(
            go_info.go_ipv4, modem_internal::LOCAL_SESSION_PORT, peer_p2p_ip);
        const std::vector<uint8_t> verify_bytes(verify_json.begin(), verify_json.end());
        const std::vector<uint8_t> enc_verify =
            fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                derived_key, auth_seq, verify_bytes);
        if (use_br) {
            const std::vector<uint8_t> frame = fenxiang::modem::pack_br_auth_frame(
                conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2,
                fenxiang::modem::DATA_TYPE_CONNECTION, fenxiang::modem::MODULE_P2P_LISTEN, 2, 0,
                enc_verify);
            try {
                br_client->send_all(frame);
            } catch (const fenxiang::radio::modem::RfcommError& err) {
                throw modem_internal::map_rfcomm_error(err);
            }
        } else {
            modem_internal::send_conn_frame_writer(
                *lan_sock, fenxiang::modem::MODULE_P2P_LISTEN, 2, 0, enc_verify, ct);
        }

        const auto verify_reply = verify_p2p.wait_with_timeout(std::chrono::seconds(6), ct);
        if (use_br && (!verify_reply.has_value() || verify_reply->err_code != 0 ||
                       !verify_reply->p2p_ip.has_value() ||
                       modem_internal::trim_copy(*verify_reply->p2p_ip).empty() ||
                       verify_reply->p2p_port <= 0)) {
            if (!verify_reply.has_value()) {
                trace("modem_stage_fail:verify_p2p:timeout");
            } else {
                trace("modem_stage_fail:verify_p2p:err=" +
                      std::to_string(verify_reply->err_code));
            }
            return nullptr;
        }

        const uint32_t tdc_open_flags =
            use_br ? fenxiang::modem::FLAG_BR : fenxiang::modem::FLAG_REQUEST;
        const std::string signal_ip =
            use_br ? verify_reply->p2p_ip.value_or(std::string()) : peer_sta_ip;
        const int32_t signal_port = use_br ? verify_reply->p2p_port : peer_sta_session_port;
        const int32_t signal_route_type = use_br ? fenxiang::modem::ROUTE_TYPE_WIFI_P2P
                                                 : fenxiang::modem::ROUTE_TYPE_WIFI_STA;
        const std::optional<std::string> signal_bind =
            use_br ? std::optional<std::string>(modem_internal::GO_BIND_ADDRESS_TEXT)
                   : std::nullopt;
        const bool has_valid_verify =
            verify_reply.has_value() && verify_reply->err_code == 0 &&
            verify_reply->p2p_port > 0 && verify_reply->p2p_ip.has_value() &&
            !modem_internal::trim_copy(*verify_reply->p2p_ip).empty();
        const std::optional<std::string> user_ip =
            has_valid_verify
                ? verify_reply->p2p_ip
                : (!use_br ? std::optional<std::string>(peer_sta_ip) : std::nullopt);
        const int32_t user_port =
            has_valid_verify ? verify_reply->p2p_port : peer_sta_session_port;
        const int32_t user_route_type = has_valid_verify
                                            ? fenxiang::modem::ROUTE_TYPE_WIFI_P2P
                                            : fenxiang::modem::ROUTE_TYPE_WIFI_STA;
        const uint32_t user_open_flags =
            has_valid_verify ? tdc_open_flags : fenxiang::modem::FLAG_REQUEST;
        const std::optional<std::string> user_bind =
            has_valid_verify ? std::optional<std::string>(modem_internal::GO_BIND_ADDRESS_TEXT)
                             : std::nullopt;

        auto dmodem = run_dmodem_handshake(
            derived_key, auth_seq, local_uuid, go_info.go_ipv4, signal_ip, signal_port,
            signal_route_type, tdc_open_flags, signal_bind, user_ip, user_port, user_route_type,
            user_open_flags, user_bind, bg, ct);
        if (!dmodem.has_value()) {
            if (lan_sock) {
                lan_sock->shutdown();
            }
            return nullptr;
        }

        if (br_guard) {
            br_guard->disarm();
        }
        auto active = std::make_unique<modem_internal::ActiveModemSession>();
        active->transport_mode = transport_label;
        active->local_p2p_ip = go_info.go_ipv4;
        active->local_p2p_mac = go_info.go_mac;
        active->p2p_interface_index = go_info.interface_index;
        active->p2p_interface_name = go_info.interface_name;
        active->peer_p2p_ip = peer_p2p_ip;
        active->cell_info = dmodem->cell_info;
        active->go_host = std::move(go_host);
        active->derived_key = derived_key;
        active->auth_seq = auth_seq;
        if (use_br) {
            active->next_br_conn_seq = [conn_tx_seq]() {
                return conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2;
            };
        }
        active->inbound = std::move(inbound);
        active->br_client = std::move(br_client);
        active->lan_stream = std::move(lan_sock);
        active->ch_manual = std::move(dmodem->ch_manual);
        active->ch_signal = std::move(dmodem->ch_signal);
        active->ch_user = std::move(dmodem->ch_user);
        bg.transfer_to(active->bg_group);
        active->remote_callback = std::move(dmodem->remote_callback);
        return active;
    } catch (const fenxiang::modem::ModemError& err) {
        const ServiceEngineError mapped = modem_internal::map_modem_error(err);
        trace("modem_connect_failed:" + transport_label + ":" +
              modem_internal::describe_error_for_trace(mapped));
        return nullptr;
    } catch (const ServiceEngineError& err) {
        if (err.is_cancelled() && ct.is_cancelled()) {
            throw;
        }
        trace("modem_connect_failed:" + transport_label + ":" +
              modem_internal::describe_error_for_trace(err));
        return nullptr;
    } catch (...) {
        trace("modem_connect_failed:" + transport_label + ":Exception");
        return nullptr;
    }
}

std::unique_ptr<modem_internal::ActiveModemSession>
ModemShareEngine::Impl::try_connect_as_gc_via_br(
    const fenxiang::modem::ModemTrustState& trust, const std::string& local_device_name,
    const std::vector<uint8_t>& derived_key, const std::string& local_uuid,
    const std::string& local_network_id, const CancellationToken& ct) {
    static constexpr const char* TRANSPORT_LABEL = "BR+P2P-GC";
    const auto peer_bt_mac48 =
        fenxiang::modem::ModemTrustState::try_parse_mac48(trust.peer_bt_mac);
    if (!peer_bt_mac48.has_value()) {
        return nullptr;
    }
    const auto wlan_adapter =
        fenxiang::radio::modem::ModemWifiDirectGcClient::try_get_primary_wlan_adapter();
    if (!wlan_adapter.has_value()) {
        trace("modem_stage_fail:no_wlan_adapter");
        return nullptr;
    }

    try {
        auto inbound =
            std::make_unique<modem_internal::InboundSoftBusServer>(local_uuid, trace_cb);
        int32_t auth_wsa = 0;
        auto auth_listener =
            modem_internal::bind_tcp_listener(modem_internal::LOCAL_P2P_AUTH_PORT, auth_wsa);
        if (!auth_listener) {
            throw ServiceEngineError::io("wsa=" + std::to_string(auth_wsa));
        }
        auto gc_client = std::make_unique<fenxiang::radio::modem::ModemWifiDirectGcClient>();
        modem_internal::BgGroup bg;

        inbound->start();
        const std::string local_bt_mac =
            fenxiang::radio::modem::BluetoothRfcommClient::try_get_local_bluetooth_mac();
        const int32_t auth_seq =
            modem_internal::random_i32_range(1'000'000, 999'999'999) & ~1;
        auto conn_tx_seq = std::make_shared<std::atomic<int64_t>>(0);

        auto br_client = std::make_shared<fenxiang::radio::modem::BluetoothRfcommClient>();
        RfcommDisposeGuard br_guard(br_client);
        try {
            modem_internal::CancelBridge bridge(ct);
            br_client->connect(*peer_bt_mac48, std::chrono::seconds(10), &bridge.radio_token);
        } catch (const fenxiang::radio::modem::RfcommError& err) {
            throw modem_internal::map_rfcomm_error(err);
        }
        trace("modem_br_connected:gc");

        modem_share_helpers::WaitCell<std::vector<uint8_t>> dev_id_cell;
        modem_share_helpers::WaitCell<std::vector<uint8_t>> dev_info_cell;
        modem_share_helpers::WaitCell<bool> close_ack_cell;
        modem_share_helpers::WaitCell<fenxiang::modem::P2pGoOffer> go_offer_cell;
        auto verify_mutex = std::make_shared<std::mutex>();
        auto verify_slot =
            std::make_shared<modem_share_helpers::WaitCell<modem_internal::VerifyP2pReply>>();

        bg.push(std::thread([br_client, bg_cancel = bg.cancel, dev_id_cell, dev_info_cell,
                             close_ack_cell, go_offer_cell, verify_mutex, verify_slot,
                             derived_key, trace_copy = trace_cb]() mutable {
            std::atomic<int32_t> br_rx_logged{0};
            for (;;) {
                if (bg_cancel.is_cancelled()) {
                    break;
                }
                std::vector<uint8_t> head;
                try {
                    head = br_client->read_exact(
                        static_cast<int32_t>(fenxiang::modem::CONN_HEAD_SIZE));
                } catch (const fenxiang::radio::modem::RfcommError& err) {
                    if (!bg_cancel.is_cancelled()) {
                        emit_trace(trace_copy, "modem_br_closed:" +
                                                   modem_internal::describe_br_close(err));
                    }
                    break;
                }
                const auto conn = fenxiang::modem::try_unpack_conn_header(head);
                if (!conn.has_value()) {
                    if (!bg_cancel.is_cancelled()) {
                        emit_trace(trace_copy, "modem_br_closed:bad_head");
                    }
                    break;
                }
                std::vector<uint8_t> payload;
                if (conn->len > 0) {
                    try {
                        payload = br_client->read_exact(static_cast<int32_t>(conn->len));
                    } catch (const fenxiang::radio::modem::RfcommError& err) {
                        if (!bg_cancel.is_cancelled()) {
                            emit_trace(trace_copy,
                                       "modem_br_closed:" +
                                           modem_internal::describe_br_close(err));
                        }
                        break;
                    }
                }
                if (conn->module != fenxiang::modem::MODULE_DEVICE_AUTH) {
                    if (br_rx_logged.fetch_add(1, std::memory_order_seq_cst) < 50) {
                        emit_trace(trace_copy, "modem_br_rx:mod=" + std::to_string(conn->module) +
                                                   ",flag=" + std::to_string(conn->flag) +
                                                   ",len=" + std::to_string(conn->len));
                    }
                    continue;
                }
                const auto unpacked = fenxiang::modem::try_unpack_auth_data(payload);
                if (!unpacked.has_value()) {
                    if (br_rx_logged.fetch_add(1, std::memory_order_seq_cst) < 50) {
                        emit_trace(trace_copy,
                                   "modem_br_rx_bad_auth:len=" + std::to_string(conn->len));
                    }
                    continue;
                }
                const auto& [auth, body] = *unpacked;
                if (auth.data_type == fenxiang::modem::DATA_TYPE_DEVICE_ID &&
                    auth.module == fenxiang::modem::MODULE_TRUST_ENGINE) {
                    (void)dev_id_cell.try_set(body);
                } else if (auth.data_type == fenxiang::modem::DATA_TYPE_DEVICE_INFO &&
                           auth.module == fenxiang::modem::MODULE_AUTH_CONNECTION) {
                    (void)dev_info_cell.try_set(body);
                } else if (auth.data_type == fenxiang::modem::DATA_TYPE_CLOSE_ACK) {
                    (void)close_ack_cell.try_set(true);
                } else if (auth.module == fenxiang::modem::MODULE_P2P_LINK && body.size() >= 32) {
                    const bool already_offered = go_offer_cell.is_completed();
                    (void)modem_internal::handle_p2p_go_offer_reply(derived_key, body,
                                                                    go_offer_cell);
                    if (already_offered &&
                        br_rx_logged.fetch_add(1, std::memory_order_seq_cst) < 50) {
                        std::optional<int32_t> cmd;
                        try {
                            const auto [plain, _unused] =
                                fenxiang::modem::SoftBusModemCrypto::decrypt_with_key_index(
                                    derived_key, body);
                            (void)_unused;
                            const std::string text = modem_internal::decode_null_trimmed_utf8(plain);
                            cmd = modem_internal::try_get_json_int32(text, "KEY_COMMAND_TYPE");
                        } catch (...) {
                        }
                        emit_trace(trace_copy,
                                   "modem_br_p2p_link_rx:cmd=" +
                                       (cmd.has_value() ? std::to_string(*cmd) : std::string("na")) +
                                       ",alen=" + std::to_string(auth.len));
                    }
                } else if (auth.module == fenxiang::modem::MODULE_P2P_LISTEN &&
                           body.size() >= 32) {
                    modem_share_helpers::WaitCell<modem_internal::VerifyP2pReply> current_cell;
                    {
                        std::lock_guard<std::mutex> lk(*verify_mutex);
                        current_cell = *verify_slot;
                    }
                    (void)modem_internal::handle_verify_p2p_reply(derived_key, body, current_cell);
                } else if (br_rx_logged.fetch_add(1, std::memory_order_seq_cst) < 50) {
                    char buf[96]{};
                    std::snprintf(buf, sizeof(buf),
                                  "modem_br_auth_rx:dt=0x%08X,amod=%d,flag=%d,alen=%u",
                                  auth.data_type, auth.module, auth.flag, auth.len);
                    emit_trace(trace_copy, std::string(buf));
                }
            }
        }));

        const std::string dev_id_json = modem_internal::build_device_id_json_impl(
            "retAuthInfo", local_uuid, trust.local_udid, "0.0.0.0", trust.local_user_id,
            trust.peer_access_user_sk_id, derived_key, trust.local_account_id);
        std::vector<uint8_t> body(dev_id_json.begin(), dev_id_json.end());
        body.push_back(0);
        const std::vector<uint8_t> id_frame = fenxiang::modem::pack_br_auth_frame(
            conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2,
            fenxiang::modem::DATA_TYPE_DEVICE_ID, fenxiang::modem::MODULE_TRUST_ENGINE, auth_seq,
            0, body);
        try {
            br_client->send_all(id_frame);
        } catch (const fenxiang::radio::modem::RfcommError& err) {
            throw modem_internal::map_rfcomm_error(err);
        }

        const auto dev_id_reply = dev_id_cell.wait_with_timeout(std::chrono::seconds(8), ct);
        if (!dev_id_reply.has_value() ||
            !modem_internal::verify_normalized_data_true_impl(
                derived_key, modem_internal::decode_null_trimmed_utf8(*dev_id_reply))) {
            trace("modem_stage_fail:gc_dev_id_auth");
            return nullptr;
        }

        const std::string dev_info_json = modem_internal::build_device_info_json_impl(
            5, local_device_name, trust.local_udid, local_uuid, local_network_id, "0.0.0.0",
            trust.local_account_id, trust.local_user_id, local_bt_mac, wlan_adapter->mac,
            modem_share_helpers::unknown_mac_address());
        std::vector<uint8_t> dev_info_bytes(dev_info_json.begin(), dev_info_json.end());
        dev_info_bytes.push_back(0);
        const std::vector<uint8_t> enc_dev_info =
            fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                derived_key, auth_seq, dev_info_bytes);
        const std::vector<uint8_t> info_frame = fenxiang::modem::pack_br_auth_frame(
            conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2,
            fenxiang::modem::DATA_TYPE_DEVICE_INFO, fenxiang::modem::MODULE_AUTH_CONNECTION,
            auth_seq, 0, enc_dev_info);
        try {
            br_client->send_all(info_frame);
        } catch (const fenxiang::radio::modem::RfcommError& err) {
            throw modem_internal::map_rfcomm_error(err);
        }

        const auto dev_info_reply =
            dev_info_cell.wait_with_timeout(std::chrono::seconds(8), ct);
        if (!dev_info_reply.has_value()) {
            trace("modem_stage_fail:gc_dev_info_timeout");
            return nullptr;
        }

        const std::vector<uint8_t> ack_frame = fenxiang::modem::pack_br_auth_frame(
            conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2,
            fenxiang::modem::DATA_TYPE_CLOSE_ACK, 0, auth_seq, 0, std::vector<uint8_t>{0x00});
        try {
            br_client->send_all(ack_frame);
        } catch (const fenxiang::radio::modem::RfcommError& err) {
            throw modem_internal::map_rfcomm_error(err);
        }
        (void)close_ack_cell.wait_with_timeout(std::chrono::milliseconds(1500), ct);

        inbound->attach_auth(auth_seq, derived_key);

        bg.push(std::thread([auth_listener, bg_cancel = bg.cancel]() mutable {
            run_auth_listener_loop(std::move(auth_listener), nullptr, bg_cancel);
        }));

        const std::string gc_req_json =
            fenxiang::modem::build_p2p_conn_v1_gc_request_json(wlan_adapter->mac, -1, std::nullopt);
        const std::vector<uint8_t> gc_req_bytes(gc_req_json.begin(), gc_req_json.end());
        const std::vector<uint8_t> enc_gc_req =
            fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                derived_key, auth_seq, gc_req_bytes);
        const std::vector<uint8_t> gc_frame = fenxiang::modem::pack_br_auth_frame(
            conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2,
            fenxiang::modem::DATA_TYPE_CONNECTION, fenxiang::modem::MODULE_P2P_LINK, 1, 0,
            enc_gc_req);
        try {
            br_client->send_all(gc_frame);
        } catch (const fenxiang::radio::modem::RfcommError& err) {
            throw modem_internal::map_rfcomm_error(err);
        }
        trace("modem_gc_offer_requested");

        const auto go_offer_opt =
            go_offer_cell.wait_with_timeout(std::chrono::seconds(15), ct);
        if (!go_offer_opt.has_value()) {
            trace("modem_stage_fail:phone_go_offer_timeout");
            return nullptr;
        }
        const fenxiang::modem::P2pGoOffer go_offer = *go_offer_opt;
        trace("modem_gc_offer_ok:freq=" + std::to_string(go_offer.frequency_mhz) +
              ",dhcp=" + modem_internal::csharp_bool(go_offer.expect_dhcp));

        set_state("connecting", TRANSPORT_LABEL, "", "", 0, "正在断开当前其他热点并连接手机…");
        {
            try {
                modem_internal::CancelBridge bridge(ct);
                const std::size_t count =
                    fenxiang::radio::modem::ModemWifiDirectGcClient::disconnect_active_wlan(
                        std::chrono::seconds(3), &bridge.radio_token);
                if (count > 0) {
                    trace("modem_wlan_disconnected_other:count=" + std::to_string(count));
                }
            } catch (const fenxiang::radio::modem::GcError& err) {
                if (err.kind() == fenxiang::radio::modem::GcError::Kind::Cancelled &&
                    ct.is_cancelled()) {
                    throw ServiceEngineError::cancelled();
                }
                throw modem_internal::map_gc_error(err);
            }
        }

        fenxiang::radio::modem::ModemGcInfo gc_info;
        try {
            modem_internal::CancelBridge bridge(ct);
            gc_info = gc_client->connect(go_offer.ssid, go_offer.passphrase, go_offer.go_ip,
                                         go_offer.gc_ip, go_offer.expect_dhcp,
                                         std::chrono::seconds(20), &bridge.radio_token);
            trace("modem_gc_wifi_connected:ip=" + gc_info.local_ipv4 + ",static=" +
                  modem_internal::csharp_bool(gc_info.used_static_ip) + ",tempProfile=" +
                  modem_internal::csharp_bool(gc_info.used_temporary_profile));
        } catch (const fenxiang::radio::modem::GcError& err) {
            if (err.kind() == fenxiang::radio::modem::GcError::Kind::Cancelled &&
                ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            trace("modem_stage_fail:gc_wifi_connect_failed:" +
                  modem_internal::map_gc_error(err).type_name());
            modem_internal::try_send_br_p2p_disconnect(
                *br_client, derived_key, auth_seq, wlan_adapter->mac, *conn_tx_seq);
            return nullptr;
        }

        std::shared_ptr<modem_internal::SharedTcpSocket> p2p_auth_sock;
        if (go_offer.go_port > 0) {
            p2p_auth_sock = try_complete_p2p_auth_handshake(
                go_offer.go_ip, go_offer.go_port, gc_info.local_ipv4, wlan_adapter->mac,
                local_bt_mac, trust, local_device_name, derived_key, local_uuid,
                local_network_id, ct);
            if (p2p_auth_sock) {
                bg.push(std::thread([p2p_auth_sock, bg_cancel = bg.cancel,
                                     trace_copy = trace_cb]() {
                    std::atomic<int32_t> p2p_rx_logged{0};
                    for (;;) {
                        if (bg_cancel.is_cancelled()) {
                            return;
                        }
                        auto [rx_frame, close_reason] =
                            modem_internal::read_conn_frame_detailed(*p2p_auth_sock, bg_cancel);
                        if (!rx_frame.has_value()) {
                            if (!bg_cancel.is_cancelled()) {
                                emit_trace(trace_copy,
                                           "modem_p2p_auth_closed:" +
                                               close_reason.value_or(std::string("unknown")));
                            }
                            return;
                        }
                        if (p2p_rx_logged.fetch_add(1, std::memory_order_seq_cst) < 50) {
                            if (rx_frame->module == fenxiang::modem::MODULE_DEVICE_AUTH) {
                                if (const auto unpacked =
                                        fenxiang::modem::try_unpack_auth_data(rx_frame->payload)) {
                                    char buf[160]{};
                                    std::snprintf(
                                        buf, sizeof(buf),
                                        "modem_p2p_auth_rx:mod=%d,flag=%d,len=%zu,dt=0x%08X,amod=%d,alen=%u",
                                        rx_frame->module, rx_frame->flag, rx_frame->payload.size(),
                                        unpacked->first.data_type, unpacked->first.module,
                                        unpacked->first.len);
                                    emit_trace(trace_copy, std::string(buf));
                                    continue;
                                }
                            }
                            emit_trace(trace_copy,
                                       "modem_p2p_auth_rx:mod=" +
                                           std::to_string(rx_frame->module) +
                                           ",flag=" + std::to_string(rx_frame->flag) +
                                           ",len=" + std::to_string(rx_frame->payload.size()));
                        }
                    }
                }));
                modem_internal::delay_ct(std::chrono::milliseconds(250), ct);
            }
        }

        std::vector<std::string> verify_candidates;
        const std::string trimmed_gc_ip = modem_internal::trim_copy(go_offer.gc_ip);
        if (!trimmed_gc_ip.empty()) {
            verify_candidates.push_back(trimmed_gc_ip);
        }
        if (std::find(verify_candidates.begin(), verify_candidates.end(), gc_info.local_ipv4) ==
            verify_candidates.end()) {
            verify_candidates.push_back(gc_info.local_ipv4);
        }

        std::optional<modem_internal::VerifyP2pReply> verify_reply;
        int64_t verify_seq = 2;
        for (const std::string& candidate_ip : verify_candidates) {
            modem_share_helpers::WaitCell<modem_internal::VerifyP2pReply> attempt_cell;
            {
                std::lock_guard<std::mutex> lk(*verify_mutex);
                *verify_slot = attempt_cell;
            }
            const std::string verify_json = fenxiang::modem::build_verify_p2p_request_json(
                candidate_ip, modem_internal::LOCAL_SESSION_PORT, go_offer.go_ip);
            const std::vector<uint8_t> verify_bytes(verify_json.begin(), verify_json.end());
            const std::vector<uint8_t> enc_verify =
                fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                    derived_key, auth_seq, verify_bytes);
            const std::vector<uint8_t> vframe = fenxiang::modem::pack_br_auth_frame(
                conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2,
                fenxiang::modem::DATA_TYPE_CONNECTION, fenxiang::modem::MODULE_P2P_LISTEN,
                verify_seq, 0, enc_verify);
            verify_seq++;
            try {
                br_client->send_all(vframe);
            } catch (const fenxiang::radio::modem::RfcommError& err) {
                throw modem_internal::map_rfcomm_error(err);
            }

            const auto reply = attempt_cell.wait_with_timeout(std::chrono::seconds(8), ct);
            if (!reply.has_value()) {
                verify_reply.reset();
                break;
            }
            const bool success = reply->err_code == 0 && reply->p2p_port > 0 &&
                                 reply->p2p_ip.has_value() &&
                                 !modem_internal::trim_copy(*reply->p2p_ip).empty();
            verify_reply = reply;
            if (success) {
                break;
            }
        }

        const bool has_valid_verify =
            verify_reply.has_value() && verify_reply->err_code == 0 &&
            verify_reply->p2p_port > 0 && verify_reply->p2p_ip.has_value() &&
            !modem_internal::trim_copy(*verify_reply->p2p_ip).empty();
        if (!has_valid_verify) {
            if (!verify_reply.has_value()) {
                trace("modem_stage_fail:gc_verify_p2p:timeout");
            } else {
                trace("modem_stage_fail:gc_verify_p2p:err=" +
                      std::to_string(verify_reply->err_code));
            }
            if (p2p_auth_sock) {
                p2p_auth_sock->shutdown();
            }
            modem_internal::try_send_br_p2p_disconnect(
                *br_client, derived_key, auth_seq, wlan_adapter->mac, *conn_tx_seq);
            return nullptr;
        }

        trace("modem_gc_verify_p2p_ok:port=" + std::to_string(verify_reply->p2p_port));
        if (!modem_internal::try_parse_ipv4_canon(gc_info.local_ipv4).has_value()) {
            throw ServiceEngineError::argument("Local GC IPv4 address is invalid.");
        }
        const std::string verify_p2p_ip = verify_reply->p2p_ip.value_or(std::string());
        auto dmodem = run_dmodem_handshake(
            derived_key, auth_seq, local_uuid, gc_info.local_ipv4, verify_p2p_ip,
            verify_reply->p2p_port, fenxiang::modem::ROUTE_TYPE_WIFI_P2P,
            fenxiang::modem::FLAG_BR, gc_info.local_ipv4, verify_p2p_ip, verify_reply->p2p_port,
            fenxiang::modem::ROUTE_TYPE_WIFI_P2P, fenxiang::modem::FLAG_BR, gc_info.local_ipv4,
            bg, ct);
        if (!dmodem.has_value()) {
            if (p2p_auth_sock) {
                p2p_auth_sock->shutdown();
            }
            modem_internal::try_send_br_p2p_disconnect(
                *br_client, derived_key, auth_seq, wlan_adapter->mac, *conn_tx_seq);
            return nullptr;
        }

        br_guard.disarm();
        auto active = std::make_unique<modem_internal::ActiveModemSession>();
        active->transport_mode = TRANSPORT_LABEL;
        active->local_p2p_ip = gc_info.local_ipv4;
        active->local_p2p_mac = gc_info.local_mac;
        active->p2p_interface_index = gc_info.interface_index;
        active->p2p_interface_name = gc_info.interface_name;
        active->peer_p2p_ip = go_offer.go_ip;
        active->cell_info = dmodem->cell_info;
        active->gc_client = std::move(gc_client);
        active->derived_key = derived_key;
        active->auth_seq = auth_seq;
        active->next_br_conn_seq = [conn_tx_seq]() {
            return conn_tx_seq->fetch_add(2, std::memory_order_seq_cst) + 2;
        };
        active->inbound = std::move(inbound);
        active->br_client = std::move(br_client);
        active->p2p_auth_stream = std::move(p2p_auth_sock);
        active->ch_manual = std::move(dmodem->ch_manual);
        active->ch_signal = std::move(dmodem->ch_signal);
        active->ch_user = std::move(dmodem->ch_user);
        bg.transfer_to(active->bg_group);
        active->remote_callback = std::move(dmodem->remote_callback);
        return active;
    } catch (const fenxiang::modem::ModemError& err) {
        const ServiceEngineError mapped = modem_internal::map_modem_error(err);
        trace(std::string("modem_connect_failed:") + TRANSPORT_LABEL + ":" +
              modem_internal::describe_error_for_trace(mapped));
        return nullptr;
    } catch (const ServiceEngineError& err) {
        if (err.is_cancelled() && ct.is_cancelled()) {
            throw;
        }
        trace(std::string("modem_connect_failed:") + TRANSPORT_LABEL + ":" +
              modem_internal::describe_error_for_trace(err));
        return nullptr;
    } catch (...) {
        trace(std::string("modem_connect_failed:") + TRANSPORT_LABEL + ":Exception");
        return nullptr;
    }
}

std::shared_ptr<modem_internal::SharedTcpSocket>
ModemShareEngine::Impl::try_complete_p2p_auth_handshake(
    const std::string& go_ip, int32_t go_port, const std::string& local_gc_ip,
    const std::string& local_wlan_mac, const std::string& local_bt_mac,
    const fenxiang::modem::ModemTrustState& trust, const std::string& local_device_name,
    const std::vector<uint8_t>& derived_key, const std::string& local_uuid,
    const std::string& local_network_id, const CancellationToken& ct) {
    const char* stage = "connect";
    try {
        if (!modem_internal::try_parse_ipv4_canon(local_gc_ip).has_value()) {
            throw ServiceEngineError::argument("Local GC IP is invalid.");
        }
        if (!modem_internal::try_parse_ipv4_canon(go_ip).has_value() || go_port <= 0 ||
            go_port > 65535) {
            throw ServiceEngineError::argument("GO endpoint is invalid.");
        }
        auto sock = modem_internal::connect_tcp_with_timeout(
            go_ip, go_port, std::chrono::seconds(5), local_gc_ip, ct, stage);

        const int32_t p2p_auth_seq =
            modem_internal::random_i32_range(1'000'000, 999'999'999) & ~1;
        std::atomic<int64_t> p2p_conn_seq{0};

        stage = "dev_id";
        const std::string dev_id_json = modem_internal::build_device_id_json_impl(
            "retAuthInfo", local_uuid, trust.local_udid, local_gc_ip, trust.local_user_id,
            trust.peer_access_user_sk_id, derived_key, trust.local_account_id);
        std::vector<uint8_t> body(dev_id_json.begin(), dev_id_json.end());
        body.push_back(0);
        send_p2p_auth_frame(*sock, p2p_conn_seq, fenxiang::modem::DATA_TYPE_DEVICE_ID,
                            fenxiang::modem::MODULE_TRUST_ENGINE, p2p_auth_seq, 0, body, ct);

        const auto dev_id_reply = modem_internal::read_next_auth_data_with_timeout(
            *sock, fenxiang::modem::DATA_TYPE_DEVICE_ID, fenxiang::modem::MODULE_TRUST_ENGINE,
            std::chrono::seconds(5), ct);
        if (!dev_id_reply.has_value() ||
            !modem_internal::verify_normalized_data_true_impl(
                derived_key, modem_internal::decode_null_trimmed_utf8(*dev_id_reply))) {
            trace("modem_gc_p2p_auth_hs_fail:dev_id_verify");
            return nullptr;
        }

        stage = "dev_info";
        const std::string dev_info_json = modem_internal::build_device_info_json_impl(
            5, local_device_name, trust.local_udid, local_uuid, local_network_id, local_gc_ip,
            trust.local_account_id, trust.local_user_id, local_bt_mac, local_wlan_mac,
            modem_share_helpers::unknown_mac_address());
        std::vector<uint8_t> dev_info_bytes(dev_info_json.begin(), dev_info_json.end());
        dev_info_bytes.push_back(0);
        const std::vector<uint8_t> enc_dev_info =
            fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                derived_key, p2p_auth_seq, dev_info_bytes);
        send_p2p_auth_frame(*sock, p2p_conn_seq, fenxiang::modem::DATA_TYPE_DEVICE_INFO,
                            fenxiang::modem::MODULE_AUTH_CONNECTION, p2p_auth_seq, 0,
                            enc_dev_info, ct);

        const auto dev_info_reply = modem_internal::read_next_auth_data_with_timeout(
            *sock, fenxiang::modem::DATA_TYPE_DEVICE_INFO,
            fenxiang::modem::MODULE_AUTH_CONNECTION, std::chrono::seconds(5), ct);
        if (!dev_info_reply.has_value()) {
            trace("modem_gc_p2p_auth_hs_fail:dev_info_timeout");
            return nullptr;
        }

        stage = "close_ack";
        send_p2p_auth_frame(*sock, p2p_conn_seq, fenxiang::modem::DATA_TYPE_CLOSE_ACK, 0,
                            p2p_auth_seq, 0, std::vector<uint8_t>{0x00}, ct);
        (void)modem_internal::read_next_auth_data_with_timeout(
            *sock, fenxiang::modem::DATA_TYPE_CLOSE_ACK, std::nullopt,
            std::chrono::milliseconds(1500), ct);

        stage = "ctrl_hs";
        const std::string hs_json =
            fenxiang::modem::build_p2p_ctrl_chl_handshake_json(local_wlan_mac, local_gc_ip);
        const std::vector<uint8_t> hs_bytes(hs_json.begin(), hs_json.end());
        const std::vector<uint8_t> enc_hs =
            fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                derived_key, p2p_auth_seq, hs_bytes);
        send_p2p_auth_frame(*sock, p2p_conn_seq, fenxiang::modem::DATA_TYPE_CONNECTION,
                            fenxiang::modem::MODULE_P2P_LINK, 1, 0, enc_hs, ct);

        trace("modem_gc_p2p_auth_hs_ok");
        return sock;
    } catch (const fenxiang::modem::ModemError& err) {
        const ServiceEngineError mapped = modem_internal::map_modem_error(err);
        trace("modem_gc_p2p_auth_hs_fail:" + std::string(stage) + ":" +
              modem_internal::describe_connect_error_for_trace(mapped));
        return nullptr;
    } catch (const ServiceEngineError& err) {
        if (err.is_cancelled() && ct.is_cancelled()) {
            throw;
        }
        trace("modem_gc_p2p_auth_hs_fail:" + std::string(stage) + ":" +
              modem_internal::describe_connect_error_for_trace(err));
        return nullptr;
    }
}

std::optional<modem_internal::DModemHandshakeResult> ModemShareEngine::Impl::run_dmodem_handshake(
    const std::vector<uint8_t>& derived_key, int32_t auth_seq, const std::string& local_uuid,
    const std::string& local_p2p_ip, const std::string& signal_ip, int32_t signal_port,
    int32_t signal_route_type, uint32_t signal_open_flags,
    const std::optional<std::string>& signal_bind, const std::optional<std::string>& user_ip,
    int32_t user_port, int32_t user_route_type, uint32_t user_open_flags,
    const std::optional<std::string>& user_bind, modem_internal::BgGroup& bg,
    const CancellationToken& ct) {
    modem_share_helpers::WaitCell<std::vector<uint8_t>> manual_hs;
    modem_share_helpers::WaitCell<std::vector<uint8_t>> cap_neg;
    modem_share_helpers::WaitCell<std::vector<uint8_t>> ril_hs;
    modem_share_helpers::WaitCell<bool> got_14016;
    modem_share_helpers::WaitCell<bool> got_14026;
    modem_share_helpers::WaitCell<std::pair<int32_t, int32_t>> route_ack;
    auto signal_rx_trace_count = std::make_shared<std::atomic<int32_t>>(0);
    auto cell_mutex = std::make_shared<std::mutex>();
    auto captured_cell_info =
        std::make_shared<std::optional<fenxiang::modem::ModemCellularNetInfo>>();
    auto handshake_completed = std::make_shared<std::atomic<int32_t>>(0);
    auto remote_callback = std::make_shared<modem_internal::RemoteCallbackSlot>();

    ChannelShutdownGuard ch_guard;

    auto start_tdc_reader = [&](const std::shared_ptr<modem_internal::TdcChannel>& ch,
                                const char* channel_name, bool is_signal, bool is_manual) {
        bg.push(std::thread([ch, channel_name, is_signal, is_manual, manual_hs, cap_neg, ril_hs,
                             got_14016, got_14026, route_ack, signal_rx_trace_count, cell_mutex,
                             captured_cell_info, handshake_completed, remote_callback,
                             bg_cancel = bg.cancel, trace_copy = trace_cb]() mutable {
            std::atomic<int32_t> post_rx_count{0};
            while (ch->is_open() && !bg_cancel.is_cancelled()) {
                const auto data_opt = ch->read_bytes(bg_cancel);
                if (!data_opt.has_value()) {
                    if (!bg_cancel.is_cancelled()) {
                        const std::string reason =
                            ch->last_read_close_reason().value_or("unknown");
                        emit_trace(trace_copy, std::string("modem_tdc_closed:") + channel_name +
                                                   ":" + reason);
                        if (is_signal) {
                            emit_trace(trace_copy, "modem_remote_stop:signal_closed:" + reason);
                            remote_callback->invoke();
                        }
                    }
                    break;
                }
                const std::vector<uint8_t>& data = *data_opt;

                if (handshake_completed->load(std::memory_order_seq_cst) != 0 &&
                    post_rx_count.fetch_add(1, std::memory_order_seq_cst) < 50) {
                    const int32_t receiver =
                        data.size() >= 16 ? read_i32_le(data.data() + 12) : -1;
                    const uint16_t rx_unsol =
                        data.size() >= 24 ? read_u16_le(data.data() + 22) : 0;
                    emit_trace(trace_copy,
                               std::string("modem_tdc_rx:") + channel_name +
                                   ":len=" + std::to_string(data.size()) +
                                   ",r=" + std::to_string(receiver) +
                                   ",u=" + std::to_string(rx_unsol));
                }

                if (is_manual && !data.empty()) {
                    (void)manual_hs.try_set(data);
                }

                if (is_signal && !ril_hs.is_completed() &&
                    signal_rx_trace_count->fetch_add(1, std::memory_order_seq_cst) < 10) {
                    const int32_t receiver =
                        data.size() >= 16 ? read_i32_le(data.data() + 12) : -1;
                    const uint16_t unsol_id =
                        data.size() >= 24 ? read_u16_le(data.data() + 22) : 0;
                    emit_trace(trace_copy, "modem_sig_rx:len=" + std::to_string(data.size()) +
                                               ",r=" + std::to_string(receiver) +
                                               ",u=" + std::to_string(unsol_id));
                }

                if (is_signal && fenxiang::modem::is_capability_negotiate_request(data)) {
                    (void)cap_neg.try_set(data);
                }
                if (is_signal && fenxiang::modem::is_ril_handshake_request(data)) {
                    (void)ril_hs.try_set(data);
                }
                if (fenxiang::modem::is_logical_ready(data)) {
                    (void)got_14016.try_set(true);
                }
                if (const auto net_info = fenxiang::modem::try_parse_cellular_net_info(data)) {
                    std::lock_guard<std::mutex> lk(*cell_mutex);
                    *captured_cell_info = net_info;
                }
                if (const auto cell_rsp =
                        fenxiang::modem::try_parse_cellular_data_response(data)) {
                    if (cell_rsp->first == 1 && cell_rsp->second == 0) {
                        (void)got_14026.try_set(true);
                    }
                }
                if (const auto ack = fenxiang::modem::try_parse_route_ack(data)) {
                    (void)route_ack.try_set(*ack);
                }
                if (data.size() >= 24 &&
                    read_u16_le(data.data() + 22) == fenxiang::modem::UNSOL_ID_MODEM_STOPPED) {
                    const int32_t receiver = read_i32_le(data.data() + 12);
                    emit_trace(trace_copy,
                               std::string("modem_remote_stop:unsol_14004:ch=") + channel_name +
                                   ",r=" + std::to_string(receiver) +
                                   ",len=" + std::to_string(data.size()));
                    remote_callback->invoke();
                }
            }
        }));
    };

    auto ch_manual = modem_internal::TdcChannel::open(
        derived_key, auth_seq, local_uuid, "com.huawei.boosterd.manualhandshake", "manual",
        signal_ip, signal_port, signal_route_type, signal_open_flags, signal_bind, trace_cb, ct);
    if (!ch_manual) {
        trace("modem_stage_fail:tdc_manual");
        return std::nullopt;
    }
    ch_guard.track(ch_manual);
    start_tdc_reader(ch_manual, "manual", false, true);

    if (const auto manual_reply = manual_hs.wait_with_timeout(std::chrono::seconds(4), ct)) {
        const int32_t hs_res =
            manual_reply->size() >= 26 ? read_i16_le(manual_reply->data() + 24) : -1;
        trace("modem_manual_hs:len=" + std::to_string(manual_reply->size()) +
              ",res=" + std::to_string(hs_res));
        modem_internal::delay_ct(std::chrono::milliseconds(120), ct);
    } else {
        trace("modem_manual_hs:timeout");
    }

    auto ch_signal = modem_internal::TdcChannel::open(
        derived_key, auth_seq, local_uuid, "com.huawei.boosterd.signal", "signal", signal_ip,
        signal_port, signal_route_type, signal_open_flags, signal_bind, trace_cb, ct);
    if (!ch_signal) {
        trace("modem_stage_fail:tdc_signal");
        return std::nullopt;
    }
    ch_guard.track(ch_signal);
    start_tdc_reader(ch_signal, "signal", true, false);

    if (!cap_neg.wait_with_timeout(std::chrono::seconds(6), ct).has_value()) {
        trace("modem_stage_fail:cap_neg_timeout");
        return std::nullopt;
    }
    ch_signal->send_bytes(fenxiang::modem::build_capability_negotiate_response(), ct);

    const auto ril_req = ril_hs.wait_with_timeout(std::chrono::seconds(5), ct);
    if (!ril_req.has_value()) {
        trace("modem_stage_fail:ril_hs_timeout");
        return std::nullopt;
    }
    std::vector<uint8_t> ril_reply;
    try {
        ril_reply = fenxiang::modem::build_ril_handshake_reply(*ril_req);
    } catch (const fenxiang::modem::ModemError& err) {
        throw modem_internal::map_modem_error(err);
    }
    ch_signal->send_bytes(ril_reply, ct);

    const auto got14016 = got_14016.wait_with_timeout(std::chrono::seconds(5), ct);
    if (!got14016.has_value() || !*got14016) {
        trace("modem_stage_fail:wait_14016_timeout");
        return std::nullopt;
    }
    modem_internal::delay_ct(std::chrono::milliseconds(400), ct);

    std::shared_ptr<modem_internal::TdcChannel> ch_user;
    if (user_ip.has_value() && !modem_internal::trim_copy(*user_ip).empty() && user_port > 0) {
        ch_user = modem_internal::TdcChannel::open(
            derived_key, auth_seq, local_uuid, "com.huawei.boosterd.user", "user", *user_ip,
            user_port, user_route_type, user_open_flags, user_bind, trace_cb, ct);
    }
    if (!ch_user) {
        trace("modem_stage_fail:tdc_user");
        return std::nullopt;
    }
    ch_guard.track(ch_user);
    start_tdc_reader(ch_user, "user", false, false);
    modem_internal::delay_ct(std::chrono::milliseconds(700), ct);

    ch_signal->send_bytes(fenxiang::modem::build_cellular_data_request(true), ct);
    try {
        (void)got_14026.wait_with_timeout(std::chrono::seconds(4), ct);
    } catch (const ServiceEngineError&) {
    }

    std::vector<uint8_t> msg5502;
    try {
        msg5502 = fenxiang::modem::build_route_config_request(*ril_req, local_p2p_ip);
    } catch (const fenxiang::modem::ModemError& err) {
        throw modem_internal::map_modem_error(err);
    }
    ch_user->send_bytes(msg5502, ct);

    const auto route_ack_value = route_ack.wait_with_timeout(std::chrono::seconds(6), ct);
    if (!route_ack_value.has_value()) {
        trace("modem_stage_fail:route_ack:timeout");
        return std::nullopt;
    }
    if (route_ack_value->second != 0) {
        trace("modem_stage_fail:route_ack:res=" + std::to_string(route_ack_value->second));
        return std::nullopt;
    }

    handshake_completed->store(1, std::memory_order_seq_cst);
    ch_guard.disarm();

    modem_internal::DModemHandshakeResult result;
    result.ch_manual = std::move(ch_manual);
    result.ch_signal = std::move(ch_signal);
    result.ch_user = std::move(ch_user);
    {
        std::lock_guard<std::mutex> lk(*cell_mutex);
        result.cell_info = *captured_cell_info;
    }
    result.remote_callback = std::move(remote_callback);
    return result;
}

}  // namespace service
}  // namespace fenxiang
