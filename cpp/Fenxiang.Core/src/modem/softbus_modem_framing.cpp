#include "fenxiang/modem/softbus_modem_framing.h"

#include "fenxiang/modem/error.h"
#include "modem_internal.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace modem {

namespace {

detail::JsonValue intv(int32_t value) {
    return detail::JsonValue::integer(value);
}

std::string build_json(const std::vector<std::pair<std::string, detail::JsonValue>>& entries) {
    return detail::json_object(entries);
}

std::optional<std::string> get_optional_string(const detail::JsonNode& root, const char* prop) {
    const detail::JsonNode* v = detail::find_member(root, prop);
    if (!v) return std::nullopt;
    if (v->type == detail::JsonNode::Type::String) return v->string;
    if (v->type == detail::JsonNode::Type::Number) return v->number;
    return std::nullopt;
}

std::optional<int32_t> get_optional_int32(const detail::JsonNode& root, const char* prop) {
    const detail::JsonNode* v = detail::find_member(root, prop);
    if (!v) return std::nullopt;
    if (v->type == detail::JsonNode::Type::Number) {
        return detail::node_int32(v);
    }
    if (v->type == detail::JsonNode::Type::String) {
        return detail::parse_i32_invariant(v->string);
    }
    return std::nullopt;
}

}  // namespace

std::string P2pGoOffer::to_string() const {
    std::string out = "P2pGoOffer { GoIp = " + go_ip;
    out += ", GoPort = " + std::to_string(go_port);
    out += ", GcIp = " + gc_ip;
    out += ", FrequencyMhz = " + std::to_string(frequency_mhz);
    out += ", Mode = " + mode;
    out += ", ExpectDhcp = ";
    out += (expect_dhcp ? "True" : "False");
    out += ", credentials = redacted }";
    return out;
}

std::vector<uint8_t> pack_conn_frame(int32_t module, int64_t seq, int32_t flag,
                                     const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> buf(CONN_HEAD_SIZE + payload.size(), 0);
    detail::write_u32_le(buf, 0, MAGIC);
    detail::write_i32_le(buf, 4, module);
    detail::write_i64_le(buf, 8, seq);
    detail::write_i32_le(buf, 16, flag);
    detail::write_u32_le(buf, 20, static_cast<uint32_t>(payload.size()));
    std::copy(payload.begin(), payload.end(), buf.begin() + CONN_HEAD_SIZE);
    return buf;
}

std::optional<SoftBusConnHeader> try_unpack_conn_header(const std::vector<uint8_t>& header24) {
    if (header24.size() < CONN_HEAD_SIZE) return std::nullopt;

    uint32_t magic = detail::read_u32_le(header24, 0);
    uint32_t len = detail::read_u32_le(header24, 20);
    if (magic != MAGIC || len > static_cast<uint32_t>(MAX_PACKET_SIZE)) return std::nullopt;

    SoftBusConnHeader h;
    h.magic = magic;
    h.module = detail::read_i32_le(header24, 4);
    h.seq = detail::read_i64_le(header24, 8);
    h.flag = detail::read_i32_le(header24, 16);
    h.len = len;
    return h;
}

std::vector<uint8_t> pack_br_auth_frame(int64_t conn_seq, uint32_t data_type, int32_t auth_module,
                                        int64_t auth_seq, int32_t auth_flag,
                                        const std::vector<uint8_t>& body) {
    std::vector<uint8_t> buf(CONN_HEAD_SIZE + AUTH_HEAD_SIZE + body.size(), 0);
    detail::write_u32_le(buf, 0, MAGIC);
    detail::write_i32_le(buf, 4, MODULE_DEVICE_AUTH);
    detail::write_i64_le(buf, 8, conn_seq);
    detail::write_i32_le(buf, 16, CONN_HIGH);
    detail::write_u32_le(buf, 20, static_cast<uint32_t>(AUTH_HEAD_SIZE + body.size()));

    detail::write_u32_le(buf, CONN_HEAD_SIZE, data_type);
    detail::write_i32_le(buf, CONN_HEAD_SIZE + 4, auth_module);
    detail::write_i64_le(buf, CONN_HEAD_SIZE + 8, auth_seq);
    detail::write_i32_le(buf, CONN_HEAD_SIZE + 16, auth_flag);
    detail::write_u32_le(buf, CONN_HEAD_SIZE + 20, static_cast<uint32_t>(body.size()));

    std::copy(body.begin(), body.end(), buf.begin() + CONN_HEAD_SIZE + AUTH_HEAD_SIZE);
    return buf;
}

std::optional<std::pair<SoftBusAuthHeader, std::vector<uint8_t>>> try_unpack_auth_data(
    const std::vector<uint8_t>& conn_payload) {
    if (conn_payload.size() < AUTH_HEAD_SIZE) return std::nullopt;

    uint32_t len = detail::read_u32_le(conn_payload, 20);
    if (len > static_cast<uint32_t>(conn_payload.size() - AUTH_HEAD_SIZE)) return std::nullopt;

    SoftBusAuthHeader h;
    h.data_type = detail::read_u32_le(conn_payload, 0);
    h.module = detail::read_i32_le(conn_payload, 4);
    h.seq = detail::read_i64_le(conn_payload, 8);
    h.flag = detail::read_i32_le(conn_payload, 16);
    h.len = len;

    std::vector<uint8_t> body(
        conn_payload.begin() + static_cast<std::ptrdiff_t>(AUTH_HEAD_SIZE),
        conn_payload.begin() + static_cast<std::ptrdiff_t>(AUTH_HEAD_SIZE + len));
    return std::make_pair(h, std::move(body));
}

std::string build_p2p_conn_v1_request_json(const std::string& go_mac,
                                           const std::string& peer_p2p_mac,
                                           const std::string& go_ip, int32_t go_auth_port,
                                           const std::string& ssid,
                                           const std::string& passphrase, int32_t freq_mhz) {
    std::string group_config =
        ssid + "\n" + go_mac + "\n" + passphrase + "\n" + std::to_string(freq_mhz) + "\n1";
    return build_json({
        {"KEY_VERSION", intv(2)},
        {"KEY_COMMAND_TYPE", intv(P2P_CMD_CONN_V1_REQ)},
        {"KEY_CONTENT_TYPE", intv(P2P_CONTENT_TYPE_GO_INFO)},
        {"KEY_ROLE", intv(P2P_ROLE_GO)},
        {"KEY_EXPECTED_ROLE", intv(P2P_ROLE_GO)},
        {"KEY_MAC", detail::JsonValue::str(go_mac)},
        {"KEY_GO_MAC", detail::JsonValue::str(go_mac)},
        {"KEY_GC_MAC", detail::JsonValue::str(peer_p2p_mac)},
        {"KEY_GO_IP", detail::JsonValue::str(go_ip)},
        {"KEY_GC_IP", detail::JsonValue::str("")},
        {"KEY_GO_PORT", intv(go_auth_port)},
        {"KEY_GROUP_CONFIG", detail::JsonValue::str(group_config)},
        {"KEY_BRIDGE_SUPPORTED", detail::JsonValue::boolean(false)},
        {"KEY_SELF_WIFI_CONFIG", detail::JsonValue::str("")},
    });
}

std::string build_p2p_conn_v1_gc_request_json(const std::string& local_wlan_mac,
                                              int32_t station_frequency,
                                              const std::optional<std::string>& gc_channel_list) {
    std::string channel_list;
    if (gc_channel_list && !detail::trim(*gc_channel_list).empty()) {
        channel_list = *gc_channel_list;
    } else {
        channel_list = DEFAULT_GC_CHANNEL_LIST_5G;
    }
    return build_json({
        {"KEY_VERSION", intv(2)},
        {"KEY_COMMAND_TYPE", intv(P2P_CMD_CONN_V1_REQ)},
        {"KEY_CONTENT_TYPE", intv(P2P_CONTENT_TYPE_GC_INFO)},
        {"KEY_ROLE", intv(P2P_ROLE_NONE)},
        {"KEY_EXPECTED_ROLE", intv(P2P_ROLE_GC)},
        {"KEY_MAC", detail::JsonValue::str(local_wlan_mac)},
        {"KEY_GC_MAC", detail::JsonValue::str(local_wlan_mac)},
        {"KEY_GO_MAC", detail::JsonValue::str("")},
        {"KEY_GC_CHANNEL_LIST", detail::JsonValue::str(channel_list)},
        {"KEY_STATION_FREQUENCY", intv(station_frequency)},
        {"KEY_WIDE_BAND_SUPPORTED", detail::JsonValue::boolean(true)},
        {"KEY_BRIDGE_SUPPORTED", detail::JsonValue::boolean(false)},
        {"KEY_SELF_WIFI_CONFIG", detail::JsonValue::str("")},
    });
}

std::string build_p2p_conn_v1_result_json(const std::string& local_mac,
                                          const std::string& local_ip, int32_t result) {
    return build_json({
        {"KEY_VERSION", intv(2)},
        {"KEY_COMMAND_TYPE", intv(P2P_CMD_CONN_V1_RESP)},
        {"KEY_CONTENT_TYPE", intv(P2P_CONTENT_TYPE_RESULT)},
        {"KEY_RESULT", intv(result)},
        {"KEY_MAC", detail::JsonValue::str(local_mac)},
        {"KEY_IP", detail::JsonValue::str(local_ip)},
    });
}

std::string build_p2p_disconnect_v1_request_json(const std::string& local_mac) {
    return build_json({
        {"KEY_COMMAND_TYPE", intv(P2P_CMD_DISCONNECT_V1_REQ)},
        {"KEY_MAC", detail::JsonValue::str(local_mac)},
    });
}

std::string build_p2p_force_disconnect_v1_request_json(const std::string& local_mac) {
    return build_json({
        {"KEY_COMMAND_TYPE", intv(P2P_CMD_FORCE_DISCONNECT_V1_REQ)},
        {"KEY_MAC", detail::JsonValue::str(local_mac)},
    });
}

std::string build_p2p_ctrl_chl_handshake_json(const std::string& local_mac,
                                              const std::string& local_ip) {
    return build_json({
        {"KEY_COMMAND_TYPE", intv(P2P_CMD_CTRL_CHL_HANDSHAKE)},
        {"KEY_MAC", detail::JsonValue::str(local_mac)},
        {"KEY_IP", detail::JsonValue::str(local_ip)},
    });
}

std::string build_verify_p2p_request_json(const std::string& go_ip, int32_t local_session_port,
                                          const std::string& peer_p2p_ip) {
    return build_json({
        {"CODE", intv(CODE_VERIFY_P2P)},
        {"P2P_IP", detail::JsonValue::str(go_ip)},
        {"P2P_PORT", intv(local_session_port)},
        {"PEER_IP", detail::JsonValue::str(peer_p2p_ip)},
        {"PROTOCOL_TYPE", intv(LNN_PROTOCOL_IP)},
    });
}

std::optional<P2pGoOffer> try_parse_p2p_go_offer(const std::string& json) {
    if (detail::trim(json).empty()) return std::nullopt;

    detail::JsonParser parser(json);
    detail::JsonNode root;
    if (!parser.parse(root) || root.type != detail::JsonNode::Type::Object) return std::nullopt;

    auto get_str = [&](const char* key) { return get_optional_string(root, key); };
    auto get_int = [&](const char* key) { return get_optional_int32(root, key); };

    auto cmd = get_int("KEY_COMMAND_TYPE");
    auto content_type = get_int("KEY_CONTENT_TYPE");
    if (!cmd || *cmd != P2P_CMD_CONN_V1_RESP) return std::nullopt;
    if (!content_type || *content_type != P2P_CONTENT_TYPE_GO_INFO) return std::nullopt;

    auto group_config_opt = get_str("KEY_GROUP_CONFIG");
    if (!group_config_opt || detail::trim(*group_config_opt).empty()) return std::nullopt;
    const std::string& group_config = *group_config_opt;

    std::vector<std::string> parts;
    {
        size_t start = 0;
        while (start <= group_config.size()) {
            size_t nl = group_config.find('\n', start);
            std::string part = (nl == std::string::npos)
                                   ? group_config.substr(start)
                                   : group_config.substr(start, nl - start);
            parts.push_back(std::move(part));
            if (nl == std::string::npos) break;
            start = nl + 1;
        }
    }
    if (parts.size() < 4) return std::nullopt;

    std::string ssid = detail::trim(parts[0]);
    std::string go_bssid = detail::trim(parts[1]);
    std::string passphrase = parts[2];
    std::string freq_text = detail::trim(parts[3]);
    std::string mode = parts.size() >= 5 ? detail::trim(parts[4]) : "";
    if (ssid.empty() || passphrase.empty()) return std::nullopt;

    int32_t freq_mhz = detail::parse_i32_invariant(freq_text).value_or(0);

    auto go_ip_opt = get_str("KEY_GO_IP");
    if (!go_ip_opt) go_ip_opt = get_str("KEY_IP");
    std::string go_ip_raw = go_ip_opt.value_or("");
    auto parsed_go_ip = detail::try_parse_ipv4(go_ip_raw);
    if (!parsed_go_ip) return std::nullopt;

    auto go_mac_opt = get_str("KEY_GO_MAC");
    if (!go_mac_opt) go_mac_opt = get_str("KEY_MAC");
    std::string go_mac = detail::trim(go_mac_opt.value_or(""));

    int32_t go_port = get_int("KEY_GO_PORT").value_or(0);
    std::string gc_ip = detail::trim(get_str("KEY_GC_IP").value_or(""));
    bool expect_dhcp = (mode == "1") || detail::trim(gc_ip).empty();

    P2pGoOffer offer;
    offer.ssid = ssid;
    offer.go_bssid = go_bssid;
    offer.passphrase = passphrase;
    offer.frequency_mhz = freq_mhz;
    offer.mode = mode;
    offer.go_ip = *parsed_go_ip;
    offer.go_mac = go_mac;
    offer.go_port = go_port;
    offer.gc_ip = gc_ip;
    offer.expect_dhcp = expect_dhcp;
    return offer;
}

std::string build_tdc_open_channel_json(const std::string& session_name,
                                        const std::string& local_uuid,
                                        const std::vector<uint8_t>& channel_key32,
                                        int32_t route_type, const std::string& pkg_name) {
    if (channel_key32.size() != 32) {
        throw argument_error("Channel key must be 32 bytes.", "channelKey32");
    }

    return build_json({
        {"CODE", intv(CODE_OPEN_CHANNEL)},
        {"API_VERSION", intv(2)},
        {"FIRST_DATA_SIZE", intv(0)},
        {"BUS_NAME", detail::JsonValue::str(session_name)},
        {"CLIENT_BUS_NAME", detail::JsonValue::str(session_name)},
        {"GROUP_ID", detail::JsonValue::str("")},
        {"UID", intv(0)},
        {"PID", intv(1000)},
        {"SESSION_KEY", detail::JsonValue::str(detail::base64_encode(channel_key32))},
        {"MTU_SIZE", intv(65536)},
        {"TRANS_CAPABILITY", intv(0)},
        {"PKG_NAME", detail::JsonValue::str(pkg_name)},
        {"AUTH_STATE", detail::JsonValue::str("")},
        {"ROUTE_TYPE", intv(route_type)},
        {"BUSINESS_TYPE", intv(2)},
        {"AUTO_CLOSE_TIME", intv(0)},
        {"TRANS_FLAGS", intv(0)},
        {"MIGRATE_OPTION", intv(0)},
        {"MY_HANDLE_ID", intv(-1)},
        {"PEER_HANDLE_ID", intv(-1)},
        {"USER_ID", intv(100)},
        {"ACCOUNT_ID", detail::JsonValue::str("ohosAnonymousUid")},
        {"DEVICE_ID", detail::JsonValue::str(local_uuid)},
    });
}

}  // namespace modem
}  // namespace fenxiang
