#include "fenxiang/modem/dmodem_protocol.h"

#include "fenxiang/modem/error.h"
#include "modem_internal.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace modem {

namespace {

constexpr size_t CELL_INFO_PROTOCOL_OFFSET = 316;
constexpr size_t CELL_INFO_IFACE_OFFSET = 396;
constexpr size_t CELL_INFO_ADDRESSES_OFFSET = 476;
constexpr size_t CELL_INFO_DNS_OFFSET = 556;
constexpr size_t CELL_INFO_MTU_OFFSET = 796;
constexpr size_t CELL_INFO_SLOT_LENGTH = 80;

// Reads an ASCII slot up to `length` bytes, stopping at the first NUL and
// mapping bytes above 0x7F to '?' (mirrors Encoding.ASCII).
std::string read_ascii_slot(const std::vector<uint8_t>& frame, size_t offset, size_t length) {
    size_t end = offset + length;
    size_t nul = offset;
    while (nul < end && frame[nul] != 0) nul++;
    std::string out;
    out.reserve(nul - offset);
    for (size_t i = offset; i < nul; i++) {
        uint8_t b = frame[i];
        out.push_back(b <= 0x7F ? static_cast<char>(b) : '?');
    }
    return detail::trim(out);
}

}  // namespace

bool is_stale_fenxiang_direct_profile(const std::optional<std::string>& profile_name,
                                      const std::optional<std::string>& profile_xml) {
    if (!profile_name) return false;
    std::string name = detail::trim(*profile_name);
    if (name.empty() || name.rfind("DIRECT-", 0) != 0) return false;

    if (!profile_xml) return false;
    std::string xml = detail::trim(*profile_xml);
    if (xml.empty()) return false;

    std::string lower = detail::ascii_lower(xml);
    return lower.find("<connectionmode>manual</connectionmode>") != std::string::npos &&
           lower.find("<authentication>wpa2psk</authentication>") != std::string::npos &&
           lower.find("<encryption>aes</encryption>") != std::string::npos;
}

std::string format_traffic_bytes(int64_t bytes) {
    if (bytes <= 0) return "0 B";
    if (bytes < 1024) return std::to_string(bytes) + " B";
    if (bytes < 1024LL * 1024) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(bytes) / 1024.0);
        return buf;
    }
    if (bytes < 1024LL * 1024 * 1024) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.2f MB",
                      static_cast<double>(bytes) / (1024.0 * 1024.0));
        return buf;
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.2f GB",
                  static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
    return buf;
}

bool is_capability_negotiate_request(const std::vector<uint8_t>& frame) {
    return frame.size() == 84 && detail::read_i32_le(frame, 12) == 1;
}

bool is_ril_handshake_request(const std::vector<uint8_t>& frame) {
    return frame.size() == 620 && detail::read_i32_le(frame, 12) == RECEIVER_RIL &&
           detail::read_u16_le(frame, 22) == UNSOL_ID_RIL_HAND_SHAKE;
}

bool is_logical_ready(const std::vector<uint8_t>& frame) {
    return frame.size() == 288 && detail::read_i32_le(frame, 12) == RECEIVER_DCP_RSP &&
           detail::read_u16_le(frame, 22) == UNSOL_ID_LOGICAL_READY;
}

std::vector<uint8_t> build_capability_negotiate_response() {
    std::vector<uint8_t> resp(48, 0);
    detail::write_i32_le(resp, 12, RECEIVER_DCMS);
    detail::write_i32_le(resp, 16, 28);
    resp[20] = 0x01;
    resp[21] = 0x1A;  // 26 = 28 - 2
    resp[22] = 129;   // 0x81 = CapNegResp
    resp[23] = 0x18;  // 24 = 28 - 4
    detail::write_i32_le(resp, 24, 1);   // result = 1
    detail::write_i32_le(resp, 28, 17);  // deviceType = 17 (tablet)
    detail::write_i32_le(resp, 32, 1);   // peerModemId = 1
    detail::write_i32_le(resp, 36, 1);   // result = 1
    detail::write_i32_le(resp, 40, 1);   // cap flag
    detail::write_i32_le(resp, 44, 1);   // cap flag
    return resp;
}

std::vector<uint8_t> build_ril_handshake_reply(const std::vector<uint8_t>& ril_req620) {
    if (ril_req620.size() < 620) {
        throw argument_error(
            "Expected at least 620 bytes, got " + std::to_string(ril_req620.size()) + ".",
            "rilReq620");
    }

    int32_t total_len = static_cast<int32_t>(ril_req620.size());
    std::vector<uint8_t> reply = ril_req620;
    detail::write_i32_le(reply, 12, RECEIVER_RIL);
    detail::write_i32_le(reply, 16, total_len - 20);
    detail::write_u16_le(reply, 20, 0);
    detail::write_u16_le(reply, 22, UNSOL_ID_RIL_HAND_SHAKE);
    detail::write_i32_le(reply, 288, total_len - 292);

    // Swap [24..28] <-> [28..32].
    for (size_t i = 0; i < 4; i++) std::swap(reply[24 + i], reply[28 + i]);
    // Swap [32..160] <-> [160..288].
    for (size_t i = 0; i < 128; i++) std::swap(reply[32 + i], reply[160 + i]);
    // Swap [292..420] <-> [420..548].
    for (size_t i = 0; i < 128; i++) std::swap(reply[292 + i], reply[420 + i]);

    return reply;
}

std::vector<uint8_t> build_cellular_data_request(bool is_active) {
    std::vector<uint8_t> msg(296, 0);
    detail::write_i32_le(msg, 12, RECEIVER_DCP_REQ);
    detail::write_i32_le(msg, 16, 276);
    detail::write_u32_le(msg, 20, static_cast<uint32_t>(UNSOL_ID_CELL_DATA_REQ) << 16);
    detail::write_i32_le(msg, 288, 8);
    msg[292] = is_active ? 1 : 0;
    return msg;
}

std::vector<uint8_t> build_route_config_request(const std::vector<uint8_t>& ril_req620,
                                                const std::string& client_p2p_ip) {
    if (ril_req620.size() < 288) {
        throw argument_error(
            "Expected at least 288 bytes, got " + std::to_string(ril_req620.size()) + ".",
            "rilReq620");
    }

    auto parsed = detail::try_parse_ipv4(client_p2p_ip);
    if (!parsed) {
        throw argument_error("Client P2P IP must be a valid IPv4 address.", "clientP2pIp");
    }

    std::vector<uint8_t> msg(342, 0);
    detail::write_i32_le(msg, 12, RECEIVER_DCP_REQ);
    detail::write_i32_le(msg, 16, 322);
    detail::write_u16_le(msg, 20, 1);
    detail::write_u16_le(msg, 22, UNSOL_ID_ROUTE_CONFIG);
    detail::write_i32_le(msg, 24, 1);
    detail::write_i32_le(msg, 28, 0);

    // dstDeviceId = peer phone, srcDeviceId = local PC.
    std::copy(ril_req620.begin() + 160, ril_req620.begin() + 288, msg.begin() + 32);
    std::copy(ril_req620.begin() + 32, ril_req620.begin() + 160, msg.begin() + 160);

    detail::write_i32_le(msg, 288, 50);
    detail::write_i32_le(msg, 292, 1);

    const std::string& ip = *parsed;
    size_t copy_len = ip.size() < 16 ? ip.size() : 16;
    std::copy(ip.begin(), ip.begin() + static_cast<std::ptrdiff_t>(copy_len), msg.begin() + 296);
    std::copy(ip.begin(), ip.begin() + static_cast<std::ptrdiff_t>(copy_len), msg.begin() + 312);
    return msg;
}

std::optional<std::pair<int32_t, int32_t>> try_parse_cellular_data_response(
    const std::vector<uint8_t>& frame) {
    if (frame.size() < 300 || detail::read_u16_le(frame, 22) != UNSOL_ID_CELL_DATA_RSP) {
        return std::nullopt;
    }
    int32_t op = detail::read_i32_le(frame, 292);
    int32_t rsp = detail::read_i32_le(frame, 296);
    return std::pair<int32_t, int32_t>(op, rsp);
}

std::optional<std::pair<int32_t, int32_t>> try_parse_route_ack(
    const std::vector<uint8_t>& frame) {
    if (frame.size() != 94 || detail::read_i32_le(frame, 12) != RECEIVER_DCP_RSP ||
        detail::read_u16_le(frame, 20) != 1) {
        return std::nullopt;
    }
    int32_t param = detail::read_i32_le(frame, 86);
    int32_t result = detail::read_i32_le(frame, 90);
    return std::pair<int32_t, int32_t>(param, result);
}

std::optional<ModemCellularNetInfo> try_parse_cellular_net_info(
    const std::vector<uint8_t>& frame) {
    if (frame.size() < CELL_INFO_MTU_OFFSET + 4) return std::nullopt;
    if (detail::read_i32_le(frame, 12) != RECEIVER_RIL ||
        detail::read_u16_le(frame, 22) != UNSOL_ID_CELL_DATA_INFO) {
        return std::nullopt;
    }

    std::string protocol = read_ascii_slot(frame, CELL_INFO_PROTOCOL_OFFSET, CELL_INFO_SLOT_LENGTH);
    std::string iface_name = read_ascii_slot(frame, CELL_INFO_IFACE_OFFSET, CELL_INFO_SLOT_LENGTH);
    std::string addresses =
        read_ascii_slot(frame, CELL_INFO_ADDRESSES_OFFSET, CELL_INFO_SLOT_LENGTH);
    std::string dns_raw = read_ascii_slot(frame, CELL_INFO_DNS_OFFSET, CELL_INFO_SLOT_LENGTH);

    std::string ipv4;
    {
        size_t start = 0;
        while (start <= addresses.size()) {
            size_t sp = addresses.find(' ', start);
            std::string token = (sp == std::string::npos)
                                    ? addresses.substr(start)
                                    : addresses.substr(start, sp - start);
            auto canonical = detail::try_parse_ipv4(token);
            if (canonical) {
                ipv4 = *canonical;
                break;
            }
            if (sp == std::string::npos) break;
            start = sp + 1;
        }
    }

    std::vector<std::string> dns_list;
    {
        size_t start = 0;
        while (start <= dns_raw.size()) {
            size_t sp = dns_raw.find(' ', start);
            std::string token = (sp == std::string::npos)
                                    ? dns_raw.substr(start)
                                    : dns_raw.substr(start, sp - start);
            auto canonical = detail::try_parse_ipv4(token);
            if (canonical) {
                bool seen = false;
                for (const auto& d : dns_list) {
                    if (d == *canonical) {
                        seen = true;
                        break;
                    }
                }
                if (!seen) dns_list.push_back(*canonical);
            }
            if (sp == std::string::npos) break;
            start = sp + 1;
        }
    }

    int32_t raw_mtu = detail::read_i32_le(frame, CELL_INFO_MTU_OFFSET);
    int32_t mtu = (raw_mtu >= MIN_MTU && raw_mtu <= MAX_MTU) ? raw_mtu : DEFAULT_MTU;

    ModemCellularNetInfo info;
    info.protocol = std::move(protocol);
    info.interface_name = std::move(iface_name);
    info.ipv4_address = std::move(ipv4);
    info.ipv4_dns_servers = std::move(dns_list);
    info.mtu = mtu;
    return info;
}

}  // namespace modem
}  // namespace fenxiang
