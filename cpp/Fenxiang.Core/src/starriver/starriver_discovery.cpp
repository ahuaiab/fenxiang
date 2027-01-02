#include "fenxiang/starriver/starriver_discovery.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include "../lan/lan_internal.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace starriver {

namespace {

using fenxiang::lan::detail::JsonNode;
using fenxiang::lan::detail::JsonParser;
using fenxiang::lan::detail::ascii_lower;
using fenxiang::lan::detail::find_member;
using fenxiang::lan::detail::node_int64;
using fenxiang::lan::detail::parse_ipv4_octets;
using fenxiang::lan::detail::trim;

void fill_random(uint8_t* dst, size_t n) {
    ::BCryptGenRandom(nullptr, dst, static_cast<ULONG>(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

uint32_t random_u32() {
    uint8_t b[4];
    fill_random(b, sizeof(b));
    return static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) |
           (static_cast<uint32_t>(b[2]) << 16) | (static_cast<uint32_t>(b[3]) << 24);
}

std::string summary_hex(const std::string& identity) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<uint8_t> digest;
    if (::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, nullptr, 0) == 0) {
        if (::BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (identity.empty() ||
                ::BCryptHashData(hash,
                                 reinterpret_cast<PUCHAR>(const_cast<char*>(identity.data())),
                                 static_cast<ULONG>(identity.size()), 0) == 0) {
                DWORD len = 0;
                DWORD cb = 0;
                ::BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PBYTE>(&len),
                                    sizeof(len), &cb, 0);
                digest.resize(len);
                ::BCryptFinishHash(hash, digest.data(), len, 0);
            }
            ::BCryptDestroyHash(hash);
        }
        ::BCryptCloseAlgorithmProvider(alg, 0);
    }
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(digest.size() * 2);
    for (uint8_t b : digest) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

// Clips a UTF-8 string to at most `max` code points.
std::string clip_utf8(const std::string& s, size_t max) {
    size_t count = 0;
    size_t i = 0;
    while (i < s.size() && count < max) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        size_t len = 1;
        if ((c & 0xF8) == 0xF0) {
            len = 4;
        } else if ((c & 0xF0) == 0xE0) {
            len = 3;
        } else if ((c & 0xE0) == 0xC0) {
            len = 2;
        }
        if (i + len > s.size()) break;
        i += len;
        count++;
    }
    return s.substr(0, i);
}

bool decode_utf8_code_point(const std::string& s, size_t& i, uint32_t& cp) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80) {
        cp = c;
        i += 1;
        return true;
    }
    size_t n;
    uint32_t val;
    if ((c & 0xE0) == 0xC0) {
        n = 2;
        val = c & 0x1F;
    } else if ((c & 0xF0) == 0xE0) {
        n = 3;
        val = c & 0x0F;
    } else if ((c & 0xF8) == 0xF0) {
        n = 4;
        val = c & 0x07;
    } else {
        return false;
    }
    if (i + n > s.size()) return false;
    for (size_t k = 1; k < n; k++) {
        unsigned char cc = static_cast<unsigned char>(s[i + k]);
        if ((cc & 0xC0) != 0x80) return false;
        val = (val << 6) | (cc & 0x3F);
    }
    cp = val;
    i += n;
    return true;
}

// Matches `System.Text.Json.JsonSerializer.Serialize(string)` default encoder.
std::string json_string(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 2);
    out.push_back('"');
    size_t i = 0;
    while (i < value.size()) {
        uint32_t cp = 0;
        unsigned char c = static_cast<unsigned char>(value[i]);
        if (c < 0x80) {
            cp = c;
            i += 1;
        } else if (!decode_utf8_code_point(value, i, cp)) {
            cp = 0xFFFD;
            i += 1;
        }
        switch (cp) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (cp == '<' || cp == '>' || cp == '&' || cp == '\'' || cp == '+' ||
                    cp == '`') {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04X", static_cast<unsigned int>(cp));
                    out += buf;
                } else if (cp < 0x20 || cp > 0x7E) {
                    if (cp <= 0xFFFF) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04X",
                                      static_cast<unsigned int>(cp));
                        out += buf;
                    } else {
                        uint32_t v = cp - 0x10000;
                        uint32_t hi = 0xD800 + (v >> 10);
                        uint32_t lo = 0xDC00 + (v & 0x3FF);
                        char buf[16];
                        std::snprintf(buf, sizeof(buf), "\\u%04X\\u%04X", hi, lo);
                        out += buf;
                    }
                } else {
                    out.push_back(static_cast<char>(cp));
                }
        }
    }
    out.push_back('"');
    return out;
}

void push_coap_option(std::vector<uint8_t>& buf, uint8_t delta, const std::string& value) {
    size_t len = value.size();
    if (len < 13) {
        buf.push_back(static_cast<uint8_t>((delta << 4) | static_cast<uint8_t>(len)));
    } else {
        buf.push_back(static_cast<uint8_t>((delta << 4) | 13));
        buf.push_back(static_cast<uint8_t>(len - 13));
    }
    buf.insert(buf.end(), value.begin(), value.end());
}

void push_announce_preamble(std::vector<uint8_t>& out, const std::string& local_ip) {
    uint8_t mid[2];
    fill_random(mid, sizeof(mid));
    out.push_back(0x50);
    out.push_back(0x02);
    out.push_back(mid[0]);
    out.push_back(mid[1]);
    push_coap_option(out, 3, local_ip);      // Uri-Host (option 3)
    push_coap_option(out, 8, "device_discover");  // Uri-Path (option 3 + 8 = 11)
    out.push_back(0xFF);
}

void push_confirmable_preamble(std::vector<uint8_t>& out) {
    uint8_t tok[4];
    fill_random(tok, sizeof(tok));
    out.push_back(0x42);
    out.push_back(0x02);
    out.insert(out.end(), tok, tok + 4);
    out.push_back(0xBD);  // Uri-Path (delta 11, len 13 ext)
    out.push_back(0x02);  // extended length (13 + 2 = 15)
    const std::string uri = "device_discover";
    out.insert(out.end(), uri.begin(), uri.end());
    out.push_back(0x11);  // Content-Format (delta 1, len 1)
    out.push_back(0x32);  // value 50 = application/json
    out.push_back(0xFF);
}

std::optional<int32_t> try_parse_service_port(const std::string& service_data) {
    size_t start = 0;
    while (start <= service_data.size()) {
        size_t comma = service_data.find(',', start);
        std::string part = (comma == std::string::npos)
                               ? service_data.substr(start)
                               : service_data.substr(start, comma - start);
        std::string trimmed = trim(part);
        if (trimmed.size() >= 5 && ascii_lower(trimmed.substr(0, 5)) == "port:") {
            std::string digits = trimmed.substr(5);
            bool all_digits = !digits.empty();
            for (char c : digits) {
                if (c < '0' || c > '9') {
                    all_digits = false;
                    break;
                }
            }
            if (all_digits) {
                try {
                    size_t pos = 0;
                    long long v = std::stoll(digits, &pos);
                    if (pos == digits.size() && v >= 1 && v <= 65535) {
                        return static_cast<int32_t>(v);
                    }
                } catch (...) {
                }
            }
        }
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return std::nullopt;
}

}  // namespace

bool StarRiverPeer::is_online() const {
    double secs =
        std::chrono::duration<double>(std::chrono::system_clock::now() - last_seen_utc).count();
    return secs <= 18.0;
}

std::string StarRiverPeer::kind_label() const {
    if (kind == "phone") return "手机";
    if (kind == "tablet") return "平板";
    if (kind == "computer") return "电脑";
    return "设备";
}

bool is_discovery_packet(const std::vector<uint8_t>& data) {
    if (data.size() < 32) return false;
    static const uint8_t marker[] = "device_discover";
    const size_t marker_len = 15;
    for (size_t i = 0; i + marker_len <= data.size(); i++) {
        bool match = true;
        for (size_t k = 0; k < marker_len; k++) {
            if (data[i + k] != marker[k]) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

std::vector<uint8_t> build_discovery_beacon(const std::string& local_ip, int32_t tcp_port,
                                            const std::string& identity,
                                            const std::string& name, bool discovering) {
    uint32_t seq_no = random_u32() % 65536;
    std::string device_id = "{\"UDID\":\"" + identity + "\"}";
    int mode = discovering ? 1 : 10;
    std::string clipped = clip_utf8(name, 60);

    std::string extend;
    if (discovering) {
        extend = "summary:" + summary_hex(identity) + ",nbVer:9,OH:1,icon:1,abl:31,rssi:-58";
    } else {
        extend = "osType:2,nbVer:9,rssi:-58,abl:8";
    }

    std::string json = "{\"deviceId\":" + json_string(device_id) +
                       ",\"devicename\":" + json_string(clipped) +
                       ",\"type\":" + std::to_string(DEVICE_TYPE_PC) +
                       ",\"hicomversion\":\"\"" +
                       ",\"mode\":" + std::to_string(mode) +
                       ",\"deviceHash\":\"\"" +
                       ",\"serviceData\":" + json_string("port:" + std::to_string(tcp_port) + ",") +
                       ",\"extendServiceData\":" + json_string(extend) +
                       ",\"wlanIp\":\"" + local_ip + "\"" +
                       ",\"capabilityBitmap\":[" + std::to_string(CAPABILITY_BITS) + "]" +
                       ",\"bType\":5" +
                       ",\"seqNo\":" + std::to_string(seq_no) +
                       "}";

    std::vector<uint8_t> out;
    out.reserve(32 + json.size());
    if (discovering) {
        push_announce_preamble(out, local_ip);
    } else {
        push_confirmable_preamble(out);
    }
    out.insert(out.end(), json.begin(), json.end());
    return out;
}

std::vector<uint8_t> build_harmony_query(const std::string& local_ip, int32_t tcp_port,
                                         const std::string& identity,
                                         const std::string& name) {
    uint32_t seq_no = random_u32() % 65536;
    std::string device_id = "{\"UDID\":\"" + identity + "\"}";
    std::string clipped = clip_utf8(name, 60);

    std::string json = "{\"deviceId\":" + json_string(device_id) +
                       ",\"devicename\":" + json_string(clipped) +
                       ",\"type\":" + std::to_string(DEVICE_TYPE_PC) +
                       ",\"hicomversion\":\"\"" +
                       ",\"mode\":1" +
                       ",\"deviceHash\":\"\"" +
                       ",\"serviceData\":" + json_string("port:" + std::to_string(tcp_port) + ",") +
                       ",\"extendServiceData\":" + json_string("osType:2,nbVer:9,rssi:-58,abl:8") +
                       ",\"wlanIp\":\"" + local_ip + "\"" +
                       ",\"capabilityBitmap\":[" + std::to_string(CAPABILITY_BITS) + "]" +
                       ",\"bType\":5" +
                       ",\"seqNo\":" + std::to_string(seq_no) +
                       ",\"coapUri\":\"coap://" + local_ip + "/device_discover\"" +
                       "}";

    std::vector<uint8_t> out;
    out.reserve(32 + json.size());
    push_confirmable_preamble(out);
    out.insert(out.end(), json.begin(), json.end());
    return out;
}

std::optional<ParsedBeacon> try_parse_discovery_beacon(
    const std::vector<uint8_t>& data, const std::string& host,
    const std::vector<PhysicalSubnet>& subnets) {
    if (!parse_ipv4_octets(host).has_value()) return std::nullopt;

    for (const PhysicalSubnet& s : subnets) {
        if (s.local_ip == host) return std::nullopt;
    }
    bool on_subnet = false;
    for (const PhysicalSubnet& s : subnets) {
        if (is_same_subnet(host, s.local_ip, s.subnet_mask)) {
            on_subnet = true;
            break;
        }
    }
    if (!on_subnet) return std::nullopt;

    if (data.size() < 4) return std::nullopt;
    if ((data[0] >> 6) != 1) return std::nullopt;
    if ((data[0] & 0x0F) > 8) return std::nullopt;

    uint8_t msg_type = (data[0] >> 4) & 3;
    size_t tok_len = data[0] & 0x0F;
    if (msg_type > 1) return std::nullopt;
    if (data[1] != 2) return std::nullopt;
    if (4 + tok_len > data.size()) return std::nullopt;

    size_t off = 4 + tok_len;
    uint64_t opt_num = 0;
    bool found_uri = false;
    size_t opt_count = 0;

    auto read_ext = [&](uint8_t nibble) -> std::optional<uint64_t> {
        if (nibble < 13) return nibble;
        if (nibble == 13) {
            if (off >= data.size()) return std::nullopt;
            uint64_t v = static_cast<uint64_t>(data[off]) + 13;
            off += 1;
            return v;
        }
        if (nibble == 14) {
            if (off + 2 > data.size()) return std::nullopt;
            uint64_t v = (static_cast<uint64_t>(data[off]) << 8) |
                         static_cast<uint64_t>(data[off + 1]);
            off += 2;
            return v + 269;
        }
        return std::nullopt;  // nibble == 15
    };

    while (off < data.size() && data[off] != 0xFF) {
        uint8_t init = data[off];
        off += 1;
        std::optional<uint64_t> delta = read_ext(init >> 4);
        if (!delta.has_value()) return std::nullopt;
        std::optional<uint64_t> len_opt = read_ext(init & 0x0F);
        if (!len_opt.has_value()) return std::nullopt;
        opt_num += *delta;
        opt_count += 1;
        size_t len = static_cast<size_t>(*len_opt);
        if (off + len > data.size() || opt_count > 16) return std::nullopt;
        if (opt_num == 11 && len == 15) {
            bool eq = true;
            for (size_t k = 0; k < 15; k++) {
                if (data[off + k] != static_cast<uint8_t>("device_discover"[k])) {
                    eq = false;
                    break;
                }
            }
            if (eq) found_uri = true;
        }
        off += len;
    }

    if (!found_uri) return std::nullopt;
    if (off >= data.size() || data[off] != 0xFF) return std::nullopt;

    std::string payload(data.begin() + static_cast<std::ptrdiff_t>(off + 1), data.end());
    if (!payload.empty() && payload.back() == '\0') payload.pop_back();

    JsonParser parser(payload);
    JsonNode root;
    if (!parser.parse(root) || root.type != JsonNode::Type::Object) return std::nullopt;

    const JsonNode* wlan = find_member(root, "wlanIp");
    if (wlan == nullptr || wlan->type != JsonNode::Type::String || wlan->string != host) {
        return std::nullopt;
    }

    const JsonNode* b_type = find_member(root, "bType");
    if (b_type == nullptr || b_type->type != JsonNode::Type::Number) return std::nullopt;
    std::optional<int64_t> b_type_value = node_int64(b_type);
    if (!b_type_value.has_value() || *b_type_value != 5) return std::nullopt;

    const JsonNode* caps = find_member(root, "capabilityBitmap");
    if (caps == nullptr || caps->type != JsonNode::Type::Array || caps->array.empty()) {
        return std::nullopt;
    }
    std::optional<int64_t> first_cap = node_int64(&caps->array[0]);
    if (!first_cap.has_value()) return std::nullopt;
    bool accepts = (static_cast<uint64_t>(*first_cap) & SHARE_CAPABILITY_BIT) != 0;

    std::string kind = "unknown";
    const JsonNode* type_node = find_member(root, "type");
    if (type_node != nullptr && type_node->type == JsonNode::Type::Number) {
        std::optional<int64_t> t = node_int64(type_node);
        if (!t.has_value()) return std::nullopt;
        switch (*t) {
            case 12: kind = "computer"; break;
            case 14: kind = "phone"; break;
            case 17: kind = "tablet"; break;
            default: kind = "unknown"; break;
        }
    }

    std::string service_data;
    const JsonNode* svc = find_member(root, "serviceData");
    if (svc != nullptr) {
        if (svc->type == JsonNode::Type::Null) {
            // Leave service_data empty.
        } else if (svc->type == JsonNode::Type::String) {
            service_data = svc->string;
        } else {
            return std::nullopt;
        }
    }

    std::optional<int32_t> port_opt = try_parse_service_port(service_data);
    if (!port_opt.has_value()) return std::nullopt;
    int32_t port = *port_opt;

    std::string dev_name = "Huawei";
    const JsonNode* name_node = find_member(root, "devicename");
    if (name_node != nullptr) {
        if (name_node->type == JsonNode::Type::Null) {
            dev_name = "Huawei";
        } else if (name_node->type == JsonNode::Type::String) {
            dev_name = name_node->string;
        } else {
            return std::nullopt;
        }
    }

    std::string udid;
    const JsonNode* did_node = find_member(root, "deviceId");
    if (did_node != nullptr && did_node->type == JsonNode::Type::String) {
        JsonParser inner(did_node->string);
        JsonNode inner_root;
        if (inner.parse(inner_root) && inner_root.type == JsonNode::Type::Object) {
            const JsonNode* u = find_member(inner_root, "UDID");
            if (u != nullptr && u->type == JsonNode::Type::String) {
                udid = trim(u->string);
            }
        }
    }

    ParsedBeacon result;
    result.peer.id = udid;
    result.peer.host = host;
    result.peer.port = port;
    result.peer.name = dev_name;
    result.peer.kind = kind;
    result.peer.accepts = accepts;
    result.peer.last_seen_utc = std::chrono::system_clock::now();
    result.confirmable = (msg_type == 0);
    result.message_id = static_cast<uint16_t>((static_cast<uint16_t>(data[2]) << 8) |
                                              static_cast<uint16_t>(data[3]));
    return result;
}

}  // namespace starriver
}  // namespace fenxiang
