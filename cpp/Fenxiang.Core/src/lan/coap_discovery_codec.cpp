#include "fenxiang/lan/coap_discovery_codec.h"

#include "fenxiang/lan/error.h"
#include "lan_internal.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace lan {

namespace {

constexpr uint8_t kCoapHeader = 0x50;         // Version 1, NON, token length 0.
constexpr uint8_t kConfirmableHeader = 0x42;  // Version 1, CON, token length 2.
constexpr uint8_t kCoapPost = 0x02;
constexpr uint8_t kPayloadMarker = 0xFF;
constexpr int32_t kUriHostOptionNumber = 3;
constexpr int32_t kUriPathOptionNumber = 11;
constexpr int32_t kContentFormatOptionNumber = 12;
constexpr int32_t kContentFormatApplicationJson = 50;
constexpr const char* kDiscoverUriPath = "device_discover";

std::string sha1_hex_upper(const std::string& input) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<uint8_t> digest;
    if (::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, nullptr, 0) == 0) {
        if (::BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (input.empty() ||
                ::BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
                                 static_cast<ULONG>(input.size()), 0) == 0) {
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
    return detail::hex_upper(digest);
}

void write_option(std::vector<uint8_t>& datagram, int32_t delta, const uint8_t* value,
                  size_t length) {
    int32_t delta_nibble;
    int32_t delta_extension = 0;
    int delta_extension_bytes = 0;
    if (delta < 13) {
        delta_nibble = delta;
    } else if (delta < 269) {
        delta_nibble = 13;
        delta_extension = delta - 13;
        delta_extension_bytes = 1;
    } else {
        delta_nibble = 14;
        delta_extension = delta - 269;
        delta_extension_bytes = 2;
    }

    int32_t length_nibble;
    int32_t length_extension = 0;
    int length_extension_bytes = 0;
    if (length < 13) {
        length_nibble = static_cast<int32_t>(length);
    } else if (length < 269) {
        length_nibble = 13;
        length_extension = static_cast<int32_t>(length) - 13;
        length_extension_bytes = 1;
    } else {
        length_nibble = 14;
        length_extension = static_cast<int32_t>(length) - 269;
        length_extension_bytes = 2;
    }

    datagram.push_back(static_cast<uint8_t>((delta_nibble << 4) | length_nibble));

    if (delta_extension_bytes == 1) {
        datagram.push_back(static_cast<uint8_t>(delta_extension));
    } else if (delta_extension_bytes == 2) {
        datagram.push_back(static_cast<uint8_t>((delta_extension >> 8) & 0xFF));
        datagram.push_back(static_cast<uint8_t>(delta_extension & 0xFF));
    }

    if (length_extension_bytes == 1) {
        datagram.push_back(static_cast<uint8_t>(length_extension));
    } else if (length_extension_bytes == 2) {
        datagram.push_back(static_cast<uint8_t>((length_extension >> 8) & 0xFF));
        datagram.push_back(static_cast<uint8_t>(length_extension & 0xFF));
    }

    datagram.insert(datagram.end(), value, value + length);
}

std::optional<std::pair<int32_t, size_t>> read_option_field(const std::vector<uint8_t>& datagram,
                                                            size_t offset, uint8_t nibble) {
    switch (nibble) {
        case 13:
            if (offset >= datagram.size()) return std::nullopt;
            return std::make_pair(static_cast<int32_t>(datagram[offset]) + 13, offset + 1);
        case 14:
            if (offset + 1 >= datagram.size()) return std::nullopt;
            return std::make_pair(
                ((static_cast<int32_t>(datagram[offset]) << 8) |
                 static_cast<int32_t>(datagram[offset + 1])) +
                    269,
                offset + 2);
        case 15:
            return std::nullopt;
        default:
            return std::make_pair(static_cast<int32_t>(nibble), offset);
    }
}

void trim_payload(std::vector<uint8_t>& payload) {
    while (!payload.empty()) {
        uint8_t last = payload.back();
        if (last != 0 && last != ' ' && last != '\r' && last != '\n' && last != '\t') break;
        payload.pop_back();
    }
}

std::string extract_udid(const std::string& device_id_json) {
    detail::JsonParser parser(device_id_json);
    detail::JsonNode root;
    if (parser.parse(root) && root.type == detail::JsonNode::Type::Object) {
        if (const detail::JsonNode* v = detail::find_member(root, "UDID")) {
            if (v->type == detail::JsonNode::Type::String) return v->string;
        }
        for (const auto& [key, value] : root.object) {
            if (detail::ascii_iequal(key, "UDID") && value.type == detail::JsonNode::Type::String) {
                return value.string;
            }
        }
    }
    return device_id_json;
}

// Matches System.Text.Json's default (non-relaxed) JavaScriptEncoder.
std::string dotnet_default_json_escape(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20 || c == '<' || c == '>' || c == '&' || c == '\'' || c == '+') {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04X", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

// NStackX expects the `deviceId` JSON value to be a serialized UDID object.
// Plain ids are wrapped as `{"UDID":"..."}`; ids that already start with `{`
// are treated as pre-serialized and used unchanged.
std::pair<std::string, std::string> normalize_device_id(const std::string& device_id) {
    if (!device_id.empty() && device_id[0] == '{') {
        return std::make_pair(device_id, extract_udid(device_id));
    }
    return std::make_pair("{\"UDID\":\"" + dotnet_default_json_escape(device_id) + "\"}", device_id);
}

std::string build_json_payload(const std::string& device_id, const std::string& device_name,
                               const std::string& local_wlan_ip, int64_t capability_bits,
                               int32_t device_type, int32_t listen_port, int32_t seq_no,
                               bool announce_mode, const std::string& summary_hex) {
    std::string service_data_quoted = detail::json_quote("port:" + std::to_string(listen_port) + ",");
    std::string extend_quoted = detail::json_quote(
        "summary:" + summary_hex + ",nbVer:9,OH:1,icon:1,abl:31,rssi:-58");
    int mode = announce_mode ? 1 : 10;
    return "{\"deviceId\":" + detail::json_quote(device_id) +
           ",\"devicename\":" + detail::json_quote(device_name) +
           ",\"type\":" + std::to_string(device_type) +
           ",\"hicomversion\":\"\"" +
           ",\"mode\":" + std::to_string(mode) +
           ",\"deviceHash\":\"\"" +
           ",\"serviceData\":" + service_data_quoted +
           ",\"extendServiceData\":" + extend_quoted +
           ",\"wlanIp\":" + detail::json_quote(local_wlan_ip) +
           ",\"capabilityBitmap\":[" + std::to_string(capability_bits) + "]" +
           ",\"bType\":5" +
           ",\"seqNo\":" + std::to_string(seq_no) +
           ",\"coapUri\":" + detail::json_quote("coap://" + local_wlan_ip + "/device_discover") +
           "}";
}

const detail::JsonNode* try_get_property(const detail::JsonNode& root,
                                         std::initializer_list<const char*> names) {
    for (const char* name : names) {
        if (const detail::JsonNode* v = detail::find_member(root, name)) return v;
    }
    for (const char* name : names) {
        if (const detail::JsonNode* v = detail::find_member_ci(root, name)) return v;
    }
    return nullptr;
}

std::optional<std::string> get_string(const detail::JsonNode& root,
                                      std::initializer_list<const char*> names) {
    const detail::JsonNode* v = try_get_property(root, names);
    if (v == nullptr) return std::nullopt;
    if (v->type == detail::JsonNode::Type::String) return v->string;
    if (v->type == detail::JsonNode::Type::Number) return v->number;
    return std::nullopt;
}

int64_t to_int64(const detail::JsonNode* v) {
    if (v->type == detail::JsonNode::Type::Number) {
        return detail::node_int64(v).value_or(0);
    }
    if (v->type == detail::JsonNode::Type::String) {
        return detail::parse_i64_invariant(v->string).value_or(0);
    }
    return 0;
}

int64_t get_int64(const detail::JsonNode& root, std::initializer_list<const char*> names) {
    const detail::JsonNode* v = try_get_property(root, names);
    if (v == nullptr) return 0;
    return to_int64(v);
}

int64_t get_capability_bits(const detail::JsonNode& root) {
    const detail::JsonNode* element =
        try_get_property(root, {"capabilityBitmap", "capabilityBitMap"});
    if (element == nullptr) return 0;
    if (element->type == detail::JsonNode::Type::Array) {
        for (const detail::JsonNode& item : element->array) {
            int64_t value = to_int64(&item);
            if (value != 0) return value;
        }
        return 0;
    }
    return to_int64(element);
}

// Extracts the `port:<number>` entry from an NStackX `serviceData` value such
// as `"port:36011,"`.
std::optional<int32_t> try_parse_service_data_port(const std::string& service_data) {
    if (service_data.empty()) return std::nullopt;

    const char* kMarker = "port:";
    std::string lower = detail::ascii_lower(service_data);
    size_t marker_index = lower.find(kMarker);
    if (marker_index == std::string::npos) return std::nullopt;

    size_t start = marker_index + std::char_traits<char>::length(kMarker);
    size_t end = start;
    while (end < service_data.size() && service_data[end] >= '0' && service_data[end] <= '9') {
        end++;
    }
    if (end == start) return std::nullopt;

    if (end < service_data.size()) {
        char terminator = service_data[end];
        if (terminator != ',' && terminator != ';' && terminator != ' ') return std::nullopt;
    }

    std::optional<int64_t> parsed = detail::parse_i64_invariant(service_data.substr(start, end - start));
    if (!parsed.has_value()) return std::nullopt;
    if (*parsed < 1 || *parsed > 65535) return std::nullopt;
    return static_cast<int32_t>(*parsed);
}

}  // namespace

std::vector<uint8_t> build_discover_packet(const std::string& device_id,
                                           const std::string& device_name,
                                           const std::string& local_wlan_ip,
                                           uint16_t message_id,
                                           const DiscoverOptions& options) {
    if (options.listen_port < 1 || options.listen_port > 65535) {
        throw argument_out_of_range_error("The listen port must be between 1 and 65535.",
                                          "listenPort", std::to_string(options.listen_port));
    }

    auto [device_id_json, udid] = normalize_device_id(device_id);
    std::string summary_hex = sha1_hex_upper(udid);

    std::string payload = build_json_payload(
        device_id_json, device_name, local_wlan_ip, options.capability_bits, options.device_type,
        options.listen_port, options.seq_no, options.announce_mode, summary_hex);

    std::vector<uint8_t> datagram;
    datagram.reserve(64 + payload.size());
    datagram.push_back(options.announce_mode ? kCoapHeader : kConfirmableHeader);
    datagram.push_back(kCoapPost);
    datagram.push_back(static_cast<uint8_t>(message_id >> 8));
    datagram.push_back(static_cast<uint8_t>(message_id & 0xFF));

    if (!options.announce_mode) {
        // Confirmable response: fixed two-byte token.
        datagram.push_back(0x11);
        datagram.push_back(0x22);
    }

    const uint8_t* ip_bytes = reinterpret_cast<const uint8_t*>(local_wlan_ip.data());
    if (options.announce_mode) {
        // Option 3 (Uri-Host) from option number 0, then Uri-Path (delta 8).
        write_option(datagram, kUriHostOptionNumber, ip_bytes, local_wlan_ip.size());
        write_option(datagram, kUriPathOptionNumber - kUriHostOptionNumber,
                     reinterpret_cast<const uint8_t*>(kDiscoverUriPath),
                     std::char_traits<char>::length(kDiscoverUriPath));
    } else {
        write_option(datagram, kUriPathOptionNumber,
                     reinterpret_cast<const uint8_t*>(kDiscoverUriPath),
                     std::char_traits<char>::length(kDiscoverUriPath));
    }

    // Option 12 (Content-Format) follows option 11; value 50 = application/json.
    const uint8_t content_format[2] = {0x00, static_cast<uint8_t>(kContentFormatApplicationJson)};
    write_option(datagram, kContentFormatOptionNumber - kUriPathOptionNumber, content_format,
                 sizeof(content_format));

    datagram.push_back(kPayloadMarker);
    datagram.insert(datagram.end(), payload.begin(), payload.end());
    return datagram;
}

std::vector<uint8_t> build_ack_packet(uint16_t message_id) {
    return {0x60, 0x00, static_cast<uint8_t>(message_id >> 8),
            static_cast<uint8_t>(message_id & 0xFF)};
}

std::optional<ParsedDiscover> try_parse_discover_packet(
    const std::vector<uint8_t>& datagram, const std::optional<std::string>& remote_ip) {
    if (datagram.size() < 4) return std::nullopt;

    uint8_t first_byte = datagram[0];
    if ((first_byte >> 6) != 1) return std::nullopt;

    bool is_confirmable = ((first_byte >> 4) & 0x03) == 0;
    uint16_t message_id = static_cast<uint16_t>((static_cast<uint16_t>(datagram[2]) << 8) |
                                                static_cast<uint16_t>(datagram[3]));

    size_t token_length = first_byte & 0x0F;
    if (token_length > 8) return std::nullopt;

    size_t offset = 4 + token_length;
    if (offset > datagram.size()) return std::nullopt;

    bool payload_marker_found = false;
    size_t payload_begin = 0;
    int32_t option_number = 0;

    while (offset < datagram.size()) {
        uint8_t option_header = datagram[offset];
        offset += 1;
        if (option_header == kPayloadMarker) {
            payload_begin = offset;
            payload_marker_found = true;
            break;
        }

        std::optional<std::pair<int32_t, size_t>> delta =
            read_option_field(datagram, offset, option_header >> 4);
        if (!delta.has_value()) return std::nullopt;
        offset = delta->second;

        std::optional<std::pair<int32_t, size_t>> length =
            read_option_field(datagram, offset, option_header & 0x0F);
        if (!length.has_value()) return std::nullopt;
        offset = length->second;

        option_number += delta->first;
        if (option_number > 65535) return std::nullopt;
        if (static_cast<size_t>(length->first) > datagram.size() - offset) return std::nullopt;
        offset += static_cast<size_t>(length->first);
    }

    if (!payload_marker_found) return std::nullopt;

    std::vector<uint8_t> payload(datagram.begin() + static_cast<std::ptrdiff_t>(payload_begin),
                                 datagram.end());
    trim_payload(payload);
    if (payload.empty()) return std::nullopt;

    std::string payload_str(payload.begin(), payload.end());
    detail::JsonParser parser(payload_str);
    detail::JsonNode root;
    if (!parser.parse(root) || root.type != detail::JsonNode::Type::Object) return std::nullopt;

    std::optional<std::string> device_id = get_string(root, {"deviceId"});
    if (!device_id.has_value() || detail::trim(*device_id).empty()) return std::nullopt;

    std::string device_name =
        detail::trim(get_string(root, {"devicename", "deviceName"}).value_or(std::string()));

    std::optional<std::string> wlan_ip = get_string(root, {"wlanIp", "wlanip"});
    std::string effective_wlan_ip;
    if (wlan_ip.has_value() && !detail::trim(*wlan_ip).empty()) {
        effective_wlan_ip = detail::trim(*wlan_ip);
    } else if (remote_ip.has_value()) {
        effective_wlan_ip = *remote_ip;
    }

    int64_t raw_device_type = get_int64(root, {"type"});
    int32_t device_type = (raw_device_type >= INT32_MIN && raw_device_type <= INT32_MAX)
                              ? static_cast<int32_t>(raw_device_type)
                              : 0;

    int32_t port = DEFAULT_PORT;
    std::optional<int32_t> service_data_port;
    std::optional<std::string> service_data = get_string(root, {"serviceData"});
    if (service_data.has_value()) {
        service_data_port = try_parse_service_data_port(*service_data);
    }
    if (service_data_port.has_value()) {
        port = *service_data_port;
    } else {
        int64_t port_value = get_int64(root, {"port"});
        if (port_value > 0 && port_value <= 65535) port = static_cast<int32_t>(port_value);
    }

    int64_t capability_bits = get_capability_bits(root);

    ParsedDiscover result;
    result.peer.device_id = detail::trim(*device_id);
    result.peer.device_name = device_name;
    result.peer.wlan_ip = effective_wlan_ip;
    result.peer.port = port;
    result.peer.device_type = device_type;
    result.peer.capability_bits = capability_bits;
    result.peer.last_seen_utc = std::chrono::system_clock::now();
    result.is_confirmable = is_confirmable;
    result.message_id = message_id;
    return result;
}

}  // namespace lan
}  // namespace fenxiang
