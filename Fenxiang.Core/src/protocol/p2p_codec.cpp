#include "fenxiang/protocol/p2p_codec.h"

#include "fenxiang/protocol/ccmp.h"
#include "fenxiang/protocol/control_crypto.h"
#include "fenxiang/protocol/error.h"
#include "protocol_internal.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

namespace {

constexpr std::size_t MAX_SSID_BYTES = 32;
constexpr std::size_t PASSPHRASE_BYTES = 8;
constexpr std::size_t MAC_BYTES = 6;
constexpr uint8_t NEWLINE = 0x0a;
constexpr uint8_t SUPPORT_5G_FLAG = 0x80;
constexpr uint8_t PC_FLAG = 0x40;
constexpr uint8_t PC_REQUEST_FLAG = 0x20;

const std::vector<uint8_t> MARKER = {'#', '#'};
const std::vector<uint8_t> VERSION_MARKER = {'#', '#', 'v', 'e', 'r', 's', 'i', 'o',
                                             'n', ':', '5', '#', '#'};

constexpr int CHANNELS_24_GHZ_TABLE[13] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13};
constexpr int CHANNELS_5_GHZ_TABLE[9] = {36, 40, 44, 48, 149, 153, 157, 161, 165};

const char* csharp_bool(bool v) {
    return v ? "True" : "False";
}

std::string hex_lower_int(int v) {
    if (v == 0) return "0";
    unsigned int u = static_cast<unsigned int>(v);
    static const char* hex = "0123456789abcdef";
    std::string out;
    while (u != 0) {
        out.push_back(hex[u & 0x0F]);
        u >>= 4;
    }
    std::reverse(out.begin(), out.end());
    return out;
}

std::string hex2(uint8_t v) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.push_back(hex[v >> 4]);
    out.push_back(hex[v & 0x0F]);
    return out;
}

std::string join_ints(const std::vector<int>& values) {
    std::string out;
    for (std::size_t i = 0; i < values.size(); i++) {
        if (i != 0) out += ",";
        out += std::to_string(values[i]);
    }
    return out;
}

std::string join_props(const std::vector<std::pair<int, int>>& props) {
    std::string out;
    for (std::size_t i = 0; i < props.size(); i++) {
        if (i != 0) out += ",";
        out += std::to_string(props[i].first) + "=" + std::to_string(props[i].second);
    }
    return out;
}

[[noreturn]] void throw_malformed_go_info() {
    throw unsupported_error("GoInfo text is malformed");
}

void check_mode_two_inputs(const std::vector<uint8_t>& context32,
                           const std::vector<uint8_t>& seed16) {
    if (context32.size() != 32) {
        throw argument_error("GoInfo/notify request requires a 32-byte context", "context32");
    }
    if (seed16.size() != 16) {
        throw argument_error("GoInfo/notify request requires a 16-byte seed", "seed16");
    }
}

std::vector<uint8_t> decrypt_go_info_payload(const CcmpControlFrame& frame,
                                             const std::vector<uint8_t>& context32) {
    if (frame.metadata.kind == 0 && frame.metadata.body.empty()) {
        return frame.payload;
    }
    if (frame.metadata.kind != 2) {
        throw unsupported_error("GoInfo must use plaintext or Mode-2 metadata");
    }

    std::vector<CcmpFrame> metadata;
    try {
        metadata = decode_records(frame.metadata.body);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed GoInfo Mode-2 metadata: " + std::string(e.what()));
    }

    if (metadata.size() != 1 || metadata[0].kind != 1 || metadata[0].body.size() != 16) {
        throw unsupported_error("Mode-2 GoInfo requires one inner type-1 16-byte seed");
    }

    const std::vector<uint8_t>& seed16 = metadata[0].body;
    std::vector<uint8_t> key = detail::hmac_sha256(
        std::vector<uint8_t>(seed16.begin(), seed16.begin() + 8), context32);
    return aes_cfb128(frame.payload, key, seed16, true);
}

bool contains_delimiter(const std::vector<uint8_t>& value) {
    for (std::size_t i = 0; i < value.size(); i++) {
        if (value[i] == 0x00 || value[i] == 0x0a || value[i] == 0x0d) return true;
        if (i + 1 < value.size() && value[i] == '#' && value[i + 1] == '#') return true;
    }
    return false;
}

bool is_printable_ascii(const std::vector<uint8_t>& value) {
    for (uint8_t b : value) {
        if (b < 0x20 || b > 0x7e) return false;
    }
    return true;
}

bool is_forbidden_mac(std::span<const uint8_t> mac6) {
    bool all_zero = true;
    for (uint8_t b : mac6) {
        if (b != 0) all_zero = false;
    }
    return all_zero || (mac6[0] & 1) != 0;
}

bool is_forbidden_ipv4(const std::array<uint8_t, 4>& address) {
    bool all_zero = address[0] == 0 && address[1] == 0 && address[2] == 0 && address[3] == 0;
    return all_zero || address[0] == 127 || (address[0] >= 224 && address[0] <= 239);
}

int frequency_for_channel(int channel) {
    if (channel >= 1 && channel <= 13) return 2407 + (5 * channel);
    if (channel >= 34 && channel <= 165) return 5000 + (5 * channel);
    return -1;
}

int channel_for_frequency(int frequency) {
    if (frequency == -1) return 0;
    if (frequency >= 2407 && frequency <= 2472 && (frequency - 2407) % 5 == 0) {
        return (frequency - 2407) / 5;
    }
    if (frequency >= 5170 && frequency <= 5825 && (frequency - 5000) % 5 == 0) {
        return (frequency - 5000) / 5;
    }
    throw_malformed_go_info();
}

std::string format_mac(const std::vector<uint8_t>& mac6) {
    std::string hex = detail::hex_lower(mac6);
    std::string out;
    out.reserve(17);
    for (int i = 0; i < 6; i++) {
        out.push_back(hex[static_cast<std::size_t>(i) * 2]);
        out.push_back(hex[static_cast<std::size_t>(i) * 2 + 1]);
        if (i < 5) out.push_back(':');
    }
    return out;
}

int hex_value(uint8_t v) {
    if (v >= '0' && v <= '9') return v - '0';
    if (v >= 'a' && v <= 'f') return v - 'a' + 10;
    if (v >= 'A' && v <= 'F') return v - 'A' + 10;
    return -1;
}

std::optional<std::array<uint8_t, 6>> try_parse_mac(const std::vector<uint8_t>& text) {
    if (text.size() != 17) return std::nullopt;
    std::array<uint8_t, 6> mac6{};
    for (int i = 0; i < 6; i++) {
        if (i < 5 && text[static_cast<std::size_t>(i) * 3 + 2] != ':') return std::nullopt;
        int high = hex_value(text[static_cast<std::size_t>(i) * 3]);
        int low = hex_value(text[static_cast<std::size_t>(i) * 3 + 1]);
        if (high < 0 || low < 0) return std::nullopt;
        mac6[static_cast<std::size_t>(i)] = static_cast<uint8_t>((high << 4) | low);
    }
    return mac6;
}

std::optional<std::pair<std::string, std::array<uint8_t, 4>>> try_parse_ipv4(const std::string& text) {
    std::vector<std::string> parts;
    std::string current;
    for (char c : text) {
        if (c == '.') {
            parts.push_back(current);
            current.clear();
        } else {
            current.push_back(c);
        }
    }
    parts.push_back(current);
    if (parts.size() != 4) return std::nullopt;

    std::array<uint8_t, 4> address{};
    for (std::size_t i = 0; i < 4; i++) {
        const std::string& part = parts[i];
        if (part.empty() || part.size() > 3) return std::nullopt;
        if (part.size() > 1 && part[0] == '0') return std::nullopt;
        int value = 0;
        for (char c : part) {
            if (c < '0' || c > '9') return std::nullopt;
            value = value * 10 + (c - '0');
        }
        if (value > 255) return std::nullopt;
        address[i] = static_cast<uint8_t>(value);
    }

    std::string canonical = std::to_string(address[0]) + "." + std::to_string(address[1]) + "." +
                            std::to_string(address[2]) + "." + std::to_string(address[3]);
    return std::make_pair(canonical, address);
}

std::optional<int> try_parse_decimal(const std::vector<uint8_t>& text, bool allow_negative) {
    if (text.empty()) return std::nullopt;
    bool negative = text[0] == '-';
    std::size_t cursor = 0;
    if (negative) {
        if (!allow_negative || text.size() == 1) return std::nullopt;
        cursor = 1;
    }
    if (cursor >= text.size()) return std::nullopt;
    if (text.size() - cursor > 1 && text[cursor] == '0') return std::nullopt;

    long long magnitude = 0;
    for (std::size_t i = cursor; i < text.size(); i++) {
        uint8_t b = text[i];
        if (b < '0' || b > '9') return std::nullopt;
        magnitude = magnitude * 10 + (b - '0');
        if (magnitude > 2147483647LL) return std::nullopt;
    }
    int value = negative ? -static_cast<int>(magnitude) : static_cast<int>(magnitude);
    return value;
}

std::optional<std::size_t> index_of_byte(const std::vector<uint8_t>& data, uint8_t value,
                                         std::size_t start) {
    if (start >= data.size()) return std::nullopt;
    for (std::size_t i = start; i < data.size(); i++) {
        if (data[i] == value) return i;
    }
    return std::nullopt;
}

std::optional<std::size_t> index_of_sequence(const std::vector<uint8_t>& data,
                                             const std::vector<uint8_t>& needle,
                                             std::size_t start) {
    if (needle.empty()) return start;
    if (start >= data.size() || data.size() - start < needle.size()) return std::nullopt;
    for (std::size_t i = start; i <= data.size() - needle.size(); i++) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); j++) {
            if (data[i + j] != needle[j]) {
                match = false;
                break;
            }
        }
        if (match) return i;
    }
    return std::nullopt;
}

std::string validate_go_info(const std::vector<uint8_t>& ssid,
                             const std::vector<uint8_t>& passphrase,
                             const std::vector<uint8_t>& mac6,
                             const std::optional<std::string>& ipv4, int channel, int port) {
    if (ssid.empty() || ssid.size() > MAX_SSID_BYTES) {
        throw argument_error("GO SSID must contain 1..32 bytes", "ssid");
    }
    if (passphrase.size() != PASSPHRASE_BYTES) {
        throw argument_error("GO passphrase must contain exactly eight bytes", "passphrase");
    }
    if (mac6.size() != MAC_BYTES) {
        throw argument_error("GO MAC must contain six bytes", "mac6");
    }
    if (contains_delimiter(ssid) || contains_delimiter(passphrase)) {
        throw argument_plain_error("GO string contains a reserved delimiter");
    }
    if (!is_printable_ascii(passphrase)) {
        throw argument_error("GO passphrase must contain printable ASCII", "passphrase");
    }
    if (is_forbidden_mac(mac6)) {
        throw argument_error("GO MAC must be a nonzero unicast address", "mac6");
    }
    if (!ipv4) {
        throw ProtocolError(ProtocolError::Kind::Argument, "Value cannot be null. (Parameter 'ipv4')");
    }
    auto parsed = try_parse_ipv4(*ipv4);
    if (!parsed) {
        throw argument_error("GO IPv4 address must be canonical dotted-quad text", "ipv4");
    }
    if (is_forbidden_ipv4(parsed->second)) {
        throw argument_error("GO IPv4 address cannot be used for a peer listener", "ipv4");
    }
    if (channel < 0 || channel > 255) {
        throw argument_error("GO channel must fit in one byte", "channel");
    }
    if (port < 1 || port > 65535) {
        throw argument_error("GO listener port must fit in a nonzero uint16", "port");
    }
    return parsed->first;
}

GoInfo parse_go_info_text(const std::vector<uint8_t>& text) {
    auto ip_end_opt = index_of_sequence(text, MARKER, 0);
    if (!ip_end_opt || *ip_end_opt < 1) throw_malformed_go_info();
    std::size_t ip_end = *ip_end_opt;

    std::string ipv4_str;
    ipv4_str.reserve(ip_end);
    for (std::size_t i = 0; i < ip_end; i++) ipv4_str.push_back(static_cast<char>(text[i]));
    auto parsed_ip = try_parse_ipv4(ipv4_str);
    if (!parsed_ip) throw_malformed_go_info();
    if (is_forbidden_ipv4(parsed_ip->second)) throw_malformed_go_info();
    std::string canonical_ipv4 = parsed_ip->first;

    std::size_t cursor = ip_end + MARKER.size();
    auto newline = index_of_byte(text, NEWLINE, cursor);
    if (!newline) throw_malformed_go_info();
    std::vector<uint8_t> ssid(text.begin() + static_cast<std::ptrdiff_t>(cursor),
                              text.begin() + static_cast<std::ptrdiff_t>(*newline));
    cursor = *newline + 1;

    newline = index_of_byte(text, NEWLINE, cursor);
    if (!newline) throw_malformed_go_info();
    std::vector<uint8_t> mac_text(text.begin() + static_cast<std::ptrdiff_t>(cursor),
                                  text.begin() + static_cast<std::ptrdiff_t>(*newline));
    cursor = *newline + 1;

    newline = index_of_byte(text, NEWLINE, cursor);
    if (!newline) throw_malformed_go_info();
    std::vector<uint8_t> passphrase(text.begin() + static_cast<std::ptrdiff_t>(cursor),
                                    text.begin() + static_cast<std::ptrdiff_t>(*newline));
    cursor = *newline + 1;

    auto suffix = index_of_sequence(text, VERSION_MARKER, cursor);
    if (!suffix) throw_malformed_go_info();
    std::vector<uint8_t> frequency_text(text.begin() + static_cast<std::ptrdiff_t>(cursor),
                                        text.begin() + static_cast<std::ptrdiff_t>(*suffix));
    std::vector<uint8_t> port_text(
        text.begin() + static_cast<std::ptrdiff_t>(*suffix + VERSION_MARKER.size()), text.end());

    if (ssid.empty() || ssid.size() > MAX_SSID_BYTES || contains_delimiter(ssid)) {
        throw_malformed_go_info();
    }
    auto mac6 = try_parse_mac(mac_text);
    if (!mac6) throw_malformed_go_info();
    if (is_forbidden_mac(*mac6)) throw_malformed_go_info();
    if (passphrase.size() != PASSPHRASE_BYTES || !is_printable_ascii(passphrase)) {
        throw_malformed_go_info();
    }
    auto frequency = try_parse_decimal(frequency_text, true);
    if (!frequency) throw_malformed_go_info();
    auto port = try_parse_decimal(port_text, false);
    if (!port) throw_malformed_go_info();
    if (*port < 1 || *port > 65535) throw_malformed_go_info();
    int channel = channel_for_frequency(*frequency);

    GoInfo info;
    info.ssid = std::move(ssid);
    info.passphrase = std::move(passphrase);
    info.mac6 = std::vector<uint8_t>(mac6->begin(), mac6->end());
    info.ipv4 = std::move(canonical_ipv4);
    info.channel = channel;
    info.port = *port;
    return info;
}

void add_channel_bits(int mask, const int* table, std::size_t table_len,
                      std::vector<int>& channels) {
    for (std::size_t i = 0; i < table_len; i++) {
        if ((mask & (1 << i)) != 0) channels.push_back(table[i]);
    }
}

void write_ea_pair(std::vector<uint8_t>& out, int id, int value) {
    std::vector<uint8_t> a = encode_ea(id);
    std::vector<uint8_t> b = encode_ea(value);
    out.insert(out.end(), a.begin(), a.end());
    out.insert(out.end(), b.begin(), b.end());
}

const char* error_type_name(const ProtocolError& ex) {
    switch (ex.kind()) {
        case ProtocolError::Kind::Ccmp: return "CcmpException";
        case ProtocolError::Kind::Incomplete: return "CcmpIncompleteFrameException";
        case ProtocolError::Kind::Unsupported: return "UnsupportedControlExchangeException";
        case ProtocolError::Kind::Argument: return "ArgumentException";
        case ProtocolError::Kind::Crypto: return "CryptographicException";
        default: return "ProtocolError";
    }
}

std::vector<std::string> collect_eas(const std::vector<uint8_t>& ea_body) {
    std::vector<std::string> eas;
    std::size_t cursor = 0;
    while (cursor < ea_body.size()) {
        std::optional<std::pair<int, std::size_t>> decoded;
        try {
            decoded = decode_ea(ea_body, cursor);
        } catch (const ProtocolError&) {
            break;
        }
        if (!decoded) break;
        cursor = decoded->second;
        eas.push_back(std::to_string(decoded->first));
    }
    return eas;
}

std::string join_strings(const std::vector<std::string>& values) {
    std::string out;
    for (std::size_t i = 0; i < values.size(); i++) {
        if (i != 0) out += ",";
        out += values[i];
    }
    return out;
}

std::string describe_wifi_ability_loose(const std::vector<uint8_t>& outer_body,
                                        const std::string& strict_err) {
    std::vector<std::string> prefix;
    std::size_t cursor = 0;
    std::optional<std::pair<int, std::size_t>> first_opt;
    try {
        first_opt = decode_ea(outer_body, cursor);
    } catch (const ProtocolError&) {
        first_opt = std::nullopt;
    }
    if (first_opt) {
        cursor = first_opt->second;
        int value = first_opt->first;
        prefix.push_back(std::to_string(value));
        if (value == 101) {
            for (int i = 0; i < 2; i++) {
                if (cursor >= outer_body.size()) break;
                std::optional<std::pair<int, std::size_t>> next;
                try {
                    next = decode_ea(outer_body, cursor);
                } catch (const ProtocolError&) {
                    break;
                }
                if (!next) break;
                cursor = next->second;
                prefix.push_back(std::to_string(next->first));
            }
        }
    }

    std::vector<std::string> inner;
    std::vector<std::string> props;
    std::vector<uint8_t> remaining(outer_body.begin() + static_cast<std::ptrdiff_t>(cursor),
                                   outer_body.end());
    try {
        std::vector<CcmpFrame> records = decode_records(remaining);
        for (const auto& record : records) {
            if (record.kind != 3) continue;
            const std::vector<uint8_t>& body = record.body;
            std::size_t inner_cursor = 0;
            while (inner_cursor < body.size()) {
                std::optional<std::pair<int, std::size_t>> id_opt;
                try {
                    id_opt = decode_ea(body, inner_cursor);
                } catch (const ProtocolError&) {
                    break;
                }
                if (!id_opt) break;
                int id = id_opt->first;
                inner_cursor = id_opt->second;

                if (id == 13) {
                    if (body.size() - inner_cursor < 14) {
                        inner.push_back("13=(rem=" + std::to_string(body.size() - inner_cursor) + ")");
                        break;
                    }
                    inner.push_back("13=(marker=0x" + hex2(body[inner_cursor]) +
                                    ",flags=0x" + hex2(body[inner_cursor + 13]) + ")");
                    inner_cursor += 14;
                    continue;
                }

                std::optional<std::pair<int, std::size_t>> value_opt;
                try {
                    value_opt = decode_ea(body, inner_cursor);
                } catch (const ProtocolError&) {
                    props.push_back(std::to_string(id) + "=?");
                    break;
                }
                if (!value_opt) {
                    props.push_back(std::to_string(id) + "=?");
                    break;
                }
                inner_cursor = value_opt->second;
                props.push_back(std::to_string(id) + "=" + std::to_string(value_opt->first));
            }
        }
    } catch (const ProtocolError&) {
        // Loose description ignores any inner record decoding failure.
    }

    return "prefix=[" + join_strings(prefix) + "] inner=[" + join_strings(inner) +
           "] props=[" + join_strings(props) + "] strict_err=" + strict_err;
}

std::string describe_control_frame_inner(const std::vector<uint8_t>& control_frame_bytes,
                                         const std::vector<uint8_t>& context32) {
    CcmpControlFrame frame = decode_control_frame(control_frame_bytes);

    std::vector<uint8_t> plain;
    if (context32.size() == 32 && frame.metadata.kind == 2) {
        plain = decrypt_go_info_payload(frame, context32);
    } else {
        plain = frame.payload;
    }

    std::vector<CcmpFrame> records;
    try {
        records = decode_records(plain);
    } catch (const ProtocolError& e) {
        if (e.is_argument_exception()) {
            return "header=" + std::to_string(frame.header) +
                   " meta=" + std::to_string(frame.metadata.kind) +
                   " plain_len=" + std::to_string(plain.size()) + " types=[]";
        }
        throw;
    }

    std::string types;
    for (std::size_t i = 0; i < records.size(); i++) {
        if (i != 0) types += ",";
        types += std::to_string(records[i].kind);
    }

    if (frame.header == WIFI_ABILITY_HEADER) {
        std::optional<std::string> strict_error;
        try {
            WifiAbilityInfo ability = decode_wifi_ability(control_frame_bytes, context32);
            return "header=" + std::to_string(frame.header) +
                   " meta=" + std::to_string(frame.metadata.kind) + " types=[" + types + "] " +
                   ability.to_string();
        } catch (const ProtocolError& ex) {
            if (ex.is_argument_exception()) {
                strict_error = std::string(ex.what());
            } else {
                throw;
            }
        }

        if (strict_error && records.size() == 1 && records[0].kind == 2) {
            std::vector<std::string> eas = collect_eas(records[0].body);
            return "header=" + std::to_string(frame.header) +
                   " meta=" + std::to_string(frame.metadata.kind) + " types=[" + types + "]" +
                   " plain_len=" + std::to_string(plain.size()) + " ea=[" + join_strings(eas) + "]";
        }

        if (strict_error && records.size() == 1 && records[0].kind == 1) {
            std::string loose = describe_wifi_ability_loose(records[0].body, *strict_error);
            return "header=" + std::to_string(frame.header) +
                   " meta=" + std::to_string(frame.metadata.kind) + " types=[" + types + "]" +
                   " plain_len=" + std::to_string(plain.size()) + " " + loose;
        }
    }

    if (frame.header == GO_INFO_HEADER && records.size() == 1 &&
        (records[0].kind == 3 || records[0].kind == 10)) {
        GoInfo info = parse_go_info_text(records[0].body);
        return "header=" + std::to_string(frame.header) +
               " meta=" + std::to_string(frame.metadata.kind) +
               " tag=" + std::to_string(records[0].kind) +
               " GoInfo(ipv4=" + info.ipv4 + ", channel=" + std::to_string(info.channel) +
               ", port=" + std::to_string(info.port) +
               ", ssid_bytes=" + std::to_string(info.ssid.size()) +
               ", pass_bytes=" + std::to_string(info.passphrase.size()) + ")";
    }

    return "header=" + std::to_string(frame.header) +
           " meta=" + std::to_string(frame.metadata.kind) +
           " plain_len=" + std::to_string(plain.size()) + " types=[" + types + "]";
}

}  // namespace

std::string GoInfo::to_string() const {
    return "GoInfo(ssid_bytes=" + std::to_string(ssid.size()) +
           ", passphrase_bytes=" + std::to_string(passphrase.size()) +
           ", mac=" + detail::hex_lower(mac6) + ", ipv4=" + ipv4 +
           ", channel=" + std::to_string(channel) + ", port=" + std::to_string(port) + ")";
}

bool WifiAbilityInfo::is_support_5g() const {
    return (peer_flags & SUPPORT_5G_FLAG) != 0;
}

bool WifiAbilityInfo::is_pc() const {
    return (peer_flags & PC_FLAG) != 0;
}

bool WifiAbilityInfo::is_pc_request() const {
    return (peer_flags & PC_REQUEST_FLAG) != 0;
}

std::string WifiAbilityInfo::to_string() const {
    return "WifiAbility(common=0x" + hex_lower_int(common_resource_ability) +
           ", chType=" + std::to_string(channel_type) + ", 5g=" + csharp_bool(is_support_5g()) +
           ", pc=" + csharp_bool(is_pc()) + ", pcReq=" + csharp_bool(is_pc_request()) +
           ", flags=0x" + hex2(peer_flags) + ", ch24=[" + join_ints(channels_24_ghz) +
           "], ch5=[" + join_ints(channels_5_ghz) + "], props=[" + join_props(properties) + "])";
}

std::vector<uint8_t> encode_notify_start_p2p_request(const std::vector<uint8_t>& local_summary6,
                                                     const std::vector<uint8_t>& context32,
                                                     const std::vector<uint8_t>& seed16) {
    if (local_summary6.size() != 6) {
        throw argument_error("Notify-start summary must contain six bytes", "localSummary6");
    }
    check_mode_two_inputs(context32, seed16);

    std::string summary_hex = detail::hex_upper(local_summary6);
    std::vector<uint8_t> body(summary_hex.begin(), summary_hex.end());
    std::vector<uint8_t> plain = encode_frame(CcmpFrame(NOTIFY_START_P2P_TAG, std::move(body)));
    std::vector<uint8_t> wire = encode_mode_two_control(plain, context32, seed16, GO_INFO_HEADER);
    if (wire.size() > MAX_REQUEST_BYTES) {
        throw unsupported_error("Notify-start request exceeds the local request budget");
    }
    return wire;
}

std::vector<uint8_t> encode_go_info_text(const std::vector<uint8_t>& ssid,
                                         const std::vector<uint8_t>& passphrase,
                                         const std::vector<uint8_t>& mac6,
                                         const std::optional<std::string>& ipv4, int channel,
                                         int port) {
    std::string canonical_ipv4 = validate_go_info(ssid, passphrase, mac6, ipv4, channel, port);
    int frequency = frequency_for_channel(channel);
    std::string mac_text = format_mac(mac6);

    std::vector<uint8_t> out;
    out.insert(out.end(), canonical_ipv4.begin(), canonical_ipv4.end());
    out.insert(out.end(), MARKER.begin(), MARKER.end());
    out.insert(out.end(), ssid.begin(), ssid.end());
    out.push_back(NEWLINE);
    out.insert(out.end(), mac_text.begin(), mac_text.end());
    out.push_back(NEWLINE);
    out.insert(out.end(), passphrase.begin(), passphrase.end());
    out.push_back(NEWLINE);
    std::string freq_str = std::to_string(frequency);
    out.insert(out.end(), freq_str.begin(), freq_str.end());
    out.insert(out.end(), VERSION_MARKER.begin(), VERSION_MARKER.end());
    std::string port_str = std::to_string(port);
    out.insert(out.end(), port_str.begin(), port_str.end());
    return out;
}

std::vector<uint8_t> encode_go_info_request(const std::vector<uint8_t>& ssid,
                                            const std::vector<uint8_t>& passphrase,
                                            const std::vector<uint8_t>& mac6,
                                            const std::optional<std::string>& ipv4, int channel,
                                            int port, const std::vector<uint8_t>& context32,
                                            const std::vector<uint8_t>& seed16) {
    check_mode_two_inputs(context32, seed16);
    std::vector<uint8_t> text = encode_go_info_text(ssid, passphrase, mac6, ipv4, channel, port);
    std::vector<uint8_t> plain = encode_frame(CcmpFrame(3, std::move(text)));
    std::vector<uint8_t> wire = encode_mode_two_control(plain, context32, seed16, GO_INFO_HEADER);
    if (wire.size() > MAX_REQUEST_BYTES) {
        throw unsupported_error("GoInfo request exceeds the local request budget");
    }
    return wire;
}

GoInfo decode_go_info(const std::vector<uint8_t>& control_frame_bytes,
                      const std::vector<uint8_t>& context32) {
    if (context32.size() != 32) {
        throw argument_error("Mode-2 decoding requires a negotiated 32-byte context", "context32");
    }

    CcmpControlFrame frame = decode_control_frame(control_frame_bytes);
    if (frame.header != GO_INFO_HEADER) {
        throw unsupported_error("GoInfo must use the captured header-33 envelope");
    }

    std::vector<uint8_t> plain = decrypt_go_info_payload(frame, context32);
    std::vector<CcmpFrame> records;
    try {
        records = decode_records(plain);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed GoInfo TLV records: " + std::string(e.what()));
    }

    if (records.size() != 1 || records[0].kind != 3) {
        throw unsupported_error("GoInfo must contain one kind-3 text record");
    }
    return parse_go_info_text(records[0].body);
}

WifiAbilityInfo decode_wifi_ability(const std::vector<uint8_t>& control_frame_bytes,
                                    const std::vector<uint8_t>& context32) {
    if (context32.size() != 32) {
        throw argument_error("Mode-2 decoding requires a negotiated 32-byte context", "context32");
    }

    CcmpControlFrame frame = decode_control_frame(control_frame_bytes);
    if (frame.header != WIFI_ABILITY_HEADER) {
        throw unsupported_error("WifiAbility must use the header-4 envelope");
    }

    std::vector<uint8_t> plain = decrypt_go_info_payload(frame, context32);
    std::vector<CcmpFrame> outer;
    try {
        outer = decode_records(plain);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed WifiAbility outer records: " + std::string(e.what()));
    }

    if (outer.size() != 1 || outer[0].kind != 1) {
        throw unsupported_error("WifiAbility must contain one kind-1 outer record");
    }

    const std::vector<uint8_t>& outer_body = outer[0].body;
    std::size_t cursor = 0;
    auto first_opt = decode_ea(outer_body, cursor);
    if (!first_opt) {
        throw unsupported_error("WifiAbility outer record is missing its leading property");
    }
    int first = first_opt->first;
    cursor = first_opt->second;

    int common_resource_ability;
    int channel_type;
    if (first == 101) {
        auto common_opt = decode_ea(outer_body, cursor);
        if (!common_opt) {
            throw unsupported_error("WifiAbility is missing the common resource ability");
        }
        common_resource_ability = common_opt->first;
        cursor = common_opt->second;

        auto ct_opt = decode_ea(outer_body, cursor);
        if (!ct_opt) {
            throw unsupported_error("WifiAbility is missing the channel type");
        }
        channel_type = ct_opt->first;
        cursor = ct_opt->second;
    } else {
        common_resource_ability = 0;
        channel_type = first;
    }

    std::vector<CcmpFrame> inner;
    try {
        std::vector<uint8_t> remaining(
            outer_body.begin() + static_cast<std::ptrdiff_t>(cursor), outer_body.end());
        inner = decode_records(remaining);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed WifiAbility inner records: " + std::string(e.what()));
    }

    if (inner.size() != 1 || inner[0].kind != 3) {
        throw unsupported_error("WifiAbility must contain one kind-3 inner record");
    }

    const std::vector<uint8_t>& body = inner[0].body;
    std::vector<std::pair<int, int>> properties;
    std::vector<int> channels24;
    std::vector<int> channels5;
    bool has_peer = false;
    uint8_t peer_flags = 0;
    std::size_t inner_cursor = 0;

    while (inner_cursor < body.size()) {
        auto id_opt = decode_ea(body, inner_cursor);
        if (!id_opt) {
            throw unsupported_error("WifiAbility inner record has a truncated identifier");
        }
        int id = id_opt->first;
        inner_cursor = id_opt->second;

        if (id == 13) {
            if (inner_cursor + 14 > body.size() || body[inner_cursor] != 0x0d) {
                throw unsupported_error("WifiAbility peer summary is malformed");
            }
            peer_flags = body[inner_cursor + 13];
            inner_cursor += 14;
            has_peer = true;
            continue;
        }

        auto value_opt = decode_ea(body, inner_cursor);
        if (!value_opt) {
            throw unsupported_error("WifiAbility inner record has a truncated value");
        }
        int value = value_opt->first;
        inner_cursor = value_opt->second;
        properties.emplace_back(id, value);
        if (id == 5) {
            add_channel_bits(value, CHANNELS_5_GHZ_TABLE,
                             sizeof(CHANNELS_5_GHZ_TABLE) / sizeof(CHANNELS_5_GHZ_TABLE[0]),
                             channels5);
        } else if (id == 12) {
            add_channel_bits(value, CHANNELS_24_GHZ_TABLE,
                             sizeof(CHANNELS_24_GHZ_TABLE) / sizeof(CHANNELS_24_GHZ_TABLE[0]),
                             channels24);
        }
    }

    if (!has_peer) {
        throw unsupported_error("WifiAbility is missing the peer summary record");
    }

    WifiAbilityInfo info;
    info.common_resource_ability = common_resource_ability;
    info.channel_type = channel_type;
    info.properties = std::move(properties);
    info.channels_24_ghz = std::move(channels24);
    info.channels_5_ghz = std::move(channels5);
    info.peer_flags = peer_flags;
    return info;
}

std::vector<uint8_t> encode_wifi_ability_request(
    const std::vector<uint8_t>& local_summary6, const std::vector<uint8_t>& peer_summary6,
    int actual_role, int expect_role, int prop15_value, uint8_t peer_flags,
    const std::vector<uint8_t>& context32, const std::vector<uint8_t>& seed16,
    int common_resource_ability, int channel_type) {
    if (local_summary6.size() != 6) {
        throw argument_error("Local summary must contain six bytes", "localSummary6");
    }
    if (peer_summary6.size() != 6) {
        throw argument_error("Peer summary must contain six bytes", "peerSummary6");
    }
    check_mode_two_inputs(context32, seed16);

    std::vector<uint8_t> inner;
    const std::pair<int, int> pairs[] = {
        {14, 0},        {15, prop15_value}, {1, 0}, {2, 0}, {3, 1},
        {4, 1},         {6, 1},             {12, 0x1fff}, {5, 0x1ff},
        {7, 0},         {9, actual_role},   {11, 0}, {10, expect_role},
        {17, 1},        {18, 0},
    };
    for (const auto& p : pairs) {
        write_ea_pair(inner, p.first, p.second);
    }
    std::vector<uint8_t> id13 = encode_ea(13);
    inner.insert(inner.end(), id13.begin(), id13.end());
    inner.push_back(0x0d);
    inner.insert(inner.end(), local_summary6.begin(), local_summary6.end());
    inner.insert(inner.end(), peer_summary6.begin(), peer_summary6.end());
    inner.push_back(peer_flags);

    std::vector<uint8_t> inner_frame = encode_frame(CcmpFrame(3, std::move(inner)));

    std::vector<uint8_t> outer;
    std::vector<uint8_t> ea101 = encode_ea(101);
    std::vector<uint8_t> ea_common = encode_ea(common_resource_ability);
    std::vector<uint8_t> ea_channel = encode_ea(channel_type);
    outer.insert(outer.end(), ea101.begin(), ea101.end());
    outer.insert(outer.end(), ea_common.begin(), ea_common.end());
    outer.insert(outer.end(), ea_channel.begin(), ea_channel.end());
    outer.insert(outer.end(), inner_frame.begin(), inner_frame.end());

    std::vector<uint8_t> plain = encode_frame(CcmpFrame(1, std::move(outer)));
    return encode_mode_two_control(plain, context32, seed16, WIFI_ABILITY_HEADER);
}

std::vector<uint8_t> encode_ap_conflict_ack(const std::vector<uint8_t>& context32,
                                            const std::vector<uint8_t>& seed16) {
    check_mode_two_inputs(context32, seed16);

    std::vector<uint8_t> body;
    std::vector<uint8_t> ea3 = encode_ea(3);
    std::vector<uint8_t> ea2 = encode_ea(2);
    body.insert(body.end(), ea3.begin(), ea3.end());
    body.insert(body.end(), ea2.begin(), ea2.end());

    std::vector<uint8_t> plain = encode_frame(CcmpFrame(2, std::move(body)));
    return encode_mode_two_control(plain, context32, seed16, WIFI_ABILITY_HEADER);
}

std::string describe_control_frame(const std::vector<uint8_t>& control_frame_bytes,
                                   const std::vector<uint8_t>& context32) {
    try {
        return describe_control_frame_inner(control_frame_bytes, context32);
    } catch (const ProtocolError& ex) {
        return "raw_len=" + std::to_string(control_frame_bytes.size()) +
               " err=" + error_type_name(ex);
    }
}

}  // namespace protocol
}  // namespace fenxiang
