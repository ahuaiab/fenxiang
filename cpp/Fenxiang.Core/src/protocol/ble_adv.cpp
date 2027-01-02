#include "fenxiang/protocol/ble_adv.h"

#include "fenxiang/protocol/error.h"
#include "protocol_internal.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace protocol {

namespace {

constexpr uint8_t FRAME_PASSIVE = 0x0E;
constexpr uint8_t FRAME_AUX_NAME = 0x0F;
constexpr uint8_t FRAME_AUX_SECURE = 0x1E;

constexpr uint8_t AD_TYPE_MANUFACTURER = 0xFF;
constexpr uint8_t AD_TYPE_SERVICE_DATA16 = 0x16;

constexpr uint8_t COMPANY_LO = 0x7D;
constexpr uint8_t COMPANY_HI = 0x02;
constexpr uint8_t FE35_LO = 0x35;
constexpr uint8_t FE35_HI = 0xFE;

constexpr int RECORD_TYPE_SUMMARY = 0;
constexpr int RECORD_TYPE_NAME = 2;
constexpr int RECORD_TYPE_SECURE = 7;

const uint8_t PASSIVE_METADATA[8] = {0x50, 0xf8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01};
const uint8_t ACTIVE_WAKE_METADATA[8] = {0x90, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00};

// ---------------------------------------------------------------------------
// UTF-8 code point handling
// ---------------------------------------------------------------------------

size_t utf8_len(uint32_t cp) {
    if (cp <= 0x7F) return 1;
    if (cp <= 0x7FF) return 2;
    if (cp <= 0xFFFF) return 3;
    return 4;
}

// Decodes one UTF-8 code point at s[pos], advancing pos. Returns 0xFFFD on
// malformed input.
uint32_t decode_utf8(const std::string& s, size_t& pos) {
    uint8_t b0 = static_cast<uint8_t>(s[pos]);
    if (b0 < 0x80) {
        pos++;
        return b0;
    }
    size_t need;
    uint32_t cp;
    if ((b0 & 0xE0) == 0xC0) {
        need = 2;
        cp = b0 & 0x1F;
    } else if ((b0 & 0xF0) == 0xE0) {
        need = 3;
        cp = b0 & 0x0F;
    } else if ((b0 & 0xF8) == 0xF0) {
        need = 4;
        cp = b0 & 0x07;
    } else {
        pos++;
        return 0xFFFD;
    }
    if (pos + need > s.size()) {
        pos++;
        return 0xFFFD;
    }
    for (size_t i = 1; i < need; i++) {
        uint8_t c = static_cast<uint8_t>(s[pos + i]);
        if ((c & 0xC0) != 0x80) {
            pos++;
            return 0xFFFD;
        }
        cp = (cp << 6) | (c & 0x3F);
    }
    pos += need;
    return cp;
}

void encode_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

bool is_control(uint32_t cp) {
    return cp < 0x20 || (cp >= 0x7F && cp <= 0x9F);
}

bool is_whitespace(uint32_t cp) {
    return cp == 0x09 || cp == 0x0A || cp == 0x0B || cp == 0x0C || cp == 0x0D ||
           cp == 0x20 || cp == 0x85 || cp == 0xA0 || cp == 0x1680 ||
           (cp >= 0x2000 && cp <= 0x200A) || cp == 0x2028 || cp == 0x2029 ||
           cp == 0x202F || cp == 0x205F || cp == 0x3000;
}

std::vector<uint8_t> encode_name(const std::optional<std::string>& device_name) {
    std::string source = device_name ? *device_name : std::string();

    std::vector<uint32_t> filtered;
    for (size_t pos = 0; pos < source.size();) {
        uint32_t cp = decode_utf8(source, pos);
        if (!is_control(cp)) filtered.push_back(cp);
    }

    size_t begin = 0;
    size_t end = filtered.size();
    while (begin < end && is_whitespace(filtered[begin])) begin++;
    while (end > begin && is_whitespace(filtered[end - 1])) end--;

    std::vector<uint32_t> text;
    if (begin < end) {
        text.assign(filtered.begin() + static_cast<std::ptrdiff_t>(begin),
                    filtered.begin() + static_cast<std::ptrdiff_t>(end));
    } else {
        for (char c : std::string("Fenxiang")) text.push_back(static_cast<uint8_t>(c));
    }

    std::string truncated;
    size_t used_bytes = 0;
    for (uint32_t cp : text) {
        size_t rune_bytes = utf8_len(cp);
        if (used_bytes + rune_bytes > MAX_NAME_UTF8_BYTES) break;
        encode_utf8(truncated, cp);
        used_bytes += rune_bytes;
    }
    if (truncated.empty()) truncated = "H";

    return std::vector<uint8_t>(truncated.begin(), truncated.end());
}

std::vector<uint8_t> build_adv_frame(const std::vector<uint8_t>& metadata,
                                     const std::vector<uint8_t>& summary6) {
    if (metadata.size() != 8) {
        throw argument_error("0x0E metadata must be 8 bytes", "metadata");
    }
    if (summary6.size() != SUMMARY_BYTES) {
        throw argument_error("summary must be 6 bytes", "summary6");
    }

    std::vector<uint8_t> frame(1 + 8 + 1 + SUMMARY_BYTES);
    frame[0] = FRAME_PASSIVE;
    std::copy(metadata.begin(), metadata.end(), frame.begin() + 1);
    frame[9] = static_cast<uint8_t>((RECORD_TYPE_SUMMARY << 5) | SUMMARY_BYTES);
    std::copy(summary6.begin(), summary6.end(), frame.begin() + 10);
    return frame;
}

std::vector<uint8_t> encode_aux_frame(uint8_t marker, int kind, const std::vector<uint8_t>& data) {
    if (data.size() > 31) {
        throw argument_error("record data must fit a five-bit byte length", "data");
    }
    std::vector<uint8_t> frame(2 + data.size());
    frame[0] = marker;
    frame[1] = static_cast<uint8_t>((kind << 5) | data.size());
    std::copy(data.begin(), data.end(), frame.begin() + 2);
    return frame;
}

std::vector<uint8_t> manufacturer_payload(const std::vector<uint8_t>& adv_frame) {
    std::vector<uint8_t> payload(2 + adv_frame.size());
    payload[0] = COMPANY_LO;
    payload[1] = COMPANY_HI;
    std::copy(adv_frame.begin(), adv_frame.end(), payload.begin() + 2);
    return payload;
}

std::vector<uint8_t> service_data_payload(const std::vector<uint8_t>& inner_frame) {
    std::vector<uint8_t> payload(2 + inner_frame.size());
    payload[0] = FE35_LO;
    payload[1] = FE35_HI;
    std::copy(inner_frame.begin(), inner_frame.end(), payload.begin() + 2);
    return payload;
}

std::vector<uint8_t> build_raw_section(uint8_t ad_type, const std::vector<uint8_t>& payload) {
    if (payload.size() + 2 > BLE_LEGACY_MAX_PAYLOAD) {
        throw argument_error("advertising section exceeds the 31-byte BLE limit", "payload");
    }
    std::vector<uint8_t> raw(payload.size() + 2);
    raw[0] = static_cast<uint8_t>(payload.size() + 1);
    raw[1] = ad_type;
    std::copy(payload.begin(), payload.end(), raw.begin() + 2);
    return raw;
}

}  // namespace

std::vector<uint8_t> build_passive_adv_frame(const std::vector<uint8_t>& summary6) {
    return build_adv_frame(std::vector<uint8_t>(PASSIVE_METADATA, PASSIVE_METADATA + 8), summary6);
}

std::vector<uint8_t> build_active_wake_adv_frame(const std::vector<uint8_t>& summary6) {
    return build_adv_frame(std::vector<uint8_t>(ACTIVE_WAKE_METADATA, ACTIVE_WAKE_METADATA + 8),
                           summary6);
}

std::vector<uint8_t> build_name_scan_response_frame(const std::string& device_name) {
    std::vector<uint8_t> name_bytes = encode_name(device_name);
    return encode_aux_frame(FRAME_AUX_NAME, RECORD_TYPE_NAME, name_bytes);
}

std::vector<uint8_t> build_secure_frame(const std::vector<uint8_t>& public_spki) {
    if (public_spki.size() < 16) {
        throw argument_error("public key must contain at least the 16-byte HMAC key", "publicSpki");
    }
    std::vector<uint8_t> hmac_key(public_spki.begin(), public_spki.begin() + 16);
    std::vector<uint8_t> digest = detail::hmac_sha256(hmac_key, public_spki);
    std::vector<uint8_t> truncated(digest.begin(), digest.begin() + 20);
    return encode_aux_frame(FRAME_AUX_SECURE, RECORD_TYPE_SECURE, truncated);
}

std::vector<uint8_t> build_passive_adv_raw_section(const std::vector<uint8_t>& summary6) {
    std::vector<uint8_t> frame = build_passive_adv_frame(summary6);
    return build_raw_section(AD_TYPE_MANUFACTURER, manufacturer_payload(frame));
}

std::vector<uint8_t> build_active_wake_adv_raw_section(const std::vector<uint8_t>& summary6) {
    std::vector<uint8_t> frame = build_active_wake_adv_frame(summary6);
    return build_raw_section(AD_TYPE_MANUFACTURER, manufacturer_payload(frame));
}

std::vector<uint8_t> build_name_raw_section(const std::string& device_name) {
    std::vector<uint8_t> frame = build_name_scan_response_frame(device_name);
    return build_raw_section(AD_TYPE_SERVICE_DATA16, service_data_payload(frame));
}

std::vector<uint8_t> build_secure_raw_section(const std::vector<uint8_t>& public_spki) {
    std::vector<uint8_t> frame = build_secure_frame(public_spki);
    return build_raw_section(AD_TYPE_SERVICE_DATA16, service_data_payload(frame));
}

BleAdvertisementConfig build_config(const std::vector<uint8_t>& summary6,
                                    const std::string& device_name,
                                    const std::vector<uint8_t>& public_spki,
                                    bool active_wake) {
    std::vector<uint8_t> adv_raw = active_wake
                                       ? build_active_wake_adv_raw_section(summary6)
                                       : build_passive_adv_raw_section(summary6);
    std::vector<uint8_t> name_raw = build_name_raw_section(device_name);
    std::vector<uint8_t> secure_raw = build_secure_raw_section(public_spki);

    BleAdvertisementConfig config;
    BleAdvInstance inst1;
    inst1.instance_id = 1;
    inst1.advertising = std::move(adv_raw);
    inst1.scan_response = std::move(name_raw);

    BleAdvInstance inst2;
    inst2.instance_id = 2;
    inst2.advertising = std::move(secure_raw);
    inst2.scan_response.assign(10, 0);

    config.instances.push_back(std::move(inst1));
    config.instances.push_back(std::move(inst2));
    config.summary6 = summary6;
    config.device_name = device_name;
    config.active_wake = active_wake;
    config.public_key_sha256_hex = detail::hex_lower(detail::sha256(public_spki));
    return config;
}

AdSectionParseResult parse_ad_sections(const std::vector<std::vector<uint8_t>>& sections) {
    AdSectionParseResult result;
    bool manufacturer_found = false;

    for (const auto& section : sections) {
        size_t cursor = 0;
        while (cursor < section.size()) {
            size_t length = section[cursor];
            if (length == 0) break;

            size_t payload_start = cursor + 2;
            size_t payload_length = length - 1;
            if (payload_start + payload_length > section.size()) break;

            uint8_t ad_type = section[cursor + 1];
            if (ad_type == AD_TYPE_MANUFACTURER && payload_length >= 2 && !manufacturer_found) {
                result.company_id = static_cast<uint16_t>(section[payload_start]) |
                                    static_cast<uint16_t>(section[payload_start + 1] << 8);
                result.manufacturer_payload.assign(
                    section.begin() + static_cast<std::ptrdiff_t>(payload_start + 2),
                    section.begin() + static_cast<std::ptrdiff_t>(payload_start + payload_length));
                manufacturer_found = true;
            } else if (ad_type == AD_TYPE_SERVICE_DATA16 && payload_length >= 2) {
                result.service_data16_payloads.emplace_back(
                    section.begin() + static_cast<std::ptrdiff_t>(payload_start),
                    section.begin() + static_cast<std::ptrdiff_t>(payload_start + payload_length));
            }

            cursor += length + 1;
        }
    }

    return result;
}

}  // namespace protocol
}  // namespace fenxiang
