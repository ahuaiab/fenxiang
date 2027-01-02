#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace fenxiang {
namespace protocol {

inline constexpr std::size_t BLE_LEGACY_MAX_PAYLOAD = 31;
inline constexpr std::size_t SUMMARY_BYTES = 6;
inline constexpr std::size_t MAX_NAME_UTF8_BYTES = BLE_LEGACY_MAX_PAYLOAD - 6;  // 25

// One advertising instance for the Intel HCI broadcaster.
struct BleAdvInstance {
    int instance_id = 0;  // 1-based
    std::vector<uint8_t> advertising;    // includes leading AD length byte
    std::vector<uint8_t> scan_response;  // includes leading AD length byte
};

// The two-instance advertisement configuration handed to the HCI broadcaster.
struct BleAdvertisementConfig {
    std::vector<BleAdvInstance> instances;
    std::vector<uint8_t> summary6;
    std::string device_name;
    bool active_wake = false;
    std::string public_key_sha256_hex;
};

// Passive 0x0E discovery frame.
std::vector<uint8_t> build_passive_adv_frame(const std::vector<uint8_t>& summary6);

// Active wake 0x0E frame (D-018).
std::vector<uint8_t> build_active_wake_adv_frame(const std::vector<uint8_t>& summary6);

// 0x0F device-name scan-response frame (FE35 Service Data).
std::vector<uint8_t> build_name_scan_response_frame(const std::string& device_name);

// 0x1E public-key fingerprint frame (FE35 Service Data).
std::vector<uint8_t> build_secure_frame(const std::vector<uint8_t>& public_spki);

std::vector<uint8_t> build_passive_adv_raw_section(const std::vector<uint8_t>& summary6);
std::vector<uint8_t> build_active_wake_adv_raw_section(const std::vector<uint8_t>& summary6);
std::vector<uint8_t> build_name_raw_section(const std::string& device_name);
std::vector<uint8_t> build_secure_raw_section(const std::vector<uint8_t>& public_spki);

// Builds the dual-instance configuration for the Intel HCI broadcaster.
BleAdvertisementConfig build_config(const std::vector<uint8_t>& summary6,
                                    const std::string& device_name,
                                    const std::vector<uint8_t>& public_spki,
                                    bool active_wake);

// Result of parsing raw AD sections.
struct AdSectionParseResult {
    uint16_t company_id = 0;
    std::vector<uint8_t> manufacturer_payload;
    std::vector<std::vector<uint8_t>> service_data16_payloads;
};

// Parses raw AD sections into manufacturer and 16-bit service data payloads.
AdSectionParseResult parse_ad_sections(const std::vector<std::vector<uint8_t>>& sections);

}  // namespace protocol
}  // namespace fenxiang
