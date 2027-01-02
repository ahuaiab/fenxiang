#pragma once

#include "fenxiang/radio/error.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace radio {

namespace ble_gatt_client {
class BleGattShareClient;
}

namespace ble_scanner {

using Uuid128 = std::array<uint8_t, 16>;

inline constexpr uint16_t MANUFACTURER_COMPANY_ID = 0x027D;
inline constexpr uint8_t DISCOVERY_RECORD_TYPE = 0x0E;
inline constexpr uint8_t SERVICE_DATA_DATA_TYPE = 0x16;
inline constexpr uint8_t FE35_UUID_LOW = 0x35;
inline constexpr uint8_t FE35_UUID_HIGH = 0xFE;
inline constexpr uint8_t FE35_SUMMARY_SUBTYPE = 0x2F;
inline constexpr uint8_t FE35_NAME_SUBTYPE = 0x0F;
inline constexpr std::size_t SUMMARY_BYTES = 6;
inline constexpr std::size_t MINIMUM_DISCOVERY_RECORD_BYTES = 16;
inline constexpr std::size_t MAX_MANUFACTURER_DATA_BYTES = 64;
inline constexpr std::size_t MAX_DEVICE_NAME_CHARACTERS = 48;
inline constexpr double MAXIMUM_TIMEOUT_MILLISECONDS = 4294967294.0;  // u32::MAX - 1

inline constexpr Uuid128 SHARE_SERVICE_UUID = {
    0x00, 0x00, 0xFE, 0x35, 0x00, 0x00, 0x10, 0x00,
    0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB,
};

// One Fenxiang share device discovered from its public BLE advertisement.
// Public formatting never exposes the internal Bluetooth address.
struct DiscoveredShareDevice {
    std::string summary_hex;
    std::optional<std::string> device_name;
    bool has_fe35 = false;
    int32_t best_rssi_dbm = 0;
    int32_t seen_count = 0;

    bool operator==(const DiscoveredShareDevice& other) const noexcept = default;

    std::string to_string() const;
    std::string to_debug_string() const;

    uint64_t bluetooth_address() const noexcept { return bluetooth_address_; }

private:
    friend class ScanAccumulator;
    friend class ble_gatt_client::BleGattShareClient;
    uint64_t bluetooth_address_ = 0;
};

// Validates an optional scan timeout against WinRT timer bounds.
void validate_timeout(std::optional<std::chrono::milliseconds> timeout);

// Pure advertisement field extractors exposed for deterministic unit testing.
std::optional<std::vector<uint8_t>> extract_nearby_summary(
    const std::vector<std::vector<uint8_t>>& manufacturer_data);

std::optional<std::vector<uint8_t>> extract_fe35_summary(
    const std::vector<std::pair<uint8_t, std::vector<uint8_t>>>& data_sections);

std::optional<std::string> extract_fe35_device_name(
    const std::vector<std::pair<uint8_t, std::vector<uint8_t>>>& data_sections);

// Thread-safe scan accumulator; pure logic is exposed for host tests.
class ScanAccumulator {
public:
    ScanAccumulator();
    ~ScanAccumulator();

    ScanAccumulator(const ScanAccumulator&) = delete;
    ScanAccumulator& operator=(const ScanAccumulator&) = delete;
    ScanAccumulator(ScanAccumulator&&) noexcept;
    ScanAccumulator& operator=(ScanAccumulator&&) noexcept;

    void observe_raw(
        uint64_t address, int32_t rssi_dbm, const std::vector<Uuid128>& service_uuids,
        const std::vector<std::vector<uint8_t>>& manufacturer_data,
        const std::vector<std::pair<uint8_t, std::vector<uint8_t>>>& data_sections);

    bool has_named_fe35() const;
    std::vector<DiscoveredShareDevice> snapshot() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// In-memory WinRT BLE scanner for near-field share discovery advertisements.
class BleShareScanner {
public:
    BleShareScanner() = default;
    ~BleShareScanner() = default;

    std::vector<DiscoveredShareDevice> scan(std::chrono::milliseconds timeout,
                                            bool stop_early_on_fe35 = false) const;

    std::vector<DiscoveredShareDevice> scan_with_timeout(
        std::optional<std::chrono::milliseconds> timeout, bool stop_early_on_fe35 = false,
        const std::atomic<bool>* cancel_flag = nullptr) const;
};

}  // namespace ble_scanner

using ble_scanner::BleShareScanner;
using ble_scanner::DiscoveredShareDevice;
using ble_scanner::ScanAccumulator;

}  // namespace radio
}  // namespace fenxiang
