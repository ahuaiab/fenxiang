#pragma once

#include "fenxiang/protocol/ble_adv.h"
#include "fenxiang/radio/error.h"
#include "fenxiang/radio/probe.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace fenxiang {
namespace radio {
namespace ble_advertiser {

inline constexpr uint16_t COMPANY_ID = 0x027D;
inline constexpr std::size_t BLE_LEGACY_MAX = 31;
inline constexpr std::array<uint8_t, 6> TEST_SUMMARY = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
inline constexpr uint8_t SERVICE_DATA16_DATA_TYPE = 0x16;
inline constexpr const char* BACKEND_NAME = "winrt_ble";

// Abstract BLE advertising backend interface (mirrors C# `IBleAdvertiser` / Rust `BleAdvertiser`).
class BleAdvertiser {
public:
    virtual ~BleAdvertiser() = default;

    virtual bool is_running() const noexcept = 0;
    virtual const char* backend_name() const noexcept = 0;
    virtual void start(const fenxiang::protocol::BleAdvertisementConfig& config) = 0;
    virtual void stop() noexcept = 0;
    virtual bool try_keepalive() noexcept { return false; }
};

// Passive 0x0E discovery frame:
// `0e 50 f8 00 00 00 01 00 01 06 <summary6>`.
std::array<uint8_t, 16> build_passive_adv_frame(
    const std::array<uint8_t, 6>& summary6) noexcept;

// Test manufacturer payload (inner 0x0E frame; company id is passed separately).
std::vector<uint8_t> build_test_payload();

// Encapsulates a manufacturer payload into a raw AD section including the
// leading length byte, AD type 0xFF and the little-endian company id.
// Throws RadioError(InvalidConfiguration) if the 31-byte legacy limit is exceeded.
std::vector<uint8_t> build_manufacturer_ad_section(uint16_t company_id,
                                                   const std::vector<uint8_t>& payload);

struct ExtractedPayloads {
    uint16_t company_id = 0;
    std::vector<uint8_t> manufacturer_payload;
    std::vector<std::vector<uint8_t>> service_data16_payloads;
};

// Extracts the manufacturer payload and every 16-bit service-data payload from
// the raw AD sections of all advertising instances.
ExtractedPayloads extract_payloads(const fenxiang::protocol::BleAdvertisementConfig& config);

// Vendor-neutral Windows WinRT BLE advertising backend.
class WinRtBleAdvertiser : public BleAdvertiser {
public:
    WinRtBleAdvertiser();
    ~WinRtBleAdvertiser() override;

    WinRtBleAdvertiser(const WinRtBleAdvertiser&) = delete;
    WinRtBleAdvertiser& operator=(const WinRtBleAdvertiser&) = delete;
    WinRtBleAdvertiser(WinRtBleAdvertiser&&) noexcept;
    WinRtBleAdvertiser& operator=(WinRtBleAdvertiser&&) noexcept;

    const char* backend_name() const noexcept override;
    bool is_running() const noexcept override;
    void start(const fenxiang::protocol::BleAdvertisementConfig& config) override;
    bool try_keepalive() noexcept override;
    void stop() noexcept override;
    void dispose() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Runs the Stage 1 BLE WinRT advertiser probe and returns a structured result.
ProbeResult run_ble_probe();

}  // namespace ble_advertiser

using ble_advertiser::BleAdvertiser;
using ble_advertiser::WinRtBleAdvertiser;

}  // namespace radio
}  // namespace fenxiang
