#pragma once

#include "fenxiang/protocol/ble_adv.h"
#include "fenxiang/radio/error.h"

#include <cstdint>
#include <memory>
#include <vector>

namespace fenxiang {
namespace radio {
namespace multi_adv_hci {

inline constexpr uint32_t VENDOR_IOCTL = 0x410050;
inline constexpr uint16_t OPCODE_VENDOR_CAPS = 0xFD53;
inline constexpr uint16_t OPCODE_MULTI_ADV = 0xFD54;

inline constexpr uint8_t SUBCMD_SET_PARAMS = 0x01;
inline constexpr uint8_t SUBCMD_SET_ADV_DATA = 0x02;
inline constexpr uint8_t SUBCMD_SET_SCAN_RESP = 0x03;
inline constexpr uint8_t SUBCMD_SET_ENABLE = 0x05;

inline constexpr uint16_t PASSIVE_INTERVAL_MIN_UNITS = 160;      // 100 ms
inline constexpr uint16_t PASSIVE_INTERVAL_MAX_UNITS = 240;      // 150 ms
inline constexpr uint16_t ACTIVE_WAKE_INTERVAL_MIN_UNITS = 48;   // 30 ms
inline constexpr uint16_t ACTIVE_WAKE_INTERVAL_MAX_UNITS = 80;   // 50 ms
inline constexpr uint8_t ADV_TYPE_CONNECTABLE_SCANNABLE_UNDIRECTED = 0x00;
inline constexpr uint8_t OWN_ADDRESS_TYPE_PUBLIC = 0x00;
inline constexpr uint8_t ALL_ADV_CHANNELS = 0x07;
inline constexpr uint8_t FILTER_ALLOW_ANY = 0x00;
inline constexpr uint8_t TX_POWER_ZERO_DBM = 0x00;

inline constexpr const char* BACKEND_NAME = "multi_adv_hci";

std::vector<uint8_t> build_set_params_payload(uint8_t instance_id, uint64_t public_address,
                                              uint16_t interval_min_units,
                                              uint16_t interval_max_units);

std::vector<uint8_t> build_set_data_payload(uint8_t subcmd, uint8_t instance_id,
                                            const std::vector<uint8_t>& data);

std::vector<uint8_t> build_enable_payload(uint8_t instance_id, bool enable);

void validate_config(const fenxiang::protocol::BleAdvertisementConfig& config);

// Builds the IOCTL_BTH_HCI_VENDOR_COMMAND wire buffer for any vendor opcode.
std::vector<uint8_t> build_vendor_wire(uint16_t manufacturer_id, uint16_t opcode,
                                       const std::vector<uint8_t>& payload);

// Universal AOSP multi-advertising HCI backend.
class MultiAdvHciAdvertiser {
public:
    MultiAdvHciAdvertiser();
    ~MultiAdvHciAdvertiser();

    MultiAdvHciAdvertiser(const MultiAdvHciAdvertiser&) = delete;
    MultiAdvHciAdvertiser& operator=(const MultiAdvHciAdvertiser&) = delete;
    MultiAdvHciAdvertiser(MultiAdvHciAdvertiser&&) noexcept;
    MultiAdvHciAdvertiser& operator=(MultiAdvHciAdvertiser&&) noexcept;

    const char* backend_name() const noexcept;
    bool is_running() const noexcept;
    void start(const fenxiang::protocol::BleAdvertisementConfig& config);
    bool try_keepalive() noexcept;
    void stop() noexcept;
    void dispose() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace multi_adv_hci

using multi_adv_hci::MultiAdvHciAdvertiser;

}  // namespace radio
}  // namespace fenxiang
