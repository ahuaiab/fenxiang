#pragma once

#include "fenxiang/protocol/ble_adv.h"
#include "fenxiang/radio/error.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace radio {
namespace intel_hci {

inline constexpr uint32_t VENDOR_IOCTL = 0x410050;
inline constexpr uint16_t VENDOR_OPCODE = 0xFC3B;
inline constexpr uint16_t INTEL_MANUFACTURER = 2;

inline constexpr uint16_t PASSIVE_INTERVAL_MIN_UNITS = 160;      // 100 ms
inline constexpr uint16_t PASSIVE_INTERVAL_MAX_UNITS = 240;      // 150 ms
inline constexpr uint16_t ACTIVE_WAKE_INTERVAL_MIN_UNITS = 48;   // 30 ms
inline constexpr uint16_t ACTIVE_WAKE_INTERVAL_MAX_UNITS = 80;   // 50 ms
inline constexpr uint16_t EVENT_PROPERTIES = 0x13;
inline constexpr uint8_t PREFERRED_HIGH_HANDLE_OFFSET = 7;
inline constexpr uint8_t TX_POWER_NO_PREFERENCE = 0x7F;

inline constexpr const char* BACKEND_NAME = "intel_hci";

// Wraps one vendor payload into the IOCTL_BTH_HCI_VENDOR_COMMAND wire form.
std::vector<uint8_t> wrap_payload(const std::vector<uint8_t>& payload);

// Intel modern advertising-parameters command payload (0x36).
std::vector<uint8_t> modern_params(uint8_t id, uint16_t interval_min_units,
                                   uint16_t interval_max_units, uint8_t sid);

// Intel modern data command payload (0x37 advertising / 0x38 scan response).
std::vector<uint8_t> modern_data(uint8_t command, uint8_t id,
                                 const std::vector<uint8_t>& raw);

// Intel 0x39 enable command payload.
std::vector<uint8_t> enable_payload(uint8_t id, bool on);

// Intel 0x3C remove command payload.
std::vector<uint8_t> remove_payload(uint8_t id);

// Validates an HCI advertisement configuration. Throws RadioError on failure.
void validate_config(const fenxiang::protocol::BleAdvertisementConfig& config);

// Validates one AD section (at most 31 bytes, internally consistent AD records,
// and only zero padding after the terminator). Throws RadioError on failure.
void validate_section(const std::vector<uint8_t>& section, const std::string& param_name);

// Parses one HCI Command Complete event for `opcode` at `start..end`.
std::optional<uint8_t> try_complete_event(const std::vector<uint8_t>& data, std::size_t start,
                                          std::size_t end, uint16_t opcode) noexcept;

// Accepts either the raw HCI event returned by the Intel driver or the Windows
// vendor-event notification envelope, then unwraps the nested modern-control
// completion event (0x2036/37/38/39/3C).
std::optional<uint8_t> decode_response(const std::vector<uint8_t>& response) noexcept;

// Intel Bluetooth extended-advertising backend.
class IntelHciAdvertiser {
public:
    IntelHciAdvertiser();
    ~IntelHciAdvertiser();

    IntelHciAdvertiser(const IntelHciAdvertiser&) = delete;
    IntelHciAdvertiser& operator=(const IntelHciAdvertiser&) = delete;
    IntelHciAdvertiser(IntelHciAdvertiser&&) noexcept;
    IntelHciAdvertiser& operator=(IntelHciAdvertiser&&) noexcept;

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

}  // namespace intel_hci

using intel_hci::IntelHciAdvertiser;

}  // namespace radio
}  // namespace fenxiang
