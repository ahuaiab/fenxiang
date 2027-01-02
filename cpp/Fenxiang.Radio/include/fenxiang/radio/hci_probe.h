#pragma once

#include "fenxiang/radio/probe.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace fenxiang {
namespace radio {
namespace hci_probe {

inline constexpr uint32_t VENDOR_IOCTL = 0x410050;
inline constexpr uint16_t OPCODE_ANDROID_VENDOR_CAPS = 0xFD53;
inline constexpr uint16_t OPCODE_MSFT_EXTENSION = 0xFC1E;

// Builds the vendor command wire buffer:
// manufacturer(2 LE) | reserved(3) | match=1 | opcode(2 LE) | plen | payload |
// 01 | 02 | opcode(2 LE).
std::vector<uint8_t> build_vendor_command_wire(uint16_t manufacturer_id, uint16_t opcode,
                                               const std::vector<uint8_t>& payload);

// Parses a standard HCI Command Complete response for 0xFD53:
// 0e paramLen numPkts opLo opHi status maxAdvtInstances ...
std::optional<std::pair<uint8_t, uint8_t>> parse_android_vendor_caps(
    const std::vector<uint8_t>& response, std::size_t len) noexcept;

// Runs the read-only probe. Safe to call on any thread; no radio state is
// modified and no MAC address or device name is included in the result.
ProbeResult run_read_only_probe();

}  // namespace hci_probe
}  // namespace radio
}  // namespace fenxiang
