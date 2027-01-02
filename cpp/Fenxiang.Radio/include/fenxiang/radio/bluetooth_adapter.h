#pragma once

#include <array>
#include <cstdint>
#include <optional>

namespace fenxiang {
namespace radio {

// Converts a WinRT 48-bit Bluetooth address into six big-endian bytes.
std::optional<std::array<uint8_t, 6>> mac6_from_bluetooth_address(uint64_t address) noexcept;

// Returns the local Bluetooth address as six bytes in wire (big-endian) order.
// Throws RadioError(BluetoothUnavailable) on failure.
std::array<uint8_t, 6> get_local_bluetooth_mac6();

// True when a local Bluetooth adapter exists, supports BLE, and its radio
// reports RadioState::On.
bool is_bluetooth_available() noexcept;

}  // namespace radio
}  // namespace fenxiang
