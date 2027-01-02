#pragma once

#include "fenxiang/radio/error.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace fenxiang {
namespace radio {
namespace ble_gatt_server {

using Uuid128 = std::array<uint8_t, 16>;

// Builds a Bluetooth SIG 16-bit UUID (`0000xxxx-0000-1000-8000-00805f9b34fb`)
// in big-endian canonical byte order.
constexpr Uuid128 bluetooth_uuid16(uint16_t short_id) noexcept {
    return Uuid128{
        0x00,
        0x00,
        static_cast<uint8_t>((short_id >> 8) & 0xFFu),
        static_cast<uint8_t>(short_id & 0xFFu),
        0x00,
        0x00,
        0x10,
        0x00,
        0x80,
        0x00,
        0x00,
        0x80,
        0x5F,
        0x9B,
        0x34,
        0xFB,
    };
}

inline constexpr Uuid128 SHARE_SERVICE_UUID = bluetooth_uuid16(0xFE35);
inline constexpr Uuid128 WRITE_CHARACTERISTIC_UUID = bluetooth_uuid16(0x2A00);
inline constexpr Uuid128 NOTIFY_CHARACTERISTIC_UUID = bluetooth_uuid16(0x2A01);

inline constexpr std::size_t MAX_WRITE_BYTES = 512;
inline constexpr uint8_t INVALID_ATTRIBUTE_LENGTH_PROTOCOL_ERROR = 0x0D;
inline constexpr uint8_t INSUFFICIENT_RESOURCES_PROTOCOL_ERROR = 0x11;

// Validates an inbound write payload length; returns the ATT protocol error
// code when the value exceeds the 512-byte bound.
std::optional<uint8_t> validate_write_value_len(std::size_t length) noexcept;

// In-memory WinRT GATT server for the Fenxiang FE35 share service.
class BleGattShareServer {
public:
    using WriteHandler =
        std::function<std::optional<std::vector<uint8_t>>(const std::vector<uint8_t>&)>;

    BleGattShareServer();
    ~BleGattShareServer();

    BleGattShareServer(const BleGattShareServer&) = delete;
    BleGattShareServer& operator=(const BleGattShareServer&) = delete;
    BleGattShareServer(BleGattShareServer&&) noexcept;
    BleGattShareServer& operator=(BleGattShareServer&&) noexcept;

    // Registers the inbound 2A00 write handler; returns reply bytes for 2A01.
    void set_on_write_received(WriteHandler handler);
    bool has_write_handler() const noexcept;

    bool is_running() const noexcept;
    void start();
    void stop() noexcept;
    void dispose() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace ble_gatt_server

using ble_gatt_server::BleGattShareServer;

}  // namespace radio
}  // namespace fenxiang
