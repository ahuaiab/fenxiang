#pragma once

#include "fenxiang/radio/ble_scanner.h"
#include "fenxiang/radio/error.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace fenxiang {
namespace radio {
namespace ble_gatt_client {

using Uuid128 = std::array<uint8_t, 16>;

inline constexpr Uuid128 SHARE_SERVICE_UUID = {
    0x00, 0x00, 0xFE, 0x35, 0x00, 0x00, 0x10, 0x00,
    0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB,
};
inline constexpr Uuid128 WRITE_CHARACTERISTIC_UUID = {
    0x00, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x10, 0x00,
    0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB,
};
inline constexpr Uuid128 NOTIFY_CHARACTERISTIC_UUID = {
    0x00, 0x00, 0x2A, 0x01, 0x00, 0x00, 0x10, 0x00,
    0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB,
};

inline constexpr std::size_t MAX_ATTRIBUTE_BYTES = 512;
inline constexpr std::size_t MAX_NOTIFICATION_BYTES = 4096;
inline constexpr std::size_t MAX_PENDING_NOTIFICATIONS = 64;
inline constexpr uint64_t BLUETOOTH_ADDRESS_MASK = 0x0000FFFFFFFFFFFFULL;
inline constexpr double MAXIMUM_TIMEOUT_MILLISECONDS = 4294967294.0;  // u32::MAX - 1

// Pure validation helpers mirroring C# / Rust bounds.
void validate_bluetooth_address(uint64_t address);
void validate_summary_hex(const std::string& value);
void validate_request(const std::vector<uint8_t>& request);
void validate_timeout(std::chrono::milliseconds timeout);

// Thread-safe bounded notification queue with sticky fault propagation.
// Exposed for direct unit testing of lockstep notification/fault semantics.
class NotificationQueue {
public:
    NotificationQueue();
    ~NotificationQueue();

    NotificationQueue(const NotificationQueue&) = delete;
    NotificationQueue& operator=(const NotificationQueue&) = delete;

    void push(std::vector<uint8_t> payload);
    void fail(const std::string& message);
    void clear();
    std::vector<uint8_t> wait_pop(std::chrono::milliseconds timeout);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// In-memory lockstep GATT client for the phone-side FE35 share service.
class BleGattShareClient {
public:
    BleGattShareClient();
    ~BleGattShareClient();

    BleGattShareClient(const BleGattShareClient&) = delete;
    BleGattShareClient& operator=(const BleGattShareClient&) = delete;
    BleGattShareClient(BleGattShareClient&&) noexcept;
    BleGattShareClient& operator=(BleGattShareClient&&) noexcept;

    bool is_connected() const noexcept;

    // Opens the FE35 service, resolves 2A00/2A01, and subscribes to notifications.
    void connect(uint64_t bluetooth_address, std::chrono::milliseconds timeout);

    // Scans for the given public summary and connects to the strongest match.
    void connect_by_summary(const std::string& target_summary_hex,
                            std::chrono::milliseconds timeout);

    // Connects directly to a previously discovered device when its address is known.
    void connect_device(const ble_scanner::DiscoveredShareDevice& target,
                        std::chrono::milliseconds timeout);

    // Writes one request to 2A00 with response and awaits the next 2A01 notification.
    std::vector<uint8_t> exchange(const std::vector<uint8_t>& request,
                                  std::chrono::milliseconds timeout);

    // Writes one request to 2A00 with response without waiting for a notification.
    void write_only(const std::vector<uint8_t>& request);

    // Waits for the next 2A01 notification without writing to 2A00.
    std::vector<uint8_t> receive_next(std::chrono::milliseconds timeout);

    void dispose() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace ble_gatt_client

using ble_gatt_client::BleGattShareClient;

}  // namespace radio
}  // namespace fenxiang
