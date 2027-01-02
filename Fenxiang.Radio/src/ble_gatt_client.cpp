#include "fenxiang/radio/ble_gatt_client.h"

#include "fenxiang/radio/probe.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <winrt/base.h>
#include <winrt/Windows.Devices.Bluetooth.h>
#include <winrt/Windows.Devices.Bluetooth.GenericAttributeProfile.h>
#include <winrt/Windows.Devices.Enumeration.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.Streams.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace radio {
namespace ble_gatt_client {

namespace {

using winrt::Windows::Devices::Bluetooth::BluetoothCacheMode;
using winrt::Windows::Devices::Bluetooth::BluetoothLEDevice;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattCharacteristic;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattCharacteristicProperties;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::
    GattClientCharacteristicConfigurationDescriptorValue;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattCommunicationStatus;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattDeviceService;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattValueChangedEventArgs;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattWriteOption;
using winrt::Windows::Devices::Enumeration::DeviceAccessStatus;
using winrt::Windows::Storage::Streams::DataReader;
using winrt::Windows::Storage::Streams::DataWriter;
using winrt::Windows::Storage::Streams::IBuffer;

winrt::guid uuid128_to_winrt_guid(const Uuid128& u) noexcept {
    winrt::guid g{};
    g.Data1 = (static_cast<uint32_t>(u[0]) << 24) | (static_cast<uint32_t>(u[1]) << 16) |
              (static_cast<uint32_t>(u[2]) << 8) | static_cast<uint32_t>(u[3]);
    g.Data2 = static_cast<uint16_t>((static_cast<uint16_t>(u[4]) << 8) | u[5]);
    g.Data3 = static_cast<uint16_t>((static_cast<uint16_t>(u[6]) << 8) | u[7]);
    for (std::size_t i = 0; i < 8; ++i) {
        g.Data4[i] = u[8 + i];
    }
    return g;
}

Uuid128 winrt_guid_to_uuid128(const winrt::guid& g) noexcept {
    Uuid128 out{};
    out[0] = static_cast<uint8_t>((g.Data1 >> 24) & 0xFFu);
    out[1] = static_cast<uint8_t>((g.Data1 >> 16) & 0xFFu);
    out[2] = static_cast<uint8_t>((g.Data1 >> 8) & 0xFFu);
    out[3] = static_cast<uint8_t>(g.Data1 & 0xFFu);
    out[4] = static_cast<uint8_t>((g.Data2 >> 8) & 0xFFu);
    out[5] = static_cast<uint8_t>(g.Data2 & 0xFFu);
    out[6] = static_cast<uint8_t>((g.Data3 >> 8) & 0xFFu);
    out[7] = static_cast<uint8_t>(g.Data3 & 0xFFu);
    for (std::size_t i = 0; i < 8; ++i) {
        out[8 + i] = g.Data4[i];
    }
    return out;
}

std::string format_uuid(const Uuid128& u) {
    char buf[40]{};
    std::snprintf(buf, sizeof(buf),
                  "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11],
                  u[12], u[13], u[14], u[15]);
    return std::string(buf);
}

std::vector<uint8_t> read_buffer(const IBuffer& buffer) {
    const uint32_t length = buffer.Length();
    if (length == 0) {
        return {};
    }
    std::vector<uint8_t> data(length, 0);
    DataReader reader = DataReader::FromBuffer(buffer);
    reader.ReadBytes(winrt::array_view<uint8_t>(data.data(), data.data() + data.size()));
    return data;
}

IBuffer make_buffer(const std::vector<uint8_t>& bytes) {
    DataWriter writer;
    if (!bytes.empty()) {
        writer.WriteBytes(winrt::array_view<uint8_t const>(
            bytes.data(), bytes.data() + bytes.size()));
    }
    return writer.DetachBuffer();
}

RadioError map_conn_hresult(int32_t hr, const std::string& context) {
    const uint32_t hru = hresult_of(hr);
    return RadioError::with_native(
        RadioFailureReason::BluetoothUnavailable,
        context + " (" + describe_hresult("Exception", hru) + ")",
        static_cast<int32_t>(hru));
}

bool equals_ignore_case(const std::string& a, const std::string& b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

GattCharacteristic get_required_characteristic(const GattDeviceService& service,
                                               const Uuid128& uuid) {
    const winrt::guid target_guid = uuid128_to_winrt_guid(uuid);
    const auto result =
        service.GetCharacteristicsForUuidAsync(target_guid, BluetoothCacheMode::Uncached).get();
    const auto status = result.Status();
    if (status != GattCommunicationStatus::Success) {
        throw RadioError::bluetooth_unavailable(
            "The GATT characteristic query for " + format_uuid(uuid) + " returned " +
            std::to_string(static_cast<int32_t>(status)) + ".");
    }
    for (const auto& characteristic : result.Characteristics()) {
        if (winrt_guid_to_uuid128(characteristic.Uuid()) == uuid) {
            return characteristic;
        }
    }
    throw RadioError::bluetooth_unavailable(
        "The FE35 service does not expose GATT characteristic " + format_uuid(uuid) + ".");
}

void on_value_changed(const std::shared_ptr<NotificationQueue>& queue,
                      const GattValueChangedEventArgs& args) {
    if (!queue) return;
    try {
        const IBuffer buffer = args.CharacteristicValue();
        if (!buffer) {
            queue->fail("The BLE notification callback failed.");
            return;
        }
        const std::size_t length = static_cast<std::size_t>(buffer.Length());
        if (length > MAX_NOTIFICATION_BYTES) {
            queue->fail("A BLE notification exceeded the " +
                        std::to_string(MAX_NOTIFICATION_BYTES) + "-byte bound.");
            return;
        }
        queue->push(read_buffer(buffer));
    } catch (...) {
        queue->fail("The BLE notification callback failed.");
    }
}

}  // namespace

struct NotificationQueue::Impl {
    std::mutex mutex;
    std::condition_variable cv;
    std::deque<std::vector<uint8_t>> pending;
    std::optional<std::string> fault;
};

NotificationQueue::NotificationQueue() : impl_(std::make_unique<Impl>()) {}
NotificationQueue::~NotificationQueue() = default;

void NotificationQueue::push(std::vector<uint8_t> payload) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->fault.has_value()) {
        return;
    }
    if (impl_->pending.size() >= MAX_PENDING_NOTIFICATIONS) {
        impl_->fault = "The BLE notification queue overflowed.";
        impl_->cv.notify_all();
        return;
    }
    impl_->pending.push_back(std::move(payload));
    impl_->cv.notify_one();
}

void NotificationQueue::fail(const std::string& message) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->fault.has_value()) {
        impl_->fault = message;
    }
    impl_->cv.notify_all();
}

void NotificationQueue::clear() {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->pending.clear();
    impl_->fault.reset();
}

std::vector<uint8_t> NotificationQueue::wait_pop(std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(impl_->mutex);
    auto ready = [&]() { return impl_->fault.has_value() || !impl_->pending.empty(); };
    if (!ready()) {
        impl_->cv.wait_for(lock, timeout, ready);
    }
    if (impl_->fault.has_value()) {
        throw RadioError::bluetooth_unavailable(*impl_->fault);
    }
    if (impl_->pending.empty()) {
        throw RadioError::timeout("The BLE GATT notification wait exceeded the requested timeout.");
    }
    std::vector<uint8_t> data = std::move(impl_->pending.front());
    impl_->pending.pop_front();
    return data;
}

void validate_bluetooth_address(uint64_t address) {
    if (address == 0 || (address & ~BLUETOOTH_ADDRESS_MASK) != 0) {
        throw RadioError::invalid_configuration(
            "The Bluetooth address must be a valid nonzero 48-bit value.");
    }
}

void validate_summary_hex(const std::string& value) {
    if (value.size() != 12) {
        throw RadioError::invalid_configuration(
            "The share summary must contain exactly 12 hexadecimal characters.");
    }
    for (unsigned char c : value) {
        if (!std::isxdigit(c)) {
            throw RadioError::invalid_configuration(
                "The share summary must contain only hexadecimal characters.");
        }
    }
}

void validate_request(const std::vector<uint8_t>& request) {
    if (request.size() > MAX_ATTRIBUTE_BYTES) {
        throw RadioError::invalid_configuration(
            "A BLE GATT request cannot exceed " + std::to_string(MAX_ATTRIBUTE_BYTES) +
            " bytes.");
    }
}

void validate_timeout(std::chrono::milliseconds timeout) {
    const auto ms = timeout.count();
    if (ms <= 0 || static_cast<double>(ms) > MAXIMUM_TIMEOUT_MILLISECONDS) {
        throw RadioError::invalid_configuration(
            "The timeout must be positive and within the WinRT timer limit, or infinite.");
    }
}

struct BleGattShareClient::Impl {
    mutable std::mutex state_mutex;
    std::mutex exchange_gate;
    std::shared_ptr<NotificationQueue> notification = std::make_shared<NotificationQueue>();
    std::atomic<bool> disposed{false};

    BluetoothLEDevice device{nullptr};
    GattDeviceService service{nullptr};
    GattCharacteristic write_characteristic{nullptr};
    GattCharacteristic notify_characteristic{nullptr};
    winrt::event_token value_changed_token{};
    bool has_value_changed_token = false;
    bool subscribed = false;

    void throw_if_disposed() const {
        if (disposed.load(std::memory_order_seq_cst)) {
            throw RadioError::invalid_configuration("BleGattShareClient was disposed.");
        }
    }

    void ensure_connected() const {
        std::lock_guard<std::mutex> lock(state_mutex);
        if (!write_characteristic || !notify_characteristic || !subscribed) {
            throw RadioError::invalid_configuration(
                "The BLE GATT share client is not connected.");
        }
    }

    void reset_connection() noexcept {
        GattCharacteristic notify_char{nullptr};
        GattDeviceService svc{nullptr};
        BluetoothLEDevice dev{nullptr};
        winrt::event_token token{};
        bool had_token = false;

        {
            std::lock_guard<std::mutex> lock(state_mutex);
            notify_char = std::move(notify_characteristic);
            write_characteristic = GattCharacteristic{nullptr};
            svc = std::move(service);
            dev = std::move(device);
            token = value_changed_token;
            had_token = has_value_changed_token;
            value_changed_token = winrt::event_token{};
            has_value_changed_token = false;
            subscribed = false;
        }

        if (notify_char && had_token) {
            try {
                notify_char.ValueChanged(token);
            } catch (...) {
            }
        }
        if (svc) {
            try {
                svc.Close();
            } catch (...) {
            }
        }
        if (dev) {
            try {
                dev.Close();
            } catch (...) {
            }
        }
    }

    void write_core(const std::vector<uint8_t>& request) {
        GattCharacteristic characteristic{nullptr};
        {
            std::lock_guard<std::mutex> lock(state_mutex);
            characteristic = write_characteristic;
        }
        if (!characteristic) {
            throw RadioError::invalid_configuration(
                "The BLE GATT share client is not connected.");
        }
        try {
            IBuffer buffer = make_buffer(request);
            const auto status =
                characteristic.WriteValueAsync(buffer, GattWriteOption::WriteWithResponse).get();
            if (status != GattCommunicationStatus::Success) {
                throw RadioError::bluetooth_unavailable(
                    "The BLE GATT write returned " +
                    std::to_string(static_cast<int32_t>(status)) + ".");
            }
        } catch (const RadioError&) {
            throw;
        } catch (const winrt::hresult_error& e) {
            throw map_conn_hresult(static_cast<int32_t>(e.code()), "The BLE GATT write failed");
        } catch (...) {
            throw RadioError::bluetooth_unavailable("The BLE GATT write failed.");
        }
    }

    void connect_inner(uint64_t address) {
        try {
            BluetoothLEDevice dev = BluetoothLEDevice::FromBluetoothAddressAsync(address).get();
            if (!dev) {
                throw RadioError::bluetooth_unavailable("The BLE device could not be opened.");
            }
            {
                std::lock_guard<std::mutex> lock(state_mutex);
                device = dev;
            }

            const auto access_status = dev.DeviceAccessInformation().CurrentStatus();
            if (access_status == DeviceAccessStatus::DeniedBySystem ||
                access_status == DeviceAccessStatus::DeniedByUser) {
                throw RadioError::access_denied(
                    "Access to the BLE target is denied by the system or user.", 0);
            }

            const winrt::guid service_guid = uuid128_to_winrt_guid(SHARE_SERVICE_UUID);
            const auto services_result =
                dev.GetGattServicesForUuidAsync(service_guid, BluetoothCacheMode::Uncached).get();
            const auto status = services_result.Status();
            if (status != GattCommunicationStatus::Success) {
                throw RadioError::bluetooth_unavailable(
                    "The FE35 GATT service query returned " +
                    std::to_string(static_cast<int32_t>(status)) + ".");
            }

            GattDeviceService matched_service{nullptr};
            for (const auto& candidate : services_result.Services()) {
                if (!matched_service &&
                    winrt_guid_to_uuid128(candidate.Uuid()) == SHARE_SERVICE_UUID) {
                    matched_service = candidate;
                } else {
                    try {
                        candidate.Close();
                    } catch (...) {
                    }
                }
            }
            if (!matched_service) {
                throw RadioError::bluetooth_unavailable(
                    "The BLE target does not expose the FE35 GATT service.");
            }
            {
                std::lock_guard<std::mutex> lock(state_mutex);
                service = matched_service;
            }

            const GattCharacteristic write_char =
                get_required_characteristic(matched_service, WRITE_CHARACTERISTIC_UUID);
            const auto write_props = write_char.CharacteristicProperties();
            if ((static_cast<uint32_t>(write_props) &
                 static_cast<uint32_t>(GattCharacteristicProperties::Write)) == 0) {
                throw RadioError::bluetooth_unavailable(
                    "The FE35 write characteristic does not support write with response.");
            }

            const GattCharacteristic notify_char =
                get_required_characteristic(matched_service, NOTIFY_CHARACTERISTIC_UUID);
            const auto notify_props = notify_char.CharacteristicProperties();
            GattClientCharacteristicConfigurationDescriptorValue descriptor_value =
                GattClientCharacteristicConfigurationDescriptorValue::None;
            if ((static_cast<uint32_t>(notify_props) &
                 static_cast<uint32_t>(GattCharacteristicProperties::Notify)) != 0) {
                descriptor_value = GattClientCharacteristicConfigurationDescriptorValue::Notify;
            } else if ((static_cast<uint32_t>(notify_props) &
                        static_cast<uint32_t>(GattCharacteristicProperties::Indicate)) != 0) {
                descriptor_value = GattClientCharacteristicConfigurationDescriptorValue::Indicate;
            } else {
                throw RadioError::bluetooth_unavailable(
                    "The FE35 notify characteristic supports neither notify nor indicate.");
            }

            {
                std::lock_guard<std::mutex> lock(state_mutex);
                write_characteristic = write_char;
                notify_characteristic = notify_char;
            }

            std::weak_ptr<NotificationQueue> weak_queue = notification;
            const winrt::event_token token = notify_char.ValueChanged(
                [weak_queue](const GattCharacteristic&, const GattValueChangedEventArgs& args) {
                    if (auto q = weak_queue.lock()) {
                        if (args) {
                            on_value_changed(q, args);
                        }
                    }
                });
            {
                std::lock_guard<std::mutex> lock(state_mutex);
                value_changed_token = token;
                has_value_changed_token = true;
            }

            const auto subscribe_status =
                notify_char.WriteClientCharacteristicConfigurationDescriptorAsync(descriptor_value)
                    .get();
            if (subscribe_status != GattCommunicationStatus::Success) {
                try {
                    notify_char.ValueChanged(token);
                } catch (...) {
                }
                {
                    std::lock_guard<std::mutex> lock(state_mutex);
                    has_value_changed_token = false;
                }
                throw RadioError::bluetooth_unavailable(
                    "The FE35 CCCD subscription returned " +
                    std::to_string(static_cast<int32_t>(subscribe_status)) + ".");
            }

            std::lock_guard<std::mutex> lock(state_mutex);
            subscribed = true;
        } catch (const RadioError&) {
            throw;
        } catch (const winrt::hresult_error& e) {
            throw map_conn_hresult(static_cast<int32_t>(e.code()),
                                   "The BLE GATT connection failed");
        } catch (...) {
            throw RadioError::bluetooth_unavailable("The BLE GATT connection failed.");
        }
    }
};

BleGattShareClient::BleGattShareClient() : impl_(std::make_unique<Impl>()) {}

BleGattShareClient::~BleGattShareClient() {
    if (impl_) {
        dispose();
    }
}

BleGattShareClient::BleGattShareClient(BleGattShareClient&&) noexcept = default;
BleGattShareClient& BleGattShareClient::operator=(BleGattShareClient&&) noexcept = default;

bool BleGattShareClient::is_connected() const noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->state_mutex);
    return static_cast<bool>(impl_->write_characteristic) &&
           static_cast<bool>(impl_->notify_characteristic) && impl_->subscribed;
}

void BleGattShareClient::connect(uint64_t bluetooth_address, std::chrono::milliseconds timeout) {
    validate_timeout(timeout);
    validate_bluetooth_address(bluetooth_address);
    impl_->throw_if_disposed();
    impl_->reset_connection();

    const int32_t init_hr = init_winrt();
    if (init_hr != 0) {
        throw map_conn_hresult(init_hr, "The BLE GATT connection failed");
    }

    const auto started = std::chrono::steady_clock::now();
    try {
        impl_->connect_inner(bluetooth_address);
        if (std::chrono::steady_clock::now() - started >= timeout) {
            impl_->reset_connection();
            throw RadioError::timeout("The BLE GATT connection exceeded the requested timeout.");
        }
        impl_->notification->clear();
    } catch (...) {
        impl_->reset_connection();
        if (std::chrono::steady_clock::now() - started >= timeout) {
            throw RadioError::timeout("The BLE GATT connection exceeded the requested timeout.");
        }
        throw;
    }
}

void BleGattShareClient::connect_by_summary(const std::string& target_summary_hex,
                                              std::chrono::milliseconds timeout) {
    validate_summary_hex(target_summary_hex);
    validate_timeout(timeout);
    impl_->throw_if_disposed();

    ble_scanner::BleShareScanner scanner;
    const auto devices = scanner.scan(timeout, false);
    std::optional<ble_scanner::DiscoveredShareDevice> best;
    for (const auto& device : devices) {
        if (!equals_ignore_case(device.summary_hex, target_summary_hex)) {
            continue;
        }
        if (!best.has_value() || device.best_rssi_dbm > best->best_rssi_dbm) {
            best = device;
        }
    }
    if (!best.has_value() || best->bluetooth_address() == 0) {
        throw RadioError::timeout(
            "No BLE advertisement matched the requested share summary within the scan timeout.");
    }
    connect(best->bluetooth_address(), timeout);
}

void BleGattShareClient::connect_device(const ble_scanner::DiscoveredShareDevice& target,
                                          std::chrono::milliseconds timeout) {
    if (target.bluetooth_address() != 0) {
        connect(target.bluetooth_address(), timeout);
    } else {
        connect_by_summary(target.summary_hex, timeout);
    }
}

std::vector<uint8_t> BleGattShareClient::exchange(const std::vector<uint8_t>& request,
                                                  std::chrono::milliseconds timeout) {
    validate_request(request);
    validate_timeout(timeout);
    impl_->throw_if_disposed();
    impl_->ensure_connected();

    std::lock_guard<std::mutex> gate(impl_->exchange_gate);
    impl_->ensure_connected();
    const auto started = std::chrono::steady_clock::now();
    impl_->notification->clear();
    impl_->write_core(request);

    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    if (elapsed >= timeout) {
        throw RadioError::timeout("The BLE GATT exchange exceeded the requested timeout.");
    }
    return impl_->notification->wait_pop(timeout - elapsed);
}

void BleGattShareClient::write_only(const std::vector<uint8_t>& request) {
    validate_request(request);
    impl_->throw_if_disposed();
    impl_->ensure_connected();

    std::lock_guard<std::mutex> gate(impl_->exchange_gate);
    impl_->ensure_connected();
    impl_->write_core(request);
}

std::vector<uint8_t> BleGattShareClient::receive_next(std::chrono::milliseconds timeout) {
    validate_timeout(timeout);
    impl_->throw_if_disposed();
    impl_->ensure_connected();

    std::lock_guard<std::mutex> gate(impl_->exchange_gate);
    impl_->ensure_connected();
    return impl_->notification->wait_pop(timeout);
}

void BleGattShareClient::dispose() noexcept {
    if (!impl_) return;
    if (impl_->disposed.exchange(true, std::memory_order_seq_cst)) {
        return;
    }
    impl_->notification->fail("The BLE GATT client was disposed.");

    GattCharacteristic notify_char{nullptr};
    bool was_subscribed = false;
    winrt::event_token token{};
    bool had_token = false;
    {
        std::lock_guard<std::mutex> lock(impl_->state_mutex);
        notify_char = impl_->notify_characteristic;
        was_subscribed = impl_->subscribed;
        token = impl_->value_changed_token;
        had_token = impl_->has_value_changed_token;
        impl_->has_value_changed_token = false;
        impl_->subscribed = false;
    }
    if (notify_char && had_token) {
        try {
            notify_char.ValueChanged(token);
        } catch (...) {
        }
    }
    if (was_subscribed && notify_char) {
        try {
            notify_char
                .WriteClientCharacteristicConfigurationDescriptorAsync(
                    GattClientCharacteristicConfigurationDescriptorValue::None)
                .get();
        } catch (...) {
        }
    }
    impl_->reset_connection();
}

}  // namespace ble_gatt_client
}  // namespace radio
}  // namespace fenxiang
