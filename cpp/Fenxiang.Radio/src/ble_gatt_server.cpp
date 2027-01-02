#include "fenxiang/radio/ble_gatt_server.h"

#include "fenxiang/radio/probe.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <winrt/base.h>
#include <winrt/Windows.Devices.Bluetooth.h>
#include <winrt/Windows.Devices.Bluetooth.GenericAttributeProfile.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.Streams.h>

#include <atomic>
#include <memory>
#include <mutex>
#include <vector>

namespace fenxiang {
namespace radio {
namespace ble_gatt_server {

namespace {

using winrt::Windows::Devices::Bluetooth::BluetoothError;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattCharacteristicProperties;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattLocalCharacteristic;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::
    GattLocalCharacteristicParameters;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattProtectionLevel;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattServiceProvider;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattSession;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattSubscribedClient;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattWriteOption;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattWriteRequest;
using winrt::Windows::Devices::Bluetooth::GenericAttributeProfile::GattWriteRequestedEventArgs;
using winrt::Windows::Foundation::Deferral;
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

RadioError map_winrt_hresult(int32_t hr) {
    const uint32_t hru = hresult_of(hr);
    return RadioError::with_native(
        RadioFailureReason::BluetoothUnavailable,
        "The FE35 GATT server failed (" + describe_hresult("Exception", hru) + ").",
        static_cast<int32_t>(hru));
}

struct DeferralGuard {
    Deferral deferral{nullptr};
    explicit DeferralGuard(Deferral d) noexcept : deferral(std::move(d)) {}
    ~DeferralGuard() {
        if (deferral) {
            try {
                deferral.Complete();
            } catch (...) {
            }
        }
    }
};

struct ServerCore {
    std::mutex mutex;
    GattServiceProvider provider{nullptr};
    GattLocalCharacteristic write_characteristic{nullptr};
    GattLocalCharacteristic notify_characteristic{nullptr};
    winrt::event_token write_token{};
    bool has_write_token = false;
    BleGattShareServer::WriteHandler handler;
    std::shared_ptr<std::atomic<bool>> cancelled = std::make_shared<std::atomic<bool>>(false);
    bool started = false;
    bool disposed = false;
};

bool notify_client(const GattLocalCharacteristic& notify_characteristic,
                   const GattSession& session, const std::vector<uint8_t>& reply) {
    try {
        const auto clients = notify_characteristic.SubscribedClients();
        const winrt::hstring session_id = session.DeviceId().Id();
        GattSubscribedClient target{nullptr};
        for (const auto& client : clients) {
            try {
                if (client.Session().DeviceId().Id() == session_id) {
                    target = client;
                    break;
                }
            } catch (...) {
            }
        }
        if (!target) {
            const auto all = notify_characteristic.SubscribedClients();
            if (all.Size() != 1) {
                return true;
            }
            target = all.GetAt(0);
        }
        IBuffer buffer = make_buffer(reply);
        notify_characteristic.NotifyValueAsync(buffer, target).get();
        return true;
    } catch (...) {
        return false;
    }
}

void process_write(const std::shared_ptr<ServerCore>& core,
                   const GattWriteRequestedEventArgs& args) {
    if (!core || !args) {
        return;
    }

    Deferral deferral{nullptr};
    try {
        deferral = args.GetDeferral();
    } catch (...) {
    }
    DeferralGuard deferral_guard(std::move(deferral));

    GattSession session{nullptr};
    GattWriteRequest request{nullptr};
    try {
        session = args.Session();
        request = args.GetRequestAsync().get();
    } catch (...) {
        return;
    }
    if (!session || !request) {
        return;
    }

    GattWriteOption option = GattWriteOption::WriteWithoutResponse;
    try {
        option = request.Option();
    } catch (...) {
    }

    IBuffer value{nullptr};
    std::size_t length = 0;
    try {
        value = request.Value();
        if (!value) return;
        length = static_cast<std::size_t>(value.Length());
    } catch (...) {
        return;
    }

    if (validate_write_value_len(length).has_value()) {
        if (option == GattWriteOption::WriteWithResponse) {
            try {
                request.RespondWithProtocolError(INVALID_ATTRIBUTE_LENGTH_PROTOCOL_ERROR);
            } catch (...) {
            }
        }
        return;
    }

    std::vector<uint8_t> request_bytes;
    try {
        request_bytes = read_buffer(value);
    } catch (...) {
        return;
    }

    bool responded = false;
    if (option == GattWriteOption::WriteWithResponse) {
        try {
            request.Respond();
            responded = true;
        } catch (...) {
            return;
        }
    }

    BleGattShareServer::WriteHandler handler;
    std::shared_ptr<std::atomic<bool>> cancelled;
    GattLocalCharacteristic notify_char{nullptr};
    {
        std::lock_guard<std::mutex> lock(core->mutex);
        handler = core->handler;
        cancelled = core->cancelled;
        notify_char = core->notify_characteristic;
    }

    if (!handler || !notify_char || (cancelled && cancelled->load(std::memory_order_seq_cst))) {
        return;
    }

    std::optional<std::vector<uint8_t>> reply;
    try {
        reply = handler(request_bytes);
    } catch (...) {
        return;
    }

    if (!reply.has_value() || reply->empty() ||
        (cancelled && cancelled->load(std::memory_order_seq_cst))) {
        return;
    }

    if (!notify_client(notify_char, session, *reply) && !responded) {
        if (option == GattWriteOption::WriteWithResponse) {
            try {
                request.RespondWithProtocolError(INSUFFICIENT_RESOURCES_PROTOCOL_ERROR);
            } catch (...) {
            }
        }
    }
}

}  // namespace

struct BleGattShareServer::Impl {
    std::shared_ptr<ServerCore> core = std::make_shared<ServerCore>();
};

std::optional<uint8_t> validate_write_value_len(std::size_t length) noexcept {
    if (length > MAX_WRITE_BYTES) {
        return INVALID_ATTRIBUTE_LENGTH_PROTOCOL_ERROR;
    }
    return std::nullopt;
}

BleGattShareServer::BleGattShareServer() : impl_(std::make_unique<Impl>()) {}

BleGattShareServer::~BleGattShareServer() {
    if (impl_) {
        dispose();
    }
}

BleGattShareServer::BleGattShareServer(BleGattShareServer&&) noexcept = default;
BleGattShareServer& BleGattShareServer::operator=(BleGattShareServer&&) noexcept = default;

void BleGattShareServer::set_on_write_received(WriteHandler handler) {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->core->mutex);
    impl_->core->handler = std::move(handler);
}

bool BleGattShareServer::has_write_handler() const noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->core->mutex);
    return static_cast<bool>(impl_->core->handler);
}

bool BleGattShareServer::is_running() const noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->core->mutex);
    return impl_->core->started;
}

void BleGattShareServer::start() {
    const int32_t init_hr = init_winrt();
    if (init_hr != 0) {
        throw map_winrt_hresult(init_hr);
    }

    {
        std::lock_guard<std::mutex> lock(impl_->core->mutex);
        if (impl_->core->disposed) {
            throw RadioError::invalid_configuration("BleGattShareServer was disposed.");
        }
        if (impl_->core->started) {
            throw RadioError::invalid_configuration("The FE35 GATT server is already running.");
        }
    }

    GattServiceProvider provider{nullptr};
    GattLocalCharacteristic write_char{nullptr};
    GattLocalCharacteristic notify_char{nullptr};
    winrt::event_token token{};
    bool has_token = false;

    try {
        const auto provider_result =
            GattServiceProvider::CreateAsync(uuid128_to_winrt_guid(SHARE_SERVICE_UUID)).get();
        if (provider_result.Error() != BluetoothError::Success) {
            throw RadioError::bluetooth_unavailable(
                "The FE35 GATT service provider could not be created (" +
                std::to_string(static_cast<int32_t>(provider_result.Error())) + ").");
        }
        provider = provider_result.ServiceProvider();

        GattLocalCharacteristicParameters write_params;
        write_params.CharacteristicProperties(GattCharacteristicProperties::Write |
                                              GattCharacteristicProperties::WriteWithoutResponse);
        write_params.ReadProtectionLevel(GattProtectionLevel::Plain);
        write_params.WriteProtectionLevel(GattProtectionLevel::Plain);

        const auto write_result =
            provider.Service()
                .CreateCharacteristicAsync(uuid128_to_winrt_guid(WRITE_CHARACTERISTIC_UUID),
                                           write_params)
                .get();
        if (write_result.Error() != BluetoothError::Success) {
            throw RadioError::bluetooth_unavailable(
                "The FE35 2A00 write characteristic could not be created.");
        }
        write_char = write_result.Characteristic();

        GattLocalCharacteristicParameters notify_params;
        notify_params.CharacteristicProperties(GattCharacteristicProperties::Notify |
                                               GattCharacteristicProperties::Indicate);
        notify_params.ReadProtectionLevel(GattProtectionLevel::Plain);
        notify_params.WriteProtectionLevel(GattProtectionLevel::Plain);

        const auto notify_result =
            provider.Service()
                .CreateCharacteristicAsync(uuid128_to_winrt_guid(NOTIFY_CHARACTERISTIC_UUID),
                                           notify_params)
                .get();
        if (notify_result.Error() != BluetoothError::Success) {
            throw RadioError::bluetooth_unavailable(
                "The FE35 2A01 notify characteristic could not be created.");
        }
        notify_char = notify_result.Characteristic();

        std::weak_ptr<ServerCore> weak_core = impl_->core;
        token = write_char.WriteRequested(
            [weak_core](const GattLocalCharacteristic&, const GattWriteRequestedEventArgs& args) {
                if (auto core = weak_core.lock()) {
                    process_write(core, args);
                }
            });
        has_token = true;

        provider.StartAdvertising();
    } catch (const RadioError&) {
        if (write_char && has_token) {
            try {
                write_char.WriteRequested(token);
            } catch (...) {
            }
        }
        if (provider) {
            try {
                provider.StopAdvertising();
            } catch (...) {
            }
        }
        throw;
    } catch (const winrt::hresult_error& e) {
        if (write_char && has_token) {
            try {
                write_char.WriteRequested(token);
            } catch (...) {
            }
        }
        if (provider) {
            try {
                provider.StopAdvertising();
            } catch (...) {
            }
        }
        throw map_winrt_hresult(static_cast<int32_t>(e.code()));
    } catch (...) {
        if (write_char && has_token) {
            try {
                write_char.WriteRequested(token);
            } catch (...) {
            }
        }
        if (provider) {
            try {
                provider.StopAdvertising();
            } catch (...) {
            }
        }
        throw RadioError::bluetooth_unavailable("The FE35 GATT server failed.");
    }

    std::lock_guard<std::mutex> lock(impl_->core->mutex);
    if (impl_->core->disposed) {
        try {
            write_char.WriteRequested(token);
        } catch (...) {
        }
        try {
            provider.StopAdvertising();
        } catch (...) {
        }
        throw RadioError::invalid_configuration("BleGattShareServer was disposed.");
    }

    impl_->core->provider = std::move(provider);
    impl_->core->write_characteristic = std::move(write_char);
    impl_->core->notify_characteristic = std::move(notify_char);
    impl_->core->write_token = token;
    impl_->core->has_write_token = true;
    impl_->core->cancelled = std::make_shared<std::atomic<bool>>(false);
    impl_->core->started = true;
}

void BleGattShareServer::stop() noexcept {
    if (!impl_) return;
    GattServiceProvider provider{nullptr};
    GattLocalCharacteristic write_char{nullptr};
    winrt::event_token token{};
    bool has_token = false;
    std::shared_ptr<std::atomic<bool>> cancelled;

    {
        std::lock_guard<std::mutex> lock(impl_->core->mutex);
        if (!impl_->core->started) {
            return;
        }
        impl_->core->started = false;
        provider = std::move(impl_->core->provider);
        write_char = std::move(impl_->core->write_characteristic);
        impl_->core->notify_characteristic = GattLocalCharacteristic{nullptr};
        token = impl_->core->write_token;
        has_token = impl_->core->has_write_token;
        impl_->core->write_token = winrt::event_token{};
        impl_->core->has_write_token = false;
        cancelled = impl_->core->cancelled;
    }

    if (cancelled) {
        cancelled->store(true, std::memory_order_seq_cst);
    }
    if (write_char && has_token) {
        try {
            write_char.WriteRequested(token);
        } catch (...) {
        }
    }
    if (provider) {
        try {
            provider.StopAdvertising();
        } catch (...) {
        }
    }
}

void BleGattShareServer::dispose() noexcept {
    if (!impl_) return;
    {
        std::lock_guard<std::mutex> lock(impl_->core->mutex);
        if (impl_->core->disposed) {
            return;
        }
        impl_->core->disposed = true;
    }
    stop();
}

}  // namespace ble_gatt_server
}  // namespace radio
}  // namespace fenxiang
