#include "fenxiang/radio/bluetooth_adapter.h"

#include "fenxiang/radio/error.h"
#include "fenxiang/radio/probe.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <winrt/base.h>
#include <winrt/Windows.Devices.Bluetooth.h>
#include <winrt/Windows.Devices.Radios.h>
#include <winrt/Windows.Foundation.h>

namespace fenxiang {
namespace radio {

namespace {

constexpr uint64_t kBluetoothAddressMask = 0x0000FFFFFFFFFFFFULL;

RadioError make_query_error(int32_t hr) {
    return RadioError::with_native(
        RadioFailureReason::BluetoothUnavailable,
        "The local Bluetooth adapter could not be queried (" +
            describe_hresult("Exception", hresult_of(hr)) + ").",
        hr);
}

}  // namespace

std::optional<std::array<uint8_t, 6>> mac6_from_bluetooth_address(uint64_t address) noexcept {
    if (address == 0 || (address & ~kBluetoothAddressMask) != 0) {
        return std::nullopt;
    }
    std::array<uint8_t, 6> mac6{};
    for (std::size_t i = 0; i < 6; ++i) {
        mac6[i] = static_cast<uint8_t>((address >> (8 * (5 - i))) & 0xFFu);
    }
    return mac6;
}

std::array<uint8_t, 6> get_local_bluetooth_mac6() {
    const int32_t init_hr = init_winrt();
    if (init_hr != 0) {
        throw make_query_error(init_hr);
    }

    uint64_t address = 0;
    try {
        auto adapter =
            winrt::Windows::Devices::Bluetooth::BluetoothAdapter::GetDefaultAsync().get();
        if (!adapter) {
            throw RadioError(
                RadioFailureReason::BluetoothUnavailable,
                "The local Bluetooth adapter did not expose a valid 48-bit address.");
        }
        address = adapter.BluetoothAddress();
    } catch (const RadioError&) {
        throw;
    } catch (const winrt::hresult_error& e) {
        throw make_query_error(static_cast<int32_t>(e.code()));
    } catch (...) {
        throw RadioError(
            RadioFailureReason::BluetoothUnavailable,
            "The local Bluetooth adapter could not be queried.");
    }

    const auto mac6 = mac6_from_bluetooth_address(address);
    if (!mac6.has_value()) {
        throw RadioError(
            RadioFailureReason::BluetoothUnavailable,
            "The local Bluetooth adapter did not expose a valid 48-bit address.");
    }
    return *mac6;
}

bool is_bluetooth_available() noexcept {
    if (init_winrt() != 0) {
        return false;
    }
    try {
        auto adapter =
            winrt::Windows::Devices::Bluetooth::BluetoothAdapter::GetDefaultAsync().get();
        if (!adapter || !adapter.IsLowEnergySupported()) {
            return false;
        }
        auto radio = adapter.GetRadioAsync().get();
        if (!radio) {
            return false;
        }
        return radio.State() == winrt::Windows::Devices::Radios::RadioState::On;
    } catch (...) {
        return false;
    }
}

}  // namespace radio
}  // namespace fenxiang
