#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>

namespace fenxiang {
namespace radio {

// Actionable radio failure classes mirroring `Fenxiang.Radio/RadioException.cs`.
enum class RadioFailureReason {
    InvalidConfiguration,
    BluetoothUnavailable,
    IntelDriverNotFound,
    AccessDenied,
    IoctlFailed,
    WifiDirectFailed,
    Timeout,
};

// Stable name matching the C# enum `ToString()` output.
const char* to_string(RadioFailureReason reason) noexcept;

// Radio-layer error with a machine-readable reason and optional native code.
// Messages never contain a Bluetooth address, Wi-Fi Direct credential, or
// file-system path, mirroring the privacy contract of `RadioException`.
class RadioError : public std::runtime_error {
public:
    RadioError(RadioFailureReason reason, const std::string& message,
               int32_t native_error_code = 0)
        : std::runtime_error(message),
          reason_(reason),
          message_(message),
          native_error_code_(native_error_code) {}

    static RadioError with_native(RadioFailureReason reason, const std::string& message,
                                  int32_t native_error_code) {
        return RadioError(reason, message, native_error_code);
    }

    static RadioError invalid_configuration(const std::string& message) {
        return RadioError(RadioFailureReason::InvalidConfiguration, message);
    }

    static RadioError bluetooth_unavailable(const std::string& message) {
        return RadioError(RadioFailureReason::BluetoothUnavailable, message);
    }

    static RadioError intel_driver_not_found(const std::string& message) {
        return RadioError(RadioFailureReason::IntelDriverNotFound, message);
    }

    static RadioError access_denied(const std::string& message, int32_t native_error_code = 0) {
        return RadioError(RadioFailureReason::AccessDenied, message, native_error_code);
    }

    static RadioError ioctl_failed(const std::string& message, int32_t native_error_code = 0) {
        return RadioError(RadioFailureReason::IoctlFailed, message, native_error_code);
    }

    static RadioError wifi_direct_failed(const std::string& message) {
        return RadioError(RadioFailureReason::WifiDirectFailed, message);
    }

    static RadioError timeout(const std::string& message) {
        return RadioError(RadioFailureReason::Timeout, message);
    }

    RadioFailureReason reason() const noexcept { return reason_; }
    const std::string& message() const noexcept { return message_; }
    int32_t native_error_code() const noexcept { return native_error_code_; }

private:
    RadioFailureReason reason_;
    std::string message_;
    int32_t native_error_code_;
};

// Formats an exception/error description with the same privacy-safe shape as
// the C# `Describe(ex)` helper: type name plus HRESULT.
std::string describe_hresult(const std::string& type_name, uint32_t hresult);

}  // namespace radio
}  // namespace fenxiang
