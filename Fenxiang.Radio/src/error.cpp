#include "fenxiang/radio/error.h"

#include <cstdio>

namespace fenxiang {
namespace radio {

const char* to_string(RadioFailureReason reason) noexcept {
    switch (reason) {
        case RadioFailureReason::InvalidConfiguration:
            return "InvalidConfiguration";
        case RadioFailureReason::BluetoothUnavailable:
            return "BluetoothUnavailable";
        case RadioFailureReason::IntelDriverNotFound:
            return "IntelDriverNotFound";
        case RadioFailureReason::AccessDenied:
            return "AccessDenied";
        case RadioFailureReason::IoctlFailed:
            return "IoctlFailed";
        case RadioFailureReason::WifiDirectFailed:
            return "WifiDirectFailed";
        case RadioFailureReason::Timeout:
            return "Timeout";
    }
    return "Unknown";
}

std::string describe_hresult(const std::string& type_name, uint32_t hresult) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), ", HRESULT 0x%08x", hresult);
    return type_name + buf;
}

}  // namespace radio
}  // namespace fenxiang
