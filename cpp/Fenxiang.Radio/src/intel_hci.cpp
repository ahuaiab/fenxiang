#include "fenxiang/radio/intel_hci.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bthsdpdef.h>
#include <bluetoothapis.h>

#include <algorithm>
#include <cstdio>
#include <mutex>
#include <set>

namespace fenxiang {
namespace radio {
namespace intel_hci {

namespace {

struct OwnedHandle {
    HANDLE handle = nullptr;
    OwnedHandle() = default;
    explicit OwnedHandle(HANDLE h) noexcept : handle(h) {}
    ~OwnedHandle() { reset(); }

    OwnedHandle(const OwnedHandle&) = delete;
    OwnedHandle& operator=(const OwnedHandle&) = delete;
    OwnedHandle(OwnedHandle&& other) noexcept : handle(other.handle) {
        other.handle = nullptr;
    }
    OwnedHandle& operator=(OwnedHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle = other.handle;
            other.handle = nullptr;
        }
        return *this;
    }

    void reset() noexcept {
        if (handle != nullptr && handle != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle);
        }
        handle = nullptr;
    }

    bool valid() const noexcept {
        return handle != nullptr && handle != INVALID_HANDLE_VALUE;
    }
};

struct RadioFind {
    HBLUETOOTH_RADIO_FIND handle = nullptr;
    RadioFind() = default;
    explicit RadioFind(HBLUETOOTH_RADIO_FIND h) noexcept : handle(h) {}
    ~RadioFind() { reset(); }

    RadioFind(const RadioFind&) = delete;
    RadioFind& operator=(const RadioFind&) = delete;

    void reset() noexcept {
        if (handle != nullptr) {
            ::BluetoothFindRadioClose(handle);
            handle = nullptr;
        }
    }
};

struct PrivilegeGuard {
    HANDLE token = nullptr;
    TOKEN_PRIVILEGES previous{};
    bool adjusted = false;

    ~PrivilegeGuard() { reset(); }

    void reset() noexcept {
        if (adjusted && token != nullptr && token != INVALID_HANDLE_VALUE) {
            ::AdjustTokenPrivileges(token, FALSE, &previous,
                                    static_cast<DWORD>(sizeof(TOKEN_PRIVILEGES)), nullptr,
                                    nullptr);
            adjusted = false;
        }
        if (token != nullptr && token != INVALID_HANDLE_VALUE) {
            ::CloseHandle(token);
        }
        token = nullptr;
    }
};

}  // namespace

struct IntelHciAdvertiser::Impl {
    std::mutex mutex;
    std::unique_ptr<RadioFind> find;
    std::unique_ptr<OwnedHandle> radio;
    std::unique_ptr<PrivilegeGuard> privilege;
    std::vector<uint8_t> owned_instances;
    bool started = false;
    bool disposed = false;

    void cleanup() noexcept {
        disable_and_remove_owned_instances();
        radio.reset();
        find.reset();
        privilege.reset();
        owned_instances.clear();
        started = false;
    }

    void disable_and_remove_owned_instances() noexcept {
        if (radio && radio->valid()) {
            const std::vector<uint8_t> ids = owned_instances;
            for (uint8_t id : ids) {
                try {
                    send(enable_payload(id, false));
                    try {
                        send(remove_payload(id));
                    } catch (...) {
                    }
                } catch (...) {
                }
            }
        }
        owned_instances.clear();
    }

    void send(const std::vector<uint8_t>& payload) const {
        if (!radio || !radio->valid()) {
            throw RadioError::ioctl_failed("The Bluetooth radio handle is not open.",
                                           static_cast<int32_t>(ERROR_ACCESS_DENIED));
        }
        std::vector<uint8_t> request = wrap_payload(payload);
        uint8_t response[255]{};
        DWORD returned = 0;
        const BOOL ok = ::DeviceIoControl(
            radio->handle, VENDOR_IOCTL, request.data(), static_cast<DWORD>(request.size()),
            response, static_cast<DWORD>(sizeof(response)), &returned, nullptr);
        if (!ok) {
            const DWORD error = ::GetLastError();
            if (error == ERROR_ACCESS_DENIED) {
                throw RadioError::access_denied("The Bluetooth vendor IOCTL was denied.",
                                                static_cast<int32_t>(error));
            }
            char buf[96]{};
            std::snprintf(buf, sizeof(buf), "DeviceIoControl(0x%x) failed (Win32 error %lu).",
                          VENDOR_IOCTL, static_cast<unsigned long>(error));
            throw RadioError::ioctl_failed(buf, static_cast<int32_t>(error));
        }
        if (static_cast<std::size_t>(returned) > sizeof(response)) {
            throw RadioError::ioctl_failed(
                "The Bluetooth driver returned an invalid response length.", 0);
        }
        std::vector<uint8_t> resp_slice(response, response + returned);
        const std::optional<uint8_t> controller_status = decode_response(resp_slice);
        const uint8_t cmd = payload.empty() ? 0 : payload[0];
        if (!controller_status.has_value()) {
            char buf[128]{};
            std::snprintf(
                buf, sizeof(buf),
                "The Bluetooth driver returned an unrecognized response to vendor command 0x%02x.",
                static_cast<unsigned int>(cmd));
            throw RadioError::ioctl_failed(buf, 0);
        }
        if (*controller_status != 0) {
            char buf[128]{};
            std::snprintf(
                buf, sizeof(buf),
                "The Bluetooth controller rejected vendor command 0x%02x (status 0x%02x).",
                static_cast<unsigned int>(cmd), static_cast<unsigned int>(*controller_status));
            throw RadioError::ioctl_failed(buf, 0);
        }
    }

    void try_send_cleanup_command(const std::vector<uint8_t>& payload) const {
        if (!radio || !radio->valid()) {
            return;
        }
        std::vector<uint8_t> request = wrap_payload(payload);
        uint8_t response[255]{};
        DWORD returned = 0;
        const BOOL ok = ::DeviceIoControl(
            radio->handle, VENDOR_IOCTL, request.data(), static_cast<DWORD>(request.size()),
            response, static_cast<DWORD>(sizeof(response)), &returned, nullptr);
        if (!ok) {
            const DWORD error = ::GetLastError();
            if (error == ERROR_ACCESS_DENIED) {
                throw RadioError::access_denied("The Bluetooth vendor IOCTL was denied.",
                                                static_cast<int32_t>(error));
            }
            return;
        }
        if (static_cast<std::size_t>(returned) <= sizeof(response)) {
            std::vector<uint8_t> resp_slice(response, response + returned);
            (void)decode_response(resp_slice);
        }
    }

    void try_reclaim_instance(uint8_t id) const {
        try {
            try_send_cleanup_command(enable_payload(id, false));
        } catch (const RadioError&) {
        }
        try {
            try_send_cleanup_command(remove_payload(id));
        } catch (const RadioError&) {
        }
    }

    void enable_load_driver_privilege() {
        LUID luid{};
        if (!::LookupPrivilegeValueW(nullptr, L"SeLoadDriverPrivilege", &luid)) {
            throw RadioError::access_denied(
                "The SeLoadDriverPrivilege LUID could not be resolved.",
                static_cast<int32_t>(::GetLastError()));
        }

        HANDLE token = nullptr;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                                &token)) {
            throw RadioError::access_denied("The current process token could not be opened.",
                                            static_cast<int32_t>(::GetLastError()));
        }

        TOKEN_PRIVILEGES desired{};
        desired.PrivilegeCount = 1;
        desired.Privileges[0].Luid = luid;
        desired.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        TOKEN_PRIVILEGES previous{};
        DWORD returned = 0;
        if (!::AdjustTokenPrivileges(token, FALSE, &desired,
                                     static_cast<DWORD>(sizeof(TOKEN_PRIVILEGES)), &previous,
                                     &returned)) {
            const DWORD err = ::GetLastError();
            ::CloseHandle(token);
            throw RadioError::access_denied(
                "SeLoadDriverPrivilege could not be enabled for the current process.",
                static_cast<int32_t>(err));
        }

        const DWORD adjust_error = ::GetLastError();
        if (adjust_error != ERROR_SUCCESS) {
            ::CloseHandle(token);
            const char* message =
                (adjust_error == ERROR_NOT_ALL_ASSIGNED)
                    ? "The current Windows token does not hold SeLoadDriverPrivilege; run elevated."
                    : "SeLoadDriverPrivilege was not granted to the current process.";
            throw RadioError::access_denied(message, static_cast<int32_t>(adjust_error));
        }

        auto guard = std::make_unique<PrivilegeGuard>();
        guard->token = token;
        guard->previous = previous;
        guard->adjusted = true;
        privilege = std::move(guard);
    }

    void select_intel_radio() {
        BLUETOOTH_FIND_RADIO_PARAMS params{};
        params.dwSize = static_cast<DWORD>(sizeof(BLUETOOTH_FIND_RADIO_PARAMS));
        HANDLE raw_radio = nullptr;
        HBLUETOOTH_RADIO_FIND raw_find = ::BluetoothFindFirstRadio(&params, &raw_radio);
        if (raw_find == nullptr) {
            const DWORD error = ::GetLastError();
            if (error == ERROR_ACCESS_DENIED) {
                throw RadioError::access_denied("The Bluetooth radio enumeration was denied.",
                                                static_cast<int32_t>(error));
            }
            throw RadioError::intel_driver_not_found("No Bluetooth radio was found.");
        }

        find = std::make_unique<RadioFind>(raw_find);
        radio = std::make_unique<OwnedHandle>(raw_radio);

        bool denied = false;
        while (radio && radio->valid()) {
            BLUETOOTH_RADIO_INFO info{};
            info.dwSize = static_cast<DWORD>(sizeof(BLUETOOTH_RADIO_INFO));
            const DWORD info_error = ::BluetoothGetRadioInfo(radio->handle, &info);
            if (info_error == ERROR_SUCCESS && info.manufacturer == INTEL_MANUFACTURER) {
                return;
            }
            if (info_error == ERROR_ACCESS_DENIED) {
                denied = true;
            }

            radio.reset();
            if (!find || find->handle == nullptr) {
                break;
            }
            HANDLE next = nullptr;
            if (!::BluetoothFindNextRadio(find->handle, &next)) {
                break;
            }
            radio = std::make_unique<OwnedHandle>(next);
        }

        privilege.reset();
        radio.reset();
        find.reset();
        if (denied) {
            throw RadioError::access_denied("The Bluetooth radio information query was denied.",
                                            static_cast<int32_t>(ERROR_ACCESS_DENIED));
        }
        throw RadioError::intel_driver_not_found(
            "No Intel Bluetooth radio (manufacturer id 2) is installed.");
    }

    void start_instances(const fenxiang::protocol::BleAdvertisementConfig& config,
                         uint16_t interval_min_units, uint16_t interval_max_units,
                         uint8_t handle_offset) {
        for (const auto& instance : config.instances) {
            const uint8_t logical = static_cast<uint8_t>(instance.instance_id);
            if (static_cast<unsigned int>(logical) + static_cast<unsigned int>(handle_offset) >
                255u) {
                throw RadioError::invalid_configuration("Advertising handle overflow.");
            }
            const uint8_t handle = static_cast<uint8_t>(logical + handle_offset);
            const uint8_t sid = static_cast<uint8_t>((logical - 1) & 0x0Fu);

            try_reclaim_instance(handle);
            send(modern_params(handle, interval_min_units, interval_max_units, sid));
            owned_instances.push_back(handle);
            send(modern_data(0x37, handle, instance.advertising));
            send(modern_data(0x38, handle, instance.scan_response));
            send(enable_payload(handle, true));
        }
    }
};

std::vector<uint8_t> wrap_payload(const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> wire(payload.size() + 13, 0);
    wire[0] = 2;
    wire[5] = 1;
    wire[6] = static_cast<uint8_t>(VENDOR_OPCODE & 0xFFu);
    wire[7] = static_cast<uint8_t>((VENDOR_OPCODE >> 8) & 0xFFu);
    wire[8] = static_cast<uint8_t>(payload.size());
    if (!payload.empty()) {
        std::copy(payload.begin(), payload.end(), wire.begin() + 9);
    }
    const std::size_t tail = 9 + payload.size();
    wire[tail] = 1;
    wire[tail + 1] = 2;
    wire[tail + 2] = static_cast<uint8_t>(VENDOR_OPCODE & 0xFFu);
    wire[tail + 3] = static_cast<uint8_t>((VENDOR_OPCODE >> 8) & 0xFFu);
    return wire;
}

std::vector<uint8_t> modern_params(uint8_t id, uint16_t interval_min_units,
                                   uint16_t interval_max_units, uint8_t sid) {
    std::vector<uint8_t> value(28, 0);
    value[0] = 0x36;
    value[1] = 0x20;
    value[2] = 25;
    value[3] = id;
    value[4] = static_cast<uint8_t>(EVENT_PROPERTIES & 0xFFu);
    value[5] = static_cast<uint8_t>((EVENT_PROPERTIES >> 8) & 0xFFu);
    value[6] = static_cast<uint8_t>(interval_min_units & 0xFFu);
    value[7] = static_cast<uint8_t>((interval_min_units >> 8) & 0xFFu);
    value[8] = 0;
    value[9] = static_cast<uint8_t>(interval_max_units & 0xFFu);
    value[10] = static_cast<uint8_t>((interval_max_units >> 8) & 0xFFu);
    value[11] = 0;
    value[12] = 7;
    value[22] = TX_POWER_NO_PREFERENCE;
    value[23] = 1;
    value[25] = 1;
    value[26] = static_cast<uint8_t>(sid & 0x0Fu);
    return value;
}

std::vector<uint8_t> modern_data(uint8_t command, uint8_t id,
                                 const std::vector<uint8_t>& raw) {
    if (raw.size() > fenxiang::protocol::BLE_LEGACY_MAX_PAYLOAD) {
        throw RadioError::invalid_configuration("A BLE AD section cannot exceed 31 bytes.");
    }
    std::vector<uint8_t> value(38, 0);
    value[0] = command;
    value[1] = 0x20;
    value[2] = static_cast<uint8_t>(raw.size() + 4);
    value[3] = id;
    value[4] = 3;
    value[6] = static_cast<uint8_t>(raw.size());
    if (!raw.empty()) {
        std::copy(raw.begin(), raw.end(), value.begin() + 7);
    }
    return value;
}

std::vector<uint8_t> enable_payload(uint8_t id, bool on) {
    return {0x39, 0x20, 6, static_cast<uint8_t>(on ? 1 : 0), 1, id, 0, 0, 0};
}

std::vector<uint8_t> remove_payload(uint8_t id) {
    return {0x3C, 0x20, 1, id};
}

void validate_config(const fenxiang::protocol::BleAdvertisementConfig& config) {
    if (config.instances.empty() || config.instances.size() > 3) {
        throw RadioError::invalid_configuration(
            "Intel advertising requires one to three distinct instances.");
    }
    if (config.summary6.size() != 6) {
        throw RadioError::invalid_configuration(
            "The advertisement summary must contain six bytes.");
    }
    std::set<int> ids;
    for (const auto& instance : config.instances) {
        if (instance.instance_id < 1 || instance.instance_id > 3 ||
            !ids.insert(instance.instance_id).second) {
            throw RadioError::invalid_configuration(
                "Advertising instance ids must be distinct values in 1..3.");
        }
        validate_section(instance.advertising, "advertising");
        validate_section(instance.scan_response, "scan_response");
    }
}

void validate_section(const std::vector<uint8_t>& section, const std::string& param_name) {
    if (section.size() > fenxiang::protocol::BLE_LEGACY_MAX_PAYLOAD) {
        throw RadioError::invalid_configuration(
            "A BLE AD section cannot exceed 31 bytes (" + param_name + ").");
    }
    std::size_t i = 0;
    while (i < section.size()) {
        const std::size_t size = section[i];
        if (size == 0) {
            for (std::size_t j = i; j < section.size(); ++j) {
                if (section[j] != 0) {
                    throw RadioError::invalid_configuration(
                        "Nonzero bytes follow the AD terminator (" + param_name + ").");
                }
            }
            break;
        }
        if (i + size + 1 > section.size()) {
            throw RadioError::invalid_configuration(
                "Malformed BLE AD section (" + param_name + ").");
        }
        i += size + 1;
    }
}

std::optional<uint8_t> try_complete_event(const std::vector<uint8_t>& data, std::size_t start,
                                          std::size_t end, uint16_t opcode) noexcept {
    if (end > data.size() || start >= data.size() || start + 6 > end) {
        return std::nullopt;
    }
    if (data[start] != 0x0E || data[start + 1] < 4) {
        return std::nullopt;
    }
    if (start + 2 + static_cast<std::size_t>(data[start + 1]) != end) {
        return std::nullopt;
    }
    if (data[start + 3] != static_cast<uint8_t>(opcode & 0xFFu) ||
        data[start + 4] != static_cast<uint8_t>((opcode >> 8) & 0xFFu)) {
        return std::nullopt;
    }
    return data[start + 5];
}

std::optional<uint8_t> decode_response(const std::vector<uint8_t>& response) noexcept {
    std::size_t start = 0;
    std::size_t end = response.size();
    std::optional<uint8_t> outer_status = try_complete_event(response, 0, end, VENDOR_OPCODE);

    if (!outer_status.has_value()) {
        if (response.size() < 18) {
            return std::nullopt;
        }
        const uint32_t size = static_cast<uint32_t>(response[8]) |
                              (static_cast<uint32_t>(response[9]) << 8) |
                              (static_cast<uint32_t>(response[10]) << 16) |
                              (static_cast<uint32_t>(response[11]) << 24);
        if (size < 6 || size > response.size() - 12) {
            return std::nullopt;
        }
        start = 12;
        end = start + static_cast<std::size_t>(size);
        outer_status = try_complete_event(response, start, end, VENDOR_OPCODE);
        if (!outer_status.has_value()) {
            return std::nullopt;
        }
    }

    if (*outer_status != 0) {
        return *outer_status;
    }

    const std::size_t nested = start + 6;
    if (nested + 6 > end) {
        return std::nullopt;
    }
    const uint16_t inner_opcode =
        static_cast<uint16_t>(response[nested + 3]) |
        static_cast<uint16_t>(static_cast<uint16_t>(response[nested + 4]) << 8);
    if (inner_opcode != 0x2036 && inner_opcode != 0x2037 && inner_opcode != 0x2038 &&
        inner_opcode != 0x2039 && inner_opcode != 0x203C) {
        return std::nullopt;
    }
    return try_complete_event(response, nested, end, inner_opcode);
}

IntelHciAdvertiser::IntelHciAdvertiser() : impl_(std::make_unique<Impl>()) {}

IntelHciAdvertiser::~IntelHciAdvertiser() {
    if (impl_) {
        dispose();
    }
}

IntelHciAdvertiser::IntelHciAdvertiser(IntelHciAdvertiser&&) noexcept = default;
IntelHciAdvertiser& IntelHciAdvertiser::operator=(IntelHciAdvertiser&&) noexcept = default;

const char* IntelHciAdvertiser::backend_name() const noexcept {
    return BACKEND_NAME;
}

bool IntelHciAdvertiser::is_running() const noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->started;
}

void IntelHciAdvertiser::start(const fenxiang::protocol::BleAdvertisementConfig& config) {
    validate_config(config);
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->disposed) {
        throw RadioError::invalid_configuration("IntelHciAdvertiser was disposed.");
    }
    if (impl_->started) {
        throw RadioError::invalid_configuration("Intel HCI advertising is already running.");
    }

    try {
        impl_->enable_load_driver_privilege();
        impl_->select_intel_radio();

        const uint16_t interval_min =
            config.active_wake ? ACTIVE_WAKE_INTERVAL_MIN_UNITS : PASSIVE_INTERVAL_MIN_UNITS;
        const uint16_t interval_max =
            config.active_wake ? ACTIVE_WAKE_INTERVAL_MAX_UNITS : PASSIVE_INTERVAL_MAX_UNITS;

        try {
            impl_->start_instances(config, interval_min, interval_max,
                                   PREFERRED_HIGH_HANDLE_OFFSET);
        } catch (const RadioError& e) {
            if (e.reason() == RadioFailureReason::IoctlFailed) {
                impl_->disable_and_remove_owned_instances();
                impl_->start_instances(config, interval_min, interval_max, 0);
            } else {
                throw;
            }
        }
        impl_->started = true;
    } catch (...) {
        impl_->cleanup();
        throw;
    }
}

bool IntelHciAdvertiser::try_keepalive() noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->disposed || !impl_->started || !impl_->radio || !impl_->radio->valid() ||
        impl_->owned_instances.empty()) {
        return false;
    }
    const std::vector<uint8_t> ids = impl_->owned_instances;
    for (uint8_t id : ids) {
        try {
            impl_->send(enable_payload(id, true));
        } catch (...) {
            return false;
        }
    }
    return true;
}

void IntelHciAdvertiser::stop() noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->cleanup();
}

void IntelHciAdvertiser::dispose() noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->disposed) {
        return;
    }
    impl_->disposed = true;
    impl_->cleanup();
}

}  // namespace intel_hci
}  // namespace radio
}  // namespace fenxiang
