#include "fenxiang/radio/multi_adv_hci.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bthsdpdef.h>
#include <bluetoothapis.h>

#include <algorithm>
#include <cstdio>
#include <mutex>
#include <optional>

namespace fenxiang {
namespace radio {
namespace multi_adv_hci {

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

struct MultiAdvHciAdvertiser::Impl {
    std::mutex mutex;
    std::unique_ptr<RadioFind> find;
    std::unique_ptr<OwnedHandle> radio;
    std::unique_ptr<PrivilegeGuard> privilege;
    uint16_t manufacturer_id = 0;
    uint64_t radio_address = 0;
    std::vector<uint8_t> owned_instances;
    bool started = false;
    bool disposed = false;

    bool try_send_vendor(uint16_t opcode, const std::vector<uint8_t>& payload,
                         std::vector<uint8_t>& out_response, uint32_t& out_err) const {
        if (!radio || !radio->valid()) {
            out_err = ERROR_ACCESS_DENIED;
            return false;
        }
        std::vector<uint8_t> wire = build_vendor_wire(manufacturer_id, opcode, payload);
        uint8_t buffer[255]{};
        DWORD returned = 0;
        const BOOL ok = ::DeviceIoControl(
            radio->handle, VENDOR_IOCTL, wire.data(), static_cast<DWORD>(wire.size()), buffer,
            static_cast<DWORD>(sizeof(buffer)), &returned, nullptr);
        if (!ok) {
            out_err = ::GetLastError();
            return false;
        }
        const std::size_t len =
            (std::min)(static_cast<std::size_t>(returned), sizeof(buffer));
        out_response.assign(buffer, buffer + len);
        return true;
    }

    std::optional<uint8_t> try_query_max_advt_instances() const {
        std::vector<uint8_t> response;
        uint32_t err = 0;
        if (!try_send_vendor(OPCODE_VENDOR_CAPS, {}, response, err)) {
            return std::nullopt;
        }
        if (response.size() >= 7 && response[0] == 0x0E &&
            response[3] == static_cast<uint8_t>(OPCODE_VENDOR_CAPS & 0xFFu) &&
            response[4] == static_cast<uint8_t>((OPCODE_VENDOR_CAPS >> 8) & 0xFFu) &&
            response[5] == 0x00) {
            const uint8_t max_inst = response[6];
            if (max_inst > 0) {
                return max_inst;
            }
        }
        return std::nullopt;
    }

    void send_multi_adv(const std::vector<uint8_t>& payload, const char* step) const {
        std::vector<uint8_t> response;
        uint32_t win32_err = 0;
        if (!try_send_vendor(OPCODE_MULTI_ADV, payload, response, win32_err)) {
            if (win32_err == ERROR_ACCESS_DENIED) {
                throw RadioError::access_denied("Vendor IOCTL access denied.",
                                                static_cast<int32_t>(win32_err));
            }
            throw RadioError::ioctl_failed(
                std::string("Multi-adv HCI ") + step + " IOCTL failed (win32=" +
                    std::to_string(win32_err) + ").",
                static_cast<int32_t>(win32_err));
        }

        if (response.size() < 6 || response[0] != 0x0E ||
            response[3] != static_cast<uint8_t>(OPCODE_MULTI_ADV & 0xFFu) ||
            response[4] != static_cast<uint8_t>((OPCODE_MULTI_ADV >> 8) & 0xFFu)) {
            throw RadioError::ioctl_failed(
                std::string("Multi-adv HCI ") + step + " returned an unrecognized event.", 0);
        }
        if (response[5] != 0x00) {
            char buf[128]{};
            std::snprintf(buf, sizeof(buf),
                          "Multi-adv HCI %s rejected by controller (status=0x%02X).", step,
                          static_cast<unsigned int>(response[5]));
            throw RadioError::ioctl_failed(buf, 0);
        }
    }

    void cleanup() noexcept {
        if (radio && radio->valid()) {
            const std::vector<uint8_t> ids = owned_instances;
            std::vector<uint8_t> ignored;
            uint32_t ignored_err = 0;
            for (uint8_t id : ids) {
                (void)try_send_vendor(OPCODE_MULTI_ADV, build_enable_payload(id, false), ignored,
                                      ignored_err);
            }
            radio.reset();
        }
        find.reset();
        privilege.reset();
        owned_instances.clear();
        started = false;
    }

    void enable_load_driver_privilege() {
        LUID luid{};
        if (!::LookupPrivilegeValueW(nullptr, L"SeLoadDriverPrivilege", &luid)) {
            throw RadioError::access_denied("Unable to look up SeLoadDriverPrivilege.",
                                            static_cast<int32_t>(::GetLastError()));
        }

        HANDLE token = nullptr;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                                &token)) {
            throw RadioError::access_denied(
                "Unable to open process token for SeLoadDriverPrivilege.",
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
            throw RadioError::access_denied("Unable to adjust SeLoadDriverPrivilege.",
                                            static_cast<int32_t>(err));
        }

        const DWORD err = ::GetLastError();
        if (err == ERROR_SUCCESS) {
            auto guard = std::make_unique<PrivilegeGuard>();
            guard->token = token;
            guard->previous = previous;
            guard->adjusted = true;
            privilege = std::move(guard);
            return;
        }
        ::CloseHandle(token);
        if (err == ERROR_NOT_ALL_ASSIGNED) {
            throw RadioError::access_denied("SeLoadDriverPrivilege is not held by this process.",
                                            static_cast<int32_t>(ERROR_ACCESS_DENIED));
        }
    }

    void select_multi_adv_radio(std::size_t required_instances) {
        BLUETOOTH_FIND_RADIO_PARAMS params{};
        params.dwSize = static_cast<DWORD>(sizeof(BLUETOOTH_FIND_RADIO_PARAMS));
        HANDLE raw_radio = nullptr;
        HBLUETOOTH_RADIO_FIND raw_find = ::BluetoothFindFirstRadio(&params, &raw_radio);
        if (raw_find == nullptr) {
            const DWORD error = ::GetLastError();
            if (error == ERROR_ACCESS_DENIED) {
                throw RadioError::access_denied("Bluetooth radio enumeration denied.",
                                                static_cast<int32_t>(error));
            }
            throw RadioError::bluetooth_unavailable("No Bluetooth radio found.");
        }

        find = std::make_unique<RadioFind>(raw_find);
        radio = std::make_unique<OwnedHandle>(raw_radio);

        while (radio && radio->valid()) {
            BLUETOOTH_RADIO_INFO info{};
            info.dwSize = static_cast<DWORD>(sizeof(BLUETOOTH_RADIO_INFO));
            if (::BluetoothGetRadioInfo(radio->handle, &info) == ERROR_SUCCESS) {
                manufacturer_id = info.manufacturer;
                radio_address = static_cast<uint64_t>(info.address.ullLong);
                if (const auto max_inst = try_query_max_advt_instances(); max_inst.has_value()) {
                    if (static_cast<std::size_t>(*max_inst) >= required_instances) {
                        return;
                    }
                }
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

        radio.reset();
        find.reset();
        throw RadioError::ioctl_failed(
            "No Bluetooth radio reporting 0xFD53 multi-advertising support was found.", 0);
    }
};

std::vector<uint8_t> build_set_params_payload(uint8_t instance_id, uint64_t public_address,
                                              uint16_t interval_min_units,
                                              uint16_t interval_max_units) {
    std::vector<uint8_t> p(24, 0);
    p[0] = SUBCMD_SET_PARAMS;
    p[1] = static_cast<uint8_t>(interval_min_units & 0xFFu);
    p[2] = static_cast<uint8_t>((interval_min_units >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(interval_max_units & 0xFFu);
    p[4] = static_cast<uint8_t>((interval_max_units >> 8) & 0xFFu);
    p[5] = ADV_TYPE_CONNECTABLE_SCANNABLE_UNDIRECTED;
    p[6] = OWN_ADDRESS_TYPE_PUBLIC;
    for (std::size_t i = 0; i < 6; ++i) {
        p[7 + i] = static_cast<uint8_t>((public_address >> (i * 8)) & 0xFFu);
    }
    p[13] = 0x00;  // Direct_Address_Type
    p[20] = ALL_ADV_CHANNELS;
    p[21] = FILTER_ALLOW_ANY;
    p[22] = instance_id;
    p[23] = TX_POWER_ZERO_DBM;
    return p;
}

std::vector<uint8_t> build_set_data_payload(uint8_t subcmd, uint8_t instance_id,
                                            const std::vector<uint8_t>& data) {
    if (data.size() > fenxiang::protocol::BLE_LEGACY_MAX_PAYLOAD) {
        throw RadioError::invalid_configuration("BLE advertising payload exceeds 31 bytes.");
    }
    std::vector<uint8_t> p(34, 0);
    p[0] = subcmd;
    p[1] = static_cast<uint8_t>(data.size());
    if (!data.empty()) {
        std::copy(data.begin(), data.end(), p.begin() + 2);
    }
    p[33] = instance_id;
    return p;
}

std::vector<uint8_t> build_enable_payload(uint8_t instance_id, bool enable) {
    return {SUBCMD_SET_ENABLE, static_cast<uint8_t>(enable ? 1 : 0), instance_id};
}

void validate_config(const fenxiang::protocol::BleAdvertisementConfig& config) {
    if (config.instances.empty()) {
        throw RadioError::invalid_configuration(
            "At least one advertising instance is required.");
    }
    for (const auto& inst : config.instances) {
        if (inst.instance_id < 1 || inst.instance_id > 254) {
            throw RadioError::invalid_configuration("Advertising instance id must be in 1..254.");
        }
        if (inst.advertising.empty() ||
            inst.advertising.size() > fenxiang::protocol::BLE_LEGACY_MAX_PAYLOAD) {
            throw RadioError::invalid_configuration(
                "Advertising payload length must be 1..31 bytes.");
        }
        if (inst.scan_response.size() > fenxiang::protocol::BLE_LEGACY_MAX_PAYLOAD) {
            throw RadioError::invalid_configuration(
                "Scan response payload length must be 0..31 bytes.");
        }
    }
}

std::vector<uint8_t> build_vendor_wire(uint16_t manufacturer_id, uint16_t opcode,
                                       const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> wire(payload.size() + 13, 0);
    wire[0] = static_cast<uint8_t>(manufacturer_id & 0xFFu);
    wire[1] = static_cast<uint8_t>((manufacturer_id >> 8) & 0xFFu);
    wire[5] = 1;  // MatchAnySinglePattern
    wire[6] = static_cast<uint8_t>(opcode & 0xFFu);
    wire[7] = static_cast<uint8_t>((opcode >> 8) & 0xFFu);
    wire[8] = static_cast<uint8_t>(payload.size());
    if (!payload.empty()) {
        std::copy(payload.begin(), payload.end(), wire.begin() + 9);
    }
    const std::size_t tail = 9 + payload.size();
    wire[tail] = 1;
    wire[tail + 1] = 2;
    wire[tail + 2] = static_cast<uint8_t>(opcode & 0xFFu);
    wire[tail + 3] = static_cast<uint8_t>((opcode >> 8) & 0xFFu);
    return wire;
}

MultiAdvHciAdvertiser::MultiAdvHciAdvertiser() : impl_(std::make_unique<Impl>()) {}

MultiAdvHciAdvertiser::~MultiAdvHciAdvertiser() {
    if (impl_) {
        dispose();
    }
}

MultiAdvHciAdvertiser::MultiAdvHciAdvertiser(MultiAdvHciAdvertiser&&) noexcept = default;
MultiAdvHciAdvertiser& MultiAdvHciAdvertiser::operator=(MultiAdvHciAdvertiser&&) noexcept = default;

const char* MultiAdvHciAdvertiser::backend_name() const noexcept {
    return BACKEND_NAME;
}

bool MultiAdvHciAdvertiser::is_running() const noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->started;
}

void MultiAdvHciAdvertiser::start(const fenxiang::protocol::BleAdvertisementConfig& config) {
    validate_config(config);
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->disposed) {
        throw RadioError::invalid_configuration("MultiAdvHciAdvertiser was disposed.");
    }
    if (impl_->started) {
        throw RadioError::invalid_configuration("Multi-adv HCI advertising is already running.");
    }

    try {
        impl_->enable_load_driver_privilege();
        impl_->select_multi_adv_radio(config.instances.size());

        const uint16_t interval_min =
            config.active_wake ? ACTIVE_WAKE_INTERVAL_MIN_UNITS : PASSIVE_INTERVAL_MIN_UNITS;
        const uint16_t interval_max =
            config.active_wake ? ACTIVE_WAKE_INTERVAL_MAX_UNITS : PASSIVE_INTERVAL_MAX_UNITS;

        for (const auto& instance : config.instances) {
            if (instance.instance_id < 0 || instance.instance_id > 255) {
                throw RadioError::invalid_configuration("Advertising instance id overflow.");
            }
            const uint8_t id = static_cast<uint8_t>(instance.instance_id);
            std::vector<uint8_t> ignored;
            uint32_t ignored_err = 0;
            (void)impl_->try_send_vendor(OPCODE_MULTI_ADV, build_enable_payload(id, false),
                                         ignored, ignored_err);

            impl_->send_multi_adv(
                build_set_params_payload(id, impl_->radio_address, interval_min, interval_max),
                "set_params");
            impl_->send_multi_adv(
                build_set_data_payload(SUBCMD_SET_ADV_DATA, id, instance.advertising),
                "set_adv_data");
            if (!instance.scan_response.empty()) {
                impl_->send_multi_adv(
                    build_set_data_payload(SUBCMD_SET_SCAN_RESP, id, instance.scan_response),
                    "set_scan_rsp");
            }
            impl_->send_multi_adv(build_enable_payload(id, true), "set_enable");
            impl_->owned_instances.push_back(id);
        }
        impl_->started = true;
    } catch (...) {
        impl_->cleanup();
        throw;
    }
}

bool MultiAdvHciAdvertiser::try_keepalive() noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->disposed || !impl_->started || !impl_->radio || !impl_->radio->valid() ||
        impl_->owned_instances.empty()) {
        return false;
    }
    const std::vector<uint8_t> ids = impl_->owned_instances;
    for (uint8_t id : ids) {
        try {
            impl_->send_multi_adv(build_enable_payload(id, true), "keepalive_enable");
        } catch (...) {
            return false;
        }
    }
    return true;
}

void MultiAdvHciAdvertiser::stop() noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->cleanup();
}

void MultiAdvHciAdvertiser::dispose() noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->disposed) {
        return;
    }
    impl_->disposed = true;
    impl_->cleanup();
}

}  // namespace multi_adv_hci
}  // namespace radio
}  // namespace fenxiang
