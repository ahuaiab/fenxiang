#include "fenxiang/radio/hci_probe.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bthsdpdef.h>
#include <bluetoothapis.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

namespace fenxiang {
namespace radio {
namespace hci_probe {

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
    OwnedHandle token;
    TOKEN_PRIVILEGES previous{};
    bool active = false;

    ~PrivilegeGuard() {
        if (active && token.handle != nullptr) {
            ::AdjustTokenPrivileges(token.handle, FALSE, &previous,
                                    static_cast<DWORD>(sizeof(TOKEN_PRIVILEGES)), nullptr,
                                    nullptr);
        }
    }
};

bool enable_load_driver_privilege(PrivilegeGuard& out_guard, uint32_t& out_err) noexcept {
    HANDLE raw_token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                            &raw_token)) {
        out_err = ::GetLastError();
        return false;
    }
    OwnedHandle token(raw_token);

    LUID luid{};
    if (!::LookupPrivilegeValueW(nullptr, L"SeLoadDriverPrivilege", &luid)) {
        out_err = ::GetLastError();
        return false;
    }

    TOKEN_PRIVILEGES desired{};
    desired.PrivilegeCount = 1;
    desired.Privileges[0].Luid = luid;
    desired.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    TOKEN_PRIVILEGES previous{};
    DWORD returned = 0;
    if (!::AdjustTokenPrivileges(token.handle, FALSE, &desired,
                                 static_cast<DWORD>(sizeof(TOKEN_PRIVILEGES)), &previous,
                                 &returned)) {
        out_err = ::GetLastError();
        return false;
    }

    // AdjustTokenPrivileges can return TRUE while last error is
    // ERROR_NOT_ALL_ASSIGNED.
    const DWORD last = ::GetLastError();
    if (last != ERROR_SUCCESS) {
        out_err = last;
        return false;
    }

    out_guard.token = std::move(token);
    out_guard.previous = previous;
    out_guard.active = true;
    return true;
}

std::string hex_upper(const uint8_t* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        const uint8_t b = data[i];
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

struct OpcodeProbe {
    bool ok = false;
    std::optional<uint32_t> hresult;
    std::optional<uint32_t> error_code;
    std::string text;
};

OpcodeProbe probe_opcode(HANDLE radio, uint16_t manufacturer_id, uint16_t opcode,
                         const std::vector<uint8_t>& payload, const char* label) {
    std::vector<uint8_t> wire = build_vendor_command_wire(manufacturer_id, opcode, payload);
    uint8_t response[255]{};
    DWORD returned = 0;

    const BOOL ok = ::DeviceIoControl(
        radio, VENDOR_IOCTL, wire.data(), static_cast<DWORD>(wire.size()), response,
        static_cast<DWORD>(sizeof(response)), &returned, nullptr);
    if (!ok) {
        const DWORD win = ::GetLastError();
        const uint32_t hr = static_cast<uint32_t>(HRESULT_FROM_WIN32(win));
        return OpcodeProbe{
            false,
            hr,
            static_cast<uint32_t>(win),
            std::string(label) + "=failed_win32=" + std::to_string(win),
        };
    }

    const std::size_t len =
        (std::min)(static_cast<std::size_t>(returned), sizeof(response));
    std::string text = std::string(label) + "=ok_len=" + std::to_string(len) + "_hex=" +
                       hex_upper(response, len);
    if (opcode == OPCODE_ANDROID_VENDOR_CAPS) {
        std::vector<uint8_t> resp_vec(response, response + len);
        if (const auto caps = parse_android_vendor_caps(resp_vec, len); caps.has_value()) {
            char buf[48]{};
            std::snprintf(buf, sizeof(buf), "_status=0x%02X_max_advt=%u",
                          static_cast<unsigned int>(caps->first),
                          static_cast<unsigned int>(caps->second));
            text.append(buf);
        }
    }
    return OpcodeProbe{true, std::nullopt, std::nullopt, std::move(text)};
}

std::string join_semicolon(const std::vector<std::string>& parts) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) out.push_back(';');
        out.append(parts[i]);
    }
    return out;
}

}  // namespace

std::vector<uint8_t> build_vendor_command_wire(uint16_t manufacturer_id, uint16_t opcode,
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

std::optional<std::pair<uint8_t, uint8_t>> parse_android_vendor_caps(
    const std::vector<uint8_t>& response, std::size_t len) noexcept {
    const std::size_t effective_len = (std::min)(len, response.size());
    if (effective_len >= 7 && response[0] == 0x0E) {
        return std::make_pair(response[5], response[6]);
    }
    return std::nullopt;
}

ProbeResult run_read_only_probe() {
    const auto start = std::chrono::steady_clock::now();
    ProbeResult result("hci");
    std::vector<std::string> parts;
    std::optional<uint32_t> first_hresult;
    std::optional<uint32_t> first_error;

    auto record_error = [&](std::optional<uint32_t> hr, std::optional<uint32_t> code) {
        if (!first_hresult.has_value()) {
            first_hresult = hr;
        }
        if (!first_error.has_value()) {
            first_error = code;
        }
    };

    auto priv_guard = std::make_unique<PrivilegeGuard>();
    uint32_t priv_err = 0;
    if (enable_load_driver_privilege(*priv_guard, priv_err)) {
        parts.push_back("privilege=enabled");
    } else {
        priv_guard.reset();
        parts.push_back("privilege=failed_win32=" + std::to_string(priv_err));
    }

    BLUETOOTH_FIND_RADIO_PARAMS params{};
    params.dwSize = static_cast<DWORD>(sizeof(BLUETOOTH_FIND_RADIO_PARAMS));
    HANDLE raw_radio = nullptr;
    HBLUETOOTH_RADIO_FIND raw_find = ::BluetoothFindFirstRadio(&params, &raw_radio);
    if (raw_find == nullptr) {
        const DWORD code = ::GetLastError();
        const uint32_t hr = static_cast<uint32_t>(HRESULT_FROM_WIN32(code));
        parts.push_back("radios=0");
        parts.push_back("find_first_failed_win32=" + std::to_string(code));
        result.status = "no_radio";
        result.hresult = hr;
        result.error_code = static_cast<uint32_t>(code);
        result.detail = join_semicolon(parts);
        result.elapsed_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start)
                .count());
        return result;
    }

    RadioFind find(raw_find);
    OwnedHandle radio_slot(raw_radio);
    uint32_t index = 0;
    bool any_radio = false;

    while (radio_slot.handle != nullptr) {
        any_radio = true;
        BLUETOOTH_RADIO_INFO info{};
        info.dwSize = static_cast<DWORD>(sizeof(BLUETOOTH_RADIO_INFO));
        const DWORD info_err = ::BluetoothGetRadioInfo(radio_slot.handle, &info);
        if (info_err != ERROR_SUCCESS) {
            parts.push_back("radio" + std::to_string(index) + "=get_info_failed_win32=" +
                            std::to_string(info_err));
            record_error(std::nullopt, static_cast<uint32_t>(info_err));
        } else {
            // Only manufacturer / LMP subversion are recorded. Address and
            // name from BLUETOOTH_RADIO_INFO are deliberately ignored.
            char buf[96]{};
            std::snprintf(buf, sizeof(buf),
                          "radio%u=manufacturer=0x%04X_lmp_subversion=0x%04X", index,
                          static_cast<unsigned int>(info.manufacturer),
                          static_cast<unsigned int>(info.lmpSubversion));
            parts.push_back(buf);

            const OpcodeProbe caps = probe_opcode(
                radio_slot.handle, info.manufacturer, OPCODE_ANDROID_VENDOR_CAPS, {}, "0xFD53");
            if (!caps.ok) {
                record_error(caps.hresult, caps.error_code);
            }
            parts.push_back(caps.text);

            const OpcodeProbe msft = probe_opcode(
                radio_slot.handle, info.manufacturer, OPCODE_MSFT_EXTENSION, {0x00}, "0xFC1E/00");
            if (!msft.ok) {
                record_error(msft.hresult, msft.error_code);
            }
            parts.push_back(msft.text);
        }

        radio_slot.reset();
        index += 1;

        HANDLE next = nullptr;
        if (!::BluetoothFindNextRadio(find.handle, &next)) {
            break;
        }
        radio_slot = OwnedHandle(next);
    }

    find.reset();

    parts.insert(parts.begin() + (any_radio ? 1 : 0), "radios=" + std::to_string(index));
    result.status = any_radio ? "ok" : "no_radio";
    result.hresult = first_hresult;
    result.error_code = first_error;
    result.detail = join_semicolon(parts);
    result.elapsed_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start)
            .count());
    return result;
}

}  // namespace hci_probe
}  // namespace radio
}  // namespace fenxiang
