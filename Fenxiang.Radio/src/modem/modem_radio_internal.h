#pragma once

#include "fenxiang/radio/modem/modem_radio.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <wlanapi.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fenxiang {
namespace radio {
namespace modem {
namespace detail {

inline constexpr uint32_t WLAN_CLIENT_VERSION_VISTA = 2;

inline GUID to_win_guid(const Guid& g) noexcept {
    GUID out{};
    out.Data1 = g.data1;
    out.Data2 = g.data2;
    out.Data3 = g.data3;
    for (std::size_t i = 0; i < 8; ++i) {
        out.Data4[i] = g.data4[i];
    }
    return out;
}

inline Guid from_win_guid(const GUID& g) noexcept {
    Guid out{};
    out.data1 = g.Data1;
    out.data2 = g.Data2;
    out.data3 = g.Data3;
    for (std::size_t i = 0; i < 8; ++i) {
        out.data4[i] = g.Data4[i];
    }
    return out;
}

std::string wide_slice_to_utf8(const wchar_t* ptr, std::size_t max_units);
std::string wide_ptr_to_utf8(const wchar_t* ptr);
std::wstring utf8_to_wide(std::string_view value);
std::string read_pstr(const char* ptr);

bool parse_ipv4_octets(std::string_view text, std::array<uint8_t, 4>& out) noexcept;
std::string format_ipv4_octets(const std::array<uint8_t, 4>& octets);

struct ToolOutput {
    bool success = false;
    std::string stdout_text;
};

ToolOutput try_run_tool(std::string_view file_name, std::string_view arguments,
                        std::chrono::milliseconds timeout);

class WlanHandle {
public:
    WlanHandle() noexcept = default;
    ~WlanHandle() noexcept;

    WlanHandle(const WlanHandle&) = delete;
    WlanHandle& operator=(const WlanHandle&) = delete;
    WlanHandle(WlanHandle&& other) noexcept;
    WlanHandle& operator=(WlanHandle&& other) noexcept;

    static std::optional<WlanHandle> open(uint32_t client_version,
                                          uint32_t* out_error = nullptr) noexcept;

    HANDLE raw() const noexcept { return handle_; }
    explicit operator bool() const noexcept { return handle_ != nullptr; }
    void reset() noexcept;

private:
    explicit WlanHandle(HANDLE handle) noexcept : handle_(handle) {}
    HANDLE handle_ = nullptr;
};

class WlanMemory {
public:
    WlanMemory() noexcept = default;
    explicit WlanMemory(void* ptr) noexcept : ptr_(ptr) {}
    ~WlanMemory() noexcept;

    WlanMemory(const WlanMemory&) = delete;
    WlanMemory& operator=(const WlanMemory&) = delete;
    WlanMemory(WlanMemory&& other) noexcept;
    WlanMemory& operator=(WlanMemory&& other) noexcept;

    void* ptr() const noexcept { return ptr_; }
    template <typename T>
    const T* cast() const noexcept {
        return static_cast<const T*>(ptr_);
    }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }
    void reset() noexcept;

private:
    void* ptr_ = nullptr;
};

class WlanInterfaceList {
public:
    static std::optional<WlanInterfaceList> enumerate(const WlanHandle& handle) noexcept;

    std::size_t count() const noexcept;
    const WLAN_INTERFACE_INFO* get(std::size_t index) const noexcept;

private:
    explicit WlanInterfaceList(WlanMemory memory) noexcept : memory_(std::move(memory)) {}
    WlanMemory memory_;
};

class AdapterTable {
public:
    static std::optional<AdapterTable> load() noexcept;

    const IP_ADAPTER_ADDRESSES_LH* first_ptr() const noexcept;

private:
    explicit AdapterTable(std::vector<uint64_t> buffer) noexcept
        : buffer_(std::move(buffer)) {}
    std::vector<uint64_t> buffer_;
};

std::optional<std::array<uint8_t, 4>> unicast_ipv4(const SOCKET_ADDRESS& addr) noexcept;
std::optional<Guid> adapter_guid(const IP_ADAPTER_ADDRESSES_LH& adapter);
std::string adapter_name(const IP_ADAPTER_ADDRESSES_LH& adapter);

}  // namespace detail
}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
