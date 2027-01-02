#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace fenxiang {
namespace radio {

// Structured, privacy-safe result of one radio probe.
struct ProbeResult {
    std::string module;
    std::string status = "failed";
    uint64_t elapsed_ms = 0;
    std::optional<uint32_t> hresult;
    std::optional<uint32_t> error_code;
    std::string detail;

    explicit ProbeResult(std::string module_name = {})
        : module(std::move(module_name)), status("failed") {}

    std::string to_json_line() const;
};

// Internal failure shape used by async WinRT probes.
struct ProbeFailure {
    std::string status = "failed";
    std::optional<uint32_t> hresult;
    std::optional<uint32_t> error_code;
    std::string detail;

    static ProbeFailure from_winrt(int32_t hr, const std::string& context);
    static ProbeFailure simple(std::string status, std::optional<uint32_t> error_code,
                               std::string detail);
};

uint32_t hresult_of(int32_t hr) noexcept;

// Extracts the raw Win32 error code from an HRESULT when it is wrapped as
// `HRESULT_FROM_WIN32`; otherwise returns the HRESULT itself.
uint32_t win32_of(int32_t hr) noexcept;

// Initializes WinRT in multithreaded apartment mode. Treats RPC_E_CHANGED_MODE
// (0x80010106) and already-initialized states as success (returns 0).
int32_t init_winrt() noexcept;

}  // namespace radio
}  // namespace fenxiang
