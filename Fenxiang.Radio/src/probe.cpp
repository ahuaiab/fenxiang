#include "fenxiang/radio/probe.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <roapi.h>

#include <cstdio>

namespace fenxiang {
namespace radio {

namespace {

void append_json_escaped(std::string& out, const std::string& s) {
    for (unsigned char c : s) {
        switch (c) {
            case '"':
                out.append("\\\"");
                break;
            case '\\':
                out.append("\\\\");
                break;
            case '\n':
                out.append("\\n");
                break;
            case '\r':
                out.append("\\r");
                break;
            case '\t':
                out.append("\\t");
                break;
            default:
                if (c < 0x20) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out.append(buf);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
}

void append_hex_or_null(std::string& out, const std::optional<uint32_t>& value) {
    if (value.has_value()) {
        char buf[16]{};
        std::snprintf(buf, sizeof(buf), "\"0x%08X\"", *value);
        out.append(buf);
    } else {
        out.append("null");
    }
}

}  // namespace

std::string ProbeResult::to_json_line() const {
    std::string out;
    out.append("{\"module\":\"");
    append_json_escaped(out, module);
    out.append("\",\"status\":\"");
    append_json_escaped(out, status);
    out.append("\",\"elapsed_ms\":");
    out.append(std::to_string(elapsed_ms));
    out.append(",\"hresult\":");
    append_hex_or_null(out, hresult);
    out.append(",\"error_code\":");
    append_hex_or_null(out, error_code);
    out.append(",\"detail\":\"");
    append_json_escaped(out, detail);
    out.append("\"}");
    return out;
}

ProbeFailure ProbeFailure::from_winrt(int32_t hr, const std::string& context) {
    const uint32_t hr_u = hresult_of(hr);
    const uint32_t win = win32_of(hr);
    ProbeFailure failure;
    failure.status = "failed";
    failure.hresult = hr_u;
    failure.error_code = win;
    failure.detail = context + "_win32=" + std::to_string(win);
    return failure;
}

ProbeFailure ProbeFailure::simple(std::string status, std::optional<uint32_t> error_code,
                                  std::string detail) {
    ProbeFailure failure;
    failure.status = std::move(status);
    failure.hresult = std::nullopt;
    failure.error_code = error_code;
    failure.detail = std::move(detail);
    return failure;
}

uint32_t hresult_of(int32_t hr) noexcept {
    return static_cast<uint32_t>(hr);
}

uint32_t win32_of(int32_t hr) noexcept {
    const uint32_t u = static_cast<uint32_t>(hr);
    if ((u & 0xFFFF0000u) == 0x80070000u) {
        return u & 0xFFFFu;
    }
    return u;
}

int32_t init_winrt() noexcept {
    const HRESULT hr = ::RoInitialize(RO_INIT_MULTITHREADED);
    // RPC_E_CHANGED_MODE (0x80010106): COM is already initialized with another model.
    if (SUCCEEDED(hr) || static_cast<uint32_t>(hr) == 0x80010106u) {
        return 0;
    }
    return static_cast<int32_t>(hr);
}

}  // namespace radio
}  // namespace fenxiang
