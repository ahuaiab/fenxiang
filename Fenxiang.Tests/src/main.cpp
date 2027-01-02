#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include <fenxiang/auth.h>
#include <fenxiang/config.h>
#include <fenxiang/identity.h>
#include <fenxiang/ipc.h>
#include <fenxiang/startup.h>
#include <fenxiang/update.h>
#include <fenxiang/protocol/ble_adv.h>
#include <fenxiang/protocol/ccmp.h>
#include <fenxiang/protocol/control_crypto.h>
#include <fenxiang/protocol/dfile.h>
#include <fenxiang/protocol/dtcp.h>
#include <fenxiang/protocol/error.h>
#include <fenxiang/protocol/handshake.h>
#include <fenxiang/protocol/p2p_codec.h>
#include <fenxiang/protocol/rsa_codec.h>
#include <fenxiang/protocol/socket_exchange.h>
#include <fenxiang/modem/dmodem_protocol.h>
#include <fenxiang/modem/error.h>
#include <fenxiang/modem/modem_crypto.h>
#include <fenxiang/modem/softbus_modem_framing.h>
#include <fenxiang/modem/trust_store.h>
#include <fenxiang/lan/coap_discovery_codec.h>
#include <fenxiang/lan/discovery_service.h>
#include <fenxiang/lan/error.h>
#include <fenxiang/lan/softbus_frame_codec.h>
#include <fenxiang/lan/subnet_enumerator.h>
#include <fenxiang/starriver/error.h>
#include <fenxiang/starriver/network_filter.h>
#include <fenxiang/starriver/starriver_crypto.h>
#include <fenxiang/starriver/starriver_discovery.h>
#include <fenxiang/starriver/starriver_engine.h>
#include <fenxiang/radio/adaptive_ble.h>
#include <fenxiang/radio/ble_advertiser.h>
#include <fenxiang/radio/ble_gatt_client.h>
#include <fenxiang/radio/ble_gatt_server.h>
#include <fenxiang/radio/ble_scanner.h>
#include <fenxiang/radio/bluetooth_adapter.h>
#include <fenxiang/radio/error.h>
#include <fenxiang/radio/hci_probe.h>
#include <fenxiang/radio/intel_hci.h>
#include <fenxiang/radio/multi_adv_hci.h>
#include <fenxiang/radio/network_profile.h>
#include <fenxiang/radio/probe.h>
#include <fenxiang/radio/wifi_direct.h>
#include <fenxiang/radio/modem/modem_radio.h>
#include <fenxiang/radio/modem/rfcomm_client.h>
#include <fenxiang/radio/modem/route_manager.h>
#include <fenxiang/radio/modem/wifi_direct_gc.h>
#include <fenxiang/radio/modem/wifi_direct_go.h>
#include <fenxiang/radio/modem/wlan_low_latency.h>
#include <fenxiang/service/background_runner.h>
#include <fenxiang/service/modem_share_engine.h>
#include <fenxiang/service/p2p_gc_probe.h>
#include <fenxiang/service/service_common.h>
#include <fenxiang/service/service_installer.h>
#include <fenxiang/service/share_receive_engine.h>
#include <fenxiang/service/share_send_engine.h>
#include <fenxiang/service/task_autostart.h>
#include <fenxiang/service/user_session_notifier.h>
#include <fenxiang/service/windows_service_host.h>
#include "cli.h"
#include "dialogs.h"
#include "self_updater.h"
#include "shell_send_pipe.h"
#include "toast_notifier.h"
#include "tray.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

static int g_passed = 0;
static int g_failed = 0;

static void check(bool cond, const char* name) {
    if (cond) {
        g_passed++;
        std::printf("[PASS] %s\n", name);
    } else {
        g_failed++;
        std::printf("[FAIL] %s\n", name);
    }
}

static std::string env_utf8(const char* name) {
    int n = ::MultiByteToWideChar(CP_UTF8, 0, name, -1, nullptr, 0);
    if (n <= 0) return {};
    std::wstring wname(static_cast<size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, name, -1, wname.data(), n);
    DWORD len = ::GetEnvironmentVariableW(wname.c_str(), nullptr, 0);
    if (len == 0) return {};
    std::wstring buf(static_cast<size_t>(len), L'\0');
    DWORD got = ::GetEnvironmentVariableW(wname.c_str(), buf.data(), len);
    if (got == 0 || got >= len) return {};
    buf.resize(static_cast<size_t>(got));
    int m = ::WideCharToMultiByte(CP_UTF8, 0, buf.data(), static_cast<int>(buf.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(m), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, buf.data(), static_cast<int>(buf.size()), out.data(), m, nullptr, nullptr);
    return out;
}

static std::string join(const std::string& a, const std::string& b) {
    if (a.empty()) return b;
    if (a.back() == '\\' || a.back() == '/') return a + b;
    return a + "\\" + b;
}

static std::string temp_dir(const std::string& suffix) {
    std::error_code ec;
    fs::path base = fs::temp_directory_path(ec);
    std::string dir = (base / ("fenxiang-cpp-test-" + suffix)).string();
    return dir;
}

// ---------------------------------------------------------------------------
// Auth/IPC test helpers
// ---------------------------------------------------------------------------

static std::string hex_upper(const std::vector<uint8_t>& v) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(v.size() * 2);
    for (uint8_t b : v) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

static std::string hex_lower(const std::vector<uint8_t>& v) {
    std::string s = hex_upper(v);
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static std::vector<uint8_t> decode_hex(const std::string& s) {
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        int hi = val(s[i]);
        int lo = val(s[i + 1]);
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

static std::vector<uint8_t> utf8_bytes(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

static std::string base64_encode(const std::vector<uint8_t>& bytes) {
    static const char* t =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    size_t i = 0;
    while (i + 3 <= bytes.size()) {
        uint32_t v = (static_cast<uint32_t>(bytes[i]) << 16) |
                     (static_cast<uint32_t>(bytes[i + 1]) << 8) | bytes[i + 2];
        out.push_back(t[(v >> 18) & 0x3F]);
        out.push_back(t[(v >> 12) & 0x3F]);
        out.push_back(t[(v >> 6) & 0x3F]);
        out.push_back(t[v & 0x3F]);
        i += 3;
    }
    size_t rem = bytes.size() - i;
    if (rem == 1) {
        uint32_t v = static_cast<uint32_t>(bytes[i]) << 16;
        out.push_back(t[(v >> 18) & 0x3F]);
        out.push_back(t[(v >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        uint32_t v = (static_cast<uint32_t>(bytes[i]) << 16) |
                     (static_cast<uint32_t>(bytes[i + 1]) << 8);
        out.push_back(t[(v >> 18) & 0x3F]);
        out.push_back(t[(v >> 12) & 0x3F]);
        out.push_back(t[(v >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

// ---------------------------------------------------------------------------
// modem_crypto test helpers (BCrypt SHA-256 / CSPRNG + minimal raw JSON)
// ---------------------------------------------------------------------------

static std::vector<uint8_t> test_sha256(const std::vector<uint8_t>& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<uint8_t> out;
    if (::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (::BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (data.empty() ||
                ::BCryptHashData(hash, const_cast<PUCHAR>(data.data()),
                                 static_cast<ULONG>(data.size()), 0) == 0) {
                DWORD len = 0;
                DWORD cb = 0;
                ::BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PBYTE>(&len),
                                    sizeof(len), &cb, 0);
                out.resize(len);
                ::BCryptFinishHash(hash, out.data(), len, 0);
            }
            ::BCryptDestroyHash(hash);
        }
        ::BCryptCloseAlgorithmProvider(alg, 0);
    }
    return out;
}

static std::vector<uint8_t> test_random_bytes(size_t n) {
    std::vector<uint8_t> out(n);
    if (n > 0) {
        ::BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(n),
                          BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    }
    return out;
}

static std::vector<uint8_t> append_nul_vec(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> out(data.begin(), data.end());
    out.push_back(0);
    return out;
}

static bool json_ws_char(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

static size_t skip_json_ws(const std::string& s, size_t pos) {
    while (pos < s.size() && json_ws_char(s[pos])) pos++;
    return pos;
}

static size_t scan_json_value(const std::string& s, size_t start) {
    const char c = s[start];
    if (c == '"') {
        size_t i = start + 1;
        bool esc = false;
        while (i < s.size()) {
            const char ch = s[i];
            if (esc) {
                esc = false;
            } else if (ch == '\\') {
                esc = true;
            } else if (ch == '"') {
                return i + 1;
            }
            i++;
        }
        return s.size();
    }
    if (c == '{' || c == '[') {
        const char open = c;
        const char close = (c == '{') ? '}' : ']';
        int depth = 0;
        bool in_str = false;
        bool esc = false;
        for (size_t i = start; i < s.size(); i++) {
            const char ch = s[i];
            if (in_str) {
                if (esc) {
                    esc = false;
                } else if (ch == '\\') {
                    esc = true;
                } else if (ch == '"') {
                    in_str = false;
                }
            } else if (ch == '"') {
                in_str = true;
            } else if (ch == open) {
                depth++;
            } else if (ch == close) {
                depth--;
                if (depth == 0) return i + 1;
            }
        }
        return s.size();
    }
    size_t i = start;
    while (i < s.size()) {
        const char ch = s[i];
        if (ch == ',' || ch == ']' || ch == '}' || json_ws_char(ch)) break;
        i++;
    }
    return i;
}

static std::optional<std::string> json_member_raw(const std::string& s, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = 0;
    while ((pos = s.find(needle, pos)) != std::string::npos) {
        size_t p = pos;
        while (p > 0 && json_ws_char(s[p - 1])) p--;
        const char prev = (p > 0) ? s[p - 1] : 0;
        if (prev == '{' || prev == ',') {
            const size_t colon = skip_json_ws(s, pos + needle.size());
            if (colon < s.size() && s[colon] == ':') {
                const size_t vs = skip_json_ws(s, colon + 1);
                if (vs < s.size()) {
                    return s.substr(vs, scan_json_value(s, vs) - vs);
                }
            }
        }
        pos += needle.size();
    }
    return std::nullopt;
}

static std::vector<std::string> json_array_elements(const std::string& arr) {
    std::vector<std::string> out;
    size_t i = skip_json_ws(arr, 0);
    if (i >= arr.size() || arr[i] != '[') return out;
    i = skip_json_ws(arr, i + 1);
    if (i < arr.size() && arr[i] == ']') return out;
    while (i < arr.size()) {
        const size_t ve = scan_json_value(arr, i);
        out.push_back(arr.substr(i, ve - i));
        i = skip_json_ws(arr, ve);
        if (i < arr.size() && arr[i] == ',') {
            i = skip_json_ws(arr, i + 1);
            continue;
        }
        break;
    }
    return out;
}

static std::string json_string_value(const std::string& raw) {
    const std::string* body = &raw;
    std::string inner;
    if (raw.size() >= 2 && raw.front() == '"' && raw.back() == '"') {
        inner = raw.substr(1, raw.size() - 2);
        body = &inner;
    }
    std::string out;
    out.reserve(body->size());
    for (size_t i = 0; i < body->size(); ++i) {
        char c = (*body)[i];
        if (c != '\\' || i + 1 >= body->size()) {
            out.push_back(c);
            continue;
        }
        const char e = (*body)[i + 1];
        switch (e) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            default: out.push_back(e); break;
        }
        ++i;
    }
    return out;
}

static std::wstring wpath(const std::string& s) {
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

static void write_file_binary(const std::string& path, const std::vector<uint8_t>& data) {
    HANDLE h = ::CreateFileW(wpath(path).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    ::WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    ::CloseHandle(h);
}

static void write_file_text(const std::string& path, const std::string& text) {
    write_file_binary(path, std::vector<uint8_t>(text.begin(), text.end()));
}

static std::string build_key_ini(const std::vector<uint8_t>& auth3, const std::vector<uint8_t>& seed1,
                                 const std::vector<uint8_t>& seed2, const std::vector<uint8_t>& base_key) {
    std::string inner = hex_lower(auth3);
    std::string outer = hex_lower(std::vector<uint8_t>(inner.begin(), inner.end()));
    return "[Nearby]\r\nAuth3=" + outer + "\r\nSeed1=" + hex_upper(seed1) + "\r\nSeed2=" +
           hex_upper(seed2) + "\r\nBaseKey=" + hex_upper(base_key) + "\r\n";
}

static void push_u16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

static void push_u32(std::vector<uint8_t>& b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

static void write_u16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFF);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

static void write_u32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFF);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    b[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    b[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

static void write_i32(std::vector<uint8_t>& b, size_t off, int32_t v) {
    write_u32(b, off, static_cast<uint32_t>(v));
}

static uint16_t read_u16(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint16_t>(static_cast<uint32_t>(b[off]) |
                                 (static_cast<uint32_t>(b[off + 1]) << 8));
}

static uint32_t read_u32(const std::vector<uint8_t>& b, size_t off) {
    return (static_cast<uint32_t>(b[off])) | (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) | (static_cast<uint32_t>(b[off + 3]) << 24);
}

static int32_t read_i32(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<int32_t>(read_u32(b, off));
}

static void write_section_header(std::vector<uint8_t>& img, size_t off, const std::string& name,
                                 uint32_t vsize, uint32_t va, uint32_t rsize, uint32_t rptr) {
    for (size_t i = 0; i < name.size() && i < 8; i++) img[off + i] = static_cast<uint8_t>(name[i]);
    write_u32(img, off + 8, vsize);
    write_u32(img, off + 12, va);
    write_u32(img, off + 16, rsize);
    write_u32(img, off + 20, rptr);
}

static void emit_movups_rip_rel(std::vector<uint8_t>& img, size_t raw_pos, uint32_t inst_rva,
                                uint32_t target_rva) {
    img[raw_pos] = 0x0F;
    img[raw_pos + 1] = 0x10;
    img[raw_pos + 2] = 0x05;
    write_i32(img, raw_pos + 3, static_cast<int32_t>(target_rva - (inst_rva + 7)));
}

static std::vector<uint8_t> build_synthetic_pe64(const std::vector<uint8_t>& seed1,
                                                 const std::vector<uint8_t>& seed2,
                                                 const std::vector<uint8_t>& base_key,
                                                 bool duplicate) {
    const uint32_t PE_OFFSET = 0x80;
    const uint32_t COFF_HEADER_SIZE = 20;
    const uint32_t OPTIONAL_HEADER_SIZE = 0xF0;
    const uint16_t SECTION_COUNT = 3;

    const uint32_t TEXT_VA = 0x1000, TEXT_RAW = 0x400, TEXT_SIZE = 0x200;
    const uint32_t RDATA_VA = 0x2000, RDATA_RAW = 0x600, RDATA_SIZE = 0x200;
    const uint32_t DATA_VA = 0x3000, DATA_RAW = 0x800, DATA_SIZE = 0x200;

    std::vector<uint8_t> img(0xA00, 0);
    img[0] = 'M';
    img[1] = 'Z';
    write_i32(img, 0x3C, static_cast<int32_t>(PE_OFFSET));
    img[PE_OFFSET] = 'P';
    img[PE_OFFSET + 1] = 'E';
    img[PE_OFFSET + 2] = 0;
    img[PE_OFFSET + 3] = 0;

    size_t coff = PE_OFFSET + 4;
    write_u16(img, coff, 0x8664);
    write_u16(img, coff + 2, SECTION_COUNT);
    write_u16(img, coff + 16, static_cast<uint16_t>(OPTIONAL_HEADER_SIZE));

    size_t opt = coff + COFF_HEADER_SIZE;
    write_u16(img, opt, 0x20B);
    size_t sec = opt + OPTIONAL_HEADER_SIZE;
    write_section_header(img, sec, ".text", TEXT_SIZE, TEXT_VA, TEXT_SIZE, TEXT_RAW);
    write_section_header(img, sec + 40, ".rdata", RDATA_SIZE, RDATA_VA, RDATA_SIZE, RDATA_RAW);
    write_section_header(img, sec + 80, ".data", DATA_SIZE, DATA_VA, DATA_SIZE, DATA_RAW);

    std::string base64 = base64_encode(base_key);
    size_t rdata_start = RDATA_RAW + 0x10;
    for (size_t i = 0; i < base64.size(); i++) img[rdata_start + i] = static_cast<uint8_t>(base64[i]);
    if (duplicate) {
        std::vector<uint8_t> other(16, 0x55);
        std::string dup = base64_encode(other);
        size_t dup_start = RDATA_RAW + 0x40;
        for (size_t i = 0; i < dup.size(); i++) img[dup_start + i] = static_cast<uint8_t>(dup[i]);
    }

    const uint32_t SEED2_DATA_OFFSET = 0x10;
    const uint32_t SEED1_DATA_OFFSET = 0x50;
    std::string seed2_hex = hex_upper(seed2);
    std::string seed1_hex = hex_upper(seed1);
    size_t seed2_pos = DATA_RAW + SEED2_DATA_OFFSET;
    for (size_t i = 0; i < 32; i++) img[seed2_pos + i] = static_cast<uint8_t>(seed2_hex[i]);
    size_t seed1_pos = DATA_RAW + SEED1_DATA_OFFSET;
    for (size_t i = 0; i < 32; i++) img[seed1_pos + i] = static_cast<uint8_t>(seed1_hex[i]);

    uint32_t seed1_rva = DATA_VA + SEED1_DATA_OFFSET;
    uint32_t seed2_rva = DATA_VA + SEED2_DATA_OFFSET;
    emit_movups_rip_rel(img, TEXT_RAW + 0x20, TEXT_VA + 0x20, seed1_rva);
    emit_movups_rip_rel(img, TEXT_RAW + 0x38, TEXT_VA + 0x38, seed2_rva);
    return img;
}

static std::vector<uint8_t> build_stored_zip(
    const std::vector<std::pair<std::string, std::vector<uint8_t>>>& entries) {
    std::vector<uint8_t> out;
    std::vector<uint32_t> offsets;
    for (const auto& [name, data] : entries) {
        offsets.push_back(static_cast<uint32_t>(out.size()));
        push_u32(out, 0x04034b50);           // local header signature
        push_u16(out, 20);                   // version needed
        push_u16(out, 0);                    // flags
        push_u16(out, 0);                    // method: stored
        push_u16(out, 0);                    // mod time
        push_u16(out, 0);                    // mod date
        push_u32(out, 0);                    // crc32 (ignored)
        push_u32(out, static_cast<uint32_t>(data.size()));
        push_u32(out, static_cast<uint32_t>(data.size()));
        push_u16(out, static_cast<uint16_t>(name.size()));
        push_u16(out, 0);                    // extra len
        out.insert(out.end(), name.begin(), name.end());
        out.insert(out.end(), data.begin(), data.end());
    }
    uint32_t cd_start = static_cast<uint32_t>(out.size());
    for (size_t i = 0; i < entries.size(); i++) {
        const std::string& name = entries[i].first;
        const std::vector<uint8_t>& data = entries[i].second;
        push_u32(out, 0x02014b50);           // central directory signature
        push_u16(out, 20);                   // version made by
        push_u16(out, 20);                   // version needed
        push_u16(out, 0);                    // flags
        push_u16(out, 0);                    // method
        push_u16(out, 0);                    // mod time
        push_u16(out, 0);                    // mod date
        push_u32(out, 0);                    // crc32
        push_u32(out, static_cast<uint32_t>(data.size()));
        push_u32(out, static_cast<uint32_t>(data.size()));
        push_u16(out, static_cast<uint16_t>(name.size()));
        push_u16(out, 0);                    // extra len
        push_u16(out, 0);                    // comment len
        push_u16(out, 0);                    // disk number start
        push_u16(out, 0);                    // internal attrs
        push_u32(out, 0);                    // external attrs
        push_u32(out, offsets[i]);           // local header offset
        out.insert(out.end(), name.begin(), name.end());
    }
    uint32_t cd_size = static_cast<uint32_t>(out.size() - cd_start);
    push_u32(out, 0x06054b50);               // EOCD signature
    push_u16(out, 0);
    push_u16(out, 0);
    push_u16(out, static_cast<uint16_t>(entries.size()));
    push_u16(out, static_cast<uint16_t>(entries.size()));
    push_u32(out, cd_size);
    push_u32(out, cd_start);
    push_u16(out, 0);                        // comment len
    return out;
}

// ---------------------------------------------------------------------------
// Protocol test helpers
// ---------------------------------------------------------------------------

static fenxiang::AuthKeyBundle synthetic_keys() {
    return fenxiang::AuthKeyBundle::create(
        decode_hex("0102030405060708090a0b0c0d0e0f10"),
        decode_hex("1112131415161718191a1b1c1d1e1f20"),
        decode_hex("2122232425262728292a2b2c2d2e2f30"),
        decode_hex("3132333435363738393a3b3c3d3e3f40"));
}

static std::vector<uint8_t> synthetic_sender8() {
    return decode_hex("0011223344556677");
}

static std::vector<uint8_t> synthetic_context32() {
    return decode_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
}

static std::vector<uint8_t> synthetic_seed16() {
    return decode_hex("202122232425262728292a2b2c2d2e2f");
}

static std::vector<uint8_t> summary6() {
    return decode_hex("010203040506");
}

static std::vector<uint8_t> synthetic_public() {
    std::vector<uint8_t> v(32);
    for (std::size_t i = 0; i < v.size(); i++) v[i] = static_cast<uint8_t>(i);
    return v;
}

static std::vector<uint8_t> plaintext_hello() {
    return decode_hex("68656c6c6f");
}

static void check_hex_eq(const char* expected, const std::vector<uint8_t>& actual,
                         const char* name) {
    check(hex_lower(actual) == expected, name);
}

static bool throws_protocol(fenxiang::protocol::ProtocolError::Kind kind,
                            const std::function<void()>& fn) {
    try {
        fn();
        return false;
    } catch (const fenxiang::protocol::ProtocolError& e) {
        return e.kind() == kind;
    } catch (...) {
        return false;
    }
}

static bool throws_argument(const std::function<void()>& fn) {
    try {
        fn();
        return false;
    } catch (const fenxiang::protocol::ProtocolError& e) {
        return e.is_argument_exception();
    } catch (...) {
        return false;
    }
}

static bool throws_ccmp(const std::function<void()>& fn) {
    try {
        fn();
        return false;
    } catch (const fenxiang::protocol::ProtocolError& e) {
        return e.kind() == fenxiang::protocol::ProtocolError::Kind::Ccmp ||
               e.kind() == fenxiang::protocol::ProtocolError::Kind::Incomplete ||
               e.kind() == fenxiang::protocol::ProtocolError::Kind::Unsupported;
    } catch (...) {
        return false;
    }
}

static bool throws_unsupported(const std::function<void()>& fn) {
    try {
        fn();
        return false;
    } catch (const fenxiang::protocol::ProtocolError& e) {
        return e.kind() == fenxiang::protocol::ProtocolError::Kind::Unsupported;
    } catch (...) {
        return false;
    }
}

static bool throws_modem(fenxiang::modem::ModemError::Kind kind,
                         const std::function<void()>& fn) {
    try {
        fn();
        return false;
    } catch (const fenxiang::modem::ModemError& e) {
        return e.kind() == kind;
    } catch (...) {
        return false;
    }
}

static bool throws_lan(fenxiang::lan::LanError::Kind kind,
                       const std::function<void()>& fn) {
    try {
        fn();
        return false;
    } catch (const fenxiang::lan::LanError& e) {
        return e.kind() == kind;
    } catch (...) {
        return false;
    }
}

// ---------------------------------------------------------------------------
// lan coap_discovery_codec test helpers
// ---------------------------------------------------------------------------

static std::string extract_payload_json(const std::vector<uint8_t>& packet) {
    std::string s(packet.begin(), packet.end());
    size_t idx = s.find("{\"deviceId\"");
    return (idx == std::string::npos) ? std::string() : s.substr(idx);
}

static std::vector<uint8_t> build_raw_coap_packet(const std::string& json) {
    std::vector<uint8_t> datagram;
    datagram.reserve(5 + json.size());
    datagram.push_back(0x50);
    datagram.push_back(0x02);
    datagram.push_back(0x00);
    datagram.push_back(0x01);
    datagram.push_back(0xFF);
    datagram.insert(datagram.end(), json.begin(), json.end());
    return datagram;
}

// ---------------------------------------------------------------------------
// p2p_codec / socket_exchange / handshake test helpers
// ---------------------------------------------------------------------------

static std::vector<uint8_t> synthetic_ssid() {
    return decode_hex("53796e746865746963476f4964");  // "SyntheticGoId"
}

static std::vector<uint8_t> synthetic_passphrase() {
    return decode_hex("5061737331323334");  // "Pass1234"
}

static std::vector<uint8_t> synthetic_mac6() {
    return decode_hex("001122334455");
}

static std::vector<uint8_t> cmd_tag() {
    return decode_hex("445443503a436d64");  // "DTCP:Cmd"
}

static std::vector<uint8_t> data_tag() {
    return decode_hex("445443503a44617461");  // "DTCP:Data"
}

static std::vector<uint8_t> local_summary6() {
    return decode_hex("001122334455");
}

static std::vector<uint8_t> peer_summary6() {
    return decode_hex("66778899aabb");
}

static std::vector<uint8_t> initiator_summary() {
    return decode_hex("010203040506");
}

static std::vector<uint8_t> responder_summary() {
    return decode_hex("0a0b0c0d0e0f");
}

static void append_ea(std::vector<uint8_t>& out, int value) {
    std::vector<uint8_t> e = fenxiang::protocol::encode_ea(value);
    out.insert(out.end(), e.begin(), e.end());
}

static std::vector<uint8_t> plaintext_control(
    int header, const std::vector<fenxiang::protocol::CcmpFrame>& frames) {
    using namespace fenxiang::protocol;
    std::vector<uint8_t> payload = join_frames(frames);
    return encode_control_frame(CcmpControlFrame(header, CcmpFrame(0, {}), std::move(payload)));
}

static std::vector<uint8_t> result_body(int result_code, int second, int third,
                                        const std::vector<uint8_t>& tag,
                                        const std::vector<int>& tail) {
    std::vector<uint8_t> body;
    append_ea(body, result_code);
    append_ea(body, second);
    append_ea(body, third);
    append_ea(body, 1);
    append_ea(body, static_cast<int>(tag.size()));
    body.insert(body.end(), tag.begin(), tag.end());
    for (int v : tail) append_ea(body, v);
    return fenxiang::protocol::encode_frame(fenxiang::protocol::CcmpFrame(4, std::move(body)));
}

static std::vector<uint8_t> plaintext_result_packet(int header, int result_code, int second,
                                                    int third, const std::vector<uint8_t>& tag,
                                                    const std::vector<int>& tail) {
    using namespace fenxiang::protocol;
    std::vector<uint8_t> plain = result_body(result_code, second, third, tag, tail);
    return encode_control_frame(CcmpControlFrame(header, CcmpFrame(0, {}), std::move(plain)));
}

static std::vector<uint8_t> mode_two_result_packet(int header, int result_code, int second,
                                                   int third, const std::vector<uint8_t>& tag,
                                                   const std::vector<int>& tail) {
    std::vector<uint8_t> plain = result_body(result_code, second, third, tag, tail);
    return fenxiang::protocol::encode_mode_two_control(plain, synthetic_context32(),
                                                       synthetic_seed16(), header);
}

static std::vector<uint8_t> phone_request_body() {
    std::vector<uint8_t> body;
    append_ea(body, 3);
    append_ea(body, 1);
    append_ea(body, static_cast<int>(cmd_tag().size()));
    std::vector<uint8_t> tag = cmd_tag();
    body.insert(body.end(), tag.begin(), tag.end());
    std::vector<uint8_t> tail = decode_hex("81818182");
    body.insert(body.end(), tail.begin(), tail.end());
    return body;
}

struct TestKeyPair {
    std::vector<uint8_t> priv_der;
    std::vector<uint8_t> pub_der;
    std::string sha;
};

static TestKeyPair make_keypair() {
    std::string dir = temp_dir("hs-key-" + std::to_string(::GetCurrentProcessId()));
    std::error_code ec;
    fs::remove_all(fs::path(dir), ec);
    fenxiang::LocalIdentityStore id = fenxiang::LocalIdentityStore::load_or_create(dir);
    TestKeyPair kp;
    kp.priv_der = id.private_pkcs8();
    kp.pub_der = id.public_spki();
    kp.sha = id.public_key_sha256_hex();
    fs::remove_all(fs::path(dir), ec);
    return kp;
}

static const TestKeyPair& initiator_keys() {
    static TestKeyPair kp = make_keypair();
    return kp;
}

static const TestKeyPair& responder_keys() {
    static TestKeyPair kp = make_keypair();
    return kp;
}

static std::vector<fenxiang::protocol::PreviewFile> multi_file_batch() {
    using fenxiang::protocol::PreviewFile;
    return {
        PreviewFile{1, utf8_bytes("测试文件A.bin"), utf8_bytes("/sdcard/A/测试文件A.bin"), 0},
        PreviewFile{2, utf8_bytes("中文名字.txt"), utf8_bytes("/sdcard/B/中文名字.txt"), 1048576},
        PreviewFile{3, utf8_bytes("plain.dat"), utf8_bytes("/sdcard/C/plain.dat"), 42},
    };
}


int main() {
    try {
    // 1. defaults()
    {
        fenxiang::AppConfig c = fenxiang::AppConfig::defaults();
        std::string expected_save =
            join(join(env_utf8("USERPROFILE"), "Downloads"), "Fenxiang");
        check(c.save_directory == expected_save, "defaults.save_directory == USERPROFILE/Downloads/Fenxiang");
        check(!c.device_name.empty(), "defaults.device_name non-empty");
        check(c.device_name.size() <= 24, "defaults.device_name <= 24 utf-8 bytes");
        check(c.auto_start == false, "defaults.auto_start == false");
        check(!c.auth3_key_path.has_value(), "defaults.auth3_key_path == none");
        check(c.peer_policy == "open", "defaults.peer_policy == open");
        check(c.auto_accept_inbound == true, "defaults.auto_accept_inbound == true");
        check(c.single_broadcast_prefer_lan == false, "defaults.single_broadcast_prefer_lan == false");
        check(c.shell_context_menu == true, "defaults.shell_context_menu == true");
        check(c.close_to_tray == true, "defaults.close_to_tray == true");
        check(!c.skipped_update_version.has_value(), "defaults.skipped_update_version == none");
    }

    // 2. legacy JSON with comments/trailing commas and missing closeToTray
    {
        fs::path dir = fs::path(fenxiang::AppConfigStore::default_app_data_dir());
        (void)dir;
        std::string json =
            "{\n"
            "  // legacy config\n"
            "  /* block comment */\n"
            "  \"deviceName\": \"MyDevice\",\n"
            "  \"autoStart\": true,\n"
            "  \"saveDirectory\": \"C:\\\\Fenxiang\\\\Saved\",\n"
            "}";
        fenxiang::AppConfigStore store(temp_dir("legacy"));
        // Write the legacy JSON manually and load it.
        std::wstring cfg_w;
        {
            int n = ::MultiByteToWideChar(CP_UTF8, 0, store.config_path.data(),
                                          static_cast<int>(store.config_path.size()), nullptr, 0);
            cfg_w.resize(static_cast<size_t>(n));
            ::MultiByteToWideChar(CP_UTF8, 0, store.config_path.data(),
                                  static_cast<int>(store.config_path.size()), cfg_w.data(), n);
        }
        std::error_code ec;
        fs::create_directories(fs::path(store.app_data_dir), ec);
        {
            HANDLE h = ::CreateFileW(cfg_w.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                     FILE_ATTRIBUTE_NORMAL, nullptr);
            DWORD written = 0;
            ::WriteFile(h, json.data(), static_cast<DWORD>(json.size()), &written, nullptr);
            ::CloseHandle(h);
        }
        fenxiang::AppConfig c = store.load();
        check(c.close_to_tray == true, "legacy closeToTray missing -> true");
        check(c.device_name == "MyDevice", "legacy deviceName parsed");
        check(c.auto_start == true, "legacy autoStart parsed");
        check(c.save_directory == "C:\\Fenxiang\\Saved", "legacy saveDirectory parsed (escaped backslashes)");
    }

    // 3. sanitize_device_name
    {
        using fenxiang::AppConfig;
        std::string raw = "  He\tllo\r\n  World   ";
        std::string s = AppConfig::sanitize_device_name(raw, 24);
        check(s == "Hello World", "sanitize collapses whitespace/control");

        std::string cjk;
        for (int i = 0; i < 50; i++) cjk += "\xE6\xB1\x89";  // 汉
        std::string scjk = AppConfig::sanitize_device_name(cjk, 10);
        check(scjk.size() <= 10, "sanitize cjk <= 10 bytes");
        check(scjk == "\xE6\xB1\x89\xE6\xB1\x89\xE6\xB1\x89", "sanitize cjk truncates at code-point boundary");

        check(AppConfig::sanitize_device_name("   ", 24) == "Fenxiang", "sanitize blank -> Fenxiang");
        check(AppConfig::sanitize_device_name("", 24) == "Fenxiang", "sanitize empty -> Fenxiang");

        // 24-byte ASCII boundary
        std::string ascii24 = AppConfig::sanitize_device_name(std::string(30, 'a'), 24);
        check(ascii24.size() == 24 && ascii24 == std::string(24, 'a'), "sanitize ascii truncates to 24 bytes");
    }

    // 4. atomic save / reload round trip
    {
        std::string dir = temp_dir("roundtrip");
        fenxiang::AppConfigStore store(dir);
        fenxiang::AppConfig original = fenxiang::AppConfig::defaults();
        original.save_directory = join(dir, "Saved");
        original.device_name = "TestDevice";
        original.auto_start = true;
        original.auth3_key_path = std::string("example\\share.key");
        original.peer_policy = "pinned";
        original.auto_accept_inbound = false;
        original.close_to_tray = false;
        original.skipped_update_version = std::string("0.4.9");
        original.update_mirror_prefix = std::string("https://gh-proxy.com/");

        check(store.save(original), "save returns true");
        std::error_code ec;
        check(fs::exists(fs::path(store.config_path), ec), "config.json exists after save");

        // No leftover temp files.
        bool leftover = false;
        for (auto& entry : fs::directory_iterator(fs::path(dir), ec)) {
            if (entry.path().filename().string().find(".tmp-") != std::string::npos) leftover = true;
        }
        check(!leftover, "no .tmp- leftover files");

        fenxiang::AppConfig reloaded = store.load();
        check(reloaded.save_directory == original.save_directory, "roundtrip save_directory");
        check(reloaded.device_name == original.device_name, "roundtrip device_name");
        check(reloaded.auto_start == original.auto_start, "roundtrip auto_start");
        check(reloaded.auth3_key_path == original.auth3_key_path, "roundtrip auth3_key_path");
        check(reloaded.peer_policy == original.peer_policy, "roundtrip peer_policy");
        check(reloaded.auto_accept_inbound == original.auto_accept_inbound, "roundtrip auto_accept_inbound");
        check(reloaded.close_to_tray == original.close_to_tray, "roundtrip close_to_tray");
        check(reloaded.skipped_update_version == original.skipped_update_version, "roundtrip skipped_update_version");
        check(reloaded.update_mirror_prefix == original.update_mirror_prefix, "roundtrip update_mirror_prefix");
    }

    // 5. SharedDataPaths resolution
    {
        using fenxiang::SharedDataPaths;
        std::string root = temp_dir("shared");
        std::error_code ec;
        fs::create_directories(fs::path(root), ec);

        check(SharedDataPaths::config_path(root) == join(root, "config.json"), "config_path resolves");
        check(SharedDataPaths::auth_directory(root) == join(root, "auth"), "auth_directory resolves");
        check(SharedDataPaths::auth_key_path(root) == join(join(root, "auth"), "share.key"), "auth_key_path resolves");
        check(SharedDataPaths::keys_directory(root) == join(root, "keys"), "keys_directory resolves");
        check(SharedDataPaths::ipc_path(root) == join(root, "ipc.json"), "ipc_path resolves");
        check(SharedDataPaths::service_log_path(root) == join(root, "service.log"), "service_log_path resolves");
        check(SharedDataPaths::modem_trust_path(root) == join(root, "modem_trust.json"), "modem_trust_path resolves");

        std::string created = SharedDataPaths::ensure_created(join(root, "created"));
        check(fs::is_directory(fs::path(join(created, "auth")), ec), "ensure_created creates auth");
        check(fs::is_directory(fs::path(join(created, "keys")), ec), "ensure_created creates keys");

        std::string prog = SharedDataPaths::default_program_data_dir();
        std::string programdata = env_utf8("PROGRAMDATA");
        check(prog.size() >= programdata.size() && prog.rfind(programdata, 0) == 0,
              "default_program_data_dir under PROGRAMDATA");
        check(prog.size() >= 8 && prog.substr(prog.size() - 8) == "Fenxiang", "default_program_data_dir ends with Fenxiang");

        std::string udir = SharedDataPaths::default_user_data_dir();
        std::string local = env_utf8("LOCALAPPDATA");
        check(udir.size() >= local.size() && udir.rfind(local, 0) == 0,
              "default_user_data_dir under LOCALAPPDATA");
        check(udir.size() >= 8 && udir.substr(udir.size() - 8) == "Fenxiang", "default_user_data_dir ends with Fenxiang");

        // Invalid relative path must be rejected.
        bool threw = false;
        try {
            (void)SharedDataPaths::config_path("relative-dir");
        } catch (const fenxiang::SharedDataError&) {
            threw = true;
        }
        check(threw, "relative path rejected");
    }

    // 6. identity: first run generates RSA-3072 and persists standard DER
    {
        std::string dir = temp_dir("identity");
        std::error_code ec;
        fs::remove_all(fs::path(dir), ec);
        {
            fenxiang::LocalIdentityStore id = fenxiang::LocalIdentityStore::load_or_create(dir);
            check(fs::exists(fs::path(id.private_path()), ec), "identity private file exists");
            check(fs::exists(fs::path(id.public_path()), ec), "identity public file exists");
            check(!id.private_pkcs8().empty(), "identity private_pkcs8 non-empty");
            check(!id.public_spki().empty(), "identity public_spki non-empty");
            check(id.private_pkcs8().size() > 1000, "identity private DER is RSA-3072 sized");
            check(id.public_spki().size() > 200, "identity public DER is RSA-3072 sized");
            check(id.public_key_sha256_hex().size() == 64, "identity fingerprint is 64 hex chars");
            bool lower = true;
            for (char c : id.public_key_sha256_hex()) {
                if (c >= 'A' && c <= 'F') lower = false;
            }
            check(lower, "identity fingerprint is lowercase");

            // Second load must be byte-for-byte consistent.
            fenxiang::LocalIdentityStore id2 = fenxiang::LocalIdentityStore::load_or_create(dir);
            check(id2.private_pkcs8() == id.private_pkcs8(), "identity second load private identical");
            check(id2.public_spki() == id.public_spki(), "identity second load public identical");
            check(id2.public_key_sha256_hex() == id.public_key_sha256_hex(),
                  "identity second load fingerprint identical");
        }
        fs::remove_all(fs::path(dir), ec);
    }

    // 7. startup managers (isolated HKCU test keys, cleaned up afterwards)
    {
        DWORD pid = ::GetCurrentProcessId();
        std::string run_key = "Software\\FenxiangTest\\AutoStart_" + std::to_string(pid);
        std::string menu_key = "Software\\FenxiangTest\\ContextMenu_" + std::to_string(pid);

        {
            fenxiang::AutoStartManager as(HKEY_CURRENT_USER, run_key);
            check(!as.is_enabled(), "autostart initially disabled");
            as.enable("C:\\Apps\\Fenxiang.App.exe");
            check(as.is_enabled(), "autostart enabled");
            as.disable();
            check(!as.is_enabled(), "autostart disabled");
        }

        {
            fenxiang::ContextMenuManager cm(HKEY_CURRENT_USER, menu_key);
            check(!cm.is_enabled(), "context menu initially disabled");
            cm.enable("C:\\Apps\\Fenxiang.App.exe");
            check(cm.is_enabled(), "context menu enabled");
            cm.disable();
            check(!cm.is_enabled(), "context menu disabled");
        }

        std::wstring run_w = L"Software\\FenxiangTest\\AutoStart_" + std::to_wstring(pid);
        std::wstring menu_w = L"Software\\FenxiangTest\\ContextMenu_" + std::to_wstring(pid);
        ::RegDeleteTreeW(HKEY_CURRENT_USER, run_w.c_str());
        ::RegDeleteTreeW(HKEY_CURRENT_USER, menu_w.c_str());
    }

    // 8. update: Version parsing and comparison
    {
        using fenxiang::Version;
        using fenxiang::ReleaseUpdateClient;
        check(ReleaseUpdateClient::try_parse_semver(std::string("v0.5.0")) == Version{0, 5, 0},
              "semver v0.5.0");
        check(ReleaseUpdateClient::try_parse_semver(std::string("0.5.0-beta.1")) == Version{0, 5, 0},
              "semver 0.5.0-beta.1");
        check(ReleaseUpdateClient::try_parse_semver(std::string("0.10.0+abc123")) == Version{0, 10, 0},
              "semver 0.10.0+abc123");
        check(!ReleaseUpdateClient::try_parse_semver(std::string("abc")).has_value(), "semver invalid abc");
        check(!ReleaseUpdateClient::try_parse_semver(std::nullopt).has_value(), "semver none");
        check(Version{0, 10, 0} > Version{0, 3, 9}, "version compare numeric ordering");
        check(!(Version{0, 5, 0} > Version{0, 5, 0}), "version equal not greater");
    }

    // 9. update: JSON parsing and asset selection
    {
        using namespace fenxiang;
        auto release_json = [](const std::string& tag, const std::optional<std::string>& name,
                               const std::optional<std::string>& body,
                               const std::optional<std::string>& html, bool draft, bool prerelease,
                               const std::vector<std::pair<std::string, std::string>>& assets) {
            std::string s = "{";
            s += "\"tag_name\": \"" + tag + "\",";
            s += "\"name\": " + (name ? ("\"" + *name + "\"") : std::string("null")) + ",";
            s += "\"body\": " + (body ? ("\"" + *body + "\"") : std::string("null")) + ",";
            s += "\"html_url\": " + (html ? ("\"" + *html + "\"") : std::string("null")) + ",";
            s += "\"draft\": " + std::string(draft ? "true" : "false") + ",";
            s += "\"prerelease\": " + std::string(prerelease ? "true" : "false") + ",";
            s += "\"assets\": [";
            for (size_t i = 0; i < assets.size(); i++) {
                if (i) s += ",";
                s += "{\"name\": \"" + assets[i].first + "\", \"browser_download_url\": \"" +
                     assets[i].second + "\", \"size\": 1024}";
            }
            s += "]}";
            return s;
        };

        // Asset selection prefers the Fdd variant.
        {
            std::string json = release_json(
                "v0.4.0", std::string("Fenxiang 0.4.0"), std::string("notes"),
                std::string("https://github.com/ahuaiab/fenxiang/releases/tag/v0.4.0"), false, false,
                {{"SHA256SUMS.txt",
                  "https://github.com/ahuaiab/fenxiang/releases/download/v0.4.0/SHA256SUMS.txt"},
                 {"Fenxiang-0.4.0-win-x64-standalone.exe",
                  "https://github.com/ahuaiab/fenxiang/releases/download/v0.4.0/Fenxiang-0.4.0-win-x64-standalone.exe"},
                 {"Fenxiang-0.4.0-win-x64-fdd.exe",
                  "https://github.com/ahuaiab/fenxiang/releases/download/v0.4.0/Fenxiang-0.4.0-win-x64-fdd.exe"}});
            auto info = ReleaseUpdateClient::parse_latest_release_json(json, PublishVariant::Fdd);
            check(info.has_value(), "parse release fdd has value");
            if (info) {
                check(info->asset_name == "Fenxiang-0.4.0-win-x64-fdd.exe", "asset prefers fdd");
                check(info->version == Version{0, 4, 0}, "release version 0.4.0");
                check(info->asset_size_bytes == 1024, "asset size parsed");
            }
        }

        // Draft and prerelease releases are skipped (no formal release).
        {
            std::string json = release_json(
                "v0.4.0", std::nullopt, std::nullopt, std::nullopt, true, false,
                {{"Fenxiang-0.4.0-win-x64-fdd.exe",
                  "https://github.com/ahuaiab/fenxiang/releases/download/v0.4.0/Fenxiang-0.4.0-win-x64-fdd.exe"}});
            check(!ReleaseUpdateClient::parse_latest_release_json(json, PublishVariant::Fdd).has_value(),
                  "draft release skipped");
        }
        {
            std::string json = release_json(
                "v0.4.0", std::nullopt, std::nullopt, std::nullopt, false, true,
                {{"Fenxiang-0.4.0-win-x64-fdd.exe",
                  "https://github.com/ahuaiab/fenxiang/releases/download/v0.4.0/Fenxiang-0.4.0-win-x64-fdd.exe"}});
            check(!ReleaseUpdateClient::parse_latest_release_json(json, PublishVariant::Fdd).has_value(),
                  "prerelease release skipped");
        }
    }

    // 10. update: check_latest with an injected mock HTTP client
    {
        using namespace fenxiang;
        auto release_json = [](const std::string& tag, const std::string& asset) {
            return std::string("{") + "\"tag_name\": \"" + tag + "\"," +
                   "\"name\": null," + "\"body\": null," + "\"html_url\": null," +
                   "\"draft\": false," + "\"prerelease\": false," + "\"assets\": [" +
                   "{\"name\": \"" + asset +
                   "\", \"browser_download_url\": \"https://github.com/ahuaiab/fenxiang/releases/download/" +
                   tag + "/" + asset + "\", \"size\": 2048}" + "]}";
        };

        // New version.
        {
            std::string json = release_json("v0.6.0", "Fenxiang-0.6.0-win-x64-fdd.exe");
            HttpGetFn mock = [&](const std::string&, const std::optional<std::string>&,
                                 const std::optional<std::string>&) -> HttpResult {
                HttpResponseData d;
                d.bytes.assign(json.begin(), json.end());
                return d;
            };
            auto res = ReleaseUpdateClient::check_latest(mock, Version{0, 5, 0}, PublishVariant::Fdd,
                                                         std::nullopt);
            check(res.has_update, "check_latest reports new version");
            check(res.latest.has_value() && res.latest->version == Version{0, 6, 0},
                  "check_latest latest 0.6.0");

            // Mirror prefix normalization, application, fallback, and SHA-256 helpers.
            check(ReleaseUpdateClient::normalize_mirror_prefix(std::string("  https://gh-proxy.com  ")) ==
                      std::optional<std::string>{"https://gh-proxy.com/"},
                  "normalize_mirror_prefix appends trailing slash");
            check(!ReleaseUpdateClient::normalize_mirror_prefix(std::string("ftp://bad")).has_value(),
                  "normalize_mirror_prefix rejects non-http scheme");
            check(ReleaseUpdateClient::apply_mirror_prefix("https://github.com/a/b.zip",
                                                           std::string("https://mirror.example")) ==
                      "https://mirror.example/https://github.com/a/b.zip",
                  "apply_mirror_prefix prepends normalized prefix");

            std::vector<std::string> requested_urls;
            HttpGetFn fallback_mock = [&](const std::string& req_url, const std::optional<std::string>&,
                                          const std::optional<std::string>&) -> HttpResult {
                requested_urls.push_back(req_url);
                if (req_url.rfind("https://mirror.example/", 0) == 0) {
                    return UpdateTransportError{UpdateTransportErrorKind::Network, "mirror down"};
                }
                HttpResponseData d;
                d.bytes.assign(json.begin(), json.end());
                return d;
            };
            auto fb_res = ReleaseUpdateClient::check_latest(
                fallback_mock, Version{0, 5, 0}, PublishVariant::Fdd, std::nullopt,
                std::string("https://mirror.example"));
            check(fb_res.has_update && requested_urls.size() == 2 &&
                      requested_urls[0].rfind("https://mirror.example/", 0) == 0 &&
                      requested_urls[1] == ReleaseUpdateClient::DEFAULT_LATEST_RELEASE_API_URL,
                  "check_latest falls back to direct URL when mirror fails");

            const std::string sums =
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.zip\n"
                "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef *fenxiang-v0.6.4-win-x64.zip\n";
            check(ReleaseUpdateClient::parse_sha256_for_asset(sums, "fenxiang-v0.6.4-win-x64.zip") ==
                      std::optional<std::string>{
                          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
                  "parse_sha256_for_asset parses lowercase hash");
            {
                const std::string sha_dir = temp_dir("update-sha256");
                std::error_code ec;
                fs::create_directories(fs::path(wpath(sha_dir)), ec);
                const std::string empty_file = join(sha_dir, "empty.bin");
                {
                    std::ofstream ofs(fs::path(wpath(empty_file)), std::ios::binary);
                }
                check(ReleaseUpdateClient::compute_file_sha256_hex(empty_file) ==
                          std::optional<std::string>{
                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
                      "compute_file_sha256_hex matches empty SHA-256");
            }
        }

        // Already latest (equal version).
        {
            std::string json = release_json("v0.5.0", "Fenxiang-0.5.0-win-x64-fdd.exe");
            HttpGetFn mock = [&](const std::string&, const std::optional<std::string>&,
                                 const std::optional<std::string>&) -> HttpResult {
                HttpResponseData d;
                d.bytes.assign(json.begin(), json.end());
                return d;
            };
            auto res = ReleaseUpdateClient::check_latest(mock, Version{0, 5, 0}, PublishVariant::Fdd,
                                                         std::nullopt);
            check(!res.has_update, "check_latest already latest no update");
        }

        // Older release is skipped (no downgrade).
        {
            std::string json = release_json("v0.4.0", "Fenxiang-0.4.0-win-x64-fdd.exe");
            HttpGetFn mock = [&](const std::string&, const std::optional<std::string>&,
                                 const std::optional<std::string>&) -> HttpResult {
                HttpResponseData d;
                d.bytes.assign(json.begin(), json.end());
                return d;
            };
            auto res = ReleaseUpdateClient::check_latest(mock, Version{0, 5, 0}, PublishVariant::Fdd,
                                                         std::nullopt);
            check(!res.has_update, "check_latest older release skipped");
        }

        // Transport timeout maps to a user-facing message.
        {
            HttpGetFn mock = [](const std::string&, const std::optional<std::string>&,
                                const std::optional<std::string>&) -> HttpResult {
                return UpdateTransportError{UpdateTransportErrorKind::Timeout, "timeout", 0};
            };
            auto res = ReleaseUpdateClient::check_latest(mock, Version{0, 5, 0}, PublishVariant::Fdd,
                                                         std::nullopt);
            check(!res.has_update, "check_latest timeout no update");
            check(res.error_message.has_value() && !res.error_message->empty(),
                  "check_latest timeout message");
        }
    }

    // 11. auth: key bundle load / save / validation
    {
        std::vector<uint8_t> a3 = decode_hex("0102030405060708090a0b0c0d0e0f10");
        std::vector<uint8_t> s1 = decode_hex("1112131415161718191a1b1c1d1e1f20");
        std::vector<uint8_t> s2 = decode_hex("2122232425262728292a2b2c2d2e2f30");
        std::vector<uint8_t> bk = decode_hex("3132333435363738393a3b3c3d3e3f40");

        std::string dir = temp_dir("auth-load");
        std::error_code ec;
        fs::remove_all(fs::path(dir), ec);
        fs::create_directories(fs::path(dir), ec);

        std::string ini = build_key_ini(a3, s1, s2, bk);
        std::string key_path = join(dir, "share.key");
        write_file_text(key_path, ini);

        fenxiang::AuthKeyBundle bundle = fenxiang::AuthKeyLoader::load_key_bundle(key_path);
        check(bundle.auth3 == a3, "auth load auth3 round trip");
        check(bundle.seed1 == s1, "auth load seed1 round trip");
        check(bundle.seed2 == s2, "auth load seed2 round trip");
        check(bundle.base_key == bk, "auth load base_key round trip");

        // UTF-8 BOM tolerance.
        write_file_text(key_path, "\xEF\xBB\xBF" + ini);
        fenxiang::AuthKeyBundle bom = fenxiang::AuthKeyLoader::load_key_bundle(key_path);
        check(bom.auth3 == a3, "auth load tolerates UTF-8 BOM");
        check(bom.base_key == bk, "auth load BOM base_key");
    }

    // 12. auth: hex / base64 / compatible Auth3 decoding
    {
        std::vector<uint8_t> a3 = decode_hex("0102030405060708090a0b0c0d0e0f10");
        check(fenxiang::AuthKeyLoader::parse_auth3_hex("0102030405060708090a0b0c0d0e0f10") == a3,
              "auth parse_auth3_hex");
        std::string b64 = base64_encode(a3);  // 24 chars ending "=="
        check(fenxiang::AuthKeyLoader::parse_auth3_base64(b64) == a3, "auth parse_auth3_base64");
        std::string inner = hex_lower(a3);
        std::string outer = hex_lower(std::vector<uint8_t>(inner.begin(), inner.end()));
        check(fenxiang::AuthKeyLoader::parse_auth3_compatible(outer) == a3,
              "auth parse_auth3_compatible");
        check(!fenxiang::AuthKeyLoader::parse_auth3_hex("zz").has_value(), "auth invalid hex rejected");
        check(!fenxiang::AuthKeyLoader::parse_auth3_base64("!!!!").has_value(),
              "auth invalid base64 rejected");
    }

    // 13. auth: invalid key files are rejected
    {
        std::string dir = temp_dir("auth-invalid");
        std::error_code ec;
        fs::remove_all(fs::path(dir), ec);
        fs::create_directories(fs::path(dir), ec);

        std::string p1 = join(dir, "bad-auth3.key");
        write_file_text(p1, "[Nearby]\r\nAuth3=zzzz-not-hex\r\nSeed1=1112131415161718191a1b1c1d1e1f20\r\n"
                            "Seed2=2122232425262728292a2b2c2d2e2f30\r\nBaseKey=3132333435363738393a3b3c3d3e3f40\r\n");
        bool threw = false;
        try { (void)fenxiang::AuthKeyLoader::load_key_bundle(p1); }
        catch (const fenxiang::AuthError&) { threw = true; }
        check(threw, "auth rejects invalid Auth3 hex");

        std::string p2 = join(dir, "missing-seed.key");
        write_file_text(p2, "[Nearby]\r\nAuth3=3031303230333034303530363037303830393061306230633064306530663130\r\n"
                            "Seed2=2122232425262728292a2b2c2d2e2f30\r\nBaseKey=3132333435363738393a3b3c3d3e3f40\r\n");
        threw = false;
        try { (void)fenxiang::AuthKeyLoader::load_key_bundle(p2); }
        catch (const fenxiang::AuthError&) { threw = true; }
        check(threw, "auth rejects missing Seed1");

        std::string p3 = join(dir, "missing-section.key");
        write_file_text(p3, "[Other]\r\nAuth3=00\r\n");
        threw = false;
        try { (void)fenxiang::AuthKeyLoader::load_key_bundle(p3); }
        catch (const fenxiang::AuthError&) { threw = true; }
        check(threw, "auth rejects missing [Nearby] section");
    }

    // 14. auth: save / has_key / exists round trip
    {
        std::vector<uint8_t> a3 = decode_hex("0102030405060708090a0b0c0d0e0f10");
        std::vector<uint8_t> s1 = decode_hex("1112131415161718191a1b1c1d1e1f20");
        std::vector<uint8_t> s2 = decode_hex("2122232425262728292a2b2c2d2e2f30");
        std::vector<uint8_t> bk = decode_hex("3132333435363738393a3b3c3d3e3f40");
        fenxiang::AuthKeyBundle bundle = fenxiang::AuthKeyBundle::create(a3, s1, s2, bk);

        std::string dir = temp_dir("auth-save");
        std::error_code ec;
        fs::remove_all(fs::path(dir), ec);
        fs::create_directories(fs::path(dir), ec);

        std::string written = fenxiang::AuthKeyLoader::save_key_bundle(bundle, dir);
        check(fs::exists(fs::path(written), ec), "auth save_key_bundle writes share.key");
        check(fenxiang::AuthKeyLoader::exists(written), "auth exists()");
        check(fenxiang::AuthKeyLoader::has_key(dir), "auth has_key()");
        fenxiang::AuthKeyBundle reloaded = fenxiang::AuthKeyLoader::load_key_bundle(written);
        check(reloaded.auth3 == a3, "auth save/load auth3 round trip");
    }

    // 15. auth: extract derivation from a synthetic PE64
    {
        std::vector<uint8_t> s1 = decode_hex("1112131415161718191a1b1c1d1e1f20");
        std::vector<uint8_t> s2 = decode_hex("2122232425262728292a2b2c2d2e2f30");
        std::vector<uint8_t> bk = decode_hex("3132333435363738393a3b3c3d3e3f40");
        std::vector<uint8_t> pe = build_synthetic_pe64(s1, s2, bk, false);
        fenxiang::LocalKeyExtractor::Derivation d =
            fenxiang::LocalKeyExtractor::extract_derivation_from_pe64(pe);
        check(d.seed1 == s1, "extract PE64 seed1");
        check(d.seed2 == s2, "extract PE64 seed2");
        check(d.base_key == bk, "extract PE64 base_key");

        std::vector<uint8_t> dup = build_synthetic_pe64(s1, s2, bk, true);
        bool threw = false;
        try { (void)fenxiang::LocalKeyExtractor::extract_derivation_from_pe64(dup); }
        catch (const fenxiang::AuthError&) { threw = true; }
        check(threw, "extract PE64 rejects duplicate base key");
    }

    // 16. auth: extract from a stored ZIP archive and round trip
    {
        std::vector<uint8_t> a3 = decode_hex("0102030405060708090a0b0c0d0e0f10");
        std::vector<uint8_t> s1 = decode_hex("1112131415161718191a1b1c1d1e1f20");
        std::vector<uint8_t> s2 = decode_hex("2122232425262728292a2b2c2d2e2f30");
        std::vector<uint8_t> bk = decode_hex("3132333435363738393a3b3c3d3e3f40");

        std::string inner = hex_lower(a3);
        std::string outer = hex_lower(std::vector<uint8_t>(inner.begin(), inner.end()));
        std::string auth3_ini = "[Nearby]\r\nAuth3=" + outer + "\r\n";
        std::vector<uint8_t> pe = build_synthetic_pe64(s1, s2, bk, false);

        std::string dir = temp_dir("auth-zip");
        std::error_code ec;
        fs::remove_all(fs::path(dir), ec);
        fs::create_directories(fs::path(dir), ec);

        std::vector<uint8_t> zip = build_stored_zip({
            {"auth.key", std::vector<uint8_t>(auth3_ini.begin(), auth3_ini.end())},
            {"plugins/Nearby.dll", pe},
        });
        std::string zip_path = join(dir, "installer.zip");
        write_file_binary(zip_path, zip);

        std::string app_data = join(dir, "appdata");
        std::string written =
            fenxiang::LocalKeyExtractor::import_from_archive_or_installer(zip_path, app_data);
        check(fs::exists(fs::path(written), ec), "extract zip writes share.key");
        fenxiang::AuthKeyBundle bundle = fenxiang::AuthKeyLoader::load_key_bundle(written);
        check(bundle.auth3 == a3, "extract zip auth3");
        check(bundle.seed1 == s1, "extract zip seed1");
        check(bundle.seed2 == s2, "extract zip seed2");
        check(bundle.base_key == bk, "extract zip base_key");
    }

    // 17. ipc: request / response / modem JSON codec round trip
    {
        fenxiang::ServiceIpcRequest req;
        req.command = "status";
        check(fenxiang::serialize_request(req) == "{\"token\":\"\",\"command\":\"status\"}",
              "ipc serialize_request compact");
        auto parsed = fenxiang::parse_request(fenxiang::serialize_request(req));
        check(parsed.has_value() && parsed->command == "status", "ipc parse_request round trip");

        fenxiang::ServiceIpcRequest with_files;
        with_files.command = "send";
        with_files.files = std::vector<std::string>{"a.txt", "b.txt"};
        with_files.target_summary_hex = "ff";
        auto parsed2 = fenxiang::parse_request(fenxiang::serialize_request(with_files));
        check(parsed2.has_value() && parsed2->files && parsed2->files->size() == 2 &&
                  (*parsed2->files)[1] == "b.txt" && parsed2->target_summary_hex == "ff",
              "ipc request optional fields round trip");

        check(fenxiang::serialize_response(fenxiang::ServiceIpcResponse::failure("unknown_command")) ==
                  "{\"ok\":false,\"error\":\"unknown_command\"}",
              "ipc serialize_response failure");
        fenxiang::ServiceIpcResponse ok;
        ok.ok = true;
        check(fenxiang::serialize_response(ok) == "{\"ok\":true}", "ipc serialize_response ok");
        auto presp = fenxiang::parse_response("{\"ok\":false,\"error\":\"unknown_command\"}");
        check(presp.has_value() && !presp->ok && presp->error == "unknown_command",
              "ipc parse_response round trip");
    }

    // 18. ipc: modem snapshot JSON codec
    {
        fenxiang::ModemStatusSnapshot m;
        check(fenxiang::serialize_modem_snapshot(m) ==
                  "{\"state\":\"idle\",\"bound\":false,\"readyForBluetooth\":false,"
                  "\"peerDeviceName\":\"\",\"transportMode\":\"\",\"peerP2pIp\":\"\","
                  "\"dnsSummary\":\"\",\"mtu\":0,\"rxBytes\":0,\"txBytes\":0,\"message\":\"\"}",
              "ipc serialize_modem_snapshot compact");
        auto parsed = fenxiang::parse_modem_snapshot(fenxiang::serialize_modem_snapshot(m));
        check(parsed.has_value() && parsed->state == "idle" && parsed->mtu == 0,
              "ipc parse_modem_snapshot defaults");
    }

    // 19. ipc: named-pipe loopback request/response
    {
        std::string pipe = "fenxiang-test-pipe-" + std::to_string(::GetCurrentProcessId());
        fenxiang::ServiceIpcServer server(
            pipe, [](const fenxiang::ServiceIpcRequest& req) -> fenxiang::ServiceIpcResponse {
                if (req.command == "status") {
                    fenxiang::ServiceIpcResponse r;
                    r.ok = true;
                    fenxiang::ServiceStatusSnapshot s;
                    s.running = true;
                    s.status_text = "ipc-roundtrip";
                    s.save_directory = "save";
                    s.device_name = "device";
                    r.status = s;
                    return r;
                }
                return fenxiang::ServiceIpcResponse::failure("unknown_command");
            });

        std::string token = server.token();
        fenxiang::ServiceIpcRequest req;
        req.command = "status";
        auto resp = fenxiang::ServiceIpcClient::try_send(pipe, token, req, 5000);
        check(resp.has_value(), "ipc named-pipe loopback response");
        check(resp.has_value() && resp->ok, "ipc loopback ok");
        check(resp.has_value() && resp->status && resp->status->running &&
                  resp->status->status_text == "ipc-roundtrip",
              "ipc loopback status snapshot");
    }

    // 20. ipc: named-pipe rejects a bad token
    {
        std::string pipe = "fenxiang-test-pipe-bad-" + std::to_string(::GetCurrentProcessId());
        fenxiang::ServiceIpcServer server(
            pipe, [](const fenxiang::ServiceIpcRequest&) -> fenxiang::ServiceIpcResponse {
                return fenxiang::ServiceIpcResponse::failure("unreachable");
            });

        fenxiang::ServiceIpcRequest req;
        req.command = "status";
        auto resp = fenxiang::ServiceIpcClient::try_send(pipe, std::string(32, '0'), req, 5000);
        check(resp.has_value(), "ipc invalid-token gets a response");
        check(resp.has_value() && !resp->ok && resp->error == "invalid_token",
              "ipc invalid-token rejected");
    }

    // -----------------------------------------------------------------------
    // 21. protocol: ble_adv / ccmp / control_crypto / rsa_codec
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::protocol;

        // --- ble_adv ---
        {
            check_hex_eq("0e50f800000001000106010203040506",
                         build_passive_adv_frame(summary6()), "ble_adv passive 0x0E frame");
            check_hex_eq("13ff7d020e50f800000001000106010203040506",
                         build_passive_adv_raw_section(summary6()),
                         "ble_adv passive 0x0E raw AD section");
            check_hex_eq("0e900001000100000006010203040506",
                         build_active_wake_adv_frame(summary6()),
                         "ble_adv active wake 0x0E frame");
            check_hex_eq("13ff7d020e900001000100000006010203040506",
                         build_active_wake_adv_raw_section(summary6()),
                         "ble_adv active wake 0x0E raw AD section");
            check_hex_eq("0f52e58d8ee4b8bae6b58be8af95536861726558",
                         build_name_scan_response_frame("华为测试ShareX"), "ble_adv 0x0F name frame");
            check_hex_eq("171635fe0f52e58d8ee4b8bae6b58be8af95536861726558",
                         build_name_raw_section("华为测试ShareX"), "ble_adv 0x0F name raw AD section");
            check_hex_eq("1ef41341af864f792990bbee1f036c20ff7224b44ff6",
                         build_secure_frame(synthetic_public()), "ble_adv 0x1E secure frame");
            check_hex_eq("191635fe1ef41341af864f792990bbee1f036c20ff7224b44ff6",
                         build_secure_raw_section(synthetic_public()),
                         "ble_adv 0x1E secure raw AD section");

            std::string long_ascii(200, 'A');
            auto long_raw = build_name_raw_section(long_ascii);
            check(long_raw.size() == 31, "ble_adv long ASCII truncates to 31-byte raw section");
            auto long_frame = build_name_scan_response_frame(long_ascii);
            check(static_cast<std::size_t>(long_frame[1] & 0x1f) == MAX_NAME_UTF8_BYTES,
                  "ble_adv long ASCII name length == 25");
            check(long_frame[0] == 0x0F, "ble_adv long ASCII name marker == 0x0F");

            std::string han;
            for (int i = 0; i < 50; i++) han += "汉";
            auto han_frame = build_name_scan_response_frame(han);
            std::size_t han_len = han_frame[1] & 0x1f;
            check(han_len == 24, "ble_adv UTF-8 boundary truncates to 24 bytes");
            std::string expected_han;
            for (int i = 0; i < 8; i++) expected_han += "汉";
            std::vector<uint8_t> han_bytes(han_frame.begin() + 2,
                                           han_frame.begin() + 2 + static_cast<std::ptrdiff_t>(han_len));
            check(std::string(han_bytes.begin(), han_bytes.end()) == expected_han,
                  "ble_adv UTF-8 boundary stays valid UTF-8");

            auto config = build_config(summary6(), "ShareLab", synthetic_public(), false);
            check(config.instances.size() == 2, "ble_adv config has two instances");
            check(!config.active_wake, "ble_adv config active_wake == false");
            check_hex_eq("13ff7d020e50f800000001000106010203040506",
                         config.instances[0].advertising, "ble_adv instance 1 advertising");
            check(config.instances[0].instance_id == 1, "ble_adv instance 1 id");
            check(config.instances[0].scan_response == build_name_raw_section("ShareLab"),
                  "ble_adv instance 1 scan response");
            check(config.instances[1].instance_id == 2, "ble_adv instance 2 id");
            check_hex_eq("191635fe1ef41341af864f792990bbee1f036c20ff7224b44ff6",
                         config.instances[1].advertising, "ble_adv instance 2 advertising");
            check(config.instances[1].scan_response.size() == 10, "ble_adv instance 2 scan response size");
            bool all_zero = true;
            for (uint8_t b : config.instances[1].scan_response) {
                if (b != 0) all_zero = false;
            }
            check(all_zero, "ble_adv instance 2 scan response all zero");
            check(config.summary6 == summary6(), "ble_adv config summary round trip");
            check(config.device_name == "ShareLab", "ble_adv config device name round trip");
            bool lower_hex = config.public_key_sha256_hex.size() == 64;
            for (char c : config.public_key_sha256_hex) {
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) lower_hex = false;
            }
            check(lower_hex, "ble_adv config fingerprint is 64 lowercase hex chars");

            auto wake_config = build_config(summary6(), "ShareLab", synthetic_public(), true);
            check(wake_config.active_wake, "ble_adv active wake config flag");
            check_hex_eq("13ff7d020e900001000100000006010203040506",
                         wake_config.instances[0].advertising,
                         "ble_adv active wake switches instance 1 advertising");

            auto wide_config =
                build_config(summary6(), std::string(100, 'Z'), synthetic_public(), false);
            bool within_limit = true;
            for (const auto& inst : wide_config.instances) {
                if (inst.advertising.size() > BLE_LEGACY_MAX_PAYLOAD) within_limit = false;
                if (inst.scan_response.size() > BLE_LEGACY_MAX_PAYLOAD) within_limit = false;
            }
            check(within_limit, "ble_adv config all sections within BLE limit");

            check(throws_argument([&] { (void)build_passive_adv_frame(decode_hex("0001020304")); }),
                  "ble_adv rejects 5-byte summary");
            check(throws_argument(
                      [&] { (void)build_secure_raw_section(std::vector<uint8_t>(15, 0)); }),
                  "ble_adv rejects short public key");
        }

        // --- ccmp ---
        {
            check_hex_eq("80", encode_ea(0), "ccmp EA 0");
            check_hex_eq("81", encode_ea(1), "ccmp EA 1");
            check_hex_eq("ff", encode_ea(0x7f), "ccmp EA 0x7f");
            check_hex_eq("0081", encode_ea(0x80), "ccmp EA 0x80");
            check_hex_eq("7fff", encode_ea(0x3fff), "ccmp EA 0x3fff");
            check_hex_eq("000081", encode_ea(0x4000), "ccmp EA 0x4000");
            check_hex_eq("7f7f7fff", encode_ea(0x0fffffff), "ccmp EA max");

            auto frame = encode_frame(CcmpFrame(3, decode_hex("616263")));
            check_hex_eq("8383616263", frame, "ccmp plain frame");
            auto decoded = decode_frame(frame);
            check(decoded.kind == 3 && decoded.body == decode_hex("616263"),
                  "ccmp plain frame decode round trip");

            auto control =
                encode_control_frame(CcmpControlFrame(0, CcmpFrame(0, {}), decode_hex("616263")));
            check_hex_eq("7f80808083616263c9a1", control, "ccmp control frame");
            auto decoded_control = decode_control_frame(control);
            check(decoded_control.header == 0 && decoded_control.metadata.kind == 0 &&
                      decoded_control.metadata.body.empty() &&
                      decoded_control.payload == decode_hex("616263"),
                  "ccmp control frame decode round trip");

            uint16_t crc = crc16_ibm(decode_hex("616263"));
            check_hex_eq("3897", {static_cast<uint8_t>(crc & 0xff),
                                  static_cast<uint8_t>(crc >> 8)},
                         "ccmp CRC-16/IBM over abc");

            auto tampered = decode_hex("7f80808083616263c9a1");
            tampered[tampered.size() - 1] ^= 0x01;
            check(throws_ccmp([&] { (void)decode_control_frame(tampered); }),
                  "ccmp rejects tampered control CRC");

            check(!decode_ea(std::vector<uint8_t>{}, 0).has_value(),
                  "ccmp decode_ea empty is incomplete");
            check(throws_ccmp([&] { (void)decode_ea(decode_hex("7f7f7f7f"), 0); }),
                  "ccmp decode_ea no terminator within four bytes");
            check(throws_ccmp([&] { (void)decode_frame(decode_hex("838361626300")); }),
                  "ccmp decode_frame rejects trailing bytes");
        }

        // --- control_crypto ---
        {
            auto keys = synthetic_keys();
            auto sender8 = synthetic_sender8();

            auto wire = encode_mode_one_control(plaintext_hello(), keys, sender8, 0);
            check(decode_control_frame(wire).header == 0, "control mode-1 header 0");
            auto again = encode_mode_one_control(plaintext_hello(), keys, sender8, 0);
            check(wire == again, "control mode-1 is deterministic");
            auto decrypted = decrypt_control_payload(decode_control_frame(wire), keys, std::nullopt);
            check(decrypted == plaintext_hello(), "control mode-1 round trip");
            auto header4 = encode_mode_one_control(plaintext_hello(), keys, sender8, 4);
            check(decode_control_frame(header4).header == 4, "control mode-1 header 4");

            auto wire2 = encode_mode_two_control(plaintext_hello(), synthetic_context32(),
                                                 synthetic_seed16(), 33);
            check_hex_eq("7fa182928190202122232425262728292a2b2c2d2e2f85bf366f07f9d12b", wire2,
                         "control mode-2 header 33 golden vector");
            auto wire0 = encode_mode_two_control(plaintext_hello(), synthetic_context32(),
                                                 synthetic_seed16(), 0);
            check_hex_eq("7f8082928190202122232425262728292a2b2c2d2e2f85bf366f07f9d0b6", wire0,
                         "control mode-2 header 0 golden vector");
            std::optional<std::vector<uint8_t>> ctx_opt = synthetic_context32();
            auto decrypted2 = decrypt_control_payload(decode_control_frame(wire2), keys, ctx_opt);
            check(decrypted2 == plaintext_hello(), "control mode-2 round trip");

            auto tampered2 = wire2;
            tampered2[tampered2.size() - 3] ^= 0x01;
            check(throws_ccmp([&] { (void)decode_control_frame(tampered2); }),
                  "control mode-2 tampered ciphertext rejected");

            auto frame1 = encode_mode_one_control(plaintext_hello(), keys, sender8, 0);
            std::vector<uint8_t> batch = frame1;
            batch.insert(batch.end(), frame1.begin(), frame1.end());
            ControlFrameDecoder decoder(65536, 128);
            auto first = decoder.feed(std::vector<uint8_t>(batch.begin(), batch.begin() + 5));
            check(first.empty(), "control frame decoder defers incomplete prefix");
            auto rest = decoder.feed(std::vector<uint8_t>(batch.begin() + 5, batch.end()));
            check(rest.size() == 2, "control frame decoder splits concatenated frames");
            decoder.finish();
            auto split_decrypted = decrypt_control_payload(rest[1], keys, std::nullopt);
            check(split_decrypted == plaintext_hello(), "control frame decoder round trip");
        }

        // --- rsa_codec ---
        {
            std::string dir = temp_dir("rsa-codec-" + std::to_string(::GetCurrentProcessId()));
            std::error_code ec;
            fs::remove_all(fs::path(dir), ec);
            {
                fenxiang::LocalIdentityStore id = fenxiang::LocalIdentityStore::load_or_create(dir);
                const auto& pub = id.public_spki();
                const auto& priv = id.private_pkcs8();

                check(validate_public_spki(pub) == 384, "rsa validate_public_spki returns 384");
                check(validate_spki(pub) == 384, "rsa validate_spki alias returns 384");
                check(public_spki_from_private(priv) == pub,
                      "rsa public_spki_from_private matches identity DER");

                std::vector<uint8_t> m16 = decode_hex("00112233445566778899aabbccddeeff");
                std::vector<uint8_t> m48 = decode_hex(
                    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                    "202122232425262728292a2b2c2d2e2f");

                auto c16 = rsa_encrypt(pub, m16);
                check(c16.size() == 384, "rsa encrypt 16 -> 384-byte ciphertext");
                check(rsa_decrypt(priv, c16, 16) == m16, "rsa 16-byte round trip");
                auto c48 = rsa_encrypt(pub, m48);
                check(c48.size() == 384, "rsa encrypt 48 -> 384-byte ciphertext");
                check(rsa_decrypt(priv, c48, 48) == m48, "rsa 48-byte round trip");

                check(throws_ccmp([&] { (void)rsa_encrypt(pub, decode_hex("00112233445566778899aabbccddee")); }),
                      "rsa encrypt rejects 15-byte plaintext");
                check(throws_ccmp([&] { (void)rsa_decrypt(priv, decode_hex("00"), 16); }),
                      "rsa decrypt rejects short ciphertext");

                auto tampered_ct = c16;
                tampered_ct[tampered_ct.size() - 1] ^= 0x01;
                check(throws_ccmp([&] { (void)rsa_decrypt(priv, tampered_ct, 16); }),
                      "rsa decrypt rejects tampered ciphertext");
            }
            fs::remove_all(fs::path(dir), ec);
        }
    }

    // -----------------------------------------------------------------------
    // 22. protocol: p2p_codec
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::protocol;

        const char* NOTIFY_GOLDEN_HEX =
            "7fa182928190202122232425262728292a2b2c2d2e2f8e5edf335aa6a97ead76edc956adf56f93";
        const char* GO_INFO_TEXT_GOLDEN_HEX =
            "3139322e3136382e302e31232353796e746865746963476f49640a30303a31313a32323a33333a34343a3535"
            "0a50617373313233340a32343132232376657273696f6e3a3523233138303831";
        const char* GO_INFO_REQUEST_GOLDEN_HEX =
            "7fa182928190202122232425262728292a2b2c2d2e2fce549f3252a4b57fa87ef7c94dace0763ec750f90b147"
            "580d26104af4e5970071bfad5dc381997c02abfd52387838bd1ec6c02d42a1d0c94dc785c93e764ab50987bea9"
            "fa53f5bb8ebd633bec9f16d68ba";

        check_hex_eq(NOTIFY_GOLDEN_HEX,
                     encode_notify_start_p2p_request(summary6(), synthetic_context32(),
                                                     synthetic_seed16()),
                     "p2p notify-start Mode-2 request");

        {
            auto text = encode_go_info_text(synthetic_ssid(), synthetic_passphrase(),
                                            synthetic_mac6(), std::string("192.168.0.1"), 1, 18081);
            check_hex_eq(GO_INFO_TEXT_GOLDEN_HEX, text, "p2p legacy GO text");
        }

        {
            auto wire = encode_go_info_request(synthetic_ssid(), synthetic_passphrase(),
                                               synthetic_mac6(), std::string("192.168.0.1"), 1, 18081,
                                               synthetic_context32(), synthetic_seed16());
            check_hex_eq(GO_INFO_REQUEST_GOLDEN_HEX, wire, "p2p GoInfo Mode-2 request");
        }

        {
            auto wire = encode_go_info_request(synthetic_ssid(), synthetic_passphrase(),
                                               synthetic_mac6(), std::string("192.168.0.1"), 1, 18081,
                                               synthetic_context32(), synthetic_seed16());
            auto info = decode_go_info(wire, synthetic_context32());
            check(info.ssid == synthetic_ssid(), "p2p go_info ssid round trip");
            check(info.passphrase == synthetic_passphrase(), "p2p go_info passphrase round trip");
            check(info.mac6 == synthetic_mac6(), "p2p go_info mac round trip");
            check(info.ipv4 == "192.168.0.1", "p2p go_info ipv4 round trip");
            check(info.channel == 1, "p2p go_info channel round trip");
            check(info.port == 18081, "p2p go_info port round trip");
            check(info.to_string().find("Pass1234") == std::string::npos,
                  "p2p go_info description redacts passphrase");

            auto text = encode_go_info_text(synthetic_ssid(), synthetic_passphrase(),
                                            synthetic_mac6(), std::string("192.168.0.1"), 1, 18081);
            auto plaintext_wire = plaintext_control(33, {CcmpFrame(3, text)});
            auto plaintext_info = decode_go_info(plaintext_wire, synthetic_context32());
            check(plaintext_info.ssid == synthetic_ssid(), "p2p go_info plaintext ssid round trip");
            check(plaintext_info.port == 18081, "p2p go_info plaintext port round trip");
        }

        {
            auto ctx = synthetic_context32();
            auto seed = synthetic_seed16();
            check(throws_argument([&] {
                (void)encode_go_info_request(synthetic_ssid(), decode_hex("50617373313233"),
                                             synthetic_mac6(), std::string("192.168.0.1"), 1, 18081,
                                             ctx, seed);
            }), "p2p rejects seven-byte passphrase");
            check(throws_argument([&] {
                (void)encode_go_info_request(synthetic_ssid(), decode_hex("5061232332333435"),
                                             synthetic_mac6(), std::string("192.168.0.1"), 1, 18081,
                                             ctx, seed);
            }), "p2p rejects reserved passphrase delimiter");
            check(throws_argument([&] {
                (void)encode_go_info_request(synthetic_ssid(), synthetic_passphrase(),
                                             decode_hex("011122334455"), std::string("192.168.0.1"), 1,
                                             18081, ctx, seed);
            }), "p2p rejects multicast MAC");
            check(throws_argument([&] {
                (void)encode_go_info_request(synthetic_ssid(), synthetic_passphrase(),
                                             synthetic_mac6(), std::string("127.0.0.1"), 1, 18081, ctx,
                                             seed);
            }), "p2p rejects loopback IPv4");
            check(throws_argument([&] {
                (void)encode_go_info_request(synthetic_ssid(), synthetic_passphrase(),
                                             synthetic_mac6(), std::string("192.168.0.01"), 1, 18081,
                                             ctx, seed);
            }), "p2p rejects non-canonical IPv4");
            check(throws_argument([&] {
                (void)encode_go_info_request(synthetic_ssid(), synthetic_passphrase(),
                                             synthetic_mac6(), std::string("192.168.0.1"), 256, 18081,
                                             ctx, seed);
            }), "p2p rejects channel above one byte");
            check(throws_argument([&] {
                (void)encode_go_info_request(synthetic_ssid(), synthetic_passphrase(),
                                             synthetic_mac6(), std::string("192.168.0.1"), 1, 0, ctx,
                                             seed);
            }), "p2p rejects zero listener port");
            std::vector<uint8_t> short_ctx(ctx.begin(), ctx.begin() + 31);
            check(throws_argument([&] {
                (void)encode_notify_start_p2p_request(summary6(), short_ctx, seed);
            }), "p2p rejects short context");
        }

        {
            auto text = encode_go_info_text(synthetic_ssid(), synthetic_passphrase(),
                                            synthetic_mac6(), std::string("192.168.0.1"), 1, 18081);
            check(throws_unsupported([&] {
                (void)decode_go_info(plaintext_control(4, {CcmpFrame(3, text)}),
                                     synthetic_context32());
            }), "p2p rejects non-header-33 GoInfo");
            check(throws_unsupported([&] {
                (void)decode_go_info(
                    plaintext_control(33, {CcmpFrame(3, decode_hex("67617262616765"))}),
                    synthetic_context32());
            }), "p2p rejects malformed GoInfo text");

            auto wire = encode_go_info_request(synthetic_ssid(), synthetic_passphrase(),
                                               synthetic_mac6(), std::string("192.168.0.1"), 1, 18081,
                                               synthetic_context32(), synthetic_seed16());
            wire[wire.size() - 5] ^= 0x01;
            check(throws_ccmp([&] { (void)decode_go_info(wire, synthetic_context32()); }),
                  "p2p rejects tampered GoInfo ciphertext");
            std::vector<uint8_t> ctx32 = synthetic_context32();
            std::vector<uint8_t> short_ctx2(ctx32.begin(), ctx32.begin() + 31);
            check(throws_argument([&] { (void)decode_go_info(wire, short_ctx2); }),
                  "p2p rejects short Mode-2 context");
        }
    }

    // -----------------------------------------------------------------------
    // 23. protocol: socket_exchange
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::protocol;

        const char* SOCKET_REQUEST_PLAINTEXT_GOLDEN_HEX = "7f8480808e838c808188445443503a436d6481e183";
        const char* SOCKET_PHONE_REQUEST_WIRE_GOLDEN_HEX =
            "7f84808091838f838188445443503a436d6481818182b53d";
        const char* SOCKET_ACK_GOLDEN_HEX = "7f84808091848f8280808188445443503a436d648080bb18";
        const char* SOCKET_READY_GOLDEN_HEX = "7f84808093849180210d81808188445443503a436d648180f493";
        const char* SOCKET_READY_MODE_TWO_GOLDEN_HEX =
            "7f8482928190202122232425262728292a2b2c2d2e2f9353c2834a9b1ace1fce9dad20cdf916002f905b0253";

        {
            auto plaintext = SocketRequestExchange(synthetic_keys()).build_request(cmd_tag(), "plaintext");
            check_hex_eq(SOCKET_REQUEST_PLAINTEXT_GOLDEN_HEX, plaintext, "socket plaintext request");

            auto exchange = SocketRequestExchange::with_options(
                synthetic_keys(), 1, BytesFactory([] { return synthetic_sender8(); }), std::nullopt);
            auto mode_one = exchange.build_request(cmd_tag(), "mode1");
            SocketRequestResponder responder(synthetic_keys());
            auto decoded = responder.consume_request(mode_one);
            check(decoded.field0 == 0, "socket mode-1 request field0");
            check(decoded.protocol == 1, "socket mode-1 request protocol");
            check(decoded.tag == cmd_tag(), "socket mode-1 request tag");
        }

        {
            auto responder = SocketRequestResponder::with_options(
                synthetic_keys(), synthetic_context32(),
                BytesFactory([] { return synthetic_seed16(); }), false);
            auto request = responder.consume_request(decode_hex(SOCKET_PHONE_REQUEST_WIRE_GOLDEN_HEX));
            check(request.field0 == 3, "socket phone request field0");
            check(request.protocol == 1, "socket phone request protocol");
            check(request.tag == cmd_tag(), "socket phone request tag");
            check(request.tail == decode_hex("81818182"), "socket phone request tail");
            check(!request.authenticated() && !request.identity_bound() && !request.paired(),
                  "socket request auth flags are false");

            check_hex_eq(SOCKET_ACK_GOLDEN_HEX, responder.build_ack_reply(request),
                         "socket result2 acknowledgment");
            check_hex_eq(SOCKET_READY_GOLDEN_HEX, responder.build_ready_reply(request, 18081, "plaintext"),
                         "socket result0 ready");
            check_hex_eq(SOCKET_READY_MODE_TWO_GOLDEN_HEX,
                         responder.build_ready_reply(request, 18081, "mode2"),
                         "socket Mode-2 result0 ready");
        }

        {
            SocketRequestExchange exchange(synthetic_keys());
            auto request_wire = exchange.build_request(cmd_tag(), "plaintext");
            auto responder = SocketRequestResponder::with_options(synthetic_keys(), std::nullopt,
                                                                  std::nullopt, true);
            auto request = responder.consume_request(request_wire);

            auto ack = exchange.consume_ack(responder.build_ack_reply(request));
            check(ack.result_code == 2, "socket ack result_code");
            check(ack.protocol == 1, "socket ack protocol");
            check(ack.tag == cmd_tag(), "socket ack tag");
            check(!ack.authenticated(), "socket ack not authenticated");

            auto ready = exchange.consume_ready(responder.build_ready_reply(request, 18081, "plaintext"));
            check(ready.result_code == 0, "socket ready result_code");
            check(ready.protocol == 1, "socket ready protocol");
            check(ready.tag == cmd_tag(), "socket ready tag");
            check(ready.port == 18081, "socket ready port");
            check(!ready.authenticated() && !ready.identity_bound() && !ready.paired(),
                  "socket ready auth flags are false");
            check(exchange.phase() == "ready", "socket plaintext exchange reached ready");
        }

        {
            auto exchange = SocketRequestExchange::with_options(synthetic_keys(), 1, std::nullopt,
                                                                synthetic_context32());
            auto request_wire = exchange.build_request(cmd_tag(), "plaintext");
            auto responder = SocketRequestResponder::with_options(
                synthetic_keys(), synthetic_context32(),
                BytesFactory([] { return synthetic_seed16(); }), true);
            auto request = responder.consume_request(request_wire);

            auto ready = exchange.consume_ready(responder.build_ready_reply(request, 18081, "mode2"));
            check(ready.port == 18081, "socket Mode-2 direct ready port");
            check(ready.tag == cmd_tag(), "socket Mode-2 direct ready tag");
            check(exchange.phase() == "ready", "socket Mode-2 exchange reached ready");

            auto live_shape_exchange = SocketRequestExchange::with_options(
                synthetic_keys(), 1, std::nullopt, synthetic_context32());
            live_shape_exchange.build_request(cmd_tag(), "plaintext");
            auto live_shape = live_shape_exchange.consume_ready(
                mode_two_result_packet(4, 0, 18081, 0, cmd_tag(), {1, 1, 1, 2}));
            check(live_shape.port == 18081, "socket Mode-2 live-shape tail port");
        }

        {
            for (int port : {0, 65536, 70000}) {
                SocketRequestExchange exchange(synthetic_keys());
                exchange.build_request(cmd_tag(), "plaintext");
                std::string name = "socket rejects result0 port " + std::to_string(port);
                check(throws_unsupported([&] {
                    (void)exchange.consume_ready(plaintext_result_packet(4, 0, port, 0, cmd_tag(), {1, 0}));
                }), name.c_str());
                check(exchange.phase() == "failed", "socket failed phase after bad port");
            }

            auto mode_two_port = SocketRequestExchange::with_options(synthetic_keys(), 1, std::nullopt,
                                                                     synthetic_context32());
            mode_two_port.build_request(cmd_tag(), "plaintext");
            check(throws_unsupported([&] {
                (void)mode_two_port.consume_ready(mode_two_result_packet(4, 0, 65536, 0, cmd_tag(), {1, 0}));
            }), "socket rejects Mode-2 result0 port 65536");

            SocketRequestExchange wrong_tag(synthetic_keys());
            wrong_tag.build_request(cmd_tag(), "plaintext");
            check(throws_unsupported([&] {
                (void)wrong_tag.consume_ready(plaintext_result_packet(4, 0, 18081, 0, data_tag(), {1, 0}));
            }), "socket rejects result0 tag mismatch");
            check(wrong_tag.phase() == "failed", "socket failed phase after tag mismatch");

            SocketRequestExchange wrong_ack_tag(synthetic_keys());
            wrong_ack_tag.build_request(cmd_tag(), "plaintext");
            check(throws_unsupported([&] {
                (void)wrong_ack_tag.consume_ack(plaintext_result_packet(4, 2, 0, 0, data_tag(), {0, 0}));
            }), "socket rejects result2 tag mismatch");
            check(wrong_ack_tag.phase() == "failed", "socket failed phase after ack tag mismatch");

            SocketRequestExchange early_ready(synthetic_keys());
            early_ready.build_request(cmd_tag(), "plaintext");
            check(throws_unsupported([&] {
                (void)early_ready.consume_ready(plaintext_result_packet(4, 0, 18081, 0, cmd_tag(), {1, 0}));
            }), "socket rejects result0 before result2");

            SocketRequestExchange repeated_build(synthetic_keys());
            repeated_build.build_request(cmd_tag(), "plaintext");
            check(throws_unsupported([&] { (void)repeated_build.build_request(cmd_tag(), "plaintext"); }),
                  "socket one exchange serves one tag");
        }

        {
            auto tail = decode_hex("81818182");
            SocketRequestResponder responder(synthetic_keys());

            SocketRequest wrong_tag;
            wrong_tag.field0 = 3;
            wrong_tag.protocol = 1;
            wrong_tag.tag = decode_hex("4f54484552");
            wrong_tag.tail = tail;
            check(throws_unsupported([&] { (void)responder.build_ack_reply(wrong_tag); }),
                  "socket rejects unsupported business tag");

            SocketRequest wrong_tail;
            wrong_tail.field0 = 3;
            wrong_tail.protocol = 1;
            wrong_tail.tag = cmd_tag();
            wrong_tail.tail = {1, 2};
            check(throws_unsupported([&] { (void)responder.build_ack_reply(wrong_tail); }),
                  "socket rejects unsupported opaque tail");

            SocketRequest wrong_protocol;
            wrong_protocol.field0 = 3;
            wrong_protocol.protocol = 2;
            wrong_protocol.tag = cmd_tag();
            wrong_protocol.tail = tail;
            check(throws_unsupported([&] { (void)responder.build_ack_reply(wrong_protocol); }),
                  "socket rejects unsupported protocol");

            SocketRequest valid;
            valid.field0 = 3;
            valid.protocol = 1;
            valid.tag = cmd_tag();
            valid.tail = tail;
            check(throws_argument([&] { (void)responder.build_ready_reply(valid, 0, "plaintext"); }),
                  "socket rejects zero listener port");
            check(throws_argument([&] { (void)responder.build_ready_reply(valid, 65536, "plaintext"); }),
                  "socket rejects listener port above 65535");
            check(throws_argument([&] { (void)responder.build_ready_reply(valid, 18081, "mode1"); }),
                  "socket rejects unsupported ready reply mode");
            check(throws_unsupported([&] { (void)responder.build_ready_reply(valid, 18081, "mode2"); }),
                  "socket rejects Mode-2 ready without a context");

            check(throws_unsupported([&] {
                (void)responder.consume_request(plaintext_control(0, {CcmpFrame(3, phone_request_body())}));
            }), "socket rejects non-header-4 request");
            check(throws_unsupported([&] {
                (void)responder.consume_request(plaintext_control(4, {CcmpFrame(4, phone_request_body())}));
            }), "socket rejects non-kind-3 request");

            SocketRequestExchange bad_mode(synthetic_keys());
            check(throws_argument([&] { (void)bad_mode.build_request(cmd_tag(), "mode2"); }),
                  "socket rejects unsupported request mode");
        }
    }

    // -----------------------------------------------------------------------
    // 24. protocol: p2p wifi ability
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::protocol;

        auto join_ch = [](const std::vector<int>& v) {
            std::string s;
            for (std::size_t i = 0; i < v.size(); i++) {
                if (i) s += ",";
                s += std::to_string(v[i]);
            }
            return s;
        };

        {
            auto plain = decode_hex(
                "81b6e56d15868383af8e808f81818082808381848186818c7fbf857f83878089808b808a80918192808"
                "d0d00112233445566778899aabb80");
            auto context32 = synthetic_context32();
            auto wire = encode_mode_two_control(plain, context32, synthetic_seed16(),
                                                WIFI_ABILITY_HEADER);
            auto info = decode_wifi_ability(wire, context32);
            check(info.channel_type == 3, "wifi ability channel_type");
            check(join_ch(info.channels_5_ghz) == "36,40,44,48,149,153,157,161,165",
                  "wifi ability 5 GHz channels");
            check(join_ch(info.channels_24_ghz) == "1,2,3,4,5,6,7,8,9,10,11,12,13",
                  "wifi ability 2.4 GHz channels");
            check(info.is_support_5g(), "wifi ability supports 5 GHz");
            check(!info.is_pc(), "wifi ability is not PC");
            check(!info.is_pc_request(), "wifi ability is not PC request");
            check(info.peer_flags == 0x80, "wifi ability peer flags");
            check(std::find(info.properties.begin(), info.properties.end(),
                            std::make_pair(9, 0)) != info.properties.end(),
                  "wifi ability property 9=0");
            check(std::find(info.properties.begin(), info.properties.end(),
                            std::make_pair(10, 0)) != info.properties.end(),
                  "wifi ability property 10=0");
            check(std::find(info.properties.begin(), info.properties.end(),
                            std::make_pair(15, 1)) != info.properties.end(),
                  "wifi ability property 15=1");
        }

        {
            auto context32 = synthetic_context32();
            auto seed16 = synthetic_seed16();
            for (uint8_t peer_flags : {uint8_t(0x80), uint8_t(0xE0)}) {
                auto wire = encode_wifi_ability_request(local_summary6(), peer_summary6(), 2, 1, 1,
                                                        peer_flags, context32, seed16, 0x0ae5, 3);
                auto info = decode_wifi_ability(wire, context32);
                auto find_prop = [&](int id) -> int {
                    for (const auto& p : info.properties) {
                        if (p.first == id) return p.second;
                    }
                    return -1;
                };
                check(find_prop(9) == 2, "wifi ability round trip property 9");
                check(find_prop(10) == 1, "wifi ability round trip property 10");
                check(find_prop(15) == 1, "wifi ability round trip property 15");
                check(info.peer_flags == peer_flags, "wifi ability round trip peer flags");
                check(info.is_support_5g(), "wifi ability round trip supports 5 GHz");
                check(info.is_pc() == (peer_flags == 0xE0), "wifi ability round trip is_pc");
                check(info.is_pc_request() == (peer_flags == 0xE0),
                      "wifi ability round trip is_pc_request");
                std::string text = info.to_string();
                check(text.find("001122334455") == std::string::npos,
                      "wifi ability description redacts local summary");
                check(text.find("66778899aabb") == std::string::npos,
                      "wifi ability description redacts peer summary");
            }
        }

        {
            auto context32 = synthetic_context32();
            auto wire = encode_ap_conflict_ack(context32, synthetic_seed16());
            auto frame = decode_control_frame(wire);
            check(frame.header == 4, "ap-conflict ack header 4");
            check(frame.metadata.kind == 2, "ap-conflict ack mode-2 metadata");
            auto plain = decrypt_control_payload(frame, synthetic_keys(), context32);
            auto records = decode_records(plain);
            check(records.size() == 1, "ap-conflict ack single record");
            check(records[0].kind == 2, "ap-conflict ack record kind 2");
            check_hex_eq("8382", records[0].body, "ap-conflict ack record body");
        }

        {
            auto context32 = synthetic_context32();
            std::vector<uint8_t> ssid = decode_hex("53796e74684e6574");
            std::vector<uint8_t> password = decode_hex("5061737339383736");
            std::vector<uint8_t> mac = decode_hex("021122334455");
            auto wire = encode_go_info_request(ssid, password, mac, std::string("192.168.49.1"), 40,
                                               12345, context32, synthetic_seed16());
            std::string description = describe_control_frame(wire, context32);
            check(description.find("ipv4=192.168.49.1") != std::string::npos,
                  "describe redacts but keeps ipv4");
            check(description.find("channel=40") != std::string::npos,
                  "describe redacts but keeps channel");
            check(description.find("port=12345") != std::string::npos,
                  "describe redacts but keeps port");
            check(description.find("SynthNet") == std::string::npos, "describe redacts ssid");
            check(description.find("Pass9876") == std::string::npos, "describe redacts passphrase");
            check(description.find("021122334455") == std::string::npos, "describe redacts raw mac");
            check(description.find("02:11:22:33:44:55") == std::string::npos,
                  "describe redacts formatted mac");
        }
    }

    // -----------------------------------------------------------------------
    // 25. protocol: handshake
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::protocol;

        {
            const TestKeyPair& initiator = initiator_keys();
            const TestKeyPair& responder = responder_keys();
            auto keys = synthetic_keys();

            SendHandshake send(initiator.priv_der, initiator.pub_der, keys, initiator_summary(), true,
                               std::nullopt);
            ReceiveHandshake receive(responder.priv_der, responder.pub_der, keys, responder_summary(),
                                     true, std::nullopt);

            auto initial = send.initial_query();
            auto initial_response = receive.respond(initial, synthetic_sender8());
            auto consumed_initial = send.consume_initial_response(initial_response);
            check(consumed_initial.peer_version == 4, "handshake initial peer version");
            check(consumed_initial.peer_summary6 == responder_summary(),
                  "handshake initial peer summary");

            auto offer = send.version_offer(std::nullopt);
            auto version_response = receive.respond(offer, synthetic_sender8());
            auto consumed_version = send.consume_version_response(version_response);
            check(consumed_version.version == 4, "handshake negotiated version");

            auto local_public = send.local_public_key_message();
            auto peer_public_response = receive.respond(local_public, synthetic_sender8());
            auto peer_public = send.consume_peer_public(peer_public_response);
            check(peer_public.sha256 == responder.sha, "handshake peer public sha256");
            check(receive.peer_public_sha256() == initiator.sha, "handshake receive peer sha256");
            check(receive.peer_summary6() == initiator_summary(), "handshake receive peer summary");

            auto challenge = send.challenge_message();
            auto challenge_response = receive.respond(challenge, synthetic_sender8());
            auto negotiated = send.consume_challenge_response(challenge_response);

            check(send.phase() == "keys_negotiated", "handshake send phase negotiated");
            check(receive.phase() == "keys_negotiated", "handshake receive phase negotiated");
            check(negotiated.context_bytes == 32, "handshake context bytes 32");
            check(send.context32() && send.context32()->size() == 32, "handshake send context 32");
            check(receive.context32() && receive.context32()->size() == 32,
                  "handshake receive context 32");
            check(send.context32() == receive.context32(), "handshake contexts match");
            check(send.challenge_matches(), "handshake challenge matches");
            check(!send.authenticated() && !receive.authenticated(),
                  "handshake not authenticated");
            check(!send.identity_bound(), "handshake not identity bound");
            check(!receive.paired(), "handshake not paired");
        }

        {
            const TestKeyPair& initiator = initiator_keys();
            const TestKeyPair& responder = responder_keys();
            std::string wrong_pin(64, '0');

            SendHandshake send(initiator.priv_der, initiator.pub_der, synthetic_keys(),
                               initiator_summary(), true, wrong_pin);
            ReceiveHandshake receive(responder.priv_der, responder.pub_der, synthetic_keys(),
                                     responder_summary(), true, std::nullopt);

            auto initial_response = receive.respond(send.initial_query(), synthetic_sender8());
            send.consume_initial_response(initial_response);
            auto version_response = receive.respond(send.version_offer(std::nullopt),
                                                    synthetic_sender8());
            send.consume_version_response(version_response);

            auto peer_public_response = receive.respond(send.local_public_key_message(),
                                                        synthetic_sender8());
            check(throws_unsupported([&] { (void)send.consume_peer_public(peer_public_response); }),
                  "handshake wrong send-side pin fails closed");
            check(send.phase() == "failed", "handshake wrong pin send failed");
            check(!send.context32().has_value(), "handshake wrong pin send no context");
            check(throws_unsupported([&] { (void)send.challenge_message(); }),
                  "handshake failed send rejects later messages");

            ReceiveHandshake pinned_receive(responder.priv_der, responder.pub_der, synthetic_keys(),
                                            responder_summary(), true, wrong_pin);
            SendHandshake send2(initiator.priv_der, initiator.pub_der, synthetic_keys(),
                                initiator_summary(), true, std::nullopt);
            auto initial_response2 = pinned_receive.respond(send2.initial_query(),
                                                            synthetic_sender8());
            send2.consume_initial_response(initial_response2);
            auto version_response2 = pinned_receive.respond(send2.version_offer(std::nullopt),
                                                            synthetic_sender8());
            send2.consume_version_response(version_response2);
            check(throws_unsupported([&] {
                (void)pinned_receive.respond(send2.local_public_key_message(), synthetic_sender8());
            }), "handshake wrong receive-side pin fails closed");
            check(pinned_receive.phase() == "failed", "handshake wrong pin receive failed");
        }

        {
            const TestKeyPair& initiator = initiator_keys();
            const TestKeyPair& responder = responder_keys();
            auto keys = synthetic_keys();

            SendHandshake send(initiator.priv_der, initiator.pub_der, keys, initiator_summary(), true,
                               std::nullopt);
            ReceiveHandshake receive(responder.priv_der, responder.pub_der, keys, responder_summary(),
                                     true, std::nullopt);

            auto initial_response = receive.respond(send.initial_query(), synthetic_sender8());
            send.consume_initial_response(initial_response);
            auto version_response = receive.respond(send.version_offer(std::nullopt),
                                                    synthetic_sender8());
            send.consume_version_response(version_response);
            auto peer_public_response = receive.respond(send.local_public_key_message(),
                                                        synthetic_sender8());
            send.consume_peer_public(peer_public_response);

            auto challenge = send.challenge_message();
            receive.respond(challenge, synthetic_sender8());

            std::vector<uint8_t> fake48(48, 0xAB);
            auto ciphertext = rsa_encrypt(initiator.pub_der, fake48);
            auto plain = encode_frame(CcmpFrame(14, ciphertext));
            auto tampered = encode_mode_one_control(plain, keys, synthetic_sender8(), 0);
            check(throws_unsupported([&] { (void)send.consume_challenge_response(tampered); }),
                  "handshake tampered challenge fails closed");
            check(send.phase() == "failed", "handshake tampered challenge failed");
            check(!send.context32().has_value(), "handshake tampered challenge no context");
            check(!send.challenge_matches(), "handshake tampered challenge not matched");
        }
    }

    // -----------------------------------------------------------------------
    // 26. protocol: dtcp preview codec
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::protocol;

        const char* SINGLE_FILE_GOLDEN_HEX =
            "00000000000004d20000000600000002000ce6b58be8af95e794b5e88491"
            "000846696c65496e666f00117b636f6e74656e743a636f6e74656e747d"
            "0006736f757263650010e68aa5e5918ae69687e6a1a32e747874"
            "00000000000004d200000001000000010010e68aa5e5918ae69687e6a1a3"
            "2e747874002d2f73746f726167652f656d756c617465642f302f446f776e"
            "6c6f61642fe68aa5e5918ae69687e6a1a32e7478740010e68aa5e5918ae6"
            "9687e6a1a32e74787400000000000004d2000c67656e6572616c2e66696c65";

        const char* MULTI_FILE_GOLDEN_HEX =
            "000000000010002a0000000600000002000b53796e7468657469635043"
            "000846696c65496e666f00117b636f6e74656e743a636f6e74656e747d"
            "0006736f75726365000b62617463682d6578747261"
            "000000000010002a0000000100000003"
            "0011e6b58be8af95e69687e4bbb6412e62696e"
            "001b2f7364636172642f412fe6b58be8af95e69687e4bbb6412e62696e"
            "0011e6b58be8af95e69687e4bbb6412e62696e"
            "0000000000000000000c67656e6572616c2e66696c65"
            "0010e4b8ade69687e5908de5ad972e747874"
            "001a2f7364636172642f422fe4b8ade69687e5908de5ad972e747874"
            "0010e4b8ade69687e5908de5ad972e747874"
            "0000000000100000000c67656e6572616c2e66696c65"
            "0009706c61696e2e646174"
            "00132f7364636172642f432f706c61696e2e646174"
            "0009706c61696e2e646174"
            "000000000000002a000c67656e6572616c2e66696c65";

        // Golden vectors match the Python reference.
        {
            std::vector<PreviewFile> files;
            files.push_back(PreviewFile{1, utf8_bytes("报告文档.txt"),
                                        utf8_bytes("/storage/emulated/0/Download/报告文档.txt"),
                                        1234});
            auto wire = build_preview(utf8_bytes("测试电脑"), files, std::nullopt);
            check_hex_eq(SINGLE_FILE_GOLDEN_HEX, wire, "dtcp build_preview single Chinese golden");
        }
        {
            std::optional<std::vector<uint8_t>> extra = utf8_bytes("batch-extra");
            auto wire = build_preview(utf8_bytes("SyntheticPC"), multi_file_batch(), extra);
            check_hex_eq(MULTI_FILE_GOLDEN_HEX, wire, "dtcp build_preview multi-file golden");
        }

        // Round trips.
        {
            auto files = multi_file_batch();
            std::optional<std::vector<uint8_t>> extra = utf8_bytes("batch-extra");
            auto wire = build_preview(utf8_bytes("SyntheticPC"), files, extra);
            auto preview = parse_preview(wire);

            check(preview.kind == 2, "dtcp round trip kind");
            check(preview.total_size() == 1048618, "dtcp round trip total size");
            check(preview.device_name() == utf8_bytes("SyntheticPC"), "dtcp round trip device name");
            check(preview.record_fields.size() == 4, "dtcp round trip base field count");
            check(preview.record_fields[1] == utf8_bytes("FileInfo"), "dtcp round trip field 1");
            check(preview.record_fields[2] == utf8_bytes("{content:content}"), "dtcp round trip field 2");
            check(preview.record_fields[3] == utf8_bytes("source"), "dtcp round trip field 3");
            check(preview.extra == utf8_bytes("batch-extra"), "dtcp round trip extra");
            check(preview.entries.size() == 3, "dtcp round trip entry count");
            for (std::size_t index = 0; index < files.size(); index++) {
                const DtcpPreviewEntry& entry = preview.entries[index];
                check(entry.name() == files[index].name, "dtcp round trip entry name");
                check(entry.source_path() == files[index].source_path,
                      "dtcp round trip entry source path");
                check(entry.third() == files[index].name, "dtcp round trip entry third string");
                check(entry.size() == files[index].size, "dtcp round trip entry size");
                check(entry.tail == utf8_bytes("general.file"), "dtcp round trip entry tail");
            }

            std::vector<PreviewFile> single;
            single.push_back(PreviewFile{1, utf8_bytes("报告文档.txt"),
                                         utf8_bytes("/storage/emulated/0/Download/报告文档.txt"),
                                         1234});
            auto single_wire = build_preview(utf8_bytes("测试电脑"), single, std::nullopt);
            auto single_preview = parse_preview(single_wire);
            check(single_preview.device_name() == utf8_bytes("测试电脑"),
                  "dtcp single preview device name");
            check(single_preview.entries.size() == 1, "dtcp single preview entry count");
            check(single_preview.entries[0].name() == utf8_bytes("报告文档.txt"),
                  "dtcp single preview Chinese file name");
            check(single_preview.entries[0].size() == 1234, "dtcp single preview size");
        }

        // Data frame encoding.
        {
            std::vector<uint8_t> session = utf8_bytes("1234");
            std::vector<PreviewFile> single;
            single.push_back(PreviewFile{1, utf8_bytes("报告文档.txt"),
                                         utf8_bytes("/storage/emulated/0/Download/报告文档.txt"),
                                         1234});
            auto preview = build_preview(utf8_bytes("测试电脑"), single, std::nullopt);
            auto wire = encode_data_frame(session, preview);

            check(wire.size() == 2 + session.size() + preview.size(), "dtcp data frame length");
            check(wire[0] == 0 && wire[1] == session.size(), "dtcp data frame session-length field");
            check(std::vector<uint8_t>(wire.begin() + 2, wire.begin() + 2 + session.size()) ==
                      session,
                  "dtcp data frame session token");
            check(std::vector<uint8_t>(wire.begin() + 2 + session.size(), wire.end()) == preview,
                  "dtcp data frame preview payload");
        }

        // Session token validation.
        {
            check(is_valid_session(utf8_bytes("1234")), "dtcp session four digits valid");
            check(!is_valid_session(utf8_bytes("")), "dtcp session empty invalid");
            check(!is_valid_session(utf8_bytes("12a4")), "dtcp session non-digit invalid");
            check(is_valid_session(utf8_bytes("-123")), "dtcp session signed valid");
            check(is_valid_session(utf8_bytes("2147483647")), "dtcp session i32 max valid");
            check(!is_valid_session(utf8_bytes("2147483648")), "dtcp session i32 overflow invalid");
            check(!is_valid_session(utf8_bytes("-2147483649")), "dtcp session i32 underflow invalid");
        }

        // Parse failures.
        {
            std::vector<PreviewFile> single;
            single.push_back(PreviewFile{1, utf8_bytes("a.txt"), utf8_bytes("/a.txt"), 1});
            auto full = build_preview(utf8_bytes("pc"), single, std::nullopt);

            check(throws_protocol(ProtocolError::Kind::DtcpCodec,
                                  [&] { (void)parse_preview(std::vector<uint8_t>(full.begin(), full.end() - 1)); }),
                  "dtcp parse truncated payload");
            auto trailing = full;
            trailing.push_back(0x00);
            check(throws_protocol(ProtocolError::Kind::DtcpCodec,
                                  [&] { (void)parse_preview(trailing); }),
                  "dtcp parse trailing bytes");
            check(throws_protocol(ProtocolError::Kind::DtcpCodec,
                                  [&] { (void)parse_preview(std::vector<uint8_t>{}); }),
                  "dtcp parse empty payload");
        }
    }

    // -----------------------------------------------------------------------
    // 27. protocol: dfile codec
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::protocol;

        const char* SETTING_GOLDEN_HEX =
            "080000000000006405c00001000000010000000000000000000000000000000400000000"
            "000000000000000000000000000000000000000000000000000000000000000000000000"
            "000000000000000000000000000000000000000000000000000000000000000000000000";
        const char* FINISH_GOLDEN_HEX = "0700000000010000";
        const char* DATA_GOLDEN_HEX = "0403000012340009000100000000616263";
        const char* HEADER_GOLDEN_HEX = "01000000000200130001000100000000000000030005612e747874";

        // Setting golden vector.
        {
            auto request = build_setting_request(1472, 1);
            check(request.size() == SETTING_FRAME_SIZE, "dfile setting request length");
            check_hex_eq(SETTING_GOLDEN_HEX, request, "dfile setting request bytes");

            auto reply = build_setting_reply(1472, 1);
            check(reply.size() == SETTING_FRAME_SIZE, "dfile setting reply length");
            check_hex_eq(SETTING_GOLDEN_HEX, reply, "dfile setting reply bytes");
        }

        // Frame golden vectors.
        {
            auto finish = encode_frame(7, 0, 0, 1, {});
            check_hex_eq(FINISH_GOLDEN_HEX, finish, "dfile finish frame");

            std::vector<uint8_t> data_payload(9, 0);
            data_payload[0] = 0x00;
            data_payload[1] = 0x01;  // file_id = 1 (big-endian u16)
            data_payload[6] = 'a';
            data_payload[7] = 'b';
            data_payload[8] = 'c';
            auto data = encode_frame(4, 3, 0, 0x1234, data_payload);
            check_hex_eq(DATA_GOLDEN_HEX, data, "dfile data frame");

            std::vector<DfileHeaderFile> header_files;
            header_files.push_back(DfileHeaderFile{1, 3, utf8_bytes("a.txt")});
            auto pages = build_header_pages(header_files, 2, 1472);
            check(pages.size() == 1, "dfile single-file header page count");
            check_hex_eq(HEADER_GOLDEN_HEX, pages[0], "dfile header frame");
        }

        // Decode round trip and validation.
        {
            std::vector<uint8_t> payload = {9, 8, 7, 6};
            auto frame = encode_frame(4, 1, 0, 0x0102, payload);
            auto decoded = decode_frame(frame, std::optional<uint16_t>(0x0102), 0);
            check(decoded.kind == 4, "dfile decoded kind");
            check(decoded.flag == 1, "dfile decoded flag");
            check(decoded.session_id == 0, "dfile decoded session");
            check(decoded.trans_id == 0x0102, "dfile decoded transaction");
            check(decoded.payload == payload, "dfile decoded payload");

            check(throws_protocol(ProtocolError::Kind::DfileProtocol,
                                  [&] { (void)decode_frame(frame, std::optional<uint16_t>(0x0103), 0); }),
                  "dfile decode wrong transaction");
            check(throws_protocol(ProtocolError::Kind::DfileProtocol,
                                  [&] {
                                      (void)decode_frame(
                                          std::vector<uint8_t>(frame.begin(), frame.end() - 1),
                                          std::nullopt, 0);
                                  }),
                  "dfile decode truncated");
        }

        // Setting reply parsing: 108 / 111 / oversize / malformed.
        {
            auto reply = build_setting_reply(1472, 1);

            auto parsed = parse_setting_reply(reply, true);
            check(parsed.mtu == 1472, "dfile 108 B setting reply MTU");
            check(parsed.conn_type == 1, "dfile 108 B setting reply conn_type");
            check(parsed.transport == "udp", "dfile 108 B setting reply transport");
            check(parsed.version == 1, "dfile 108 B setting reply version");

            auto strict = parse_setting_reply(reply, false);
            check(strict.mtu == 1472, "dfile frozen 108 B parse MTU");

            auto extended = reply;
            extended.resize(111, 0);
            extended[6] = 0x00;
            extended[7] = 103;  // declared = 103
            auto ext_parsed = parse_setting_reply(extended, true);
            check(ext_parsed.mtu == 1472, "dfile 111 B extended setting reply MTU");
            check(ext_parsed.conn_type == 1, "dfile 111 B extended setting reply conn_type");
            check(throws_protocol(ProtocolError::Kind::DfileSetting,
                                  [&] { (void)parse_setting_reply(extended, false); }),
                  "dfile 111 B strict parse rejects");

            auto oversize = std::vector<uint8_t>(257, 0);
            oversize[0] = 0x08;
            oversize[6] = 0x00;
            oversize[7] = 249;
            check(throws_protocol(ProtocolError::Kind::DfileSetting,
                                  [&] { (void)parse_setting_reply(oversize, true); }),
                  "dfile oversize setting reply rejects");

            auto bad_header = reply;
            bad_header[0] = 0x00;
            check(throws_protocol(ProtocolError::Kind::DfileSetting,
                                  [&] { (void)parse_setting_reply(bad_header, true); }),
                  "dfile bad setting header rejects");

            auto bad_declared = reply;
            bad_declared[6] = 0x00;
            bad_declared[7] = 99;
            check(throws_protocol(ProtocolError::Kind::DfileSetting,
                                  [&] { (void)parse_setting_reply(bad_declared, true); }),
                  "dfile bad declared length rejects");

            auto bad_conn = reply;
            bad_conn[10] = 0x00;
            bad_conn[11] = 2;
            check(throws_protocol(ProtocolError::Kind::DfileSetting,
                                  [&] { (void)parse_setting_reply(bad_conn, true); }),
                  "dfile bad conn_type rejects");
        }

        // Transport names.
        {
            check(transport_name_for_conn_type(CONN_TYPE_UDP) == "udp", "dfile transport udp");
            check(transport_name_for_conn_type(CONN_TYPE_TCP) == "tcp", "dfile transport tcp");
            check(throws_protocol(ProtocolError::Kind::DfileSetting,
                                  [&] { (void)transport_name_for_conn_type(2); }),
                  "dfile transport unknown rejects");
        }

        // Header page pagination and parsing.
        {
            std::vector<DfileHeaderFile> files;
            files.push_back(DfileHeaderFile{1, 1, std::vector<uint8_t>(250, 'A')});
            files.push_back(DfileHeaderFile{2, 2, std::vector<uint8_t>(250, 'B')});
            auto pages = build_header_pages(files, 7, 512);
            check(pages.size() == 2, "dfile header pagination splits across pages");

            auto page0 = parse_header_page(decode_frame(pages[0], std::nullopt, 0).payload);
            auto page1 = parse_header_page(decode_frame(pages[1], std::nullopt, 0).payload);
            check(page0.node_count == 2 && page0.files.size() == 1 && page0.files[0].file_id == 1,
                  "dfile header page 0");
            check(page1.node_count == 2 && page1.files.size() == 1 && page1.files[0].file_id == 2,
                  "dfile header page 1");
        }

        // File name sanitization.
        {
            auto s = try_sanitize_file_name("../../evil.txt");
            check(s.has_value() && *s == "evil.txt", "dfile sanitize forward-slash traversal");
            s = try_sanitize_file_name("..\\..\\evil.txt");
            check(s.has_value() && *s == "evil.txt", "dfile sanitize backslash traversal");
            s = try_sanitize_file_name("sub/dir/ok.txt");
            check(s.has_value() && *s == "ok.txt", "dfile sanitize nested path");
            s = try_sanitize_file_name("测试文件.txt");
            check(s.has_value() && *s == "测试文件.txt", "dfile sanitize Chinese name");

            check(!try_sanitize_file_name("..").has_value(), "dfile sanitize bare .. rejected");
            check(!try_sanitize_file_name("...").has_value(), "dfile sanitize dots-only rejected");
            check(!try_sanitize_file_name("").has_value(), "dfile sanitize empty rejected");
            check(!try_sanitize_file_name(std::string("bad\0name.txt", 12)).has_value(),
                  "dfile sanitize NUL rejected");
            check(!try_sanitize_file_name("bad|name.txt").has_value(),
                  "dfile sanitize reserved char rejected");

            std::string cleaned = *try_sanitize_file_name("../../evil.txt");
            check(cleaned.find('/') == std::string::npos && cleaned.find('\\') == std::string::npos,
                  "dfile sanitize strips separators");
        }
    }

    // -----------------------------------------------------------------------
    // 28. modem: trust_store
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::modem;

        check(throws_modem(ModemError::Kind::Argument,
                           [] { (void)ModemTrustStore(std::string("   ")); }),
              "modem trust store rejects whitespace path");

        std::string dir = temp_dir("modem-trust-" + std::to_string(::GetCurrentProcessId()));
        std::error_code ec;
        fs::remove_all(fs::path(dir), ec);
        fs::create_directories(fs::path(dir), ec);
        std::string path = join(dir, "modem_trust.json");

        ModemTrustStore store(path);
        check(!store.exists(), "modem trust store initially absent");
        check(!store.load().has_value(), "modem trust load missing returns null");

        std::string key_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        std::string synthetic_bt_mac = "02:11:22:33:44:55";

        ModemTrustState state;
        state.local_udid = ModemTrustStore::generate_local_udid();
        state.peer_device_name = "Mate 80";
        state.peer_bt_mac = synthetic_bt_mac;
        state.peer_lnn_cred_id = "peer-cred-id";
        state.peer_access_user_sk_id = 1996915956;
        state.pin_session_key_hex = key_hex;
        check(state.is_complete_for_br_connect(), "modem trust state should be ready for BR");

        std::string redacted = state.to_string();
        check(redacted.find(key_hex) == std::string::npos, "modem trust to_string redacts key");
        check(redacted.find("02:11:22") == std::string::npos,
              "modem trust to_string redacts BT MAC");
        check(redacted.find("Mate 80") != std::string::npos,
              "modem trust to_string includes peer name");

        store.save(state);
        check(store.exists(), "modem trust store exists after save");
        auto loaded = store.load();
        check(loaded.has_value(), "modem trust loaded state");
        if (loaded) {
            check(loaded->local_udid == state.local_udid, "modem trust local UDID persisted");
            check(loaded->pin_session_key_hex == key_hex, "modem trust key persisted");
            auto mac48 =
                ModemTrustState::try_parse_mac48(std::optional<std::string>(loaded->peer_bt_mac));
            check(mac48.has_value() && *mac48 == 0x021122334455ULL, "modem trust MAC value");
        }

        store.remove();
        check(!store.exists(), "modem trust store deleted");
        fs::remove_all(fs::path(dir), ec);
    }

    // -----------------------------------------------------------------------
    // 29. modem: dmodem_protocol
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::modem;

        {
            auto resp = build_capability_negotiate_response();
            check(resp.size() == 48, "dmodem CapNegResp total length");
            check(read_i32(resp, 12) == 2, "dmodem receiver=2");
            check(read_i32(resp, 16) == 28, "dmodem payloadLen=28");
            check(resp[20] == 0x01 && resp[21] == 0x1A && resp[22] == 0x81 && resp[23] == 0x18,
                  "dmodem DCMS header");
            check(read_i32(resp, 24) == 1, "dmodem result=1");
            check(read_i32(resp, 28) == 17, "dmodem deviceType=17");
            check(read_i32(resp, 32) == 1, "dmodem peerModemId=1");
        }

        {
            std::vector<uint8_t> req(620, 0);
            write_i32(req, 12, RECEIVER_RIL);
            write_u16(req, 22, UNSOL_ID_RIL_HAND_SHAKE);
            write_i32(req, 24, 11);
            write_i32(req, 28, 22);
            req[32] = 0xAA;
            req[160] = 0xBB;
            req[292] = 0xCC;
            req[420] = 0xDD;

            check(is_ril_handshake_request(req), "dmodem should detect 620B RIL handshake");
            auto reply = build_ril_handshake_reply(req);
            check(reply.size() == 620, "dmodem reply length");
            check(read_i32(reply, 24) == 22, "dmodem swapped modemId 24");
            check(read_i32(reply, 28) == 11, "dmodem swapped modemId 28");
            check(reply[32] == 0xBB, "dmodem swapped outer dst");
            check(reply[160] == 0xAA, "dmodem swapped outer src");
            check(reply[292] == 0xDD, "dmodem swapped inner dst");
            check(reply[420] == 0xCC, "dmodem swapped inner src");
        }

        {
            auto on_req = build_cellular_data_request(true);
            auto off_req = build_cellular_data_request(false);
            check(on_req.size() == 296, "dmodem 14027 length");
            check(read_i32(on_req, 12) == 4, "dmodem receiver=4");
            check(read_i32(on_req, 16) == 276, "dmodem payloadLen=276");
            check(read_u32(on_req, 20) == (14027u << 16), "dmodem unsolId<<16");
            check(on_req[292] == 1, "dmodem isActive=1");
            check(off_req[292] == 0, "dmodem isActive=0");

            std::vector<uint8_t> ril(620, 0);
            std::string local_netid = "local-netid";
            std::string peer_netid = "peer-netid";
            for (size_t i = 0; i < local_netid.size(); i++)
                ril[32 + i] = static_cast<uint8_t>(local_netid[i]);
            for (size_t i = 0; i < peer_netid.size(); i++)
                ril[160 + i] = static_cast<uint8_t>(peer_netid[i]);
            auto r5502 = build_route_config_request(ril, "192.168.137.1");
            check(r5502.size() == 342, "dmodem 5502 length");
            check(read_i32(r5502, 16) == 322, "dmodem 5502 payloadLen");
            check(read_u16(r5502, 22) == 5502, "dmodem unsolId=5502");
            check(std::string(r5502.begin() + 32, r5502.begin() + 42) == "peer-netid",
                  "dmodem dst netId");
            check(std::string(r5502.begin() + 160, r5502.begin() + 171) == "local-netid",
                  "dmodem src netId");
            check(std::string(r5502.begin() + 296, r5502.begin() + 309) == "192.168.137.1",
                  "dmodem clientP2pIp slot 1");
            check(std::string(r5502.begin() + 312, r5502.begin() + 325) == "192.168.137.1",
                  "dmodem clientRmnetAddr slot 2");
        }

        {
            std::vector<uint8_t> ack(94, 0);
            write_i32(ack, 12, RECEIVER_DCP_RSP);
            write_u16(ack, 20, 1);
            write_i32(ack, 86, 0);
            write_i32(ack, 90, 0);
            auto ack_parsed = try_parse_route_ack(ack);
            check(ack_parsed.has_value() && ack_parsed->first == 0 && ack_parsed->second == 0,
                  "dmodem route ack");

            std::vector<uint8_t> rsp14026(300, 0);
            write_u16(rsp14026, 22, UNSOL_ID_CELL_DATA_RSP);
            write_i32(rsp14026, 292, 1);
            write_i32(rsp14026, 296, 0);
            auto rsp_parsed = try_parse_cellular_data_response(rsp14026);
            check(rsp_parsed.has_value() && rsp_parsed->first == 1 && rsp_parsed->second == 0,
                  "dmodem 14026 parse");
        }

        {
            std::vector<uint8_t> frame(1332, 0);
            write_i32(frame, 12, RECEIVER_RIL);
            write_u16(frame, 22, UNSOL_ID_CELL_DATA_INFO);
            std::string proto = "IPV4V6";
            for (size_t i = 0; i < proto.size(); i++)
                frame[316 + i] = static_cast<uint8_t>(proto[i]);
            std::string iface = "rmnet0";
            for (size_t i = 0; i < iface.size(); i++)
                frame[396 + i] = static_cast<uint8_t>(iface[i]);
            std::string addresses = "10.92.254.109 240e:445:2350:926a:2dbb:f9f4:c12e:4975";
            for (size_t i = 0; i < addresses.size(); i++)
                frame[476 + i] = static_cast<uint8_t>(addresses[i]);
            std::string dns = "219.146.1.66 219.147.1.66 240e:4e::66 240e:4e:800::66";
            for (size_t i = 0; i < dns.size(); i++)
                frame[556 + i] = static_cast<uint8_t>(dns[i]);
            write_i32(frame, 796, 1400);

            auto info = try_parse_cellular_net_info(frame);
            check(info.has_value(), "dmodem should parse 1332B cellular net info");
            if (info) {
                check(info->protocol == "IPV4V6", "dmodem protocol");
                check(info->interface_name == "rmnet0", "dmodem interface name");
                check(info->ipv4_address == "10.92.254.109", "dmodem IPv4 address");
                check(info->ipv4_dns_servers.size() == 2, "dmodem IPv4 DNS count");
                check(info->ipv4_dns_servers[0] == "219.146.1.66", "dmodem DNS 1");
                check(info->ipv4_dns_servers[1] == "219.147.1.66", "dmodem DNS 2");
                check(info->mtu == 1400, "dmodem MTU");
            }
        }

        {
            check(format_traffic_bytes(-10) == "0 B", "dmodem negative bytes");
            check(format_traffic_bytes(0) == "0 B", "dmodem zero bytes");
            check(format_traffic_bytes(512) == "512 B", "dmodem bytes range");
            check(format_traffic_bytes(1023) == "1023 B", "dmodem bytes upper bound");
            check(format_traffic_bytes(1024) == "1.0 KB", "dmodem KB lower bound");
            check(format_traffic_bytes(1536) == "1.5 KB", "dmodem KB fraction");
            check(format_traffic_bytes(1024 * 1024) == "1.00 MB", "dmodem MB lower bound");
            check(format_traffic_bytes(static_cast<int64_t>(2.5 * 1024.0 * 1024.0)) == "2.50 MB",
                  "dmodem MB fraction");
            check(format_traffic_bytes(1024LL * 1024 * 1024) == "1.00 GB", "dmodem GB lower bound");
            check(format_traffic_bytes(static_cast<int64_t>(1.25 * 1024.0 * 1024.0 * 1024.0)) ==
                      "1.25 GB",
                  "dmodem GB fraction");
        }

        {
            auto opt = [](const char* s) -> std::optional<std::string> {
                return s ? std::optional<std::string>(std::string(s)) : std::nullopt;
            };
            const char* HIDDEN_XML =
                "<WLANProfile><SSIDConfig><nonBroadcast>true</nonBroadcast></SSIDConfig>"
                "<connectionMode>manual</connectionMode><MSM><security><authEncryption>"
                "<authentication>WPA2PSK</authentication><encryption>AES</encryption>"
                "</authEncryption></security></MSM></WLANProfile>";
            const char* VISIBLE_XML =
                "<WLANProfile><SSIDConfig><nonBroadcast>false</nonBroadcast></SSIDConfig>"
                "<connectionMode>manual</connectionMode><MSM><security><authEncryption>"
                "<authentication>WPA2PSK</authentication><encryption>AES</encryption>"
                "</authEncryption></security></MSM></WLANProfile>";
            const char* AUTO_XML =
                "<WLANProfile><connectionMode>auto</connectionMode><MSM><security>"
                "<authEncryption><authentication>WPA2PSK</authentication><encryption>AES"
                "</encryption></authEncryption></security></MSM></WLANProfile>";
            const char* WPA3_XML =
                "<WLANProfile><connectionMode>manual</connectionMode><MSM><security>"
                "<authEncryption><authentication>WPA3SAE</authentication><encryption>AES"
                "</encryption></authEncryption></security></MSM></WLANProfile>";

            check(is_stale_fenxiang_direct_profile(opt("DIRECT-ln-Mate 80"), opt(HIDDEN_XML)),
                  "dmodem matches hidden manual WPA2PSK/AES DIRECT-*");
            check(is_stale_fenxiang_direct_profile(opt("DIRECT-qJ-Mate 80"), opt(VISIBLE_XML)),
                  "dmodem matches visible manual WPA2PSK/AES DIRECT-*");
            check(!is_stale_fenxiang_direct_profile(opt("C"), opt(HIDDEN_XML)),
                  "dmodem rejects non-DIRECT SSID");
            check(!is_stale_fenxiang_direct_profile(opt("HUAWEI Mate 80"), opt(HIDDEN_XML)),
                  "dmodem rejects normal hotspot SSID");
            check(!is_stale_fenxiang_direct_profile(opt("DIRECT-ln-Mate 80"), opt(AUTO_XML)),
                  "dmodem rejects auto-connect profile");
            check(!is_stale_fenxiang_direct_profile(opt("DIRECT-ln-Mate 80"), opt(WPA3_XML)),
                  "dmodem rejects non-WPA2PSK profile");
            check(!is_stale_fenxiang_direct_profile(std::nullopt, opt(HIDDEN_XML)),
                  "dmodem rejects null name");
            check(!is_stale_fenxiang_direct_profile(opt(""), opt(HIDDEN_XML)),
                  "dmodem rejects empty name");
            check(!is_stale_fenxiang_direct_profile(opt("DIRECT-ln-Mate 80"), std::nullopt),
                  "dmodem rejects null XML");
            check(!is_stale_fenxiang_direct_profile(opt("DIRECT-ln-Mate 80"), opt("  ")),
                  "dmodem rejects blank XML");
        }
    }

    // -----------------------------------------------------------------------
    // 30. modem: softbus_modem_framing
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::modem;

        {
            std::vector<uint8_t> body = utf8_bytes("{\"TECmd\":\"retAuthInfo\"}");
            auto frame =
                pack_br_auth_frame(2, DATA_TYPE_DEVICE_ID, MODULE_TRUST_ENGINE, 608105234, 0, body);

            auto conn = try_unpack_conn_header(frame);
            check(conn.has_value(), "softbus unpack conn head");
            check(conn.has_value() && conn->module == MODULE_DEVICE_AUTH, "softbus conn module");
            check(conn.has_value() && conn->seq == 2, "softbus conn seq");

            std::vector<uint8_t> auth_slice;
            if (conn) {
                size_t len = static_cast<size_t>(conn->len);
                auth_slice.assign(
                    frame.begin() + static_cast<std::ptrdiff_t>(CONN_HEAD_SIZE),
                    frame.begin() + static_cast<std::ptrdiff_t>(CONN_HEAD_SIZE + len));
            }
            auto auth = try_unpack_auth_data(auth_slice);
            check(auth.has_value(), "softbus unpack auth head");
            check(auth.has_value() && auth->first.data_type == DATA_TYPE_DEVICE_ID,
                  "softbus auth dataType");
            check(auth.has_value() && auth->first.module == MODULE_TRUST_ENGINE,
                  "softbus auth module");
            check(auth.has_value() && auth->second == body, "softbus unpacked body");

            std::string synthetic_go_mac = "02:aa:bb:cc:dd:01";
            std::string synthetic_peer_mac = "02:aa:bb:cc:dd:02";
            std::string p2p_json = build_p2p_conn_v1_request_json(
                synthetic_go_mac, synthetic_peer_mac, "192.168.137.1", 40744, "DIRECT-ABC-FX",
                "Pass1234", 5745);
            std::string verify_json =
                build_verify_p2p_request_json("192.168.137.1", 40742, "192.168.137.71");
            check(!p2p_json.empty() && p2p_json.back() != '\0',
                  "softbus P2P JSON must not end with NUL");
            check(!verify_json.empty() && verify_json.back() != '\0',
                  "softbus VerifyP2P JSON must not end with NUL");
            check(p2p_json.find("\"KEY_COMMAND_TYPE\":8") != std::string::npos,
                  "softbus P2P command type");
            check(verify_json.find("\"CODE\":3") != std::string::npos, "softbus VerifyP2P code");
        }

        {
            std::string synthetic_wlan_mac = "02:cc:dd:ee:ff:01";
            std::string synthetic_go_bssid = "02:cc:dd:ee:ff:02";

            std::string gc_req =
                build_p2p_conn_v1_gc_request_json(synthetic_wlan_mac, -1, std::nullopt);
            check(!gc_req.empty() && gc_req.back() != '\0',
                  "softbus GC request JSON must not end with NUL");
            check(gc_req.find("\"KEY_COMMAND_TYPE\":8") != std::string::npos,
                  "softbus GC req cmd=8");
            check(gc_req.find("\"KEY_CONTENT_TYPE\":2") != std::string::npos,
                  "softbus GC req contentType=2");
            check(gc_req.find("\"KEY_ROLE\":5") != std::string::npos, "softbus GC req role=5");
            check(gc_req.find("\"KEY_EXPECTED_ROLE\":3") != std::string::npos,
                  "softbus GC req expectedRole=3");

            std::string result_json =
                build_p2p_conn_v1_result_json(synthetic_wlan_mac, "192.168.49.20", 0);
            check(!result_json.empty() && result_json.back() != '\0',
                  "softbus Result JSON must not end with NUL");
            check(result_json.find("\"KEY_COMMAND_TYPE\":9") != std::string::npos,
                  "softbus Result cmd=9");
            check(result_json.find("\"KEY_CONTENT_TYPE\":3") != std::string::npos,
                  "softbus Result contentType=3");
            check(result_json.find("\"KEY_RESULT\":0") != std::string::npos, "softbus Result=0");

            std::string disc_json = build_p2p_disconnect_v1_request_json(synthetic_wlan_mac);
            check(!disc_json.empty() && disc_json.back() != '\0',
                  "softbus Disconnect JSON must not end with NUL");
            check(disc_json.find("\"KEY_COMMAND_TYPE\":5") != std::string::npos,
                  "softbus Disconnect cmd=5");

            std::string force_disc_json =
                build_p2p_force_disconnect_v1_request_json(synthetic_wlan_mac);
            check(!force_disc_json.empty() && force_disc_json.back() != '\0',
                  "softbus ForceDisconnect JSON must not end with NUL");
            check(force_disc_json.find("\"KEY_COMMAND_TYPE\":32") != std::string::npos,
                  "softbus ForceDisconnect cmd=32");

            std::string static_offer_json =
                std::string("{\"KEY_VERSION\":2,\"KEY_COMMAND_TYPE\":9,\"KEY_CONTENT_TYPE\":1,") +
                "\"KEY_GO_IP\":\"192.168.49.1\",\"KEY_GO_PORT\":39667," +
                "\"KEY_GO_MAC\":\"" + synthetic_go_bssid + "\"," +
                "\"KEY_GC_IP\":\"192.168.49.20\"," +
                "\"KEY_GROUP_CONFIG\":\"DIRECT-TEST-GO\\n" + synthetic_go_bssid +
                "\\nSecretPass1\\n5180\"}";
            auto static_offer = try_parse_p2p_go_offer(static_offer_json);
            check(static_offer.has_value(), "softbus parse 4-part GO offer");
            check(static_offer.has_value() && static_offer->ssid == "DIRECT-TEST-GO",
                  "softbus staticOffer SSID");
            check(static_offer.has_value() && static_offer->passphrase == "SecretPass1",
                  "softbus staticOffer passphrase");
            check(static_offer.has_value() && static_offer->frequency_mhz == 5180,
                  "softbus staticOffer freq");
            check(static_offer.has_value() && static_offer->go_ip == "192.168.49.1",
                  "softbus staticOffer GoIp");
            check(static_offer.has_value() && static_offer->go_port == 39667,
                  "softbus staticOffer GoPort");
            check(static_offer.has_value() && static_offer->gc_ip == "192.168.49.20",
                  "softbus staticOffer GcIp");
            check(static_offer.has_value() && !static_offer->expect_dhcp,
                  "softbus 4-part offer with GC IP should not expect DHCP");
            if (static_offer) {
                std::string redacted = static_offer->to_string();
                check(redacted.find("DIRECT-TEST-GO") == std::string::npos,
                      "softbus ToString must redact SSID");
                check(redacted.find("SecretPass1") == std::string::npos,
                      "softbus ToString must redact passphrase");
                check(redacted.find(synthetic_go_bssid) == std::string::npos,
                      "softbus ToString must redact BSSID");
            }

            std::string dhcp_offer_json =
                std::string("{\"KEY_VERSION\":2,\"KEY_COMMAND_TYPE\":9,\"KEY_CONTENT_TYPE\":1,") +
                "\"KEY_GO_IP\":\"192.168.49.1\",\"KEY_GO_PORT\":39667," +
                "\"KEY_GC_IP\":\"192.168.49.20\"," +
                "\"KEY_GROUP_CONFIG\":\"DIRECT-DHCP-GO\\n" + synthetic_go_bssid +
                "\\nSecretPass2\\n5745\\n1\"}";
            auto dhcp_offer = try_parse_p2p_go_offer(dhcp_offer_json);
            check(dhcp_offer.has_value() && dhcp_offer->expect_dhcp,
                  "softbus mode=1 offer should expect DHCP");
            check(dhcp_offer.has_value() && dhcp_offer->mode == "1", "softbus mode=1 parsed");

            std::string bad_json = "{\"KEY_COMMAND_TYPE\":9,\"KEY_CONTENT_TYPE\":3,\"KEY_RESULT\":0}";
            check(!try_parse_p2p_go_offer(bad_json).has_value(),
                  "softbus result packet must not parse as GO offer");
        }
    }

    // -----------------------------------------------------------------------
    // 31. modem: modem_crypto
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::modem;

        {
            // EC-SPEKE PIN auth round trip against a simulated server.
            const std::string PIN = "482917";
            HiChainPinClient client;
            std::string start_json = client.build_start_packet(123456);

            auto msg_raw = json_member_raw(start_json, "msg");
            check(msg_raw.has_value(), "modem_crypto start packet has msg array");
            std::vector<std::string> msg_items =
                json_array_elements(msg_raw.value_or(std::string()));
            check(msg_items.size() == 2, "modem_crypto start packet has two msg items");

            std::string client_hs =
                json_member_raw(msg_items[0], "data").value_or(std::string());
            std::vector<uint8_t> client_prot = append_nul_vec(utf8_bytes(client_hs));

            std::string second_data =
                json_member_raw(msg_items[1], "data").value_or(std::string());
            std::string auth_data_c =
                json_member_raw(second_data, "authData").value_or(std::string());
            std::string auth_id_c_hex =
                json_string_value(json_member_raw(auth_data_c, "authIdC").value_or(std::string()));
            std::vector<uint8_t> auth_id_c = decode_hex(auth_id_c_hex);

            std::vector<uint8_t> salt16 = test_random_bytes(16);
            std::vector<uint8_t> auth_id_s =
                utf8_bytes("22E94F42F7AD55EBAA37D7043F16C561257EE8E37C4B81E73A3FE2C972A8BF52");

            std::vector<uint8_t> secret =
                hkdf_sha256(utf8_bytes(PIN), 32, salt16, utf8_bytes("hichain_speke_base_info"));
            std::vector<uint8_t> base_point = hash_to_point(secret);

            std::vector<uint8_t> esk_s = test_random_bytes(32);
            esk_s[31] &= 0xF8;
            esk_s[0] &= 0x7F;
            esk_s[0] |= 0x40;
            std::vector<uint8_t> epk_s = x25519_scalar_mult(esk_s, base_point, false, true);

            std::string server_hs_json =
                "{\"vr\":\"2.0.0\",\"type\":0,\"ability\":[{\"protocol\":1,\"tdCmds\":[]}],"
                "\"spCmds\":[]}";
            std::vector<uint8_t> server_prot = append_nul_vec(utf8_bytes(server_hs_json));

            std::string server_start =
                std::string("{\"requestId\":\"123456\",\"appId\":"
                            "\"ohos.distributedhardware.devicemanager\",\"msg\":[") +
                "{\"type\":2,\"data\":" + server_hs_json + "}," +
                "{\"type\":3,\"data\":{\"protocol\":1,\"authData\":{\"event\":2,\"salt\":\"" +
                HiChainPinClient::to_lower_hex(salt16) + "\",\"authIdS\":\"" +
                HiChainPinClient::to_lower_hex(auth_id_s) + "\",\"epkS\":\"" +
                HiChainPinClient::to_lower_hex(epk_s) + "\"}}}]}";

            std::string finish_req =
                client.process_server_start_and_build_finish(server_start, PIN, std::nullopt);

            auto finish_msg_raw = json_member_raw(finish_req, "msg");
            std::vector<std::string> finish_items =
                json_array_elements(finish_msg_raw.value_or(std::string()));
            std::string finish_data =
                json_member_raw(finish_items[0], "data").value_or(std::string());
            std::string ad_c = json_member_raw(finish_data, "authData").value_or(std::string());
            std::vector<uint8_t> epk_c =
                decode_hex(json_string_value(json_member_raw(ad_c, "epkC").value_or(std::string())));
            std::vector<uint8_t> kcf_c = decode_hex(
                json_string_value(json_member_raw(ad_c, "kcfDataC").value_or(std::string())));

            std::vector<uint8_t> p_point_s = x25519_scalar_mult(esk_s, epk_c, false, true);
            std::vector<uint8_t> sid_c = test_sha256(HiChainPinClient::concat({auth_id_c, epk_c}));
            std::vector<uint8_t> sid_s = test_sha256(HiChainPinClient::concat({auth_id_s, epk_s}));
            int32_t cmp = HiChainPinClient::compare_unsigned_big_endian(sid_c, sid_s);
            std::vector<uint8_t> sid = (cmp >= 0)
                                           ? HiChainPinClient::concat({sid_c, sid_s})
                                           : HiChainPinClient::concat({sid_s, sid_c});
            std::vector<uint8_t> shared_s =
                test_sha256(HiChainPinClient::concat(
                    {sid, p_point_s, utf8_bytes("hichain_speke_shared_secret_info")}));
            std::vector<uint8_t> expected_kcf_c = test_sha256(HiChainPinClient::concat(
                {std::vector<uint8_t>{0x04}, epk_c, epk_s, shared_s, base_point, client_prot,
                 server_prot}));
            check(expected_kcf_c == kcf_c, "modem_crypto kcfDataC proof matches server");

            std::vector<uint8_t> kcf_s = test_sha256(HiChainPinClient::concat(
                {std::vector<uint8_t>{0x03}, epk_c, epk_s, shared_s, base_point, server_prot,
                 client_prot}));
            std::string server_finish =
                std::string("{\"requestId\":\"123456\",\"appId\":"
                            "\"ohos.distributedhardware.devicemanager\",\"msg\":[") +
                "{\"type\":3,\"data\":{\"protocol\":1,\"authData\":{\"event\":4,\"kcfDataS\":\"" +
                HiChainPinClient::to_lower_hex(kcf_s) + "\"}}}]}";

            std::vector<uint8_t> client_key = client.verify_server_finish(server_finish, true);
            std::vector<uint8_t> server_key =
                hkdf_sha256(shared_s, 32, salt16, utf8_bytes("hichain_speke_sessionkey_info"));
            check(server_key == client_key, "modem_crypto EC-SPEKE session key matches");
        }

        {
            auto [priv_a, pub_a] = generate_ed25519_agreement_key_pair();
            auto [priv_b, pub_b] = generate_ed25519_agreement_key_pair();
            std::vector<uint8_t> shared_ab = ed25519_agree_shared_secret(priv_a, pub_b);
            std::vector<uint8_t> shared_ba = ed25519_agree_shared_secret(priv_b, pub_a);
            check(shared_ab.size() == 32, "modem_crypto ed25519 shared secret length");
            bool all_zero =
                std::all_of(shared_ab.begin(), shared_ab.end(), [](uint8_t b) { return b == 0; });
            check(!all_zero, "modem_crypto ed25519 shared secret nonzero");
            check(shared_ab == shared_ba, "modem_crypto ed25519 agreement symmetric");
        }

        {
            std::vector<uint8_t> key = test_random_bytes(32);
            std::string payload_text = "{\"CODE\":3,\"P2P_IP\":\"192.168.137.1\"}";
            std::vector<uint8_t> payload = utf8_bytes(payload_text);

            std::vector<uint8_t> enc_indexed =
                SoftBusModemCrypto::encrypt_with_key_index(key, 608105234, payload);
            auto [dec_indexed, decoded_index] =
                SoftBusModemCrypto::decrypt_with_key_index(key, enc_indexed);
            check(decoded_index == 608105234, "modem_crypto decoded keyIndex");
            check(dec_indexed == payload, "modem_crypto key-indexed AES-GCM round-trip");

            std::vector<uint8_t> enc_raw =
                SoftBusModemCrypto::encrypt_raw_aes_gcm(key, utf8_bytes("true"));
            std::vector<uint8_t> dec_raw = SoftBusModemCrypto::decrypt_raw_aes_gcm(key, enc_raw);
            check(dec_raw == utf8_bytes("true"), "modem_crypto raw AES-GCM round-trip");

            std::string dm_enc = DmCryptoMgr::encrypt_message(key, "hello-dm");
            check(DmCryptoMgr::decrypt_message(key, dm_enc) == "hello-dm",
                  "modem_crypto DM AES-GCM round-trip");

            std::vector<uint8_t> z = DmCryptoMgr::zlib_compress(payload);
            check(DmCryptoMgr::zlib_decompress(z) == payload, "modem_crypto ZLib round-trip");
        }
    }

    // -----------------------------------------------------------------------
    // 32. lan: softbus_frame_codec
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::lan;

        // encode / decode round trip.
        {
            std::vector<uint8_t> payload = {0x01, 0x02, 0x03, 0xFE, 0xFF};
            std::vector<uint8_t> encoded =
                encode(MODULE_DEVICE_INFO, 0x1122334455667788LL, 0x1234, payload);

            check(encoded[0] == 0xCE && encoded[1] == 0xFA && encoded[2] == 0xBE &&
                      encoded[3] == 0xBA,
                  "softbus magic bytes CE FA BE BA");
            check(read_i32(encoded, 4) == MODULE_DEVICE_INFO, "softbus module little-endian");

            uint64_t seq_le = 0;
            for (int i = 0; i < 8; i++) seq_le |= static_cast<uint64_t>(encoded[8 + i]) << (8 * i);
            check(static_cast<int64_t>(seq_le) == 0x1122334455667788LL, "softbus seq little-endian");
            check(read_i32(encoded, 16) == 0x1234, "softbus flag little-endian");
            check(read_u32(encoded, 20) == payload.size(), "softbus data length little-endian");

            auto decoded = try_decode(encoded);
            check(decoded.has_value(), "softbus try_decode has value");
            if (decoded) {
                check(decoded->second == HEADER_SIZE + payload.size(), "softbus consumed bytes");
                check(decoded->first.module == MODULE_DEVICE_INFO, "softbus decoded module");
                check(decoded->first.seq == 0x1122334455667788LL, "softbus decoded seq");
                check(decoded->first.flag == 0x1234, "softbus decoded flag");
                check(decoded->first.payload == payload, "softbus decoded payload");
            }
        }

        // encode_json appends NUL.
        {
            const std::string json = "{\"deviceId\":\"abc\"}";
            std::vector<uint8_t> encoded = encode_json(MODULE_TRUST_ENGINE, 9, 0, json, true);
            auto decoded = try_decode(encoded);
            check(decoded.has_value(), "softbus json frame decodes");
            if (decoded) {
                check(decoded->first.payload.size() == json.size() + 1,
                      "softbus json payload includes NUL");
                check(!decoded->first.payload.empty() && decoded->first.payload.back() == 0x00,
                      "softbus json NUL terminator");
                check(std::string(decoded->first.payload.begin(),
                                  decoded->first.payload.end() - 1) == json,
                      "softbus json body");
            }
        }

        // multiple concatenated frames and partial input.
        {
            std::vector<uint8_t> a = encode(MODULE_AUTH_SDK, 42, 1, {0x10, 0x20});
            std::vector<uint8_t> b =
                encode(MODULE_AUTH_CONNECTION, -7, 2, {0x30, 0x40, 0x50});
            std::vector<uint8_t> both = a;
            both.insert(both.end(), b.begin(), b.end());

            auto first = try_decode(both);
            check(first.has_value() && first->first.module == MODULE_AUTH_SDK &&
                      first->first.seq == 42,
                  "softbus multi-frame first");
            if (first) {
                std::vector<uint8_t> rest(
                    both.begin() + static_cast<std::ptrdiff_t>(first->second), both.end());
                auto second = try_decode(rest);
                check(second.has_value() && second->first.module == MODULE_AUTH_CONNECTION &&
                          second->first.seq == -7 && second->first.flag == 2 &&
                          second->first.payload == std::vector<uint8_t>({0x30, 0x40, 0x50}),
                      "softbus multi-frame second");
            }

            std::vector<uint8_t> short_buffer(10, 0);
            check(!try_decode(short_buffer).has_value(), "softbus short buffer returns nullopt");
        }

        // invalid magic.
        {
            std::vector<uint8_t> header(HEADER_SIZE, 0);
            header[0] = 0xEF;
            header[1] = 0xBE;
            header[2] = 0xAD;
            header[3] = 0xDE;  // 0xDEADBEEF little-endian
            bool threw = false;
            std::string message;
            try {
                (void)try_decode(header);
            } catch (const LanError& e) {
                threw = (e.kind() == LanError::Kind::InvalidData);
                message = e.what();
            }
            check(threw, "softbus invalid magic throws InvalidData");
            check(message == "Invalid SoftBus frame magic 0xDEADBEEF.",
                  "softbus invalid magic message");
        }

        // oversized data length.
        {
            std::vector<uint8_t> header(HEADER_SIZE, 0);
            header[0] = 0xCE;
            header[1] = 0xFA;
            header[2] = 0xBE;
            header[3] = 0xBA;
            uint32_t too_big = static_cast<uint32_t>(MAX_PAYLOAD_BYTES) + 1;
            header[20] = static_cast<uint8_t>(too_big & 0xFF);
            header[21] = static_cast<uint8_t>((too_big >> 8) & 0xFF);
            header[22] = static_cast<uint8_t>((too_big >> 16) & 0xFF);
            header[23] = static_cast<uint8_t>((too_big >> 24) & 0xFF);
            check(throws_lan(LanError::Kind::InvalidData, [&] { (void)try_decode(header); }),
                  "softbus oversized data length throws");
        }
    }

    // -----------------------------------------------------------------------
    // 33. lan: subnet_enumerator
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::lan;

        check(compute_directed_broadcast("192.168.1.10", "255.255.255.0") == "192.168.1.255",
              "subnet /24 directed broadcast");
        check(compute_directed_broadcast("10.20.30.40", "255.255.0.0") == "10.20.255.255",
              "subnet /16 directed broadcast");
        check(compute_directed_broadcast("172.16.5.10", "255.255.252.0") == "172.16.7.255",
              "subnet /22 directed broadcast");

        bool threw = false;
        std::string message;
        try {
            (void)compute_directed_broadcast("::1", "255.255.255.0");
        } catch (const LanError& e) {
            threw = (e.kind() == LanError::Kind::Argument);
            message = e.what();
        }
        check(threw, "subnet rejects non-IPv4 address");
        check(message == "The address must be an IPv4 address. (Parameter 'address')",
              "subnet address error message");

        threw = false;
        message.clear();
        try {
            (void)compute_directed_broadcast("10.0.0.1", "::");
        } catch (const LanError& e) {
            threw = (e.kind() == LanError::Kind::Argument);
            message = e.what();
        }
        check(threw, "subnet rejects non-IPv4 mask");
        check(message == "The subnet mask must be an IPv4 address. (Parameter 'mask')",
              "subnet mask error message");
    }

    // -----------------------------------------------------------------------
    // 34. lan: coap_discovery_codec
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::lan;

        // RFC 7252 header / options / payload.
        {
            std::vector<uint8_t> packet =
                build_discover_packet("header-device", "name", "10.1.2.3", 0x0102, DiscoverOptions{});

            check(packet[0] == 0x50, "coap version 1 NON TKL 0");
            check(packet[1] == 0x02, "coap POST code");
            check(packet[2] == 0x01 && packet[3] == 0x02, "coap message id 0x0102");
            check(packet[4] == 0x38, "coap Uri-Host option header (delta 3, len 8)");
            check(std::string(packet.begin() + 5, packet.begin() + 13) == "10.1.2.3",
                  "coap Uri-Host value");
            check(packet[13] == 0x8D, "coap Uri-Path option header (delta 8, len 15 ext)");
            check(packet[14] == 0x02, "coap Uri-Path extended length");
            check(std::string(packet.begin() + 15, packet.begin() + 30) == "device_discover",
                  "coap Uri-Path value");
            check(packet[30] == 0x12, "coap Content-Format option header (delta 1, len 2)");
            check(packet[31] == 0x00 && packet[32] == 0x32, "coap Content-Format 50");
            check(packet[33] == 0xFF, "coap payload marker");

            std::string json(packet.begin() + 34, packet.end());
            check(json.find("\"mode\":1") != std::string::npos, "coap announce mode 1");
            check(json.find("\"capabilityBitmap\":[455]") != std::string::npos,
                  "coap capability array");

            auto parsed = try_parse_discover_packet(packet, std::nullopt);
            check(parsed.has_value() && !parsed->is_confirmable && parsed->message_id == 0x0102,
                  "coap announce parses non-confirmable");
        }

        // NStackX fields.
        {
            std::vector<uint8_t> packet =
                build_discover_packet("nstackx-device", "名称", "10.1.2.3", 0x0102, DiscoverOptions{});
            std::string payload = extract_payload_json(packet);
            check(!payload.empty(), "coap payload JSON present");

            auto device_id = json_member_raw(payload, "deviceId");
            check(device_id.has_value() &&
                      json_string_value(*device_id) == "{\"UDID\":\"nstackx-device\"}",
                  "coap deviceId wrapped UDID object");

            auto device_hash = json_member_raw(payload, "deviceHash");
            check(device_hash.has_value() && json_string_value(*device_hash).empty(),
                  "coap deviceHash empty");

            auto hicom = json_member_raw(payload, "hicomversion");
            check(hicom.has_value() && json_string_value(*hicom).empty(), "coap hicomversion empty");

            auto mode = json_member_raw(payload, "mode");
            check(mode.has_value() && *mode == "1", "coap announce mode");

            auto service_data = json_member_raw(payload, "serviceData");
            check(service_data.has_value() && json_string_value(*service_data) == "port:5684,",
                  "coap serviceData default port");

            auto extend = json_member_raw(payload, "extendServiceData");
            check(extend.has_value(), "coap extendServiceData present");
            if (extend) {
                std::string ext = json_string_value(*extend);
                check(ext.rfind("summary:", 0) == 0, "coap extendServiceData starts with summary");
                size_t comma = ext.find(',');
                check(comma != std::string::npos && comma > 8, "coap summary separator");
                std::string summary = ext.substr(8, comma - 8);
                check(summary.size() == 40, "coap summary is 40 hex chars");
                bool all_hex = true;
                for (char c : summary) {
                    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) all_hex = false;
                }
                check(all_hex, "coap summary is uppercase hex");
                check(ext.substr(comma) == ",nbVer:9,OH:1,icon:1,abl:31,rssi:-58",
                      "coap extendServiceData suffix");
            }

            auto btype = json_member_raw(payload, "bType");
            check(btype.has_value() && *btype == "5", "coap bType 5");

            auto seq_no = json_member_raw(payload, "seqNo");
            check(seq_no.has_value() && *seq_no == "1", "coap default seqNo");

            auto coap_uri = json_member_raw(payload, "coapUri");
            check(coap_uri.has_value() &&
                      json_string_value(*coap_uri) == "coap://10.1.2.3/device_discover",
                  "coap coapUri");
        }

        // custom listen port and seq no.
        {
            DiscoverOptions options;
            options.listen_port = 36011;
            options.seq_no = 7;
            std::vector<uint8_t> packet =
                build_discover_packet("custom-port-device", "Custom", "192.168.1.9", 3, options);
            std::string payload = extract_payload_json(packet);
            auto service_data = json_member_raw(payload, "serviceData");
            check(service_data.has_value() && json_string_value(*service_data) == "port:36011,",
                  "coap custom listen port");
            auto seq_no = json_member_raw(payload, "seqNo");
            check(seq_no.has_value() && *seq_no == "7", "coap custom seqNo");
        }

        // response mode uses CON and ACK.
        {
            DiscoverOptions options;
            options.listen_port = 36011;
            options.announce_mode = false;
            std::vector<uint8_t> packet =
                build_discover_packet("response-device", "Responder", "10.1.2.3", 0x3344, options);

            check(packet[0] == 0x42, "coap CON TKL 2 header");
            check(packet[1] == 0x02, "coap response POST");
            check(packet[2] == 0x33 && packet[3] == 0x44, "coap response message id");
            check(packet[4] == 0x11 && packet[5] == 0x22, "coap response token");
            check(packet[6] == 0xBD, "coap response Uri-Path option header");
            check(packet[7] == 0x02, "coap response Uri-Path extended length");
            check(std::string(packet.begin() + 8, packet.begin() + 23) == "device_discover",
                  "coap response Uri-Path value");
            check(packet[23] == 0x12, "coap response Content-Format header");
            check(packet[24] == 0x00 && packet[25] == 0x32, "coap response Content-Format 50");
            check(packet[26] == 0xFF, "coap response payload marker");

            std::string payload = extract_payload_json(packet);
            auto mode = json_member_raw(payload, "mode");
            check(mode.has_value() && *mode == "10", "coap response mode 10");
            auto service_data = json_member_raw(payload, "serviceData");
            check(service_data.has_value() && json_string_value(*service_data) == "port:36011,",
                  "coap response port");

            auto parsed = try_parse_discover_packet(packet, std::nullopt);
            check(parsed.has_value() && parsed->is_confirmable && parsed->message_id == 0x3344,
                  "coap response parses confirmable");

            check(build_ack_packet(0x3344) == std::vector<uint8_t>({0x60, 0x00, 0x33, 0x44}),
                  "coap ACK packet");
        }

        // port parsed from serviceData.
        {
            std::vector<uint8_t> packet = build_raw_coap_packet(
                "{\"deviceId\":\"peer-service-port\",\"devicename\":\"Svc\",\"type\":12,"
                "\"wlanIp\":\"10.0.0.9\",\"serviceData\":\"port:36011,\",\"port\":9999,"
                "\"capabilityBitmap\":[455]}");
            auto parsed = try_parse_discover_packet(packet, std::nullopt);
            check(parsed.has_value() && parsed->peer.port == 36011, "coap serviceData port wins");
        }

        // round trip with Chinese name and default port.
        {
            const std::string device_name = "测试设备·分享";
            std::vector<uint8_t> packet = build_discover_packet(
                "test-device-01", device_name, "192.168.1.50", 0x4A2B, DiscoverOptions{});
            auto parsed = try_parse_discover_packet(packet, std::nullopt);
            check(parsed.has_value(), "coap round-trip parses");
            if (parsed) {
                check(parsed->peer.device_id == "{\"UDID\":\"test-device-01\"}",
                      "coap round-trip device id");
                check(parsed->peer.device_name == device_name, "coap round-trip Chinese name");
                check(parsed->peer.wlan_ip == "192.168.1.50", "coap round-trip wlan ip");
                check(parsed->peer.port == DEFAULT_PORT, "coap round-trip default port");
                check(parsed->peer.device_type == DEVICE_TYPE_PC, "coap round-trip PC device type");
                check(parsed->peer.capability_bits == DEFAULT_LOCAL_CAPABILITY_BITS,
                      "coap round-trip capability bits");
                check(std::chrono::system_clock::now() - parsed->peer.last_seen_utc <
                          std::chrono::seconds(60),
                      "coap round-trip last seen recent");
            }
        }

        // capability bitmap accepts array and scalar.
        {
            std::vector<uint8_t> arr = build_raw_coap_packet(
                "{\"deviceId\":\"peer-array\",\"devicename\":\"Array\",\"type\":12,"
                "\"wlanIp\":\"10.0.0.2\",\"capabilityBitmap\":[455]}");
            auto ap = try_parse_discover_packet(arr, std::nullopt);
            check(ap.has_value() && ap->peer.capability_bits == 455, "coap array capability bits");

            std::vector<uint8_t> scalar = build_raw_coap_packet(
                "{\"deviceId\":\"peer-scalar\",\"devicename\":\"Scalar\",\"type\":12,"
                "\"wlanIp\":\"10.0.0.3\",\"capabilityBitmap\":455}");
            auto sp = try_parse_discover_packet(scalar, std::nullopt);
            check(sp.has_value() && sp->peer.capability_bits == 455, "coap scalar capability bits");
        }

        // wlan ip falls back to remote address.
        {
            std::vector<uint8_t> packet = build_raw_coap_packet(
                "{\"deviceId\":\"peer-fallback\",\"devicename\":\"Fallback\",\"type\":12,"
                "\"wlanIp\":\"\",\"capabilityBitmap\":[256]}");
            auto parsed = try_parse_discover_packet(packet, std::string("192.168.50.7"));
            check(parsed.has_value() && parsed->peer.wlan_ip == "192.168.50.7",
                  "coap wlan ip fallback");
            check(parsed.has_value() && parsed->peer.port == DEFAULT_PORT,
                  "coap fallback default port");
        }

        // malformed packets return nullopt without throwing.
        {
            check(!try_parse_discover_packet(std::vector<uint8_t>{}, std::nullopt).has_value(),
                  "coap empty datagram");
            check(!try_parse_discover_packet(
                       utf8_bytes("GET / HTTP/1.1\r\nHost: example\r\n\r\n"), std::nullopt)
                       .has_value(),
                  "coap non-CoAP datagram");
            check(!try_parse_discover_packet(std::vector<uint8_t>{0x50, 0x02, 0x00, 0x01},
                                             std::nullopt)
                       .has_value(),
                  "coap header without payload");
            check(!try_parse_discover_packet(build_raw_coap_packet("{not-json"), std::nullopt)
                       .has_value(),
                  "coap malformed JSON");

            std::vector<uint8_t> valid =
                build_discover_packet("id", "name", "10.0.0.5", 7, DiscoverOptions{});
            std::vector<uint8_t> truncated(valid.begin(), valid.begin() + 12);
            check(!try_parse_discover_packet(truncated, std::nullopt).has_value(),
                  "coap truncated datagram");
            check(!try_parse_discover_packet(std::vector<uint8_t>{0x50, 0x02, 0x00, 0x01, 0xFF, 0xFF, 0xFE},
                                             std::nullopt)
                       .has_value(),
                  "coap invalid UTF-8 JSON payload");
        }

        // out-of-range listen port.
        {
            DiscoverOptions bad;
            bad.listen_port = 0;
            check(throws_lan(LanError::Kind::ArgumentOutOfRange,
                             [&] { (void)build_discover_packet("id", "name", "10.0.0.1", 1, bad); }),
                  "coap rejects port 0");
            bad.listen_port = 65536;
            check(throws_lan(LanError::Kind::ArgumentOutOfRange,
                             [&] { (void)build_discover_packet("id", "name", "10.0.0.1", 1, bad); }),
                  "coap rejects port 65536");
        }
    }

    // -----------------------------------------------------------------------
    // 35. lan: discovery_service
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::lan;

        // Constructor validation.
        {
            check(throws_lan(LanError::Kind::Argument,
                             [] { (void)LanCoapDiscoveryService("   ", "name", 5684); }),
                  "discovery rejects whitespace device id");
            check(throws_lan(LanError::Kind::Argument,
                             [] { (void)LanCoapDiscoveryService("id", "  ", 5684); }),
                  "discovery rejects whitespace device name");
            check(throws_lan(LanError::Kind::ArgumentOutOfRange,
                             [] { (void)LanCoapDiscoveryService("id", "name", 0); }),
                  "discovery rejects port 0");
            check(throws_lan(LanError::Kind::ArgumentOutOfRange,
                             [] { (void)LanCoapDiscoveryService("id", "name", 65536); }),
                  "discovery rejects port 65536");

            LanCoapDiscoveryService svc("id", "name", 5684);
            check(svc.get_peers_snapshot().empty(), "discovery fresh service has no peers");
        }

        // Loopback socket round trip on an ephemeral port (port 0), to avoid
        // colliding with any production discovery process on the host.
        {
            WSADATA wsa{};
            bool wsa_ok = (::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
            check(wsa_ok, "discovery WSAStartup succeeds");

            SOCKET sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            check(sock != INVALID_SOCKET, "discovery loopback socket created");

            if (sock != INVALID_SOCKET) {
                sockaddr_in bind_addr{};
                bind_addr.sin_family = AF_INET;
                ::inet_pton(AF_INET, "127.0.0.1", &bind_addr.sin_addr);
                bind_addr.sin_port = 0;  // ephemeral port
                bool bound = (::bind(sock, reinterpret_cast<sockaddr*>(&bind_addr),
                                     sizeof(bind_addr)) == 0);
                check(bound, "discovery loopback bind ephemeral port");

                if (bound) {
                    sockaddr_in local{};
                    int local_len = sizeof(local);
                    bool got = (::getsockname(sock, reinterpret_cast<sockaddr*>(&local),
                                              &local_len) == 0);
                    check(got, "discovery loopback getsockname");
                    if (got) {
                        uint16_t port = ::ntohs(local.sin_port);
                        check(port != 0, "discovery loopback ephemeral port assigned");

                        std::vector<uint8_t> packet = build_discover_packet(
                            "socket-device", "SocketPeer", "127.0.0.1", 0x5A5A, DiscoverOptions{});

                        sockaddr_in dest{};
                        dest.sin_family = AF_INET;
                        ::inet_pton(AF_INET, "127.0.0.1", &dest.sin_addr);
                        dest.sin_port = ::htons(port);
                        int sent = ::sendto(sock, reinterpret_cast<const char*>(packet.data()),
                                            static_cast<int>(packet.size()), 0,
                                            reinterpret_cast<sockaddr*>(&dest), sizeof(dest));
                        check(sent == static_cast<int>(packet.size()), "discovery loopback sendto");

                        DWORD timeout_ms = 2000;
                        ::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO,
                                     reinterpret_cast<const char*>(&timeout_ms),
                                     sizeof(timeout_ms));

                        std::vector<uint8_t> recv(65535);
                        sockaddr_in from{};
                        int from_len = sizeof(from);
                        int n = ::recvfrom(sock, reinterpret_cast<char*>(recv.data()),
                                           static_cast<int>(recv.size()), 0,
                                           reinterpret_cast<sockaddr*>(&from), &from_len);
                        check(n == static_cast<int>(packet.size()), "discovery loopback recvfrom");

                        if (n > 0) {
                            std::vector<uint8_t> datagram(recv.begin(), recv.begin() + n);
                            auto parsed = try_parse_discover_packet(datagram,
                                                                    std::string("127.0.0.1"));
                            check(parsed.has_value(), "discovery loopback parses");
                            if (parsed) {
                                check(parsed->peer.device_name == "SocketPeer",
                                      "discovery loopback device name");
                                check(parsed->peer.wlan_ip == "127.0.0.1",
                                      "discovery loopback wlan ip");
                                check(parsed->message_id == 0x5A5A,
                                      "discovery loopback message id");
                            }
                        }
                    }
                }
                ::closesocket(sock);
            }
            if (wsa_ok) ::WSACleanup();
        }
    }

    // -----------------------------------------------------------------------
    // 36. starriver: error
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::starriver;

        StarRiverError e = invalid_data_error("boom");
        check(e.kind() == StarRiverError::Kind::InvalidData, "starriver error invalid_data kind");
        check(std::string(e.exception_name()) == "InvalidDataException",
              "starriver error invalid_data exception name");
        check(std::string(e.what()) == "boom", "starriver error message");

        check(std::string(cryptographic_error("x").exception_name()) == "CryptographicException",
              "starriver error cryptographic name");
        check(std::string(argument_error("x").exception_name()) == "ArgumentException",
              "starriver error argument name");
        check(std::string(argument_out_of_range_error("x").exception_name()) ==
                  "ArgumentOutOfRangeException",
              "starriver error argument_out_of_range name");
        check(std::string(invalid_operation_error("x").exception_name()) ==
                  "InvalidOperationException",
              "starriver error invalid_operation name");
        check(std::string(timeout_error("x").exception_name()) == "TimeoutException",
              "starriver error timeout name");
        check(std::string(io_error("x").exception_name()) == "IOException",
              "starriver error io name");
        check(std::string(operation_canceled_error("x").exception_name()) ==
                  "OperationCanceledException",
              "starriver error operation_canceled name");
        check(std::string(not_supported_error().exception_name()) == "NotSupportedException",
              "starriver error not_supported name");
        check(std::string(json_error("x").exception_name()) == "JsonException",
              "starriver error json name");
        check(std::string(format_error("x").exception_name()) == "FormatException",
              "starriver error format name");
    }

    // -----------------------------------------------------------------------
    // 37. starriver: network_filter
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::starriver;

        auto eligible = [](NetworkInterfaceType iface, const std::string& name,
                           const std::string& desc, const std::string& ip,
                           const std::string& mask, std::optional<Guid> id = std::nullopt,
                           std::optional<std::set<Guid>> excluded = std::nullopt) {
            return is_eligible_physical_lan_address(iface, name, desc, ip, mask, id, excluded);
        };

        // WWAN interface types must be rejected as cellular even when the
        // adapter name/description look like Ethernet.
        {
            NetworkInterfaceType wwan_types[] = {
                NetworkInterfaceType::Wwanpp,
                NetworkInterfaceType::Wwanpp2,
                NetworkInterfaceType::GenericModem,
            };
            for (NetworkInterfaceType ty : wwan_types) {
                check(is_cellular_or_wwan_adapter(ty, std::string("Ethernet"),
                                                  std::string("Ethernet")),
                      "starriver cellular detects wwan type");
                check(!eligible(ty, "Ethernet", "Ethernet", "10.12.34.56", "255.255.255.0"),
                      "starriver wwan type rejected 10.12.34.56");
                check(!eligible(ty, "Ethernet", "Ethernet", "192.168.1.10", "255.255.255.0"),
                      "starriver wwan type rejected 192.168.1.10");
            }
        }

        // Cellular descriptions must be classified as cellular and rejected
        // even when disguised as Ethernet.
        {
            const char* descriptions[] = {
                "Fibocom L850-GL",
                "Quectel EM05",
                "Generic Mobile Broadband Adapter",
                "HUAWEI Mobile Broadband Module",
                "HUAWEI Mobile Connect - Network Card",
                "手机网络",
                "LTE",
                "移动宽带",
                "蜂窝",
                "Intel(R) XMM 7360",
            };
            for (const char* d : descriptions) {
                check(is_cellular_or_wwan_name(std::string(d)),
                      "starriver cellular name detected");
                check(!eligible(NetworkInterfaceType::Ethernet, "Ethernet", d, "192.168.1.10",
                                "255.255.255.0"),
                      "starriver disguised ethernet rejected");
            }
        }

        // Physical LAN and USB-tether adapters are admitted.
        {
            check(eligible(NetworkInterfaceType::Wireless80211, "Intel(R) Wi-Fi 6E AX210", "",
                           "192.168.1.10", "255.255.255.0"),
                  "starriver admits Wi-Fi 6E AX210");
            check(eligible(NetworkInterfaceType::Ethernet, "Realtek PCIe GbE Family Controller",
                           "", "192.168.1.10", "255.255.255.0"),
                  "starriver admits Realtek PCIe GbE");
            check(eligible(NetworkInterfaceType::Wireless80211, "Intel(R) Wi-Fi 6E AX210 5GHz",
                           "", "192.168.1.10", "255.255.255.0"),
                  "starriver admits Wi-Fi 6E AX210 5GHz");

            const char* tether[] = {
                "Remote NDIS based Internet Sharing Device",
                "USB NCM",
                "HUAWEI Mobile USB Tether",
            };
            for (const char* t : tether) {
                check(eligible(NetworkInterfaceType::Unknown, t, "", "192.168.1.10",
                               "255.255.255.0"),
                      "starriver admits USB tether");
            }
        }

        // Subnet-mask usability.
        {
            check(!is_usable_lan_mask("255.255.255.254"), "starriver mask /31 rejected");
            check(!is_usable_lan_mask("255.255.255.255"), "starriver mask /32 rejected");
            check(!is_usable_lan_mask("0.0.0.0"), "starriver mask zero rejected");
            check(!is_usable_lan_mask("255.0.255.0"), "starriver mask non-contiguous rejected");
            check(is_usable_lan_mask("255.255.255.0"), "starriver mask /24 usable");
        }

        // Bad LAN addresses.
        {
            check(!eligible(NetworkInterfaceType::Ethernet, "Intel(R) Wi-Fi 6E AX210", "",
                            "100.64.10.2", "255.255.255.0"),
                  "starriver CGNAT rejected");
            check(!eligible(NetworkInterfaceType::Ethernet, "Intel(R) Wi-Fi 6E AX210", "",
                            "192.168.137.1", "255.255.255.0"),
                  "starriver SoftAP rejected");
            check(!eligible(NetworkInterfaceType::Ethernet, "Intel(R) Wi-Fi 6E AX210", "",
                            "169.254.1.2", "255.255.255.0"),
                  "starriver APIPA rejected");
            check(!eligible(NetworkInterfaceType::Ethernet, "Intel(R) Wi-Fi 6E AX210", "",
                            "198.18.0.1", "255.255.255.0"),
                  "starriver FakeIP rejected");
        }

        // VPN / virtual name classification.
        {
            check(is_vpn_or_virtual_name(std::string("Clash")), "starriver Clash virtual");
            check(is_vpn_or_virtual_name(std::string("Wintun")), "starriver Wintun virtual");
            check(is_vpn_or_virtual_name(std::string("Tailscale")), "starriver Tailscale virtual");
            check(is_vpn_or_virtual_name(std::string("Wi-Fi Direct")),
                  "starriver Wi-Fi Direct virtual");
            check(is_vpn_or_virtual_name(std::string("HUAWEI Mobile Broadband Module")),
                  "starriver cellular virtual");
            check(!is_vpn_or_virtual_name(std::string("Remote NDIS based Internet Sharing Device")),
                  "starriver USB tether not virtual");
            check(!is_vpn_or_virtual_name(std::string("HUAWEI Mobile USB Tether")),
                  "starriver USB tether not virtual 2");
            check(!is_vpn_or_virtual_name(std::string("Intel(R) Wi-Fi 6E AX210")),
                  "starriver physical LAN not virtual");
        }

        // Excluded adapter ids.
        {
            Guid wwan_id{};
            wwan_id.fill(1);
            std::set<Guid> excluded;
            excluded.insert(wwan_id);

            check(!eligible(NetworkInterfaceType::Ethernet, "Intel(R) Wi-Fi 6E AX210", "",
                            "192.168.1.10", "255.255.255.0", wwan_id, excluded),
                  "starriver excluded id rejected");
            check(eligible(NetworkInterfaceType::Ethernet, "Intel(R) Wi-Fi 6E AX210", "",
                           "192.168.1.10", "255.255.255.0", wwan_id, std::nullopt),
                  "starriver no exclusion admits");

            Guid other{};
            other.fill(2);
            std::set<Guid> other_set;
            other_set.insert(other);
            check(eligible(NetworkInterfaceType::Ethernet, "Intel(R) Wi-Fi 6E AX210", "",
                           "192.168.1.10", "255.255.255.0", wwan_id, other_set),
                  "starriver non-excluded id admits");
        }

        // Pure subnet helpers.
        {
            check(compute_broadcast("192.168.1.10", "255.255.255.0") == "192.168.1.255",
                  "starriver broadcast /24");
            check(compute_broadcast("10.20.30.40", "255.255.0.0") == "10.20.255.255",
                  "starriver broadcast /16");
            check(is_same_subnet("192.168.1.50", "192.168.1.10", "255.255.255.0"),
                  "starriver same subnet");
            check(!is_same_subnet("192.168.2.50", "192.168.1.10", "255.255.255.0"),
                  "starriver different subnet");

            std::vector<PhysicalSubnet> subnets;
            PhysicalSubnet sn;
            sn.local_ip = "192.168.1.10";
            sn.subnet_mask = "255.255.255.0";
            subnets.push_back(sn);
            check(is_from_local_subnet("127.0.0.1", subnets), "starriver loopback local");
            check(!is_from_local_subnet("192.168.1.10", subnets),
                  "starriver own address not local");
            check(is_from_local_subnet("192.168.1.99", subnets),
                  "starriver same-subnet remote local");
            check(!is_from_local_subnet("10.0.0.9", subnets),
                  "starriver foreign remote not local");
        }
    }

    // -----------------------------------------------------------------------
    // 38. starriver: starriver_discovery
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::starriver;

        // Peer defaults and labels.
        {
            StarRiverPeer p;
            check(p.name == "Huawei", "starriver peer default name");
            check(p.kind == "phone", "starriver peer default kind");
            check(p.accepts, "starriver peer default accepts");
            check(p.is_online(), "starriver peer default online");
            check(p.kind_label() == "手机", "starriver peer phone label");

            StarRiverPeer tablet;
            tablet.kind = "tablet";
            check(tablet.kind_label() == "平板", "starriver peer tablet label");

            StarRiverPeer pc;
            pc.kind = "computer";
            check(pc.kind_label() == "电脑", "starriver peer computer label");

            StarRiverPeer other;
            other.kind = "tv";
            check(other.kind_label() == "设备", "starriver peer unknown label");
        }

        // is_discovery_packet.
        {
            std::vector<uint8_t> empty;
            check(!is_discovery_packet(empty), "starriver empty not discovery");
            std::vector<uint8_t> short_data(31, 0);
            check(!is_discovery_packet(short_data), "starriver short not discovery");
            std::vector<uint8_t> with_marker(32, 0);
            const std::string marker = "device_discover";
            std::copy(marker.begin(), marker.end(), with_marker.begin());
            check(is_discovery_packet(with_marker), "starriver marker discovery");
            std::vector<uint8_t> no_marker(64, 0x41);
            check(!is_discovery_packet(no_marker), "starriver no marker not discovery");
        }

        // Announce beacon bytes + JSON.
        {
            std::vector<uint8_t> packet =
                build_discovery_beacon("192.168.1.50", 36011, "ABCDEF123456", "测试名称", true);
            check(packet[0] == 0x50 && packet[1] == 0x02, "starriver beacon announce header");
            check(packet[4] == 0x3C, "starriver beacon Uri-Host option");
            check(packet[17] == 0x8D && packet[18] == 0x02, "starriver beacon Uri-Path option");
            check(packet[34] == 0xFF, "starriver beacon payload marker");

            std::string payload = extract_payload_json(packet);
            check(!payload.empty(), "starriver beacon payload present");

            auto mode = json_member_raw(payload, "mode");
            check(mode.has_value() && *mode == "1", "starriver beacon announce mode 1");
            auto type = json_member_raw(payload, "type");
            check(type.has_value() && *type == "12", "starriver beacon type PC");
            auto service = json_member_raw(payload, "serviceData");
            check(service.has_value() && json_string_value(*service) == "port:36011,",
                  "starriver beacon serviceData port");
            auto wlan = json_member_raw(payload, "wlanIp");
            check(wlan.has_value() && json_string_value(*wlan) == "192.168.1.50",
                  "starriver beacon wlanIp");
            auto caps = json_member_raw(payload, "capabilityBitmap");
            check(caps.has_value() && *caps == "[455]", "starriver beacon capability");
            auto btype = json_member_raw(payload, "bType");
            check(btype.has_value() && *btype == "5", "starriver beacon bType 5");
            auto did = json_member_raw(payload, "deviceId");
            check(did.has_value() &&
                      json_string_value(*did) == "{\"UDID\":\"ABCDEF123456\"}",
                  "starriver beacon deviceId wrapped");

            auto extend = json_member_raw(payload, "extendServiceData");
            check(extend.has_value(), "starriver beacon extend present");
            if (extend) {
                std::string ext = json_string_value(*extend);
                check(ext.rfind("summary:", 0) == 0, "starriver beacon extend summary prefix");
                check(ext.find(",nbVer:9,OH:1,icon:1,abl:31,rssi:-58") != std::string::npos,
                      "starriver beacon extend suffix");
                size_t comma = ext.find(',', 8);
                if (comma != std::string::npos && comma > 8) {
                    std::string summary = ext.substr(8, comma - 8);
                    bool all_hex = summary.size() == 40;
                    if (all_hex) {
                        for (char c : summary) {
                            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) {
                                all_hex = false;
                                break;
                            }
                        }
                    }
                    check(all_hex, "starriver beacon summary 40 hex");
                }
            }
        }

        // Response beacon bytes + JSON.
        {
            std::vector<uint8_t> packet =
                build_discovery_beacon("192.168.1.50", 36011, "ABCDEF123456", "Name", false);
            check(packet[0] == 0x42, "starriver beacon response CON");
            check(packet[1] == 0x02, "starriver beacon response POST");
            check(packet[6] == 0xBD && packet[7] == 0x02, "starriver beacon response Uri-Path");
            check(std::string(packet.begin() + 8, packet.begin() + 23) == "device_discover",
                  "starriver beacon response uri value");
            check(packet[23] == 0x11 && packet[24] == 0x32,
                  "starriver beacon response content-format");
            check(packet[25] == 0xFF, "starriver beacon response payload marker");

            std::string payload = extract_payload_json(packet);
            auto mode = json_member_raw(payload, "mode");
            check(mode.has_value() && *mode == "10", "starriver beacon response mode 10");
            auto extend = json_member_raw(payload, "extendServiceData");
            check(extend.has_value() &&
                      json_string_value(*extend) == "osType:2,nbVer:9,rssi:-58,abl:8",
                  "starriver beacon response extend");
        }

        // Harmony query bytes + JSON.
        {
            std::vector<uint8_t> packet =
                build_harmony_query("192.168.1.50", 36011, "ABCDEF123456", "Name");
            check(packet[0] == 0x42, "starriver query CON header");
            check(packet[6] == 0xBD && packet[7] == 0x02, "starriver query Uri-Path");
            check(packet[25] == 0xFF, "starriver query payload marker");

            std::string payload = extract_payload_json(packet);
            auto mode = json_member_raw(payload, "mode");
            check(mode.has_value() && *mode == "1", "starriver query mode 1");
            auto uri = json_member_raw(payload, "coapUri");
            check(uri.has_value() &&
                      json_string_value(*uri) == "coap://192.168.1.50/device_discover",
                  "starriver query coapUri");
        }

        // try_parse_discovery_beacon round trip and rejections.
        {
            std::vector<PhysicalSubnet> subnets;
            PhysicalSubnet sn;
            sn.adapter_name = "Ethernet";
            sn.description = "";
            sn.interface_type = NetworkInterfaceType::Ethernet;
            sn.local_ip = "192.168.1.10";
            sn.subnet_mask = "255.255.255.0";
            sn.broadcast_ip = "192.168.1.255";
            subnets.push_back(sn);

            std::vector<uint8_t> packet =
                build_discovery_beacon("192.168.1.50", 36011, "ABCDEF123456", "测试机", true);
            auto parsed = try_parse_discovery_beacon(packet, "192.168.1.50", subnets);
            check(parsed.has_value(), "starriver parse round trip");
            if (parsed) {
                check(parsed->peer.host == "192.168.1.50", "starriver parsed host");
                check(parsed->peer.id == "ABCDEF123456", "starriver parsed udid");
                check(parsed->peer.port == 36011, "starriver parsed port");
                check(parsed->peer.name == "测试机", "starriver parsed name");
                check(parsed->peer.kind == "computer", "starriver parsed kind computer");
                check(parsed->peer.accepts, "starriver parsed accepts");
                check(!parsed->confirmable, "starriver parsed non-confirmable");
            }

            check(!try_parse_discovery_beacon(std::vector<uint8_t>{}, "192.168.1.50", subnets)
                      .has_value(),
                  "starriver parse empty rejected");
            check(!try_parse_discovery_beacon(std::vector<uint8_t>{0x50, 0x02, 0x00, 0x01},
                                              "192.168.1.50", subnets)
                      .has_value(),
                  "starriver parse header only rejected");

            std::vector<uint8_t> mismatched =
                build_discovery_beacon("10.0.0.5", 36011, "ID", "Name", true);
            check(!try_parse_discovery_beacon(mismatched, "192.168.1.50", subnets).has_value(),
                  "starriver parse wlanIp mismatch rejected");

            check(!try_parse_discovery_beacon(
                      build_discovery_beacon("10.0.0.5", 36011, "ID", "Name", true),
                      "10.0.0.5", subnets)
                      .has_value(),
                  "starriver parse off-subnet rejected");
        }
    }

    // 37. starriver: starriver_crypto
    {
        using namespace fenxiang::starriver;

        check(run_crypto_self_test(), "starriver_crypto run_crypto_self_test");

        // TLV round-trip & require_tlv
        {
            std::vector<uint8_t> tlv = tlv_encode(1, utf8_bytes("alpha"));
            std::vector<uint8_t> tlv2 = tlv_encode(2, utf8_bytes("beta"));
            tlv.insert(tlv.end(), tlv2.begin(), tlv2.end());
            auto items = tlv_list(tlv, 16);
            check(items.size() == 2 && items[0].first == 1 && items[1].first == 2,
                  "starriver_crypto tlv_list count and tags");
            auto got1 = tlv_get(tlv, 1);
            check(got1.has_value() && *got1 == utf8_bytes("alpha"),
                  "starriver_crypto tlv_get tag 1");
            check(!tlv_get(tlv, 99).has_value(), "starriver_crypto tlv_get missing");
            check(require_tlv(tlv_encode(7, utf8_bytes("ok")), 7) == utf8_bytes("ok"),
                  "starriver_crypto require_tlv matches");
        }

        // 24-byte outer frame
        {
            std::vector<uint8_t> payload = utf8_bytes("frame-body");
            std::vector<uint8_t> frame = frame_encode(ENVELOPE_MODULE, 42, 3, payload, false);
            check(frame.size() == FRAME_HEADER_SIZE + payload.size(),
                  "starriver_crypto frame_encode size");
            FrameHeader hdr = frame_decode(frame);
            check(hdr.magic == FRAME_MAGIC_WORD && hdr.module == ENVELOPE_MODULE &&
                      hdr.sequence == 42 && hdr.flags == 3 && hdr.len == payload.size(),
                  "starriver_crypto frame_decode header");
        }

        // Handshake & encrypted envelopes
        {
            std::vector<uint8_t> hash16(16, 0xAB);
            std::vector<uint8_t> key32(32, 0x22);
            std::vector<uint8_t> hs = seal_handshake_envelope(hash16, utf8_bytes("hello"), 1);
            check(envelope_mode(hs) == std::optional<uint8_t>(0),
                  "starriver_crypto handshake envelope mode 0");
            Envelope opened_hs = open_envelope_with_meta(hs);
            check(opened_hs.mode == 0 && opened_hs.meta.empty() &&
                      opened_hs.body == utf8_bytes("hello"),
                  "starriver_crypto open handshake envelope");

            std::vector<uint8_t> rsa_env = seal_rsa_envelope(hash16, utf8_bytes("rsa-ct"), 2);
            check(envelope_mode(rsa_env) == std::optional<uint8_t>(3),
                  "starriver_crypto rsa envelope mode 3");

            std::vector<uint8_t> enc_env =
                seal_encrypted_frame(hash16, key32, utf8_bytes("secret-body"), 3);
            check(envelope_mode(enc_env) == std::optional<uint8_t>(2),
                  "starriver_crypto encrypted envelope mode 2");
            check(open_encrypted_channel_frame(enc_env, key32) == utf8_bytes("secret-body"),
                  "starriver_crypto open_encrypted_channel_frame");

            std::vector<uint8_t> chan = seal_channel_frame(
                key32, std::make_tuple(1u, 2u, 3ull, 4u, 5u), utf8_bytes("chan-msg"), 10);
            auto [ch_hdr, ch_plain] = parse_channel_frame(chan, key32);
            check(ch_hdr.f0 == 1 && ch_hdr.f1 == 2 && ch_hdr.f2 == 3 && ch_hdr.f3 == 4 &&
                      ch_hdr.f4 > 0 && ch_plain == utf8_bytes("chan-msg"),
                  "starriver_crypto channel frame round-trip");
        }

        // DFile crypto helpers (Clear, Aes128Gcm, ChaCha20Poly1305) & manifest
        {
            std::vector<uint8_t> key32(32, 0x55);
            const std::vector<uint8_t> ctrl_body = utf8_bytes("ctrl");
            const std::vector<uint8_t> chunk_in = utf8_bytes("chunk-payload");
            for (DFileCipher c :
                 {DFileCipher::Clear, DFileCipher::Aes128Gcm, DFileCipher::ChaCha20Poly1305}) {
                const std::vector<uint8_t> raw_ctrl =
                    assemble_dfile_packet(3, 1, 77, 9, ctrl_body);
                std::vector<uint8_t> sealed_ctrl =
                    dfile_seal_control(c, StarRiverPeerKind::Harmony, key32, raw_ctrl);
                DFilePacketHeader ctrl_hdr = parse_dfile_header(sealed_ctrl);
                check(ctrl_hdr.kind == 3 && ctrl_hdr.flags == 1 && ctrl_hdr.session == 77 &&
                          ctrl_hdr.trans == 9 && ctrl_hdr.size == sealed_ctrl.size() - 8,
                      "starriver_crypto dfile control header");
                std::vector<uint8_t> ctrl_payload(sealed_ctrl.begin() + 8, sealed_ctrl.end());
                std::vector<uint8_t> opened_ctrl = dfile_open_control(
                    c, key32, ctrl_hdr.kind, ctrl_hdr.flags, ctrl_hdr.session, ctrl_hdr.trans,
                    ctrl_payload);
                const std::vector<uint8_t> expected_ctrl =
                    (c == DFileCipher::Clear) ? ctrl_body : raw_ctrl;
                check(opened_ctrl == expected_ctrl,
                      "starriver_crypto dfile control round-trip");

                std::vector<uint8_t> data_blk =
                    dfile_build_data_block(c, key32, chunk_in, 12, 0, 2, 9);
                DFilePacketHeader blk_hdr = parse_dfile_header(data_blk);
                check(blk_hdr.kind == 4 && blk_hdr.flags == 0 && blk_hdr.session == 0 &&
                          blk_hdr.trans == 9 && blk_hdr.size == data_blk.size() - 8,
                      "starriver_crypto dfile data block header");
                std::vector<uint8_t> blk_payload(data_blk.begin() + 8, data_blk.end());
                if (c == DFileCipher::Clear) {
                    std::vector<uint8_t> out_buf(chunk_in.size());
                    auto [fid, seq, out_len] = dfile_parse_chunk_into(
                        c, key32, blk_payload, std::span<uint8_t>(out_buf));
                    check(fid == 2 && seq == 12 && out_len == chunk_in.size() &&
                              out_buf == chunk_in,
                          "starriver_crypto dfile data block round-trip");
                } else {
                    auto [fid, seq, chunk] = dfile_parse_chunk(c, key32, blk_payload);
                    check(fid == 2 && seq == 12 && chunk == chunk_in,
                          "starriver_crypto dfile data block round-trip");
                }
            }

            std::vector<DFileManifestEntry> manifest = {
                {1, 123, "hello.txt"},
                {2, 456, "dir/测试.bin"},
            };
            auto m_frames = dfile_build_manifest_packets(manifest, 8);
            check(m_frames.size() == 1, "starriver_crypto manifest single frame");
        }

        // StarRiverIdentity load_or_create persistence
        {
            const std::string temp_pem =
                "e:\\HarmonyOS\\fenxiang\\cpp\\x64\\Release\\test_starriver_id.pem";
            ::DeleteFileW(wpath(temp_pem).c_str());
            StarRiverIdentity id1 = StarRiverIdentity::load_or_create(temp_pem);
            StarRiverIdentity id2 = StarRiverIdentity::load_or_create(temp_pem);
            check(!id1.public_der().empty() && id1.public_der() == id2.public_der(),
                  "starriver_crypto identity persisted public_der");
            check(id1.device_hash_bytes().size() == 16 &&
                      id1.device_hash_hex() == id2.device_hash_hex() &&
                      id1.node_id() == id2.node_id(),
                  "starriver_crypto identity hashes stable");
            ::DeleteFileW(wpath(temp_pem).c_str());
        }
    }

    // 40. starriver: starriver_engine & diagnostics
    {
        using namespace fenxiang::starriver;

        WSADATA diag_wsa{};
        ::WSAStartup(MAKEWORD(2, 2), &diag_wsa);

        auto diag_connect = [](int32_t port) -> SOCKET {
            SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) return INVALID_SOCKET;
            DWORD rcv_to = 5000;
            ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcv_to),
                         sizeof(rcv_to));
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(static_cast<uint16_t>(port));
            ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            if (::connect(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
                ::closesocket(s);
                return INVALID_SOCKET;
            }
            return s;
        };

        auto diag_send_all = [](SOCKET s, const std::vector<uint8_t>& data) -> bool {
            size_t sent = 0;
            while (sent < data.size()) {
                int n = ::send(s, reinterpret_cast<const char*>(data.data() + sent),
                               static_cast<int>(data.size() - sent), 0);
                if (n <= 0) return false;
                sent += static_cast<size_t>(n);
            }
            return true;
        };

        auto diag_read_exact = [](SOCKET s, uint8_t* dst, size_t len) -> bool {
            size_t got = 0;
            while (got < len) {
                int n = ::recv(s, reinterpret_cast<char*>(dst + got),
                               static_cast<int>(len - got), 0);
                if (n <= 0) return false;
                got += static_cast<size_t>(n);
            }
            return true;
        };

        auto diag_read_outer_frame = [&](SOCKET s) -> std::vector<uint8_t> {
            std::vector<uint8_t> hdr(FRAME_HEADER_SIZE);
            if (!diag_read_exact(s, hdr.data(), hdr.size())) {
                throw std::runtime_error("diag_read_outer_frame header failed");
            }
            FrameHeader decoded = frame_decode(hdr);
            std::vector<uint8_t> frame(FRAME_HEADER_SIZE + decoded.len);
            std::copy(hdr.begin(), hdr.end(), frame.begin());
            if (decoded.len > 0 &&
                !diag_read_exact(s, frame.data() + FRAME_HEADER_SIZE, decoded.len)) {
                throw std::runtime_error("diag_read_outer_frame payload failed");
            }
            return frame;
        };

        auto diag_read_dfile_frame = [&](SOCKET s) -> std::vector<uint8_t> {
            std::vector<uint8_t> hdr(8);
            if (!diag_read_exact(s, hdr.data(), hdr.size())) {
                throw std::runtime_error("diag_read_dfile_frame header failed");
            }
            DFilePacketHeader parsed = parse_dfile_header(hdr);
            std::vector<uint8_t> frame(8 + parsed.size);
            std::copy(hdr.begin(), hdr.end(), frame.begin());
            if (parsed.size > 0 && !diag_read_exact(s, frame.data() + 8, parsed.size)) {
                throw std::runtime_error("diag_read_dfile_frame payload failed");
            }
            return frame;
        };

        auto diag_write_file = [](const std::string& path, const std::vector<uint8_t>& bytes) {
            std::ofstream ofs(fs::path(wpath(path)), std::ios::binary | std::ios::trunc);
            ofs.write(reinterpret_cast<const char*>(bytes.data()),
                      static_cast<std::streamsize>(bytes.size()));
            ofs.flush();
        };

        auto diag_read_file = [](const std::string& path) -> std::vector<uint8_t> {
            std::ifstream ifs(fs::path(wpath(path)), std::ios::binary | std::ios::ate);
            if (!ifs.is_open()) return {};
            const std::streamsize sz = ifs.tellg();
            ifs.seekg(0, std::ios::beg);
            std::vector<uint8_t> buf(static_cast<size_t>(sz));
            if (sz > 0) {
                ifs.read(reinterpret_cast<char*>(buf.data()), sz);
            }
            return buf;
        };

        // 40.1 format_bytes sanity
        check(format_bytes(512) == "512 B", "starriver_engine format_bytes B");
        check(format_bytes(2048) == "2.0 KB", "starriver_engine format_bytes KB");
        check(format_bytes(3 * 1024 * 1024) == "3.0 MB", "starriver_engine format_bytes MB");

        // 40.2 d_file_build_data_block_into_round_trips_with_d_file_parse_chunk_into
        {
            const std::vector<uint8_t> file_key = test_random_bytes(32);
            const std::vector<uint8_t> content = test_random_bytes(DFILE_MAX_CONTENT);
            std::vector<uint8_t> frame_buf(FRAME_MAX_PAYLOAD, 0);
            const size_t frame_len = dfile_build_data_block_into(
                DFileCipher::Aes128Gcm, file_key, content, 7, 1, 2, 3,
                std::span<uint8_t>(frame_buf));

            const DFilePacketHeader hdr = parse_dfile_header(frame_buf);
            check(hdr.kind == 4, "starriver_diag dfile kind == 4");
            check(hdr.flags == 1, "starriver_diag dfile flags == 1");
            check(hdr.trans == 3, "starriver_diag dfile trans == 3");
            check(hdr.size == frame_len - 8, "starriver_diag dfile size == frame_len - 8");

            std::vector<uint8_t> out_buf(content.size(), 0);
            const std::vector<uint8_t> payload(
                frame_buf.begin() + 8,
                frame_buf.begin() + static_cast<std::ptrdiff_t>(8 + hdr.size));
            auto [file_id, sequence, content_length] = dfile_parse_chunk_into(
                DFileCipher::Aes128Gcm, file_key, payload, std::span<uint8_t>(out_buf));
            check(file_id == 2, "starriver_diag parsed file_id == 2");
            check(sequence == 7, "starriver_diag parsed sequence == 7");
            check(content_length == content.size(), "starriver_diag parsed content_length");
            check(std::equal(content.begin(), content.end(), out_buf.begin()),
                  "starriver_diag roundtrip content identical");
        }

        // 40.3 star_river_engine_malformed_opening_frame_raises_receive_failed_handshake
        {
            const std::string tdir = temp_dir("sr-diag-malformed");
            std::error_code ec;
            fs::remove_all(fs::path(wpath(tdir)), ec);
            fs::create_directories(fs::path(wpath(tdir)), ec);
            const std::string rx_dir = join(tdir, "rx");
            const StarRiverIdentity identity =
                StarRiverIdentity::load_or_create(join(tdir, "starriver_id.pem"));

            StarRiverEngine engine(
                identity, "TestHost", [rx_dir]() { return rx_dir; },
                [](const std::string&) -> std::optional<std::string> { return std::nullopt; },
                [](const std::string&) {});

            auto prom = std::make_shared<std::promise<std::pair<std::string, std::string>>>();
            auto fut = prom->get_future();
            auto sent_flag = std::make_shared<std::atomic<bool>>(false);
            engine.on_receive_failed([prom, sent_flag](std::string stage, std::string err_type) {
                if (!sent_flag->exchange(true)) {
                    prom->set_value({std::move(stage), std::move(err_type)});
                }
            });

            const int32_t port = engine.start_server(0, "127.0.0.1");
            check(port > 0, "starriver_diag malformed opening binds ephemeral port");

            SOCKET client = diag_connect(port);
            check(client != INVALID_SOCKET, "starriver_diag malformed opening client connected");
            if (client != INVALID_SOCKET) {
                const std::string body = std::string("{\"CODE\":99}") + '\0';
                const std::vector<uint8_t> frame = frame_encode(
                    8, 0, 1, std::vector<uint8_t>(body.begin(), body.end()), false);
                check(diag_send_all(client, frame), "starriver_diag malformed opening frame sent");

                const auto status = fut.wait_for(std::chrono::seconds(5));
                check(status == std::future_status::ready,
                      "starriver_diag malformed opening receive_failed fired");
                if (status == std::future_status::ready) {
                    const auto [stage, error_type] = fut.get();
                    check(stage == "handshake", "starriver_diag malformed stage == handshake");
                    check(error_type == "InvalidOperationException",
                          "starriver_diag malformed error == InvalidOperationException");
                }
                ::closesocket(client);
            }
            engine.stop_server();
            fs::remove_all(fs::path(wpath(tdir)), ec);
        }

        // 40.4 star_river_engine_empty_probe_eof_does_not_raise_receive_failed
        {
            const std::string tdir = temp_dir("sr-diag-probe");
            std::error_code ec;
            fs::remove_all(fs::path(wpath(tdir)), ec);
            fs::create_directories(fs::path(wpath(tdir)), ec);
            const std::string rx_dir = join(tdir, "rx");
            const StarRiverIdentity identity =
                StarRiverIdentity::load_or_create(join(tdir, "starriver_id.pem"));

            StarRiverEngine engine(
                identity, "TestHost", [rx_dir]() { return rx_dir; },
                [](const std::string&) -> std::optional<std::string> { return std::nullopt; },
                [](const std::string&) {});

            std::atomic<int> failed_count{0};
            engine.on_receive_failed([&failed_count](std::string, std::string) {
                failed_count.fetch_add(1, std::memory_order_seq_cst);
            });

            const int32_t port = engine.start_server(0, "127.0.0.1");
            check(port > 0, "starriver_diag probe eof binds ephemeral port");

            SOCKET client = diag_connect(port);
            check(client != INVALID_SOCKET, "starriver_diag probe eof client connected");
            if (client != INVALID_SOCKET) {
                ::closesocket(client);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(350));
            check(failed_count.load(std::memory_order_seq_cst) == 0,
                  "starriver_diag clean probe EOF does not raise receive_failed");

            engine.stop_server();
            fs::remove_all(fs::path(wpath(tdir)), ec);
        }

        // 40.5 star_river_engine_loopback_receive_fragmented_d_file_frames_assemble_intact
        {
            const std::vector<uint8_t> file_key = test_random_bytes(32);
            const std::vector<uint8_t> content = test_random_bytes(DFILE_MAX_CONTENT);

            const std::vector<uint8_t> alloc_frame = dfile_build_data_block(
                DFileCipher::Aes128Gcm, file_key, content, 7, 1, 2, 3);
            std::vector<uint8_t> zero_frame(alloc_frame.size(), 0);
            const size_t zero_len = dfile_build_data_block_into(
                DFileCipher::Aes128Gcm, file_key, content, 7, 1, 2, 3,
                std::span<uint8_t>(zero_frame));

            check(alloc_frame.size() == zero_len,
                  "starriver_diag alloc vs into frame length match");
            const DFilePacketHeader a_hdr = parse_dfile_header(alloc_frame);
            const DFilePacketHeader z_hdr = parse_dfile_header(zero_frame);
            check(a_hdr.kind == z_hdr.kind && a_hdr.flags == z_hdr.flags &&
                      a_hdr.session == z_hdr.session && a_hdr.trans == z_hdr.trans &&
                      a_hdr.size == z_hdr.size,
                  "starriver_diag alloc vs into headers match");

            std::vector<uint8_t> out1(content.size(), 0);
            const std::vector<uint8_t> a_pl(
                alloc_frame.begin() + 8,
                alloc_frame.begin() + static_cast<std::ptrdiff_t>(8 + a_hdr.size));
            auto [f1, s1, l1] = dfile_parse_chunk_into(
                DFileCipher::Aes128Gcm, file_key, a_pl, std::span<uint8_t>(out1));
            check(f1 == 2 && s1 == 7 && l1 == content.size() && out1 == content,
                  "starriver_diag cross-parse into matches");

            const std::vector<uint8_t> z_pl(
                zero_frame.begin() + 8,
                zero_frame.begin() + static_cast<std::ptrdiff_t>(8 + z_hdr.size));
            auto [f2, s2, out2] = dfile_parse_chunk(DFileCipher::Aes128Gcm, file_key, z_pl);
            check(f2 == 2 && s2 == 7 && out2 == content,
                  "starriver_diag cross-parse alloc matches");

            bool stress_ok = true;
            for (size_t i = 0; i < 64; i++) {
                const std::vector<uint8_t> key = test_random_bytes(32);
                const std::vector<uint8_t> body = test_random_bytes(DFILE_MAX_CONTENT);
                std::vector<uint8_t> buf(FRAME_MAX_PAYLOAD, 0);
                const size_t len = dfile_build_data_block_into(
                    DFileCipher::Aes128Gcm, key, body, static_cast<uint32_t>(i), 1,
                    static_cast<uint16_t>(i + 1), static_cast<uint16_t>(i + 2),
                    std::span<uint8_t>(buf));
                const DFilePacketHeader hdr = parse_dfile_header(buf);
                if (hdr.kind != 4 || hdr.size != len - 8) {
                    stress_ok = false;
                    break;
                }
                std::vector<uint8_t> dst(body.size(), 0);
                const std::vector<uint8_t> pl(
                    buf.begin() + 8, buf.begin() + static_cast<std::ptrdiff_t>(8 + hdr.size));
                auto [pfid, pseq, plen] =
                    dfile_parse_chunk_into(DFileCipher::Aes128Gcm, key, pl, std::span<uint8_t>(dst));
                if (pfid != static_cast<uint16_t>(i + 1) || pseq != static_cast<uint32_t>(i) ||
                    plen != body.size() || dst != body) {
                    stress_ok = false;
                    break;
                }
            }
            check(stress_ok, "starriver_diag 64 full-load DFile frames stress ok");
        }

        // 40.6 star_river_engine_loopback_end_to_end_large_file_transfer
        {
            const std::string server_temp = temp_dir("sr-diag-e2e-srv");
            const std::string client_temp = temp_dir("sr-diag-e2e-cli");
            std::error_code ec;
            fs::remove_all(fs::path(wpath(server_temp)), ec);
            fs::remove_all(fs::path(wpath(client_temp)), ec);
            const std::string rx_dir = join(server_temp, "rx");
            const std::string cli_rx_dir = join(client_temp, "rx");
            fs::create_directories(fs::path(wpath(rx_dir)), ec);
            fs::create_directories(fs::path(wpath(cli_rx_dir)), ec);

            const StarRiverIdentity server_id =
                StarRiverIdentity::load_or_create(join(server_temp, "server_id.pem"));
            const StarRiverIdentity client_id =
                StarRiverIdentity::load_or_create(join(client_temp, "client_id.pem"));

            StarRiverEngine server(
                server_id, "TestServer", [rx_dir]() { return rx_dir; },
                [](const std::string&) -> std::optional<std::string> { return std::nullopt; },
                [](const std::string&) {});
            server.on_incoming_offer([](StarRiverIncomingOffer) { return true; });

            auto done_prom = std::make_shared<std::promise<StarRiverReceiveResult>>();
            auto done_fut = done_prom->get_future();
            auto done_flag = std::make_shared<std::atomic<bool>>(false);
            server.on_receive_completed(
                [done_prom, done_flag](std::string, std::string, StarRiverReceiveResult res) {
                    if (!done_flag->exchange(true)) {
                        done_prom->set_value(std::move(res));
                    }
                });

            const int32_t port = server.start_server(0, "127.0.0.1");
            check(port > 0, "starriver_diag e2e server port > 0");

            std::vector<uint8_t> payload(300 * 1024);
            for (size_t i = 0; i < payload.size(); i++) {
                payload[i] = static_cast<uint8_t>((i * 31 + 7) & 0xFF);
            }
            const std::string src_path = join(client_temp, "large_payload.bin");
            diag_write_file(src_path, payload);

            StarRiverEngine client(
                client_id, "TestClient", [cli_rx_dir]() { return cli_rx_dir; },
                [](const std::string&) -> std::optional<std::string> { return std::nullopt; },
                [](const std::string&) {});
            CancellationToken ct;
            auto send_fut =
                client.send_files_async("127.0.0.1", port, "TestServer", {src_path}, ct);
            const auto send_status = send_fut.wait_for(std::chrono::seconds(10));
            check(send_status == std::future_status::ready,
                  "starriver_diag e2e send completed within 10s");
            if (send_status == std::future_status::ready) {
                const StarRiverSendResult send_res = send_fut.get();
                check(send_res.total_bytes == static_cast<int64_t>(payload.size()),
                      "starriver_diag e2e send_res total_bytes matches");
            }

            const auto recv_status = done_fut.wait_for(std::chrono::seconds(10));
            check(recv_status == std::future_status::ready,
                  "starriver_diag e2e receive completed within 10s");
            if (recv_status == std::future_status::ready) {
                const StarRiverReceiveResult recv_res = done_fut.get();
                check(recv_res.saved_files.size() == 1,
                      "starriver_diag e2e saved_files count == 1");
                check(recv_res.total_bytes == static_cast<int64_t>(payload.size()),
                      "starriver_diag e2e recv_res total_bytes matches");
                if (!recv_res.saved_files.empty()) {
                    const std::vector<uint8_t> saved_bytes =
                        diag_read_file(recv_res.saved_files[0]);
                    check(saved_bytes == payload, "starriver_diag e2e saved bytes identical");
                }
            }

            server.stop_server();
            fs::remove_all(fs::path(wpath(server_temp)), ec);
            fs::remove_all(fs::path(wpath(client_temp)), ec);
        }

        // 40.7 star_river_engine_partial_dfile_frame_split_does_not_spin_or_hang
        {
            const std::string server_temp = temp_dir("sr-diag-frag-srv");
            const std::string client_temp = temp_dir("sr-diag-frag-cli");
            std::error_code ec;
            fs::remove_all(fs::path(wpath(server_temp)), ec);
            fs::remove_all(fs::path(wpath(client_temp)), ec);
            const std::string rx_dir = join(server_temp, "rx");
            fs::create_directories(fs::path(wpath(rx_dir)), ec);
            fs::create_directories(fs::path(wpath(client_temp)), ec);

            const StarRiverIdentity server_id =
                StarRiverIdentity::load_or_create(join(server_temp, "server_id.pem"));
            const StarRiverIdentity client_id =
                StarRiverIdentity::load_or_create(join(client_temp, "client_id.pem"));

            StarRiverEngine server(
                server_id, "TestServer", [rx_dir]() { return rx_dir; },
                [](const std::string&) -> std::optional<std::string> { return std::nullopt; },
                [](const std::string&) {});
            server.on_incoming_offer([](StarRiverIncomingOffer) { return true; });

            auto done_prom = std::make_shared<std::promise<StarRiverReceiveResult>>();
            auto done_fut = done_prom->get_future();
            auto done_flag = std::make_shared<std::atomic<bool>>(false);
            server.on_receive_completed(
                [done_prom, done_flag](std::string, std::string, StarRiverReceiveResult res) {
                    if (!done_flag->exchange(true)) {
                        done_prom->set_value(std::move(res));
                    }
                });

            const int32_t port = server.start_server(0, "127.0.0.1");
            check(port > 0, "starriver_diag partial split server port > 0");

            SOCKET ctl = diag_connect(port);
            SOCKET file_chan = INVALID_SOCKET;
            check(ctl != INVALID_SOCKET, "starriver_diag partial split ctl connected");
            if (ctl != INVALID_SOCKET) {
                // 1. Opening (CODE=4)
                std::string open_json =
                    "{\"CODE\":4,\"DEVICE_ID\":\"" + client_id.identity_v2() +
                    "\",\"PEER_NETWORK_ID\":\"" + client_id.identity_v2() +
                    "\",\"PKG_NAME\":\"ohos.InterConnection.iShare\","
                    "\"SRC_BUS_NAME\":\"IShareEcologyAuthSession\","
                    "\"DST_BUS_NAME\":\"IShareEcologyAuthSession\","
                    "\"REQ_ID\":\"0\",\"API_VERSION\":2,\"MTU_SIZE\":39968,\"ROUTE_TYPE\":2}";
                open_json.push_back('\0');
                diag_send_all(ctl, frame_encode(8, 1, 0,
                                                std::vector<uint8_t>(open_json.begin(),
                                                                     open_json.end()),
                                                false));
                (void)diag_read_outer_frame(ctl);

                // 2. Capability
                std::vector<uint8_t> cap_fields = tlv_encode(1, utf8_bytes("1"));
                const std::vector<uint8_t> cap_ver = tlv_encode(2, utf8_bytes("1.0.0"));
                cap_fields.insert(cap_fields.end(), cap_ver.begin(), cap_ver.end());
                diag_send_all(ctl, seal_handshake_envelope(client_id.device_hash_bytes(),
                                                           tlv_encode(2, cap_fields), 2));
                (void)diag_read_outer_frame(ctl);

                // 3. Public key exchange
                diag_send_all(
                    ctl, seal_handshake_envelope(
                             client_id.device_hash_bytes(),
                             tlv_encode(6, tlv_encode(1, client_id.public_der())), 3));
                const std::vector<uint8_t> peer_pub_resp = diag_read_outer_frame(ctl);
                const Envelope pub_env = open_envelope_with_meta(peer_pub_resp);
                const std::vector<uint8_t> peer_der =
                    require_tlv(require_tlv(pub_env.body, 6), 2);

                // 4. RSA-OAEP Challenge
                const std::vector<uint8_t> nonce16 = test_random_bytes(16);
                const std::vector<uint8_t> chal_key32 = test_random_bytes(32);
                std::vector<uint8_t> chal48;
                chal48.insert(chal48.end(), nonce16.begin(), nonce16.end());
                chal48.insert(chal48.end(), chal_key32.begin(), chal_key32.end());
                const std::vector<uint8_t> chal_plain =
                    tlv_encode(6, tlv_encode(3, chal48));
                const std::vector<uint8_t> chal_ct =
                    rsa_oaep_encrypt(peer_der, chal_plain, false);
                diag_send_all(
                    ctl, seal_rsa_envelope(client_id.device_hash_bytes(), chal_ct, 4));
                const std::vector<uint8_t> chal_resp = diag_read_outer_frame(ctl);
                const Envelope resp_env = open_envelope_with_meta(chal_resp);
                const std::vector<uint8_t> chal_resp_dec =
                    rsa_oaep_decrypt(client_id.private_pkcs8(), resp_env.body, false);
                const std::vector<uint8_t> enc_session =
                    require_tlv(require_tlv(chal_resp_dec, 6), 4);
                const std::vector<uint8_t> session_key =
                    aes256_gcm_decrypt16(chal_key32, nonce16, enc_session);

                // 5. Offer (1 file, 2000 bytes)
                const std::vector<uint8_t> chunk1(1000, 0xA5);
                const std::vector<uint8_t> chunk2(1000, 0x5A);
                const size_t total_len = chunk1.size() + chunk2.size();
                std::vector<uint8_t> offer_ms;
                const std::pair<uint64_t, std::string> offer_items[8] = {
                    {1, "3"},
                    {2, "TestPhone"},
                    {3, "1"},
                    {4, std::to_string(total_len)},
                    {5, "0"},
                    {6, "1"},
                    {7, "{\"bin\":1}"},
                    {16, "0"},
                };
                for (const auto& [t, v] : offer_items) {
                    const std::vector<uint8_t> tv = tlv_encode(t, utf8_bytes(v));
                    offer_ms.insert(offer_ms.end(), tv.begin(), tv.end());
                }
                diag_send_all(ctl, seal_encrypted_frame(client_id.device_hash_bytes(),
                                                        session_key, tlv_encode(7, offer_ms),
                                                        5));
                (void)diag_read_outer_frame(ctl);  // user_confirm

                // 6. Request File Channel (CODE=1538)
                const std::vector<uint8_t> file_key = test_random_bytes(32);
                std::string f_req =
                    "{\"MY_CHANNEL_ID\":1,\"MY_IP\":\"127.0.0.1\",\"DEVICE_ID\":\"" +
                    client_id.identity_v2() +
                    "\",\"CODE\":1538,\"API_VERSION\":2,\"BUSINESS_TYPE\":3,"
                    "\"STREAM_TYPE\":255,\"CHANNEL_TYPE\":1,\"UDP_CONN_TYPE\":1,"
                    "\"BUS_NAME\":\"IShareReceiverFileSession\","
                    "\"CLIENT_BUS_NAME\":\"IShareSenderFileSession\","
                    "\"PKG_NAME\":\"ohos.InterConnection.iShare\","
                    "\"TRANS_CAPABILITY\":0,\"SESSION_KEY\":\"" +
                    base64_encode(file_key) + "\"}";
                f_req.push_back('\0');
                diag_send_all(
                    ctl, seal_channel_frame(
                             session_key,
                             std::make_tuple(0xFFFF0004u, 17u, 1ull, 0u, 0u),
                             std::vector<uint8_t>(f_req.begin(), f_req.end()), 6));
                const std::vector<uint8_t> f_rep_frame = diag_read_outer_frame(ctl);
                const auto [f_rep_hdr, f_rep_plain] =
                    parse_channel_frame(f_rep_frame, session_key);
                (void)f_rep_hdr;
                size_t json_len = f_rep_plain.size();
                while (json_len > 0 &&
                       (f_rep_plain[json_len - 1] == 0 || f_rep_plain[json_len - 1] == ' ')) {
                    json_len--;
                }
                const std::string f_rep_str(
                    reinterpret_cast<const char*>(f_rep_plain.data()), json_len);
                const auto f_port_raw = json_member_raw(f_rep_str, "P2P_PORT");
                check(f_port_raw.has_value(), "starriver_diag partial split P2P_PORT present");
                const int32_t f_port =
                    f_port_raw.has_value() ? std::stoi(*f_port_raw) : 0;

                // 7. Connect DFile channel and exchange settings + manifest
                file_chan = diag_connect(f_port);
                check(file_chan != INVALID_SOCKET,
                      "starriver_diag partial split file_chan connected");
                if (file_chan != INVALID_SOCKET) {
                    diag_send_all(file_chan,
                                  build_sender_settings(StarRiverPeerKind::Harmony, 65535));
                    while (true) {
                        const std::vector<uint8_t> df = diag_read_dfile_frame(file_chan);
                        if (parse_dfile_header(df).kind == 8) break;
                    }

                    const std::vector<DFileManifestEntry> manifest = {
                        {1, static_cast<uint64_t>(total_len), "frag_test.bin"},
                    };
                    for (const auto& mpkt : dfile_build_manifest_packets(manifest, 1)) {
                        diag_send_all(file_chan,
                                      dfile_seal_control(DFileCipher::Aes128Gcm,
                                                         StarRiverPeerKind::Harmony,
                                                         file_key, mpkt));
                    }
                    while (true) {
                        const std::vector<uint8_t> df = diag_read_dfile_frame(file_chan);
                        if (parse_dfile_header(df).kind == 2) break;
                    }

                    // 8. Send frame 1 + first 20 bytes of frame 2 together
                    const std::vector<uint8_t> frame1 = dfile_build_data_block(
                        DFileCipher::Aes128Gcm, file_key, chunk1, 0, 0, 1, 1);
                    const std::vector<uint8_t> frame2 = dfile_build_data_block(
                        DFileCipher::Aes128Gcm, file_key, chunk2, 1, 3, 1, 1);

                    std::vector<uint8_t> first_write;
                    first_write.reserve(frame1.size() + 20);
                    first_write.insert(first_write.end(), frame1.begin(), frame1.end());
                    first_write.insert(first_write.end(), frame2.begin(), frame2.begin() + 20);
                    diag_send_all(file_chan, first_write);

                    std::this_thread::sleep_for(std::chrono::milliseconds(50));

                    const std::vector<uint8_t> rest(frame2.begin() + 20, frame2.end());
                    diag_send_all(file_chan, rest);

                    while (true) {
                        const std::vector<uint8_t> df = diag_read_dfile_frame(file_chan);
                        if (parse_dfile_header(df).kind == 6) {
                            const std::vector<uint8_t> ack = dfile_seal_control(
                                DFileCipher::Aes128Gcm, StarRiverPeerKind::Harmony, file_key,
                                assemble_dfile_packet(7, 0, 0, 1, {}));
                            diag_send_all(file_chan, ack);
                            break;
                        }
                    }

                    const auto recv_status = done_fut.wait_for(std::chrono::seconds(5));
                    check(recv_status == std::future_status::ready,
                          "starriver_diag partial split receive completed");
                    if (recv_status == std::future_status::ready) {
                        const StarRiverReceiveResult recv_res = done_fut.get();
                        check(recv_res.saved_files.size() == 1,
                              "starriver_diag partial split saved_files == 1");
                        if (!recv_res.saved_files.empty()) {
                            const std::vector<uint8_t> saved_bytes =
                                diag_read_file(recv_res.saved_files[0]);
                            std::vector<uint8_t> expected;
                            expected.insert(expected.end(), chunk1.begin(), chunk1.end());
                            expected.insert(expected.end(), chunk2.begin(), chunk2.end());
                            check(saved_bytes == expected,
                                  "starriver_diag partial split bytes intact");
                        }
                    }
                    ::closesocket(file_chan);
                }
                ::closesocket(ctl);
            }

            server.stop_server();
            fs::remove_all(fs::path(wpath(server_temp)), ec);
            fs::remove_all(fs::path(wpath(client_temp)), ec);
        }
    }

    // 41. radio: core, hci & network_profile
    {
        using namespace fenxiang::radio;

        // error.h / error.cpp
        check(std::string(to_string(RadioFailureReason::InvalidConfiguration)) ==
                  "InvalidConfiguration",
              "radio error to_string InvalidConfiguration");
        check(std::string(to_string(RadioFailureReason::BluetoothUnavailable)) ==
                  "BluetoothUnavailable",
              "radio error to_string BluetoothUnavailable");
        check(std::string(to_string(RadioFailureReason::IntelDriverNotFound)) ==
                  "IntelDriverNotFound",
              "radio error to_string IntelDriverNotFound");
        check(std::string(to_string(RadioFailureReason::AccessDenied)) == "AccessDenied",
              "radio error to_string AccessDenied");
        check(std::string(to_string(RadioFailureReason::IoctlFailed)) == "IoctlFailed",
              "radio error to_string IoctlFailed");
        check(std::string(to_string(RadioFailureReason::WifiDirectFailed)) == "WifiDirectFailed",
              "radio error to_string WifiDirectFailed");
        check(std::string(to_string(RadioFailureReason::Timeout)) == "Timeout",
              "radio error to_string Timeout");

        const RadioError cfg_err = RadioError::invalid_configuration("bad cfg");
        check(cfg_err.reason() == RadioFailureReason::InvalidConfiguration &&
                  cfg_err.message() == "bad cfg" && cfg_err.native_error_code() == 0 &&
                  std::string(cfg_err.what()) == "bad cfg",
              "radio error invalid_configuration fields");
        const RadioError denied_err = RadioError::access_denied("denied", 5);
        check(denied_err.reason() == RadioFailureReason::AccessDenied &&
                  denied_err.native_error_code() == 5,
              "radio error access_denied native code");
        const RadioError ioctl_err = RadioError::ioctl_failed("ioctl fail", 31);
        check(ioctl_err.reason() == RadioFailureReason::IoctlFailed &&
                  ioctl_err.native_error_code() == 31,
              "radio error ioctl_failed native code");
        check(RadioError::bluetooth_unavailable("bt off").reason() ==
                  RadioFailureReason::BluetoothUnavailable,
              "radio error bluetooth_unavailable");
        check(RadioError::intel_driver_not_found("no intel").reason() ==
                  RadioFailureReason::IntelDriverNotFound,
              "radio error intel_driver_not_found");
        check(RadioError::wifi_direct_failed("wfd fail").reason() ==
                  RadioFailureReason::WifiDirectFailed,
              "radio error wifi_direct_failed");
        check(RadioError::timeout("timed out").reason() == RadioFailureReason::Timeout,
              "radio error timeout");
        check(describe_hresult("Exception", 0x80070005u) == "Exception, HRESULT 0x80070005",
              "radio describe_hresult formats lowercase hex");

        // probe.h / probe.cpp
        check(hresult_of(static_cast<int32_t>(0x80070005u)) == 0x80070005u,
              "radio hresult_of preserves unsigned bits");
        check(win32_of(static_cast<int32_t>(0x80070005u)) == 5u,
              "radio win32_of unwraps HRESULT_FROM_WIN32");
        check(win32_of(static_cast<int32_t>(0x80004005u)) == 0x80004005u,
              "radio win32_of returns non-Win32 HRESULT unchanged");
        check(init_winrt() == 0 && init_winrt() == 0,
              "radio init_winrt succeeds and is idempotent");

        ProbeResult pr("hci");
        pr.status = "ok";
        pr.elapsed_ms = 42;
        pr.detail = "a\"b\\c\n\r\t";
        pr.detail.push_back('\x01');
        check(pr.to_json_line() ==
                  "{\"module\":\"hci\",\"status\":\"ok\",\"elapsed_ms\":42,\"hresult\":null,"
                  "\"error_code\":null,\"detail\":\"a\\\"b\\\\c\\n\\r\\t\\u0001\"}",
              "radio ProbeResult to_json_line escapes detail and nulls");

        ProbeResult pr_err("ble");
        pr_err.hresult = 0x80070005u;
        pr_err.error_code = 5u;
        pr_err.detail = "denied";
        check(pr_err.to_json_line() ==
                  "{\"module\":\"ble\",\"status\":\"failed\",\"elapsed_ms\":0,"
                  "\"hresult\":\"0x80070005\",\"error_code\":\"0x00000005\","
                  "\"detail\":\"denied\"}",
              "radio ProbeResult to_json_line formats hex codes");

        const ProbeFailure pf_winrt =
            ProbeFailure::from_winrt(static_cast<int32_t>(0x80070005u), "publisher_start");
        check(pf_winrt.status == "failed" && pf_winrt.hresult == 0x80070005u &&
                  pf_winrt.error_code == 5u && pf_winrt.detail == "publisher_start_win32=5",
              "radio ProbeFailure from_winrt");
        const ProbeFailure pf_simple =
            ProbeFailure::simple("timeout", std::nullopt, "timeout_ms=3000");
        check(pf_simple.status == "timeout" && !pf_simple.hresult.has_value() &&
                  !pf_simple.error_code.has_value() && pf_simple.detail == "timeout_ms=3000",
              "radio ProbeFailure simple");

        // bluetooth_adapter.h / bluetooth_adapter.cpp
        {
            const auto mac = mac6_from_bluetooth_address(0x001122334455ULL);
            const std::array<uint8_t, 6> expected_mac = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
            check(mac.has_value() && *mac == expected_mac,
                  "radio mac6_from_bluetooth_address big-endian");
            check(!mac6_from_bluetooth_address(0ULL).has_value(),
                  "radio mac6_from_bluetooth_address rejects zero");
            check(!mac6_from_bluetooth_address(0x0001000000000000ULL).has_value(),
                  "radio mac6_from_bluetooth_address rejects >48-bit address");
            check(mac6_from_bluetooth_address(0x0000FFFFFFFFFFFFULL).has_value(),
                  "radio mac6_from_bluetooth_address accepts max 48-bit address");
        }

        // hci_probe.h / hci_probe.cpp
        {
            const std::vector<uint8_t> wire_caps = hci_probe::build_vendor_command_wire(
                0x000A, hci_probe::OPCODE_ANDROID_VENDOR_CAPS, {});
            const std::vector<uint8_t> expected_caps = {
                0x0A, 0x00, 0x00, 0x00, 0x00, 0x01, 0x53, 0xFD, 0x00, 0x01, 0x02, 0x53, 0xFD};
            check(wire_caps == expected_caps, "radio hci_probe wire_android_vendor_caps");

            const std::vector<uint8_t> wire_msft = hci_probe::build_vendor_command_wire(
                0x000A, hci_probe::OPCODE_MSFT_EXTENSION, {0x00});
            const std::vector<uint8_t> expected_msft = {
                0x0A, 0x00, 0x00, 0x00, 0x00, 0x01, 0x1E, 0xFC,
                0x01, 0x00, 0x01, 0x02, 0x1E, 0xFC};
            check(wire_msft == expected_msft, "radio hci_probe wire_msft_subcommand_zero");

            const std::vector<uint8_t> wire_le =
                hci_probe::build_vendor_command_wire(0x1234, 0xABCD, {0x11, 0x22, 0x33});
            const std::vector<uint8_t> expected_le = {
                0x34, 0x12, 0x00, 0x00, 0x00, 0x01, 0xCD, 0xAB,
                0x03, 0x11, 0x22, 0x33, 0x01, 0x02, 0xCD, 0xAB};
            check(wire_le == expected_le, "radio hci_probe wire_encodes_le");

            const std::vector<uint8_t> resp = {0x0E, 0x04, 0x01, 0x53, 0xFD, 0x00, 0x07};
            const auto parsed = hci_probe::parse_android_vendor_caps(resp, resp.size());
            check(parsed.has_value() && parsed->first == 0x00 && parsed->second == 0x07,
                  "radio hci_probe parse_vendor_caps_command_complete");

            check(!hci_probe::parse_android_vendor_caps({0x0E, 0x04, 0x01}, 3).has_value(),
                  "radio hci_probe parse_vendor_caps rejects short buffer");
            check(!hci_probe::parse_android_vendor_caps({0x0F, 0, 0, 0, 0, 0, 0}, 7).has_value(),
                  "radio hci_probe parse_vendor_caps rejects wrong event");
            check(!hci_probe::parse_android_vendor_caps(resp, 2).has_value(),
                  "radio hci_probe parse_vendor_caps rejects truncated len");
        }

        // intel_hci.h / intel_hci.cpp
        {
            const std::vector<uint8_t> wire =
                intel_hci::wrap_payload({0x39, 0x20, 6, 1, 1, 0x0A, 0, 0, 0});
            const std::vector<uint8_t> expected_wire = {
                2, 0, 0, 0, 0, 1, 0x3B, 0xFC, 9,
                0x39, 0x20, 6, 1, 1, 0x0A, 0, 0, 0,
                1, 2, 0x3B, 0xFC};
            check(wire == expected_wire, "radio intel_hci wrap_payload");

            const std::vector<uint8_t> params = intel_hci::modern_params(
                8, intel_hci::ACTIVE_WAKE_INTERVAL_MIN_UNITS,
                intel_hci::ACTIVE_WAKE_INTERVAL_MAX_UNITS, 0);
            check(params.size() == 28 && params[0] == 0x36 && params[1] == 0x20 &&
                      params[2] == 25 && params[3] == 8 && params[4] == 0x13 &&
                      params[5] == 0x00 && params[6] == 48 && params[7] == 0 &&
                      params[9] == 80 && params[10] == 0 && params[12] == 7 &&
                      params[22] == intel_hci::TX_POWER_NO_PREFERENCE && params[23] == 1 &&
                      params[25] == 1 && params[26] == 0,
                  "radio intel_hci modern_params layout");

            const std::vector<uint8_t> mdata =
                intel_hci::modern_data(0x37, 9, {0x02, 0xFF, 0x7D});
            check(mdata.size() == 38 && mdata[0] == 0x37 && mdata[1] == 0x20 &&
                      mdata[2] == 7 && mdata[3] == 9 && mdata[4] == 3 && mdata[6] == 3 &&
                      mdata[7] == 0x02 && mdata[8] == 0xFF && mdata[9] == 0x7D,
                  "radio intel_hci modern_data layout");

            bool modern_data_threw = false;
            try {
                (void)intel_hci::modern_data(0x37, 9, std::vector<uint8_t>(32, 0));
            } catch (const RadioError& e) {
                modern_data_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(modern_data_threw, "radio intel_hci modern_data rejects >31 bytes");

            check(intel_hci::enable_payload(8, true) ==
                      std::vector<uint8_t>({0x39, 0x20, 6, 1, 1, 8, 0, 0, 0}),
                  "radio intel_hci enable_payload true");
            check(intel_hci::enable_payload(8, false) ==
                      std::vector<uint8_t>({0x39, 0x20, 6, 0, 1, 8, 0, 0, 0}),
                  "radio intel_hci enable_payload false");
            check(intel_hci::remove_payload(10) == std::vector<uint8_t>({0x3C, 0x20, 1, 10}),
                  "radio intel_hci remove_payload");

            const std::vector<uint8_t> raw_ok = {
                0x0E, 10, 0x01, 0x3B, 0xFC, 0x00, 0x0E, 0x04, 0x01, 0x36, 0x20, 0x00};
            check(intel_hci::decode_response(raw_ok) == std::optional<uint8_t>(0x00),
                  "radio intel_hci decode_response raw ok");

            std::vector<uint8_t> raw_failed = raw_ok;
            raw_failed[5] = 0x0C;
            check(intel_hci::decode_response(raw_failed) == std::optional<uint8_t>(0x0C),
                  "radio intel_hci decode_response nonzero outer short-circuits");

            std::vector<uint8_t> envelope(12, 0);
            envelope.insert(envelope.end(), raw_ok.begin(), raw_ok.end());
            const uint32_t env_sz = static_cast<uint32_t>(raw_ok.size());
            envelope[8] = static_cast<uint8_t>(env_sz & 0xFFu);
            envelope[9] = static_cast<uint8_t>((env_sz >> 8) & 0xFFu);
            envelope[10] = static_cast<uint8_t>((env_sz >> 16) & 0xFFu);
            envelope[11] = static_cast<uint8_t>((env_sz >> 24) & 0xFFu);
            check(intel_hci::decode_response(envelope) == std::optional<uint8_t>(0x00),
                  "radio intel_hci decode_response enveloped ok");

            std::vector<uint8_t> bad_inner = envelope;
            bad_inner[12 + 6 + 3] = 0x99;
            check(!intel_hci::decode_response(bad_inner).has_value(),
                  "radio intel_hci decode_response rejects unrecognized inner opcode");
            check(!intel_hci::decode_response({0x0E, 0x04}).has_value(),
                  "radio intel_hci decode_response rejects short buffer");

            const auto config = fenxiang::protocol::build_config(
                {1, 2, 3, 4, 5, 6}, "Phone", std::vector<uint8_t>(32, 7), false);
            bool valid_ok = true;
            try {
                intel_hci::validate_config(config);
            } catch (...) {
                valid_ok = false;
            }
            check(valid_ok, "radio intel_hci validate_config accepts valid config");

            auto empty_cfg = config;
            empty_cfg.instances.clear();
            bool empty_threw = false;
            try {
                intel_hci::validate_config(empty_cfg);
            } catch (const RadioError& e) {
                empty_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(empty_threw, "radio intel_hci validate_config rejects empty instances");

            auto dup_cfg = config;
            dup_cfg.instances[1].instance_id = 1;
            bool dup_threw = false;
            try {
                intel_hci::validate_config(dup_cfg);
            } catch (const RadioError& e) {
                dup_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(dup_threw, "radio intel_hci validate_config rejects duplicate id");

            bool nonzero_after_term = false;
            try {
                intel_hci::validate_section({0x02, 0xFF, 0x7D, 0x00, 0x01}, "advertising");
            } catch (const RadioError& e) {
                nonzero_after_term = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(nonzero_after_term, "radio intel_hci validate_section rejects nonzero tail");

            bool zero_tail_ok = true;
            try {
                intel_hci::validate_section({0x02, 0xFF, 0x7D, 0, 0}, "x");
            } catch (...) {
                zero_tail_ok = false;
            }
            check(zero_tail_ok, "radio intel_hci validate_section accepts zero padding");

            bool truncated_sec = false;
            try {
                intel_hci::validate_section({0x02, 0xFF}, "x");
            } catch (const RadioError& e) {
                truncated_sec = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(truncated_sec, "radio intel_hci validate_section rejects truncated record");

            IntelHciAdvertiser adv;
            check(std::string(adv.backend_name()) == "intel_hci" && !adv.is_running() &&
                      !adv.try_keepalive(),
                  "radio IntelHciAdvertiser initial state");
            adv.stop();
            adv.dispose();
            bool disposed_threw = false;
            try {
                adv.start(config);
            } catch (const RadioError& e) {
                disposed_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(disposed_threw, "radio IntelHciAdvertiser start after dispose throws");
        }

        // multi_adv_hci.h / multi_adv_hci.cpp
        {
            const std::vector<uint8_t> params =
                multi_adv_hci::build_set_params_payload(2, 0x112233445566ULL, 160, 240);
            check(params.size() == 24 && params[0] == multi_adv_hci::SUBCMD_SET_PARAMS &&
                      params[1] == 160 && params[2] == 0 && params[3] == 240 && params[4] == 0 &&
                      params[5] == 0x00 && params[6] == 0x00 && params[7] == 0x66 &&
                      params[8] == 0x55 && params[9] == 0x44 && params[10] == 0x33 &&
                      params[11] == 0x22 && params[12] == 0x11 && params[13] == 0 &&
                      params[20] == 0x07 && params[21] == 0 && params[22] == 2 && params[23] == 0,
                  "radio multi_adv_hci set_params_payload layout");

            const std::vector<uint8_t> data = multi_adv_hci::build_set_data_payload(
                multi_adv_hci::SUBCMD_SET_ADV_DATA, 3, {0xAA, 0xBB});
            check(data.size() == 34 && data[0] == multi_adv_hci::SUBCMD_SET_ADV_DATA &&
                      data[1] == 2 && data[2] == 0xAA && data[3] == 0xBB && data[33] == 3,
                  "radio multi_adv_hci set_data_payload layout");

            bool overlong_data_threw = false;
            try {
                (void)multi_adv_hci::build_set_data_payload(
                    multi_adv_hci::SUBCMD_SET_ADV_DATA, 3, std::vector<uint8_t>(32, 0));
            } catch (const RadioError& e) {
                overlong_data_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(overlong_data_threw, "radio multi_adv_hci build_set_data_payload >31 throws");

            check(multi_adv_hci::build_enable_payload(4, true) ==
                      std::vector<uint8_t>({multi_adv_hci::SUBCMD_SET_ENABLE, 1, 4}),
                  "radio multi_adv_hci enable_payload true");
            check(multi_adv_hci::build_enable_payload(4, false) ==
                      std::vector<uint8_t>({multi_adv_hci::SUBCMD_SET_ENABLE, 0, 4}),
                  "radio multi_adv_hci enable_payload false");

            const std::vector<uint8_t> wire = multi_adv_hci::build_vendor_wire(
                0x000A, multi_adv_hci::OPCODE_VENDOR_CAPS, {});
            const std::vector<uint8_t> expected_wire = {
                0x0A, 0x00, 0x00, 0x00, 0x00, 0x01, 0x53, 0xFD, 0x00, 0x01, 0x02, 0x53, 0xFD};
            check(wire == expected_wire, "radio multi_adv_hci build_vendor_wire");

            const auto config = fenxiang::protocol::build_config(
                {1, 2, 3, 4, 5, 6}, "Phone", std::vector<uint8_t>(32, 7), false);
            bool valid_ok = true;
            try {
                multi_adv_hci::validate_config(config);
            } catch (...) {
                valid_ok = false;
            }
            check(valid_ok, "radio multi_adv_hci validate_config accepts valid config");

            auto bad_id = config;
            bad_id.instances[0].instance_id = 0;
            bool bad_id_threw = false;
            try {
                multi_adv_hci::validate_config(bad_id);
            } catch (const RadioError& e) {
                bad_id_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(bad_id_threw, "radio multi_adv_hci validate_config rejects id 0");

            auto empty_adv = config;
            empty_adv.instances[0].advertising.clear();
            bool empty_adv_threw = false;
            try {
                multi_adv_hci::validate_config(empty_adv);
            } catch (const RadioError& e) {
                empty_adv_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(empty_adv_threw, "radio multi_adv_hci validate_config rejects empty adv");

            MultiAdvHciAdvertiser adv;
            check(std::string(adv.backend_name()) == "multi_adv_hci" && !adv.is_running() &&
                      !adv.try_keepalive(),
                  "radio MultiAdvHciAdvertiser initial state");
            adv.stop();
            adv.dispose();
            bool disposed_threw = false;
            try {
                adv.start(config);
            } catch (const RadioError& e) {
                disposed_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(disposed_threw, "radio MultiAdvHciAdvertiser start after dispose throws");
        }

        // network_profile.h / network_profile.cpp
        {
            check(is_wwan_profile_values(true, std::nullopt),
                  "radio is_wwan_profile_values true/none");
            check(is_wwan_profile_values(false, 243u),
                  "radio is_wwan_profile_values false/243");
            check(is_wwan_profile_values(false, 244u),
                  "radio is_wwan_profile_values false/244");
            check(!is_wwan_profile_values(false, 71u),
                  "radio is_wwan_profile_values false/71");
            check(!is_wwan_profile_values(false, std::nullopt),
                  "radio is_wwan_profile_values false/none");

            const AdapterGuid guid_bytes = guid_to_bytes(
                0x00112233u, 0x4455u, 0x6677u,
                std::array<uint8_t, 8>{0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF});
            const AdapterGuid expected_guid = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                               0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
            check(guid_bytes == expected_guid, "radio guid_to_bytes canonical hex order");

            invalidate_cache();
            invalidate_cache();
            check(true, "radio invalidate_cache is safe");

            uint32_t err1 = 0;
            auto watcher1 = NetworkChangeWatcher::start([]() {}, &err1);
            if (watcher1.has_value()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                watcher1.reset();
            }
            uint32_t err2 = 0;
            auto watcher2 = NetworkChangeWatcher::start([]() {}, &err2);
            watcher2.reset();
            check(true, "radio NetworkChangeWatcher start/drop lifecycle is safe");
        }
    }

    // 42. radio: winrt ble & wifi_direct
    {
        using namespace fenxiang::radio;

        // ble_advertiser.h / ble_advertiser.cpp + winrt_ble_advertiser_tests.rs
        {
            const std::array<uint8_t, 6> sum6 = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
            const std::vector<uint8_t> sum_vec(sum6.begin(), sum6.end());
            const std::vector<uint8_t> pubkey = []() {
                std::vector<uint8_t> v(32);
                for (uint8_t i = 0; i < 32; ++i) v[i] = i;
                return v;
            }();

            const auto passive = ble_advertiser::build_passive_adv_frame(sum6);
            const std::array<uint8_t, 16> expected_passive = {
                0x0E, 0x50, 0xF8, 0x00, 0x00, 0x00, 0x01, 0x00,
                0x01, 0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
            check(passive == expected_passive,
                  "radio ble_advertiser passive_frame_matches_reference_layout");

            const std::vector<uint8_t> test_pl = ble_advertiser::build_test_payload();
            check(test_pl.size() == 16,
                  "radio ble_advertiser test_payload length == 16");
            const std::vector<uint8_t> section =
                ble_advertiser::build_manufacturer_ad_section(ble_advertiser::COMPANY_ID, test_pl);
            const std::vector<uint8_t> expected_sec = {
                0x13, 0xFF, 0x7D, 0x02, 0x0E, 0x50, 0xF8, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x01, 0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
            check(section == expected_sec,
                  "radio ble_advertiser manufacturer_ad_section_encapsulates_company_id");

            bool max_ok = true;
            try {
                (void)ble_advertiser::build_manufacturer_ad_section(
                    ble_advertiser::COMPANY_ID,
                    std::vector<uint8_t>(ble_advertiser::BLE_LEGACY_MAX - 4, 0));
            } catch (...) {
                max_ok = false;
            }
            bool overlong_threw = false;
            try {
                (void)ble_advertiser::build_manufacturer_ad_section(
                    ble_advertiser::COMPANY_ID,
                    std::vector<uint8_t>(ble_advertiser::BLE_LEGACY_MAX - 3, 0));
            } catch (const RadioError& e) {
                overlong_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(max_ok && overlong_threw,
                  "radio ble_advertiser manufacturer_ad_section_rejects_overlong_payload");

            // winrt_ble_advertiser_tests.rs case 1
            {
                const auto raw = fenxiang::protocol::build_passive_adv_raw_section(sum_vec);
                const auto parsed = fenxiang::protocol::parse_ad_sections({raw});
                check(parsed.company_id == 0x027D &&
                          parsed.manufacturer_payload ==
                              fenxiang::protocol::build_passive_adv_frame(sum_vec) &&
                          parsed.service_data16_payloads.empty(),
                      "radio winrt_ble_advertiser parse_ad_sections extracts manufacturer");
            }
            // winrt_ble_advertiser_tests.rs case 2
            {
                const auto name = fenxiang::protocol::build_name_raw_section("ShareLab");
                const auto secure = fenxiang::protocol::build_secure_raw_section(pubkey);
                const auto parsed = fenxiang::protocol::parse_ad_sections({name, secure});
                check(parsed.company_id == 0 && parsed.manufacturer_payload.empty() &&
                          parsed.service_data16_payloads.size() == 2 &&
                          parsed.service_data16_payloads[0] ==
                              std::vector<uint8_t>(name.begin() + 2, name.end()) &&
                          parsed.service_data16_payloads[1] ==
                              std::vector<uint8_t>(secure.begin() + 2, secure.end()) &&
                          parsed.service_data16_payloads[0][0] == 0x35 &&
                          parsed.service_data16_payloads[0][1] == 0xFE,
                      "radio winrt_ble_advertiser parse_ad_sections extracts service_data16");
            }
            // winrt_ble_advertiser_tests.rs case 3
            {
                const auto cfg =
                    fenxiang::protocol::build_config(sum_vec, "ShareLab", pubkey, true);
                const auto extracted = ble_advertiser::extract_payloads(cfg);
                check(extracted.company_id == 0x027D &&
                          extracted.manufacturer_payload ==
                              fenxiang::protocol::build_active_wake_adv_frame(sum_vec) &&
                          extracted.service_data16_payloads.size() == 2,
                      "radio winrt_ble_advertiser extract_payloads full config");
            }
            // winrt_ble_advertiser_tests.rs case 4
            {
                std::vector<uint8_t> combined =
                    fenxiang::protocol::build_passive_adv_raw_section(sum_vec);
                const auto name = fenxiang::protocol::build_name_raw_section("ShareLab");
                combined.insert(combined.end(), name.begin(), name.end());
                combined.push_back(0x00);
                combined.push_back(0x00);
                combined.push_back(0x00);
                const auto parsed = fenxiang::protocol::parse_ad_sections({combined});
                check(parsed.company_id == 0x027D &&
                          parsed.service_data16_payloads.size() == 1,
                      "radio winrt_ble_advertiser concatenated sections and zero padding");
            }
            // winrt_ble_advertiser_tests.rs case 5
            {
                const auto parsed = fenxiang::protocol::parse_ad_sections({
                    {0x02, 0xFF, 0x7D},
                    {0x01, 0x16},
                    {0x09, 0x16, 0x35, 0xFE},
                    {0x00, 0xFF, 0x00},
                });
                check(parsed.company_id == 0 && parsed.manufacturer_payload.empty() &&
                          parsed.service_data16_payloads.empty(),
                      "radio winrt_ble_advertiser short or malformed records ignored");
            }
            // winrt_ble_advertiser_tests.rs case 6
            {
                const auto parsed = fenxiang::protocol::parse_ad_sections({
                    {0x05, 0xFF, 0x7D, 0x02, 0xAA, 0xBB},
                    {0x05, 0xFF, 0x34, 0x12, 0xCC, 0xDD},
                });
                check(parsed.company_id == 0x027D &&
                          parsed.manufacturer_payload == std::vector<uint8_t>({0xAA, 0xBB}),
                      "radio winrt_ble_advertiser first manufacturer record wins");
            }
            // winrt_ble_advertiser_tests.rs case 7
            {
                const auto parsed = fenxiang::protocol::parse_ad_sections({});
                check(parsed.company_id == 0 && parsed.manufacturer_payload.empty() &&
                          parsed.service_data16_payloads.empty(),
                      "radio winrt_ble_advertiser empty input returns no payloads");
            }
            // winrt_ble_advertiser_tests.rs case 8
            {
                fenxiang::protocol::BleAdvertisementConfig empty_cfg;
                empty_cfg.summary6 = sum_vec;
                empty_cfg.device_name = "ShareLab";
                bool empty_threw = false;
                try {
                    (void)ble_advertiser::extract_payloads(empty_cfg);
                } catch (const RadioError& e) {
                    empty_threw = e.reason() == RadioFailureReason::InvalidConfiguration &&
                                  e.message().find("At least one advertising instance") !=
                                      std::string::npos;
                }
                check(empty_threw,
                      "radio winrt_ble_advertiser extract_payloads rejects empty instances");

                WinRtBleAdvertiser adv;
                check(std::string(adv.backend_name()) == "winrt_ble" && !adv.is_running() &&
                          !adv.try_keepalive(),
                      "radio WinRtBleAdvertiser initial state");
                adv.stop();
                adv.dispose();
                bool disposed_threw = false;
                try {
                    adv.start(fenxiang::protocol::build_config(sum_vec, "ShareLab", pubkey, false));
                } catch (const RadioError& e) {
                    disposed_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
                }
                check(disposed_threw,
                      "radio WinRtBleAdvertiser start after dispose throws");
            }
        }

        // adaptive_ble.h / adaptive_ble.cpp
        {
            const auto order = adaptive_ble::backend_attempt_order();
            check(order[0] == BleBackendKind::MultiAdvHci &&
                      order[1] == BleBackendKind::IntelHci &&
                      order[2] == BleBackendKind::WinRt,
                  "radio adaptive_ble attempt_order_is_multi_adv_intel_winrt");

            check(adaptive_ble::fallback_allowed(BleBackendKind::MultiAdvHci,
                                                 RadioFailureReason::IoctlFailed) &&
                      adaptive_ble::fallback_allowed(BleBackendKind::MultiAdvHci,
                                                     RadioFailureReason::BluetoothUnavailable) &&
                      adaptive_ble::fallback_allowed(BleBackendKind::MultiAdvHci,
                                                     RadioFailureReason::AccessDenied) &&
                      !adaptive_ble::fallback_allowed(BleBackendKind::MultiAdvHci,
                                                      RadioFailureReason::IntelDriverNotFound) &&
                      !adaptive_ble::fallback_allowed(BleBackendKind::MultiAdvHci,
                                                      RadioFailureReason::Timeout) &&
                      adaptive_ble::fallback_allowed(BleBackendKind::IntelHci,
                                                     RadioFailureReason::IntelDriverNotFound) &&
                      adaptive_ble::fallback_allowed(BleBackendKind::IntelHci,
                                                     RadioFailureReason::IoctlFailed) &&
                      adaptive_ble::fallback_allowed(BleBackendKind::IntelHci,
                                                     RadioFailureReason::AccessDenied) &&
                      !adaptive_ble::fallback_allowed(BleBackendKind::IntelHci,
                                                      RadioFailureReason::BluetoothUnavailable) &&
                      !adaptive_ble::fallback_allowed(BleBackendKind::WinRt,
                                                      RadioFailureReason::IoctlFailed),
                  "radio adaptive_ble fallback_reason_matrix_matches_csharp");

            const std::string diag = adaptive_ble::format_fallback_diagnostic({
                {BleBackendKind::MultiAdvHci, RadioFailureReason::IoctlFailed},
                {BleBackendKind::IntelHci, RadioFailureReason::IntelDriverNotFound},
            });
            check(diag == "multi_adv_hci:IoctlFailed;intel_hci:IntelDriverNotFound",
                  "radio adaptive_ble fallback_diagnostic_is_redacted_and_ordered");

            AdaptiveBleAdvertiser adv;
            check(std::string(adv.backend_name()) == "none" && !adv.is_running() &&
                      !adv.last_fallback_reason().has_value() && !adv.try_keepalive(),
                  "radio AdaptiveBleAdvertiser initial state reports none");
            adv.stop();
            adv.dispose();
            bool disposed_threw = false;
            try {
                adv.start(fenxiang::protocol::build_config(
                    {1, 2, 3, 4, 5, 6}, "ShareLab", std::vector<uint8_t>(32, 7), false));
            } catch (const RadioError& e) {
                disposed_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(disposed_threw, "radio AdaptiveBleAdvertiser start after dispose throws");
        }

        // ble_scanner.h / ble_scanner.cpp
        {
            auto make_passive_mfg = [](const std::vector<uint8_t>& sum6) {
                std::vector<uint8_t> d = {0x0E, 0x50, 0xF8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x06};
                d.insert(d.end(), sum6.begin(), sum6.end());
                return d;
            };
            auto make_fe35_name = [](const std::string& name) {
                std::vector<uint8_t> d = {
                    ble_scanner::FE35_UUID_LOW, ble_scanner::FE35_UUID_HIGH,
                    ble_scanner::FE35_NAME_SUBTYPE, 0x00};
                d.insert(d.end(), name.begin(), name.end());
                return std::make_pair(ble_scanner::SERVICE_DATA_DATA_TYPE, d);
            };

            {
                ScanAccumulator acc;
                const auto mfg = make_passive_mfg({1, 2, 3, 4, 5, 6});
                acc.observe_raw(0x1111, -70, {}, {mfg}, {});
                acc.observe_raw(0x1111, -50, {}, {mfg}, {});
                const auto devices = acc.snapshot();
                check(devices.size() == 1 && devices[0].summary_hex == "010203040506" &&
                          devices[0].best_rssi_dbm == -50 && devices[0].seen_count == 2 &&
                          devices[0].bluetooth_address() == 0x1111 &&
                          devices[0].to_string().find("1111") == std::string::npos &&
                          devices[0].to_debug_string().find("1111") == std::string::npos &&
                          devices[0].to_debug_string().find("redacted") != std::string::npos,
                      "radio ble_scanner parses_nearby_summary_and_dedups_and_redacts");
            }

            {
                ScanAccumulator acc;
                std::vector<uint8_t> fe35_summary = {
                    ble_scanner::FE35_UUID_LOW, ble_scanner::FE35_UUID_HIGH,
                    ble_scanner::FE35_SUMMARY_SUBTYPE, 3, 0, 3,
                    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
                acc.observe_raw(
                    0x2222, -40, {ble_scanner::SHARE_SERVICE_UUID}, {},
                    {{ble_scanner::SERVICE_DATA_DATA_TYPE, fe35_summary}});
                const bool before_name = !acc.has_named_fe35();
                acc.observe_raw(0x2222, -45, {}, {}, {make_fe35_name("ShareLab")});
                const auto devices = acc.snapshot();
                check(before_name && devices.size() == 1 &&
                          devices[0].summary_hex == "aabbccddeeff" && devices[0].has_fe35 &&
                          devices[0].device_name == std::optional<std::string>("ShareLab") &&
                          acc.has_named_fe35(),
                      "radio ble_scanner parses_fe35_summary_and_late_name_frame");
            }

            {
                ScanAccumulator acc;
                acc.observe_raw(1, -60, {}, {make_passive_mfg({1, 1, 1, 1, 1, 1})}, {});
                acc.observe_raw(2, -30, {}, {make_passive_mfg({2, 2, 2, 2, 2, 2})}, {});
                acc.observe_raw(3, -30, {}, {make_passive_mfg({1, 2, 3, 4, 5, 6})}, {});
                const auto devices = acc.snapshot();
                check(devices.size() == 3 && devices[0].summary_hex == "010203040506" &&
                          devices[1].summary_hex == "020202020202" &&
                          devices[2].summary_hex == "010101010101",
                      "radio ble_scanner sorts_descending_rssi_then_summary");
            }

            {
                ScanAccumulator acc;
                acc.observe_raw(
                    3, -50, {},
                    {std::vector<uint8_t>(ble_scanner::MAX_MANUFACTURER_DATA_BYTES + 1, 0x0E)},
                    {});
                auto bad_ctrl = make_fe35_name("bad\x07name");
                acc.observe_raw(4, -50, {}, {}, {bad_ctrl});
                std::vector<uint8_t> bad_utf8 = {
                    ble_scanner::FE35_UUID_LOW, ble_scanner::FE35_UUID_HIGH,
                    ble_scanner::FE35_NAME_SUBTYPE, 0x00, 0xFF, 0xFE, 'o', 'k'};
                acc.observe_raw(5, -50, {}, {},
                                {{ble_scanner::SERVICE_DATA_DATA_TYPE, bad_utf8}});
                acc.observe_raw(6, -50, {}, {},
                                {make_fe35_name(std::string(
                                    ble_scanner::MAX_DEVICE_NAME_CHARACTERS + 1, 'a'))});
                check(acc.snapshot().empty(),
                      "radio ble_scanner invalid_name_and_oversized_manufacturer_ignored");
            }

            {
                bool ok_none = true;
                bool ok_1ms = true;
                bool err_0ms = false;
                bool err_neg = false;
                bool err_u32max = false;
                try {
                    ble_scanner::validate_timeout(std::nullopt);
                } catch (...) {
                    ok_none = false;
                }
                try {
                    ble_scanner::validate_timeout(std::chrono::milliseconds(1));
                } catch (...) {
                    ok_1ms = false;
                }
                try {
                    ble_scanner::validate_timeout(std::chrono::milliseconds(0));
                } catch (const RadioError& e) {
                    err_0ms = e.reason() == RadioFailureReason::InvalidConfiguration;
                }
                try {
                    ble_scanner::validate_timeout(std::chrono::milliseconds(-5));
                } catch (const RadioError& e) {
                    err_neg = e.reason() == RadioFailureReason::InvalidConfiguration;
                }
                try {
                    ble_scanner::validate_timeout(
                        std::chrono::milliseconds(static_cast<int64_t>(UINT32_MAX)));
                } catch (const RadioError& e) {
                    err_u32max = e.reason() == RadioFailureReason::InvalidConfiguration;
                }
                check(ok_none && ok_1ms && err_0ms && err_neg && err_u32max,
                      "radio ble_scanner timeout_validation_matches_winrt_bounds");
            }
        }

        // ble_gatt_client.h / ble_gatt_client.cpp
        {
            check(ble_gatt_client::SHARE_SERVICE_UUID == ble_gatt_server::SHARE_SERVICE_UUID &&
                      ble_gatt_client::WRITE_CHARACTERISTIC_UUID ==
                          ble_gatt_server::WRITE_CHARACTERISTIC_UUID &&
                      ble_gatt_client::NOTIFY_CHARACTERISTIC_UUID ==
                          ble_gatt_server::NOTIFY_CHARACTERISTIC_UUID &&
                      ble_gatt_client::SHARE_SERVICE_UUID == ble_scanner::SHARE_SERVICE_UUID,
                  "radio ble_gatt_client uuids match server and scanner");

            auto throws_invalid = [](auto fn) -> bool {
                try {
                    fn();
                    return false;
                } catch (const RadioError& e) {
                    return e.reason() == RadioFailureReason::InvalidConfiguration;
                }
            };
            auto succeeds = [](auto fn) -> bool {
                try {
                    fn();
                    return true;
                } catch (...) {
                    return false;
                }
            };

            check(succeeds([]() { ble_gatt_client::validate_bluetooth_address(1); }) &&
                      throws_invalid([]() { ble_gatt_client::validate_bluetooth_address(0); }) &&
                      throws_invalid(
                          []() { ble_gatt_client::validate_bluetooth_address(1ULL << 48); }) &&
                      succeeds([]() { ble_gatt_client::validate_summary_hex("010203040506"); }) &&
                      succeeds([]() { ble_gatt_client::validate_summary_hex("ABCDEF123456"); }) &&
                      throws_invalid(
                          []() { ble_gatt_client::validate_summary_hex("01020304050"); }) &&
                      throws_invalid(
                          []() { ble_gatt_client::validate_summary_hex("01020304050g"); }) &&
                      succeeds([]() {
                          ble_gatt_client::validate_request(
                              std::vector<uint8_t>(ble_gatt_client::MAX_ATTRIBUTE_BYTES, 0));
                      }) &&
                      throws_invalid([]() {
                          ble_gatt_client::validate_request(
                              std::vector<uint8_t>(ble_gatt_client::MAX_ATTRIBUTE_BYTES + 1, 0));
                      }) &&
                      succeeds([]() {
                          ble_gatt_client::validate_timeout(std::chrono::milliseconds(1));
                      }) &&
                      throws_invalid([]() {
                          ble_gatt_client::validate_timeout(std::chrono::milliseconds(0));
                      }) &&
                      throws_invalid([]() {
                          ble_gatt_client::validate_timeout(
                              std::chrono::milliseconds(static_cast<int64_t>(UINT32_MAX)));
                      }),
                  "radio ble_gatt_client validation_matches_csharp_bounds");

            {
                ble_gatt_client::NotificationQueue queue;
                queue.fail("boom");
                bool fault_threw = false;
                try {
                    (void)queue.wait_pop(std::chrono::milliseconds(10));
                } catch (const RadioError& e) {
                    fault_threw = e.reason() == RadioFailureReason::BluetoothUnavailable;
                }
                queue.clear();
                queue.push({1, 2, 3});
                const auto popped = queue.wait_pop(std::chrono::milliseconds(10));
                bool timeout_threw = false;
                try {
                    (void)queue.wait_pop(std::chrono::milliseconds(5));
                } catch (const RadioError& e) {
                    timeout_threw = e.reason() == RadioFailureReason::Timeout;
                }
                for (std::size_t i = 0; i < ble_gatt_client::MAX_PENDING_NOTIFICATIONS + 1; ++i) {
                    queue.push({0xAA});
                }
                bool overflow_threw = false;
                try {
                    (void)queue.wait_pop(std::chrono::milliseconds(5));
                } catch (const RadioError& e) {
                    overflow_threw = e.reason() == RadioFailureReason::BluetoothUnavailable;
                }
                check(fault_threw && popped == std::vector<uint8_t>({1, 2, 3}) &&
                          timeout_threw && overflow_threw,
                      "radio ble_gatt_client NotificationQueue fault, pop, timeout, overflow");
            }

            {
                BleGattShareClient client;
                check(!client.is_connected(),
                      "radio BleGattShareClient initial state disconnected");
                bool ex_threw = false;
                try {
                    (void)client.exchange({1, 2}, std::chrono::milliseconds(50));
                } catch (const RadioError& e) {
                    ex_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
                }
                bool wo_threw = false;
                try {
                    client.write_only({1, 2});
                } catch (const RadioError& e) {
                    wo_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
                }
                bool rx_threw = false;
                try {
                    (void)client.receive_next(std::chrono::milliseconds(50));
                } catch (const RadioError& e) {
                    rx_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
                }
                client.dispose();
                client.dispose();
                bool conn_after_dispose = false;
                try {
                    client.connect(1, std::chrono::milliseconds(50));
                } catch (const RadioError& e) {
                    conn_after_dispose = e.reason() == RadioFailureReason::InvalidConfiguration;
                }
                check(ex_threw && wo_threw && rx_threw && conn_after_dispose,
                      "radio BleGattShareClient disconnected and disposed rejections");
            }
        }

        // ble_gatt_server.h / ble_gatt_server.cpp
        {
            check(ble_gatt_server::bluetooth_uuid16(0xFE35) ==
                          ble_gatt_server::SHARE_SERVICE_UUID &&
                      ble_gatt_server::bluetooth_uuid16(0x2A00) ==
                          ble_gatt_server::WRITE_CHARACTERISTIC_UUID &&
                      ble_gatt_server::bluetooth_uuid16(0x2A01) ==
                          ble_gatt_server::NOTIFY_CHARACTERISTIC_UUID,
                  "radio ble_gatt_server bluetooth_uuid16 constants");

            check(!ble_gatt_server::validate_write_value_len(0).has_value() &&
                      !ble_gatt_server::validate_write_value_len(ble_gatt_server::MAX_WRITE_BYTES)
                           .has_value() &&
                      ble_gatt_server::validate_write_value_len(
                          ble_gatt_server::MAX_WRITE_BYTES + 1) ==
                          std::optional<uint8_t>(
                              ble_gatt_server::INVALID_ATTRIBUTE_LENGTH_PROTOCOL_ERROR) &&
                      ble_gatt_server::INVALID_ATTRIBUTE_LENGTH_PROTOCOL_ERROR == 0x0D &&
                      ble_gatt_server::INSUFFICIENT_RESOURCES_PROTOCOL_ERROR == 0x11,
                  "radio ble_gatt_server write_value_bound_maps_to_att_protocol_error");

            BleGattShareServer server;
            check(!server.is_running() && !server.has_write_handler(),
                  "radio BleGattShareServer initial state");
            server.set_on_write_received(
                [](const std::vector<uint8_t>& bytes) -> std::optional<std::vector<uint8_t>> {
                    if (bytes.empty()) return std::nullopt;
                    return bytes;
                });
            check(server.has_write_handler(),
                  "radio BleGattShareServer stores write handler");
            server.stop();
            server.dispose();
            bool disposed_threw = false;
            try {
                server.start();
            } catch (const RadioError& e) {
                disposed_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(disposed_threw, "radio BleGattShareServer start after dispose throws");
        }

        // wifi_direct.h / wifi_direct.cpp
        {
            const auto creds = WifiDirectGoCredentials::create(
                {0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
                std::string("DIRECT-") + "AABBCC" + "-Fenxiang",
                "AbCdEf12", wifi_direct::GO_IPV4, wifi_direct::GO_CHANNEL);
            const std::string shown = creds.to_string();
            const std::string debugged = creds.to_debug_string();
            bool redacted_ok =
                shown.find("redacted") != std::string::npos &&
                debugged.find("redacted") != std::string::npos &&
                shown.find(wifi_direct::GO_IPV4) != std::string::npos &&
                debugged.find(wifi_direct::GO_IPV4) != std::string::npos;
            for (const std::string* txt : {&shown, &debugged}) {
                if (txt->find(std::string("DIRECT-") + "AABBCC") != std::string::npos ||
                    txt->find("AbCdEf12") != std::string::npos ||
                    txt->find("021122334455") != std::string::npos ||
                    txt->find("11:22:33") != std::string::npos ||
                    txt->find("AABBCC") != std::string::npos ||
                    txt->find("aabbcc") != std::string::npos) {
                    redacted_ok = false;
                }
            }
            check(redacted_ok, "radio wifi_direct credentials_display_and_debug_are_redacted");

            auto bad_creds = [](const std::array<uint8_t, 6>& mac, const std::string& ssid,
                                const std::string& pass, const std::string& ip,
                                uint8_t ch) -> bool {
                try {
                    (void)WifiDirectGoCredentials::create(mac, ssid, pass, ip, ch);
                    return false;
                } catch (const RadioError& e) {
                    return e.reason() == RadioFailureReason::InvalidConfiguration;
                }
            };
            const std::array<uint8_t, 6> valid_mac = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
            const std::string sample_ssid = std::string("DIRECT-") + "000000" + "-Fenxiang";
            check(bad_creds({0, 0, 0, 0, 0, 0}, sample_ssid, "AbCdEf12", wifi_direct::GO_IPV4,
                            wifi_direct::GO_CHANNEL) &&
                      bad_creds({0x03, 0x11, 0x22, 0x33, 0x44, 0x55}, sample_ssid, "AbCdEf12",
                                wifi_direct::GO_IPV4, wifi_direct::GO_CHANNEL) &&
                      bad_creds(valid_mac, "bad\nssid", "AbCdEf12", wifi_direct::GO_IPV4,
                                wifi_direct::GO_CHANNEL) &&
                      bad_creds(valid_mac, std::string(33, 'A'), "AbCdEf12",
                                wifi_direct::GO_IPV4, wifi_direct::GO_CHANNEL) &&
                      bad_creds(valid_mac, sample_ssid, "short", wifi_direct::GO_IPV4,
                                wifi_direct::GO_CHANNEL) &&
                      bad_creds(valid_mac, sample_ssid, "Bad\tPassword", wifi_direct::GO_IPV4,
                                wifi_direct::GO_CHANNEL) &&
                      bad_creds(valid_mac, sample_ssid, "AbCdEf12", "192.168.137.01",
                                wifi_direct::GO_CHANNEL) &&
                      bad_creds(valid_mac, sample_ssid, "AbCdEf12", wifi_direct::GO_IPV4, 0),
                  "radio wifi_direct credentials_validation_rejects_bad_fields");

            const std::string ssid = wifi_direct::generate_ssid();
            const std::string t_ssid = wifi_direct::generate_tethering_ssid();
            const std::string pass = wifi_direct::generate_passphrase();
            const std::string alphabet(wifi_direct::PASSPHRASE_ALPHABET);
            const bool pass_valid = std::all_of(pass.begin(), pass.end(), [&](char c) {
                return alphabet.find(c) != std::string::npos;
            });
            check(ssid.rfind("DIRECT-", 0) == 0 &&
                      ssid.size() >= 9 &&
                      ssid.compare(ssid.size() - 9, 9, "-Fenxiang") == 0 &&
                      ssid.size() == 22 &&
                      t_ssid.rfind("Fenxiang-", 0) == 0 && t_ssid.size() == 15 &&
                      pass.size() == wifi_direct::PASSPHRASE_LENGTH && pass_valid,
                  "radio wifi_direct generated_ssid_and_passphrase_match_expected_shape");

            check(wifi_direct::tethering_budget(std::chrono::milliseconds(1000)) ==
                          std::chrono::milliseconds(2000) &&
                      wifi_direct::tethering_budget(std::chrono::milliseconds(10000)) ==
                          std::chrono::milliseconds(5000) &&
                      wifi_direct::tethering_budget(std::chrono::milliseconds(30000)) ==
                          std::chrono::milliseconds(8000) &&
                      wifi_direct::is_printable_ascii_bytes("AbCdEf12") &&
                      !wifi_direct::is_printable_ascii_bytes("short") &&
                      !wifi_direct::is_printable_ascii_bytes("Bad\tPass") &&
                      wifi_direct::is_nonzero_unicast(valid_mac) &&
                      !wifi_direct::is_nonzero_unicast({0, 0, 0, 0, 0, 0}) &&
                      !wifi_direct::is_nonzero_unicast({0x01, 0, 0, 0, 0, 0}),
                  "radio wifi_direct tethering_budget and predicate helpers");

            WifiDirectGoHost host;
            check(!host.is_running() && host.active_backend() == "none",
                  "radio WifiDirectGoHost initial state");
            bool zero_timeout_threw = false;
            try {
                (void)host.start(std::chrono::milliseconds(0));
            } catch (const RadioError& e) {
                zero_timeout_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            host.stop();
            host.dispose();
            bool disposed_threw = false;
            try {
                (void)host.start(std::chrono::milliseconds(1000));
            } catch (const RadioError& e) {
                disposed_threw = e.reason() == RadioFailureReason::InvalidConfiguration;
            }
            check(zero_timeout_threw && disposed_threw,
                  "radio WifiDirectGoHost timeout validation and dispose guard");
        }
    }

    // 43. radio: modem
    {
        using namespace fenxiang::radio::modem;

        // modem_radio.h / modem_radio.cpp
        {
            check(escape_xml("a&b<c>d\"e'f") == "a&amp;b&lt;c&gt;d&quot;e&apos;f" &&
                      escape_xml("plain") == "plain" && escape_xml("") == "",
                  "radio modem xml_escape_matches_security_element_escape");

            const std::array<uint8_t, 6> mac = {0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F};
            check(format_mac6(mac) == "0a:1b:2c:3d:4e:5f",
                  "radio modem mac_formatter_is_lowercase_colon_separated");

            const auto guid = parse_adapter_guid("{8ce255c0-200a-11e0-ac64-0800200c9a66}");
            const std::array<uint8_t, 8> expected_data4 = {0xac, 0x64, 0x08, 0x00,
                                                           0x20, 0x0c, 0x9a, 0x66};
            check(guid.has_value() && guid->data1 == 0x8ce255c0u && guid->data2 == 0x200au &&
                      guid->data3 == 0x11e0u && guid->data4 == expected_data4 &&
                      !parse_adapter_guid("not-a-guid").has_value() &&
                      !parse_adapter_guid("{8ce255c0-200a-11e0-ac64-0800200c9a6g}").has_value(),
                  "radio modem guidance_parsing_matches_mixed_case_and_braces");

            check(is_wifi_direct_description("Microsoft Wi-Fi Direct Virtual Adapter") &&
                      is_wifi_direct_description("wi-fi direct") &&
                      !is_wifi_direct_description("   ") &&
                      !is_wifi_direct_description("Intel(R) Wi-Fi 6E AX211"),
                  "radio modem wi_fi_direct_description_is_case_insensitive_and_blank_safe");

            CancelToken token;
            CancelToken copy = token;
            bool listener_fired = false;
            const uint64_t lid = token.add_listener([&]() { listener_fired = true; });
            check(!token.is_cancelled() && !copy.is_cancelled() && !check_cancel(&token) &&
                      lid != 0 && sleep_cancellable(std::chrono::milliseconds(1), &token),
                  "radio modem CancelToken initial uncancelled state");
            copy.cancel();
            check(token.is_cancelled() && copy.is_cancelled() && check_cancel(&token) &&
                      listener_fired && token.wait_for(std::chrono::milliseconds(10)) &&
                      !sleep_cancellable(std::chrono::milliseconds(50), &token),
                  "radio modem CancelToken cancel propagates across copies and wakes");
        }

        // rfcomm_client.h / rfcomm_client.cpp
        {
            const std::array<uint8_t, 8> expected_data4 = {0xac, 0x64, 0x08, 0x00,
                                                           0x20, 0x0c, 0x9a, 0x66};
            check(SOFTBUS_BR_SPP_UUID.data1 == 0x8ce255c0u &&
                      SOFTBUS_BR_SPP_UUID.data2 == 0x200au &&
                      SOFTBUS_BR_SPP_UUID.data3 == 0x11e0u &&
                      SOFTBUS_BR_SPP_UUID.data4 == expected_data4,
                  "radio modem rfcomm softbus_uuid_matches_string_form");

            SockAddrBth addr{};
            addr.address_family = 32;
            addr.bt_addr = 0x001122334455ULL;
            addr.service_class_id = SOFTBUS_BR_SPP_UUID;
            addr.port = 0;
            const uint16_t addr_family = addr.address_family;
            const uint32_t addr_port = addr.port;
            check(sizeof(SockAddrBth) == 30 && alignof(SockAddrBth) == 1 &&
                      addr_family == 32 && addr_port == 0,
                  "radio modem rfcomm sockaddr_bth_is_packed_to_thirty_bytes");

            check(RFCOMM_AF_BTH == 32 && RFCOMM_SOCK_STREAM == 1 &&
                      RFCOMM_BTHPROTO_RFCOMM == 3 && RFCOMM_SOL_RFCOMM == 3 &&
                      RFCOMM_SO_BTH_AUTHENTICATE == static_cast<int32_t>(0x80000001u) &&
                      RFCOMM_SO_BTH_ENCRYPT == 2,
                  "radio modem rfcomm socket_option_constants_match_csharp");

            check(format_bt_address(0x00000A1B2C3D4E5FULL) == "0a:1b:2c:3d:4e:5f",
                  "radio modem rfcomm bt_address_formatting_is_lowercase_colon_hex");

            check(!is_valid_bt_mac48(0) && !is_valid_bt_mac48(0x0001000000000000ULL) &&
                      is_valid_bt_mac48(0x0000FFFFFFFFFFFFULL),
                  "radio modem rfcomm connect_argument_validation_rejects_zero_and_oversized_mac");

            BluetoothRfcommClient client;
            check(!client.is_connected() && client.read_exact(0).empty(),
                  "radio modem BluetoothRfcommClient initial state and zero read");

            auto expect_rfcomm_kind = [](auto fn, RfcommError::Kind kind) -> bool {
                try {
                    fn();
                    return false;
                } catch (const RfcommError& e) {
                    return e.kind() == kind;
                }
            };
            check(expect_rfcomm_kind(
                      [&]() { client.connect(0, std::chrono::milliseconds(100)); },
                      RfcommError::Kind::ArgumentOutOfRange) &&
                      expect_rfcomm_kind(
                          [&]() {
                              client.connect(0x0001000000000000ULL,
                                             std::chrono::milliseconds(100));
                          },
                          RfcommError::Kind::ArgumentOutOfRange) &&
                      expect_rfcomm_kind(
                          [&]() {
                              client.connect(0x001122334455ULL, std::chrono::milliseconds(0));
                          },
                          RfcommError::Kind::ArgumentOutOfRange) &&
                      expect_rfcomm_kind([&]() { (void)client.read_exact(-1); },
                                         RfcommError::Kind::ArgumentOutOfRange),
                  "radio modem BluetoothRfcommClient argument range rejections");

            client.dispose();
            client.dispose();
            check(!client.is_connected() &&
                      expect_rfcomm_kind([&]() { client.send_all({1, 2, 3}); },
                                         RfcommError::Kind::Disposed) &&
                      expect_rfcomm_kind([&]() { (void)client.read_exact(1); },
                                         RfcommError::Kind::Disposed),
                  "radio modem BluetoothRfcommClient dispose is idempotent and guards IO");
        }

        // route_manager.h / route_manager.cpp
        {
            check(WindowsModemRouteManager::is_valid_p2p_gateway("192.168.49.1", false) &&
                      WindowsModemRouteManager::is_valid_p2p_gateway("10.0.0.1", false) &&
                      WindowsModemRouteManager::is_valid_p2p_gateway("172.16.0.1", false) &&
                      WindowsModemRouteManager::is_valid_p2p_gateway("172.31.255.254", false) &&
                      WindowsModemRouteManager::is_valid_p2p_gateway("192.168.137.2", false) &&
                      WindowsModemRouteManager::is_valid_p2p_gateway("192.168.137.1", true) &&
                      !WindowsModemRouteManager::is_valid_p2p_gateway("192.168.137.1", false) &&
                      !WindowsModemRouteManager::is_valid_p2p_gateway("192.168.1.0", true) &&
                      !WindowsModemRouteManager::is_valid_p2p_gateway("192.168.1.255", true) &&
                      !WindowsModemRouteManager::is_valid_p2p_gateway("172.15.0.1", false) &&
                      !WindowsModemRouteManager::is_valid_p2p_gateway("172.32.0.1", false) &&
                      !WindowsModemRouteManager::is_valid_p2p_gateway("8.8.8.8", false) &&
                      !WindowsModemRouteManager::is_valid_p2p_gateway("not-an-ip", false),
                  "radio modem route p2p_gateway_validation_rejects_invalid_and_pc_go_addresses");

            check(route_helpers::is_stale_p2p_gateway("192.168.137.2") &&
                      route_helpers::is_stale_p2p_gateway("192.168.137.254") &&
                      route_helpers::is_stale_p2p_gateway("192.168.49.1") &&
                      !route_helpers::is_stale_p2p_gateway("192.168.137.1") &&
                      !route_helpers::is_stale_p2p_gateway("192.168.49.2") &&
                      !route_helpers::is_stale_p2p_gateway("192.168.1.1") &&
                      !route_helpers::is_stale_p2p_gateway("invalid"),
                  "radio modem route stale_gateway_detection_matches_only_p2p_ranges");

            const std::string route_out =
                "\r\n          0.0.0.0          0.0.0.0     192.168.137.2    192.168.137.1      5\r\n"
                "         0.0.0.0          0.0.0.0       192.168.1.1       192.168.1.1       25\r\n"
                "         0.0.0.0          0.0.0.0      192.168.49.1       192.168.49.1       5\r\n"
                "         0.0.0.0          0.0.0.0     192.168.137.2    192.168.137.1      5\r\n";
            auto gateways = route_helpers::parse_stale_gateways(route_out);
            std::sort(gateways.begin(), gateways.end());
            check(gateways == std::vector<std::string>({"192.168.137.2", "192.168.49.1"}),
                  "radio modem route stale_route_parser_reads_route_print_lines");

            const auto fallback_dns = route_helpers::build_preferred_dns_list(std::nullopt);
            const std::vector<std::string> carriers = {
                "223.5.5.5", "192.168.49.1", "invalid", "192.168.49.1"};
            const auto dns = route_helpers::build_preferred_dns_list(carriers);
            check(fallback_dns == std::vector<std::string>({"223.5.5.5", "119.29.29.29"}) &&
                      dns == std::vector<std::string>(
                                 {"223.5.5.5", "119.29.29.29", "192.168.49.1"}),
                  "radio modem route preferred_dns_list_prepends_fallbacks_and_canonicalizes");

            check(route_helpers::clamp_mtu(fenxiang::modem::MIN_MTU) ==
                          fenxiang::modem::MIN_MTU &&
                      route_helpers::clamp_mtu(fenxiang::modem::MAX_MTU) ==
                          fenxiang::modem::MAX_MTU &&
                      route_helpers::clamp_mtu(1400) == 1400 &&
                      route_helpers::clamp_mtu(fenxiang::modem::MIN_MTU - 1) ==
                          fenxiang::modem::DEFAULT_MTU &&
                      route_helpers::clamp_mtu(fenxiang::modem::MAX_MTU + 1) ==
                          fenxiang::modem::DEFAULT_MTU,
                  "radio modem route mtu_clamping_uses_core_bounds");

            check(route_helpers::metric_args(7) == "interface ipv4 set interface 7 metric=5" &&
                      route_helpers::route_add_args("192.168.49.1", 7) ==
                          "add 0.0.0.0 mask 0.0.0.0 192.168.49.1 metric 1 if 7" &&
                      route_helpers::route_change_args("192.168.49.1", 7) ==
                          "change 0.0.0.0 mask 0.0.0.0 192.168.49.1 metric 1 if 7" &&
                      route_helpers::route_delete_args("192.168.49.1") ==
                          "delete 0.0.0.0 mask 0.0.0.0 192.168.49.1" &&
                      route_helpers::cleanup_delete_args("192.168.49.1") ==
                          "delete 0.0.0.0 mask 0.0.0.0 192.168.49.1" &&
                      route_helpers::primary_dns_args("Wi\"Fi", "223.5.5.5") ==
                          "interface ipv4 set dnsservers name=\"WiFi\" static 223.5.5.5 primary validate=no" &&
                      route_helpers::secondary_dns_args("WLAN", "119.29.29.29") ==
                          "interface ipv4 add dnsservers name=\"WLAN\" 119.29.29.29 index=2 validate=no" &&
                      route_helpers::rollback_dns_args("WLAN") ==
                          "interface ipv4 set dnsservers name=\"WLAN\" source=dhcp" &&
                      route_helpers::rollback_metric_args(7) ==
                          "interface ipv4 set interface 7 metric=automatic" &&
                      route_helpers::subinterface_mtu_args(7, 1400) ==
                          "interface ipv4 set subinterface \"7\" mtu=1400 store=active",
                  "radio modem route_dns_metric_argument_formatting_matches_reference");

            WindowsModemRouteManager manager;
            auto expect_route_kind = [](auto fn, RouteError::Kind kind) -> bool {
                try {
                    fn();
                    return false;
                } catch (const RouteError& e) {
                    return e.kind() == kind;
                }
            };
            check(!manager.is_applied() &&
                      expect_route_kind(
                          [&]() {
                              manager.apply(7, "   ", "192.168.49.1", std::nullopt, 1400, false);
                          },
                          RouteError::Kind::Argument) &&
                      expect_route_kind(
                          [&]() {
                              manager.apply(0, "WLAN", "192.168.49.1", std::nullopt, 1400, false);
                          },
                          RouteError::Kind::ArgumentOutOfRange) &&
                      expect_route_kind(
                          [&]() {
                              manager.apply(7, "WLAN", "8.8.8.8", std::nullopt, 1400, false);
                          },
                          RouteError::Kind::Argument),
                  "radio modem WindowsModemRouteManager apply argument validation");
            manager.rollback();
            check(!manager.is_applied(),
                  "radio modem default_manager_is_not_applied_and_drop_is_idempotent_guard");
        }

        // wlan_low_latency.h / wlan_low_latency.cpp
        {
            auto make_guid = [](uint32_t d1) -> Guid {
                return Guid{d1, 0x200au, 0x11e0u, {0xac, 0x64, 0x08, 0x00, 0x20, 0x0c, 0x9a, 0x66}};
            };
            const std::vector<WlanInterfaceCandidate> candidates = {
                {make_guid(1), "Microsoft Wi-Fi Direct Virtual Adapter", WLAN_STATE_CONNECTED},
                {make_guid(2), "Intel(R) Wi-Fi 6E AX211", 4},
                {make_guid(3), "Intel(R) Wi-Fi 6E AX211", WLAN_STATE_CONNECTED},
                {make_guid(4), "Realtek Wi-Fi", WLAN_STATE_CONNECTED},
            };
            check(wlan_low_latency_helpers::select_target(candidates) ==
                          std::optional<Guid>(make_guid(3)) &&
                      !wlan_low_latency_helpers::select_target({}).has_value() &&
                      !wlan_low_latency_helpers::select_target(
                           {{make_guid(9), "Disconnected", 4}})
                           .has_value(),
                  "radio modem wlan_low_latency selection_skips_wifi_direct_and_disconnected");

            check(!wlan_low_latency_helpers::should_skip_interface("   ") &&
                      !wlan_low_latency_helpers::should_skip_interface("Physical Wi-Fi") &&
                      wlan_low_latency_helpers::should_skip_interface(
                          "Microsoft Wi-Fi Direct Virtual Adapter") &&
                      wlan_low_latency_helpers::should_skip_interface("wi-fi direct"),
                  "radio modem wlan_low_latency blank_description_is_not_treated_as_wifi_direct");

            check(is_empty_guid(EMPTY_GUID) && !is_empty_guid(make_guid(7)),
                  "radio modem wlan_low_latency empty_guid_is_detected");

            check(wlan_low_latency_helpers::format_low_latency_trace(true, true) ==
                          "modem_wlan_low_latency:stream=1,bgscan_off=1" &&
                      wlan_low_latency_helpers::format_low_latency_trace(true, false) ==
                          "modem_wlan_low_latency:stream=1,bgscan_off=0" &&
                      wlan_low_latency_helpers::format_low_latency_trace(false, false) ==
                          "modem_wlan_low_latency:stream=0,bgscan_off=0",
                  "radio modem wlan_low_latency trace_line_matches_reference_format");

            using ReqList = std::vector<std::pair<int32_t, int32_t>>;
            check(wlan_low_latency_helpers::restore_requests(false, false).empty() &&
                      wlan_low_latency_helpers::restore_requests(true, false) ==
                          ReqList({{3, 0}}) &&
                      wlan_low_latency_helpers::restore_requests(false, true) ==
                          ReqList({{2, 1}}) &&
                      wlan_low_latency_helpers::restore_requests(true, true) ==
                          ReqList({{3, 0}, {2, 1}}),
                  "radio modem wlan_low_latency restore_requests_only_undo_what_was_changed");

            check(wlan_low_latency_helpers::restore_defaults_requests(0, 1).empty() &&
                      wlan_low_latency_helpers::restore_defaults_requests(std::nullopt,
                                                                          std::nullopt)
                          .empty() &&
                      wlan_low_latency_helpers::restore_defaults_requests(1, 1) ==
                          ReqList({{3, 0}}) &&
                      wlan_low_latency_helpers::restore_defaults_requests(0, 0) ==
                          ReqList({{2, 1}}) &&
                      wlan_low_latency_helpers::restore_defaults_requests(1, 0) ==
                          ReqList({{3, 0}, {2, 1}}) &&
                      wlan_low_latency_helpers::restore_defaults_requests(std::nullopt, 0) ==
                          ReqList({{2, 1}}) &&
                      wlan_low_latency_helpers::restore_defaults_requests(std::nullopt, 1)
                          .empty(),
                  "radio modem wlan_low_latency startup_restore_requests_cover_decision_matrix");

            check(wlan_low_latency_helpers::format_restored_trace(2) ==
                          "modem_wlan_low_latency_restored:count=2" &&
                      wlan_low_latency_helpers::format_restored_trace(0) ==
                          "modem_wlan_low_latency_restored:count=0",
                  "radio modem wlan_low_latency startup_restore_trace_is_redacted_and_counts");

            auto guard = WlanLowLatencyGuard::create_detached_for_test(make_guid(5), true, false);
            const bool flags_ok = guard.media_streaming_enabled() &&
                                  !guard.background_scan_disabled() && !guard.is_disposed();
            guard.dispose();
            guard.dispose();
            check(flags_ok && guard.is_disposed(),
                  "radio modem wlan_low_latency guard_dispose_is_idempotent_without_native_handle");
        }

        // wifi_direct_gc.h / wifi_direct_gc.cpp
        {
            const std::string xml =
                wifi_direct_gc_helpers::build_wpa2_profile_xml("MyNet", "AbCdEf12", true);
            const std::string expected_prefix =
                "<?xml version=\"1.0\"?>\n"
                "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\n";
            const std::string expected_suffix = "</WLANProfile>";
            check(xml.rfind(expected_prefix, 0) == 0 &&
                      xml.find("  <name>MyNet</name>\n") != std::string::npos &&
                      xml.find("      <hex>4D794E6574</hex>\n") != std::string::npos &&
                      xml.find("      <name>MyNet</name>\n") != std::string::npos &&
                      xml.find("    <nonBroadcast>true</nonBroadcast>\n") != std::string::npos &&
                      xml.find("  <connectionType>ESS</connectionType>\n") != std::string::npos &&
                      xml.find("  <connectionMode>manual</connectionMode>\n") !=
                          std::string::npos &&
                      xml.find("        <authentication>WPA2PSK</authentication>\n") !=
                          std::string::npos &&
                      xml.find("        <encryption>AES</encryption>\n") != std::string::npos &&
                      xml.find("        <useOneX>false</useOneX>\n") != std::string::npos &&
                      xml.find("        <keyType>passPhrase</keyType>\n") != std::string::npos &&
                      xml.find("        <protected>false</protected>\n") != std::string::npos &&
                      xml.find("        <keyMaterial>AbCdEf12</keyMaterial>\n") !=
                          std::string::npos &&
                      xml.size() >= expected_suffix.size() &&
                      xml.compare(xml.size() - expected_suffix.size(), expected_suffix.size(),
                                  expected_suffix) == 0,
                  "radio modem wifi_direct_gc profile_xml_matches_expected_wpa2_structure");

            const std::string special_ssid = "A<&\"'B";
            const std::string special_key = "p<&\"'>ass";
            const std::string special_xml = wifi_direct_gc_helpers::build_wpa2_profile_xml(
                special_ssid, special_key, false);
            const std::string expected_special_hex =
                fenxiang::radio::modem::hex_upper(special_ssid);
            check(special_xml.find("<name>A&lt;&amp;&quot;&apos;B</name>") != std::string::npos &&
                      special_xml.find("<hex>" + expected_special_hex + "</hex>") !=
                          std::string::npos &&
                      special_xml.find("<keyMaterial>p&lt;&amp;&quot;&apos;&gt;ass</keyMaterial>") !=
                          std::string::npos &&
                      special_xml.find("<nonBroadcast>false</nonBroadcast>") != std::string::npos,
                  "radio modem wifi_direct_gc profile_xml_escapes_xml_and_uses_uppercase_hex");

            // "\xE7\xBD\x91\xE7\xBB\x9C" is UTF-8 for "网络"
            const std::string utf8_ssid = "\xE7\xBD\x91\xE7\xBB\x9C";
            const std::string utf8_xml =
                wifi_direct_gc_helpers::build_wpa2_profile_xml(utf8_ssid, "AbCdEf12", true);
            const std::string utf8_hex = fenxiang::radio::modem::hex_upper(utf8_ssid);
            check(utf8_hex.size() == 12 && utf8_hex == "E7BD91E7BB9C" &&
                      utf8_xml.find("<hex>" + utf8_hex + "</hex>") != std::string::npos,
                  "radio modem wifi_direct_gc profile_xml_hex_is_uppercase_for_non_ascii_utf8");

            const std::array<uint8_t, 4> go_bytes = {192, 168, 49, 1};
            check(wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(
                      std::optional<std::string>("192.168.49.2"), go_bytes) &&
                      wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(
                          std::optional<std::string>(" 192.168.49.254 "), go_bytes) &&
                      !wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(std::nullopt,
                                                                            go_bytes) &&
                      !wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(
                          std::optional<std::string>(""), go_bytes) &&
                      !wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(
                          std::optional<std::string>("192.168.49.0"), go_bytes) &&
                      !wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(
                          std::optional<std::string>("192.168.49.255"), go_bytes) &&
                      !wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(
                          std::optional<std::string>("192.168.49.1"), go_bytes) &&
                      !wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(
                          std::optional<std::string>("192.168.50.2"), go_bytes) &&
                      !wifi_direct_gc_helpers::is_valid_same_subnet_host_ip(
                          std::optional<std::string>("not-an-ip"), go_bytes),
                  "radio modem wifi_direct_gc same_subnet_host_ip_validation");

            check(escape_netsh_arg("  \"Wi\"Fi\"  ") == "WiFi" &&
                      wifi_direct_gc_helpers::static_ip_args("Wi\"Fi", "192.168.49.20") ==
                          "interface ipv4 set address name=\"WiFi\" static 192.168.49.20 255.255.255.0" &&
                      wifi_direct_gc_helpers::dhcp_args("WLAN 2") ==
                          "interface ipv4 set address name=\"WLAN 2\" source=dhcp",
                  "radio modem wifi_direct_gc netsh_argument_formatting_escapes_quotes");

            const std::string gc_ssid = std::string("DIRECT-") + "123456";
            const std::string gc_mac = format_mac6({0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc});
            const ModemGcInfo gc_info{
                "192.168.49.20", gc_mac, "192.168.49.1", 7, "Wi-Fi", gc_ssid, true, false};
            const std::string gc_display = gc_info.to_string();
            const std::string gc_debug = gc_info.to_debug_string();
            check(gc_display ==
                          "ModemGcInfo { LocalIpv4 = 192.168.49.20, GoIpv4 = 192.168.49.1, "
                          "InterfaceIndex = 7, UsedStaticIp = true, UsedTemporaryProfile = false, "
                          "credentials = redacted }" &&
                      gc_display.find(gc_ssid) == std::string::npos &&
                      gc_display.find(gc_mac) == std::string::npos &&
                      gc_debug.find(gc_ssid) == std::string::npos &&
                      gc_debug.find(gc_mac) == std::string::npos,
                  "radio modem wifi_direct_gc gc_info_display_and_debug_redact_credentials");

            const std::string adp_mac = format_mac6({0x02, 0x00, 0x00, 0x00, 0x00, 0x01});
            const ModemWlanAdapterInfo adp_info{
                EMPTY_GUID, 3, "WLAN", "Some adapter", adp_mac, true};
            const std::string adp_display = adp_info.to_string();
            const std::string adp_debug = adp_info.to_debug_string();
            check(adp_display ==
                          "ModemWlanAdapterInfo { InterfaceName = WLAN, InterfaceIndex = 3, "
                          "IsConnected = true, mac = redacted }" &&
                      adp_display.find(adp_mac) == std::string::npos &&
                      adp_debug.find(adp_mac) == std::string::npos,
                  "radio modem wifi_direct_gc adapter_info_display_and_debug_redact_mac");

            ModemWifiDirectGcClient gc_client;
            auto expect_gc_kind = [](auto fn, GcError::Kind kind) -> bool {
                try {
                    fn();
                    return false;
                } catch (const GcError& e) {
                    return e.kind() == kind;
                }
            };
            check(expect_gc_kind(
                      [&]() {
                          (void)ModemWifiDirectGcClient::disconnect_active_wlan(
                              std::chrono::milliseconds(0));
                      },
                      GcError::Kind::ArgumentOutOfRange) &&
                      expect_gc_kind(
                          [&]() {
                              (void)gc_client.connect("   ", "pass1234", "192.168.49.1",
                                                      std::nullopt, true,
                                                      std::chrono::milliseconds(1000));
                          },
                          GcError::Kind::Argument) &&
                      expect_gc_kind(
                          [&]() {
                              (void)gc_client.connect("DIRECT-123", "  ", "192.168.49.1",
                                                      std::nullopt, true,
                                                      std::chrono::milliseconds(1000));
                          },
                          GcError::Kind::Argument) &&
                      expect_gc_kind(
                          [&]() {
                              (void)gc_client.connect("DIRECT-123", "pass1234", "192.168.49.1",
                                                      std::nullopt, true,
                                                      std::chrono::milliseconds(0));
                          },
                          GcError::Kind::ArgumentOutOfRange) &&
                      expect_gc_kind(
                          [&]() {
                              (void)gc_client.connect("DIRECT-123", "pass1234", "not-an-ip",
                                                      std::nullopt, true,
                                                      std::chrono::milliseconds(1000));
                          },
                          GcError::Kind::Argument),
                  "radio modem ModemWifiDirectGcClient argument validation");
            gc_client.disconnect();
            gc_client.dispose();
            gc_client.dispose();
            check(true, "radio modem ModemWifiDirectGcClient disconnect and dispose are idempotent");
        }

        // wifi_direct_go.h / wifi_direct_go.cpp
        {
            check(wifi_direct_go_helpers::channel_to_frequency_mhz(1) == 2412 &&
                      wifi_direct_go_helpers::channel_to_frequency_mhz(6) == 2437 &&
                      wifi_direct_go_helpers::channel_to_frequency_mhz(13) == 2472 &&
                      wifi_direct_go_helpers::channel_to_frequency_mhz(14) == 2484 &&
                      wifi_direct_go_helpers::channel_to_frequency_mhz(35) == 0 &&
                      wifi_direct_go_helpers::channel_to_frequency_mhz(36) == 5180 &&
                      wifi_direct_go_helpers::channel_to_frequency_mhz(149) == 5745 &&
                      wifi_direct_go_helpers::channel_to_frequency_mhz(0) == 0 &&
                      wifi_direct_go_helpers::channel_to_frequency_mhz(-1) == 0,
                  "radio modem wifi_direct_go channel_to_frequency_matches_reference_table");

            check(wifi_direct_go_helpers::wifi_direct_error_to_string(0) == "Success" &&
                      wifi_direct_go_helpers::wifi_direct_error_to_string(1) ==
                          "RadioNotAvailable" &&
                      wifi_direct_go_helpers::wifi_direct_error_to_string(2) == "ResourceInUse" &&
                      wifi_direct_go_helpers::wifi_direct_error_to_string(9) == "9",
                  "radio modem wifi_direct_go wifi_direct_error_maps_known_enum_names");

            const std::string ssid = wifi_direct_go_helpers::generate_go_ssid();
            const std::string passphrase =
                wifi_direct_go_helpers::create_passphrase(GO_PASSPHRASE_LENGTH);
            const std::string alphabet(GO_PASSPHRASE_ALPHABET);
            const bool ssid_hex_ok =
                ssid.size() == 16 && ssid.rfind("DIRECT-", 0) == 0 &&
                ssid.compare(ssid.size() - 3, 3, "-FX") == 0 &&
                std::all_of(ssid.begin() + 7, ssid.begin() + 13, [](unsigned char c) {
                    return std::isxdigit(c) != 0;
                });
            const bool pass_ok =
                passphrase.size() == GO_PASSPHRASE_LENGTH &&
                std::all_of(passphrase.begin(), passphrase.end(), [&](char c) {
                    return alphabet.find(c) != std::string::npos;
                });
            check(ssid_hex_ok && pass_ok,
                  "radio modem wifi_direct_go generated_ssid_and_passphrase_have_expected_shape");

            const std::string go_ssid = std::string("DIRECT-") + "A1B2C3" + "-FX";
            const std::string go_pass = "Test1234";
            const std::string go_mac = format_mac6({0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01});
            const ModemGoInfo go_info{
                go_ssid, go_pass, go_mac, DEFAULT_GO_IPV4, DEFAULT_FREQUENCY_MHZ,
                12,      "Local Area Connection* 10"};
            const std::string go_display = go_info.to_string();
            const std::string go_debug = go_info.to_debug_string();
            bool go_redacted =
                go_display ==
                "ModemGoInfo { GoIpv4 = 192.168.137.1, FrequencyMhz = 5745, InterfaceIndex = 12, "
                "credentials = redacted }";
            for (const std::string* txt : {&go_display, &go_debug}) {
                if (txt->find(go_ssid) != std::string::npos ||
                    txt->find(go_pass) != std::string::npos ||
                    txt->find(go_mac) != std::string::npos) {
                    go_redacted = false;
                }
            }
            check(go_redacted,
                  "radio modem wifi_direct_go go_info_display_and_debug_redact_credentials");

            ModemWifiDirectGoHost go_host;
            bool go_zero_timeout = false;
            try {
                (void)go_host.start(std::chrono::milliseconds(0));
            } catch (const GoError& e) {
                go_zero_timeout = e.kind() == GoError::Kind::ArgumentOutOfRange;
            }
            go_host.stop();
            go_host.dispose();
            go_host.dispose();
            check(go_zero_timeout &&
                      !ModemWifiDirectGoHost::try_get_traffic_counters_by_interface_index(0)
                           .has_value() &&
                      !ModemWifiDirectGoHost::try_get_traffic_counters_by_interface_index(-1)
                           .has_value() &&
                      !ModemWifiDirectGoHost::try_get_traffic_counters("not-an-ip").has_value(),
                  "radio modem ModemWifiDirectGoHost validation, dispose, and safe counter guards");
        }
    }

    // -----------------------------------------------------------------------
    // 56. protocol: dtcp / dfile Winsock2 loopback transport tests
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::protocol;

        WSADATA wsa_data{};
        (void)::WSAStartup(MAKEWORD(2, 2), &wsa_data);

        auto utf8_to_wide = [](const std::string& s) -> std::wstring {
            if (s.empty()) return {};
            int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()),
                                          nullptr, 0);
            if (n <= 0) return {};
            std::wstring out(static_cast<size_t>(n), L'\0');
            ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
            return out;
        };

        auto write_utf8_file_bytes = [&](const std::string& path_utf8,
                                         const std::vector<uint8_t>& bytes) -> bool {
            HANDLE h = ::CreateFileW(utf8_to_wide(path_utf8).c_str(), GENERIC_WRITE, 0, nullptr,
                                     CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
            DWORD written = 0;
            BOOL ok = bytes.empty() ||
                      ::WriteFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &written,
                                  nullptr);
            ::CloseHandle(h);
            return ok && written == bytes.size();
        };

        auto read_utf8_file_bytes = [&](const std::string& path_utf8) -> std::vector<uint8_t> {
            HANDLE h = ::CreateFileW(utf8_to_wide(path_utf8).c_str(), GENERIC_READ, FILE_SHARE_READ,
                                     nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) return {};
            std::vector<uint8_t> out;
            uint8_t buf[8192]{};
            DWORD got = 0;
            while (::ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
                out.insert(out.end(), buf, buf + got);
            }
            ::CloseHandle(h);
            return out;
        };

        struct ScopedTestDir {
            fs::path path;
            explicit ScopedTestDir(const std::string& /*tag*/) {
                static std::atomic<uint64_t> seq{0};
                std::error_code ec;
                fs::path base = fs::temp_directory_path(ec);
                path = base / ("fenxiang-cpp-dtcp-dfile-" +
                               std::to_string(::GetCurrentProcessId()) + "-" +
                               std::to_string(seq.fetch_add(1)));
                fs::create_directories(path, ec);
            }
            ~ScopedTestDir() {
                std::error_code ec;
                fs::remove_all(path, ec);
            }
            std::string dir_utf8() const {
                std::wstring w = path.wstring();
                int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                              nullptr, 0, nullptr, nullptr);
                if (n <= 0) return {};
                std::string out(static_cast<size_t>(n), '\0');
                ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(),
                                      n, nullptr, nullptr);
                return out;
            }
            std::string combine(const std::string& name_utf8) const {
                return dir_utf8() + "\\" + name_utf8;
            }
        };

        auto bind_tcp_loopback = [](uint16_t& out_port) -> SOCKET {
            SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            addr.sin_port = 0;
            ::bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
            ::listen(s, 4);
            int len = static_cast<int>(sizeof(addr));
            ::getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len);
            out_port = ::ntohs(addr.sin_port);
            return s;
        };

        auto connect_tcp_loopback = [](uint16_t port) -> SOCKET {
            SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            addr.sin_port = ::htons(port);
            ::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
            return s;
        };

        auto bind_udp_loopback = [](uint16_t& out_port) -> SOCKET {
            SOCKET s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            addr.sin_port = 0;
            ::bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
            int len = static_cast<int>(sizeof(addr));
            ::getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len);
            out_port = ::ntohs(addr.sin_port);
            return s;
        };

        auto connect_udp_loopback = [](uint16_t port) -> SOCKET {
            SOCKET s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            sockaddr_in local{};
            local.sin_family = AF_INET;
            ::inet_pton(AF_INET, "127.0.0.1", &local.sin_addr);
            local.sin_port = 0;
            ::bind(s, reinterpret_cast<sockaddr*>(&local), sizeof(local));
            sockaddr_in peer{};
            peer.sin_family = AF_INET;
            ::inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);
            peer.sin_port = ::htons(port);
            ::connect(s, reinterpret_cast<sockaddr*>(&peer), sizeof(peer));
            return s;
        };

        // 56.1 dtcp_loopback_sender_receiver_reaches_dfile_percent100
        {
            std::vector<uint8_t> device_name = utf8_bytes("SyntheticPC");
            std::vector<PreviewFile> files = {
                PreviewFile{1, utf8_bytes("测试文件A.bin"),
                            utf8_bytes("/sdcard/A/测试文件A.bin"), 1048576},
            };
            std::vector<uint8_t> preview = build_preview(device_name, files, std::nullopt);
            std::vector<uint8_t> expected_session = utf8_bytes("1234");

            uint16_t cmd_port = 0;
            uint16_t data_port = 0;
            SOCKET cmd_listener = bind_tcp_loopback(cmd_port);
            SOCKET data_listener = bind_tcp_loopback(data_port);

            DtcpDataFrameData received_frame;
            std::exception_ptr receiver_err;
            std::thread receiver_thread([&]() {
                try {
                    SOCKET cmd_sock = ::accept(cmd_listener, nullptr, nullptr);
                    SOCKET data_sock = ::accept(data_listener, nullptr, nullptr);
                    auto cmd_rx = DtcpCommandReceiver::with_read_timeout(
                        static_cast<std::uintptr_t>(cmd_sock), 20000);
                    auto data_rx = DtcpDataReceiver::with_read_timeout(
                        static_cast<std::uintptr_t>(data_sock), 20000);

                    (void)cmd_rx.respond_version(DTCP_VERSION_900_LINE);
                    (void)cmd_rx.send_session(expected_session);
                    received_frame = data_rx.receive_preview(expected_session);
                    cmd_rx.acknowledge_preview();
                    (void)cmd_rx.receive_dfile_request();
                    cmd_rx.send_dfile_start_ok();
                    cmd_rx.send_dfile_percent100();
                } catch (...) {
                    receiver_err = std::current_exception();
                }
            });

            SOCKET cmd_client = connect_tcp_loopback(cmd_port);
            SOCKET data_client = connect_tcp_loopback(data_port);

            auto cmd_tx = DtcpCommandSender::with_options(
                static_cast<std::uintptr_t>(cmd_client), true, DTCP_VERSION_600_LINE, false, true,
                20000);
            DtcpPeerVersion peer = cmd_tx.exchange_version();
            check(peer.observed_line == "Huawei.DTCP.Version:900" &&
                      peer.order == "read_then_reply" && peer.accepted,
                  "dtcp loopback exchange_version observes peer version and order");

            std::vector<uint8_t> session = cmd_tx.receive_session();
            check(session == expected_session, "dtcp loopback receive_session matches");

            DtcpDataSender data_tx(static_cast<std::uintptr_t>(data_client), session);
            data_tx.send_preview(preview);

            cmd_tx.receive_preview_ok();
            cmd_tx.receive_confirm();
            (void)cmd_tx.send_dfile_request();
            int32_t port = cmd_tx.receive_start_ok();
            check(port == DTCP_600_FIXED_DFILE_PORT && port == 63127,
                  "dtcp loopback receive_start_ok returns DTCP-600 fixed port 63127");

            cmd_tx.wait_for_dfile_percent100(std::chrono::seconds(20));
            check(cmd_tx.dfile_percent100_received(),
                  "dtcp loopback sender observed DfilePercent#100");

            receiver_thread.join();
            ::closesocket(cmd_listener);
            ::closesocket(data_listener);

            check(receiver_err == nullptr && received_frame.session == expected_session &&
                      received_frame.preview.kind == 2 &&
                      received_frame.preview.device_name() == device_name &&
                      received_frame.preview.entries.size() == 1 &&
                      received_frame.preview.entries[0].name() == files[0].name &&
                      received_frame.preview.entries[0].source_path() == files[0].source_path &&
                      received_frame.preview.entries[0].size() == 1048576,
                  "dtcp loopback receiver decoded session and preview");
        }

        // 56.2 dfile_loopback_sender_receiver_transfers_two_file_batch
        {
            ScopedTestDir source("two-src");
            ScopedTestDir target("two-dst");

            std::vector<uint8_t> chinese_bytes = utf8_bytes("这是测试文件的内容 content");
            std::vector<uint8_t> data_bytes(4096);
            for (size_t i = 0; i < data_bytes.size(); i++) {
                data_bytes[i] = static_cast<uint8_t>(i * 7 + 3);
            }

            std::string chinese_path = source.combine("测试文件.txt");
            std::string data_path = source.combine("data.bin");
            check(write_utf8_file_bytes(chinese_path, chinese_bytes) &&
                      write_utf8_file_bytes(data_path, data_bytes),
                  "dfile loopback two-file batch fixture creation");

            uint16_t rx_port = 0;
            SOCKET rx_sock = bind_udp_loopback(rx_port);
            SOCKET tx_sock = connect_udp_loopback(rx_port);

            DfileUdpReceiver receiver(static_cast<std::uintptr_t>(rx_sock), target.dir_utf8(),
                                      20000, 3000);
            DfileUdpSender sender(static_cast<std::uintptr_t>(tx_sock), "127.0.0.1", 20000);

            DfileReceiveResult received;
            std::exception_ptr rx_err;
            std::thread rx_thread([&]() {
                try {
                    received = receiver.receive_files();
                } catch (...) {
                    rx_err = std::current_exception();
                }
            });

            DfileSendResult sent = sender.send_files({chinese_path, data_path}, 1);
            rx_thread.join();

            std::vector<std::string> expected_sha = {
                hex_lower(test_sha256(chinese_bytes)),
                hex_lower(test_sha256(data_bytes)),
            };
            std::vector<std::vector<uint8_t>> expected_bytes = {chinese_bytes, data_bytes};
            std::vector<std::string> expected_names = {"测试文件.txt", "data.bin"};

            bool batch_ok = rx_err == nullptr && sent.protocol_complete &&
                            received.protocol_complete && sent.files.size() == 2 &&
                            received.files.size() == 2;
            if (batch_ok) {
                for (size_t i = 0; i < 2; i++) {
                    if (sent.files[i].name != expected_names[i] ||
                        sent.files[i].size != static_cast<int64_t>(expected_bytes[i].size()) ||
                        sent.files[i].sha256_hex != expected_sha[i] ||
                        received.files[i].file_name != expected_names[i] ||
                        received.files[i].size != static_cast<int64_t>(expected_bytes[i].size()) ||
                        received.files[i].sha256_hex != expected_sha[i]) {
                        batch_ok = false;
                        break;
                    }
                    std::vector<uint8_t> on_disk =
                        read_utf8_file_bytes(received.files[i].final_path);
                    if (on_disk != expected_bytes[i]) {
                        batch_ok = false;
                        break;
                    }
                }
            }
            check(batch_ok, "dfile loopback two-file batch transfers and verifies SHA-256");
        }

        // 56.3 dfile_loopback_data_ack_retransmit_recovers_dropped_blocks
        {
            ScopedTestDir source("retransmit-src");
            constexpr int32_t MTU = 1472;
            constexpr int32_t BLOCK_SIZE =
                MTU - static_cast<int32_t>(FRAME_HEADER_SIZE) -
                static_cast<int32_t>(FILE_DATA_HEADER_SIZE);
            constexpr size_t CONTENT_LENGTH = 10 * 1024;
            constexpr uint16_t TRANS_ID = 0x2A2B;
            constexpr uint32_t DROPPED_SEQUENCE = 2;

            std::vector<uint8_t> content(CONTENT_LENGTH);
            for (size_t i = 0; i < content.size(); i++) {
                content[i] = static_cast<uint8_t>(i * 13 + 7);
            }
            std::string source_path = source.combine("retransmit.bin");
            (void)write_utf8_file_bytes(source_path, content);
            std::string expected_sha = hex_lower(test_sha256(content));

            size_t expected_blocks = (CONTENT_LENGTH + BLOCK_SIZE - 1) / BLOCK_SIZE;
            uint32_t last_sequence = static_cast<uint32_t>(expected_blocks - 1);

            uint16_t rx_port = 0;
            SOCKET rx_sock = bind_udp_loopback(rx_port);
            DWORD rx_tmo = 10000;
            ::setsockopt(rx_sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rx_tmo),
                         sizeof(rx_tmo));

            std::vector<uint8_t> reassembled(CONTENT_LENGTH, 0);
            std::vector<uint32_t> retransmitted;
            std::exception_ptr rx_err;

            std::thread rx_thread([&]() {
                try {
                    std::vector<uint8_t> scratch(65535);
                    sockaddr_in from{};
                    int from_len = static_cast<int>(sizeof(from));

                    int len = ::recvfrom(rx_sock, reinterpret_cast<char*>(scratch.data()),
                                         static_cast<int>(scratch.size()), 0,
                                         reinterpret_cast<sockaddr*>(&from), &from_len);
                    if (len < static_cast<int>(FRAME_HEADER_SIZE) || scratch[0] != KIND_SETTING) {
                        throw std::runtime_error("expected setting request");
                    }
                    auto reply = build_setting_reply(MTU, CONN_TYPE_UDP);
                    ::sendto(rx_sock, reinterpret_cast<const char*>(reply.data()),
                             static_cast<int>(reply.size()), 0,
                             reinterpret_cast<const sockaddr*>(&from), from_len);

                    from_len = static_cast<int>(sizeof(from));
                    len = ::recvfrom(rx_sock, reinterpret_cast<char*>(scratch.data()),
                                     static_cast<int>(scratch.size()), 0,
                                     reinterpret_cast<sockaddr*>(&from), &from_len);
                    std::vector<uint8_t> header_dgram(
                        scratch.begin(), scratch.begin() + static_cast<ptrdiff_t>(len));
                    DfileFrame header = decode_frame(header_dgram, TRANS_ID, SESSION_ID);
                    if (header.kind != KIND_HEADER || header.payload.size() < 14) {
                        throw std::runtime_error("expected header page");
                    }
                    std::vector<uint8_t> id_list = {0x00, 0x01};
                    auto h_ack = encode_frame(KIND_HEADER_ACK, 0, SESSION_ID, TRANS_ID, id_list);
                    ::sendto(rx_sock, reinterpret_cast<const char*>(h_ack.data()),
                             static_cast<int>(h_ack.size()), 0,
                             reinterpret_cast<const sockaddr*>(&from), from_len);

                    std::vector<uint8_t> stored(expected_blocks, 0);
                    std::vector<uint8_t> initial_seen(expected_blocks, 0);
                    size_t initial_seen_count = 0;
                    size_t stored_count = 0;
                    bool ack_sent = false;

                    auto store_block = [&](uint32_t seq, const std::vector<uint8_t>& payload) {
                        size_t offset = static_cast<size_t>(seq) * static_cast<size_t>(BLOCK_SIZE);
                        size_t take = (std::min<size_t>)(BLOCK_SIZE, CONTENT_LENGTH - offset);
                        std::copy(payload.begin() + FILE_DATA_HEADER_SIZE,
                                  payload.begin() + FILE_DATA_HEADER_SIZE +
                                      static_cast<ptrdiff_t>(take),
                                  reassembled.begin() + static_cast<ptrdiff_t>(offset));
                        stored[seq] = 1;
                        stored_count++;
                    };

                    for (;;) {
                        from_len = static_cast<int>(sizeof(from));
                        len = ::recvfrom(rx_sock, reinterpret_cast<char*>(scratch.data()),
                                         static_cast<int>(scratch.size()), 0,
                                         reinterpret_cast<sockaddr*>(&from), &from_len);
                        if (len < static_cast<int>(FRAME_HEADER_SIZE)) continue;
                        uint8_t kind = scratch[0];
                        if (kind == 0 || kind == KIND_DATA_ACK || kind == KIND_CONTROL ||
                            kind == KIND_SETTING) {
                            continue;
                        }
                        if (kind != KIND_DATA) continue;

                        std::vector<uint8_t> dgram(
                            scratch.begin(), scratch.begin() + static_cast<ptrdiff_t>(len));
                        DfileFrame frame = decode_frame(dgram, TRANS_ID, SESSION_ID);
                        uint32_t sequence =
                            (static_cast<uint32_t>(frame.payload[2]) << 24) |
                            (static_cast<uint32_t>(frame.payload[3]) << 16) |
                            (static_cast<uint32_t>(frame.payload[4]) << 8) |
                            static_cast<uint32_t>(frame.payload[5]);

                        if (!ack_sent) {
                            initial_seen[sequence] = 1;
                            initial_seen_count++;
                            if (sequence != DROPPED_SEQUENCE && sequence != last_sequence) {
                                store_block(sequence, frame.payload);
                            }
                            if (initial_seen_count == expected_blocks) {
                                std::vector<uint32_t> missing = {DROPPED_SEQUENCE, last_sequence};
                                std::vector<uint8_t> feedback(6 + missing.size() * 6, 0);
                                for (size_t u = 0; u < missing.size(); u++) {
                                    size_t at = 6 + u * 6;
                                    feedback[at] = 0;
                                    feedback[at + 1] = 1;
                                    feedback[at + 2] = static_cast<uint8_t>((missing[u] >> 24) & 0xFF);
                                    feedback[at + 3] = static_cast<uint8_t>((missing[u] >> 16) & 0xFF);
                                    feedback[at + 4] = static_cast<uint8_t>((missing[u] >> 8) & 0xFF);
                                    feedback[at + 5] = static_cast<uint8_t>(missing[u] & 0xFF);
                                }
                                auto d_ack = encode_frame(KIND_DATA_ACK, 0, SESSION_ID, TRANS_ID,
                                                          feedback);
                                ::sendto(rx_sock, reinterpret_cast<const char*>(d_ack.data()),
                                         static_cast<int>(d_ack.size()), 0,
                                         reinterpret_cast<const sockaddr*>(&from), from_len);
                                ack_sent = true;
                            }
                        } else {
                            retransmitted.push_back(sequence);
                            if (stored[sequence] == 0) {
                                store_block(sequence, frame.payload);
                            }
                        }

                        if (ack_sent && stored_count == expected_blocks) {
                            std::vector<uint8_t> done = {0x00, 0x01};
                            auto done_frame =
                                encode_frame(KIND_DONE, 0, SESSION_ID, TRANS_ID, done);
                            ::sendto(rx_sock, reinterpret_cast<const char*>(done_frame.data()),
                                     static_cast<int>(done_frame.size()), 0,
                                     reinterpret_cast<const sockaddr*>(&from), from_len);
                            break;
                        }
                    }
                } catch (...) {
                    rx_err = std::current_exception();
                }
            });

            SOCKET tx_sock = connect_udp_loopback(rx_port);
            DfileUdpSender sender(static_cast<std::uintptr_t>(tx_sock), "127.0.0.1", 20000);
            DfileSendResult sent = sender.send_files({source_path}, TRANS_ID);
            rx_thread.join();
            ::closesocket(rx_sock);

            bool has_dropped = std::find(retransmitted.begin(), retransmitted.end(),
                                         DROPPED_SEQUENCE) != retransmitted.end();
            bool has_last = std::find(retransmitted.begin(), retransmitted.end(), last_sequence) !=
                            retransmitted.end();
            check(rx_err == nullptr && expected_blocks >= 8 && sent.files.size() == 1 &&
                      sent.files[0].sha256_hex == expected_sha && retransmitted.size() == 2 &&
                      has_dropped && has_last && reassembled == content &&
                      hex_lower(test_sha256(reassembled)) == expected_sha,
                  "dfile loopback DATA_ACK retransmit recovers dropped blocks");
        }

        // 56.4 dfile_loopback_repeated_name_avoids_collision
        {
            ScopedTestDir src_a("coll-a");
            ScopedTestDir src_b("coll-b");
            ScopedTestDir target("coll-dst");

            std::vector<uint8_t> bytes_a = utf8_bytes("first version");
            std::vector<uint8_t> bytes_b = utf8_bytes("second version, different length");
            std::string path_a = src_a.combine("same.txt");
            std::string path_b = src_b.combine("same.txt");
            (void)write_utf8_file_bytes(path_a, bytes_a);
            (void)write_utf8_file_bytes(path_b, bytes_b);

            auto run_once = [&](const std::string& p, uint16_t tid) -> DfileReceiveResult {
                uint16_t rx_port = 0;
                SOCKET rx_sock = bind_udp_loopback(rx_port);
                SOCKET tx_sock = connect_udp_loopback(rx_port);
                DfileUdpReceiver rx(static_cast<std::uintptr_t>(rx_sock), target.dir_utf8(), 20000,
                                    3000);
                DfileUdpSender tx(static_cast<std::uintptr_t>(tx_sock), "127.0.0.1", 20000);
                DfileReceiveResult res;
                std::thread th([&]() { res = rx.receive_files(); });
                (void)tx.send_files({p}, tid);
                th.join();
                return res;
            };

            DfileReceiveResult first = run_once(path_a, 1);
            DfileReceiveResult second = run_once(path_b, 2);

            check(first.files.size() == 1 && first.files[0].file_name == "same.txt" &&
                      second.files.size() == 1 && second.files[0].file_name == "same (1).txt" &&
                      read_utf8_file_bytes(target.combine("same.txt")) == bytes_a &&
                      read_utf8_file_bytes(target.combine("same (1).txt")) == bytes_b,
                  "dfile loopback repeated file name avoids collision with (1) suffix");
        }

        // 56.5 dfile_loopback_malicious_traversal_file_name_stays_inside_target
        {
            ScopedTestDir root("trav-root");
            fs::path target_dir = root.path / L"nest" / L"downloads";
            std::error_code ec;
            fs::create_directories(target_dir, ec);
            std::wstring target_w = target_dir.wstring();
            int n = ::WideCharToMultiByte(CP_UTF8, 0, target_w.data(),
                                          static_cast<int>(target_w.size()), nullptr, 0, nullptr,
                                          nullptr);
            std::string target_utf8(static_cast<size_t>(n), '\0');
            ::WideCharToMultiByte(CP_UTF8, 0, target_w.data(), static_cast<int>(target_w.size()),
                                  target_utf8.data(), n, nullptr, nullptr);

            std::vector<uint8_t> data = utf8_bytes("traversal-payload");
            std::string expected_sha = hex_lower(test_sha256(data));
            constexpr uint16_t TRANS_ID = 7;

            uint16_t rx_port = 0;
            SOCKET rx_sock = bind_udp_loopback(rx_port);
            DfileUdpReceiver receiver(static_cast<std::uintptr_t>(rx_sock), target_utf8, 20000,
                                      3000);
            DfileReceiveResult received;
            std::exception_ptr rx_err;
            std::thread rx_thread([&]() {
                try {
                    received = receiver.receive_files();
                } catch (...) {
                    rx_err = std::current_exception();
                }
            });

            SOCKET rogue = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            sockaddr_in dest{};
            dest.sin_family = AF_INET;
            ::inet_pton(AF_INET, "127.0.0.1", &dest.sin_addr);
            dest.sin_port = ::htons(rx_port);
            DWORD tmo = 10000;
            ::setsockopt(rogue, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tmo),
                         sizeof(tmo));

            std::vector<uint8_t> scratch(65535);
            auto setting = build_setting_request(1472, CONN_TYPE_UDP);
            ::sendto(rogue, reinterpret_cast<const char*>(setting.data()),
                     static_cast<int>(setting.size()), 0,
                     reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
            (void)::recvfrom(rogue, reinterpret_cast<char*>(scratch.data()),
                             static_cast<int>(scratch.size()), 0, nullptr, nullptr);

            std::vector<DfileHeaderFile> hdr_files = {
                DfileHeaderFile{1, static_cast<int64_t>(data.size()), utf8_bytes("../../evil.txt")},
            };
            auto hdr_pages = build_header_pages(hdr_files, TRANS_ID, 1472);
            ::sendto(rogue, reinterpret_cast<const char*>(hdr_pages[0].data()),
                     static_cast<int>(hdr_pages[0].size()), 0,
                     reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
            (void)::recvfrom(rogue, reinterpret_cast<char*>(scratch.data()),
                             static_cast<int>(scratch.size()), 0, nullptr, nullptr);

            std::vector<uint8_t> data_payload(FILE_DATA_HEADER_SIZE + data.size(), 0);
            data_payload[0] = 0x00;
            data_payload[1] = 0x01;
            std::copy(data.begin(), data.end(), data_payload.begin() + FILE_DATA_HEADER_SIZE);
            auto data_frame = encode_frame(KIND_DATA, 3, SESSION_ID, TRANS_ID, data_payload);
            ::sendto(rogue, reinterpret_cast<const char*>(data_frame.data()),
                     static_cast<int>(data_frame.size()), 0,
                     reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
            (void)::recvfrom(rogue, reinterpret_cast<char*>(scratch.data()),
                             static_cast<int>(scratch.size()), 0, nullptr, nullptr);

            auto finish = encode_frame(KIND_FINISH, 0, SESSION_ID, TRANS_ID, {});
            ::sendto(rogue, reinterpret_cast<const char*>(finish.data()),
                     static_cast<int>(finish.size()), 0,
                     reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));

            rx_thread.join();
            ::closesocket(rogue);

            fs::path inside = target_dir / L"evil.txt";
            bool escaped_exists = fs::exists(root.path / L"evil.txt", ec);
            check(rx_err == nullptr && received.files.size() == 1 &&
                      received.files[0].file_name == "evil.txt" &&
                      received.files[0].sha256_hex == expected_sha && fs::exists(inside, ec) &&
                      !escaped_exists,
                  "dfile loopback traversal file name is sanitized inside target directory");
        }
    }

    // -----------------------------------------------------------------------
    // 57. service: Fenxiang.Service base modules (pure logic, installer, probe)
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::service;

        // 57.1 service_common: version, CancellationToken, timestamp, startup log, errors
        {
            check(std::string(crate_version()) == "0.5.0", "service crate_version is 0.5.0");

            CancellationToken parent;
            CancellationToken child = parent.child();
            CancellationToken none_tok = CancellationToken::none();
            check(!parent.is_none() && !parent.is_cancelled() && !child.is_cancelled() &&
                      none_tok.is_none() && !none_tok.is_cancelled(),
                  "service CancellationToken initial state");

            none_tok.cancel();
            check(!none_tok.is_cancelled(), "service CancellationToken::none cancel is no-op");

            check(!parent.wait_for(std::chrono::milliseconds(5)),
                  "service CancellationToken wait_for times out when uncancelled");
            parent.cancel();
            check(parent.is_cancelled() && child.is_cancelled() &&
                      child.wait_for(std::chrono::milliseconds(50)),
                  "service CancellationToken parent cancel propagates to child");

            CancellationToken post_child = parent.child();
            check(post_child.is_cancelled(),
                  "service CancellationToken child from cancelled parent starts cancelled");

            std::string ts = timestamp_o();
            check(ts.size() == 33 && ts[10] == 'T' &&
                      ts.compare(ts.size() - 6, 6, "+00:00") == 0,
                  "service timestamp_o formats UTC ISO-8601");

            std::string log_dir =
                temp_dir("service-log-" + std::to_string(::GetCurrentProcessId()));
            std::error_code ec;
            fs::create_directories(fs::path(log_dir), ec);
            std::string log_file = join(log_dir, "test-startup.log");
            use_startup_log_path(log_file);
            startup_log_write("stage4_unit_event");
            std::ifstream ifs(log_file);
            std::string log_content((std::istreambuf_iterator<char>(ifs)),
                                    std::istreambuf_iterator<char>());
            ifs.close();
            bool cleared = clear_startup_log(log_file);
            std::ifstream ifs2(log_file);
            std::string after_clear((std::istreambuf_iterator<char>(ifs2)),
                                    std::istreambuf_iterator<char>());
            ifs2.close();
            use_startup_log_path("");
            fs::remove_all(fs::path(log_dir), ec);

            check(log_content.find("stage4_unit_event") != std::string::npos && cleared &&
                      after_clear.empty(),
                  "service startup_log_write and clear_startup_log on isolated file");

            auto radio_err = ServiceEngineError::from_radio(
                fenxiang::radio::RadioError::timeout("tmo"));
            auto proto_rej = ServiceEngineError::from_protocol(
                fenxiang::protocol::unsupported_error("rej"));
            auto proto_ccmp = ServiceEngineError::from_protocol(
                fenxiang::protocol::ccmp_error("bad"));
            auto proto_crypto = ServiceEngineError::from_protocol(
                fenxiang::protocol::crypto_error("crypt"));
            auto dfile_err = ServiceEngineError::from_protocol(
                fenxiang::protocol::dfile_protocol_error("df"));
            auto dtcp_err = ServiceEngineError::from_protocol(
                fenxiang::protocol::dtcp_timeout_error("dt"));
            auto net_err = ServiceEngineError::network("sock");
            auto cancel_err = ServiceEngineError::cancelled();

            check(radio_err.type_name() == "RadioException" &&
                      safe_error_code(radio_err) == "radio_timeout" &&
                      safe_error_code(proto_rej) == "protocol_rejected" &&
                      safe_error_code(proto_ccmp) == "protocol_invalid" &&
                      safe_error_code(proto_crypto) == "crypto_failed" &&
                      dfile_err.type_name() == "DfileProtocolException" &&
                      safe_error_code(dfile_err) == "dfile_failed" &&
                      dtcp_err.type_name() == "DtcpTimeoutException" &&
                      safe_error_code(dtcp_err) == "dtcp_failed" &&
                      safe_error_code(net_err) == "network_failed" &&
                      cancel_err.is_cancelled() && safe_error_code(cancel_err) == "timeout",
                  "service ServiceEngineError type_name and safe_error_code mapping");
        }

        // 57.2 task_autostart: constants and path validation (no Task Scheduler mutation)
        {
            check(std::string(TASK_NAME) == "Fenxiang" &&
                      std::string(LEGACY_NOTIFY_TASK_NAME) == "Fenxiang_Notify",
                  "service task_autostart constants match expectations");

            bool blank_rejected = false;
            try {
                (void)TaskSchedulerAutoStart::validate_executable_path("");
            } catch (const ServiceEngineError& e) {
                blank_rejected = e.kind() == ServiceEngineError::Kind::Argument;
            }
            bool spaces_rejected = false;
            try {
                (void)TaskSchedulerAutoStart::validate_executable_path("   ");
            } catch (const ServiceEngineError& e) {
                spaces_rejected = e.kind() == ServiceEngineError::Kind::Argument;
            }
            std::string resolved =
                TaskSchedulerAutoStart::validate_executable_path("target\\release\\fenxiang.exe");
            check(blank_rejected && spaces_rejected &&
                      fs::path(resolved).is_absolute() &&
                      resolved.size() >= 12 &&
                      resolved.compare(resolved.size() - 12, 12, "fenxiang.exe") == 0,
                  "service task_autostart validate_executable_path");
        }

        // 57.3 service_installer: read-only SCM query, validation, path parsing, firewall cmds
        // (mirrors crates/fenxiang-service/tests/service_installer_tests.rs)
        {
            ServiceState first = ServiceInstaller::query_state();
            ServiceState second = ServiceInstaller::query_state();
            check(first == second &&
                      (first == ServiceState::NotInstalled || first == ServiceState::Stopped ||
                       first == ServiceState::Running || first == ServiceState::StartPending ||
                       first == ServiceState::StopPending),
                  "service_installer query_state read-only query is consistent");

            check(std::string(ServiceInstaller::SERVICE_NAME) == "FenxiangService" &&
                      std::string(ServiceInstaller::DISPLAY_NAME) ==
                          "Fenxiang Background Service" &&
                      std::string(ServiceInstaller::ACCOUNT_NAME) == "LocalSystem" &&
                      std::string(ServiceInstaller::SERVICE_ARGUMENT) == "--service",
                  "service_installer constants match");

            std::string missing_exe =
                join(temp_dir("svc-missing-" + std::to_string(::GetCurrentProcessId())),
                     "missing.exe");
            bool missing_rejected = false;
            try {
                ServiceInstaller::install_and_start(missing_exe, false);
            } catch (const InstallerError& e) {
                missing_rejected = e.kind() == InstallerError::Kind::FileNotFound;
            }
            check(missing_rejected,
                  "service_installer install_and_start rejects missing executable");

            check(!ServiceInstaller::ensure_firewall_rules(std::string("")) &&
                      !ServiceInstaller::ensure_firewall_rules(std::nullopt) &&
                      !ServiceInstaller::ensure_firewall_rules(std::string("   ")) &&
                      !ServiceInstaller::ensure_firewall_rules(missing_exe),
                  "service_installer ensure_firewall_rules returns false for missing paths");

            std::string expected_quoted =
                fs::absolute(R"(C:\Program Files\Fenxiang\fenxiang.exe)").string();
            std::string expected_unquoted =
                fs::absolute(R"(D:\Apps\Fenxiang\fenxiang.exe)").string();
            check(ServiceInstaller::parse_executable_path_from_binary_path(
                      std::string(R"("C:\Program Files\Fenxiang\fenxiang.exe" --service)")) ==
                          expected_quoted &&
                      ServiceInstaller::parse_executable_path_from_binary_path(
                          std::string(R"(D:\Apps\Fenxiang\fenxiang.exe --service)")) ==
                          expected_unquoted &&
                      !ServiceInstaller::parse_executable_path_from_binary_path(std::nullopt)
                           .has_value() &&
                      !ServiceInstaller::parse_executable_path_from_binary_path(std::string(""))
                           .has_value() &&
                      !ServiceInstaller::parse_executable_path_from_binary_path(std::string("   "))
                           .has_value(),
                  "service_installer parse_executable_path_from_binary_path");

            check(map_service_state(1) == ServiceState::Stopped &&
                      map_service_state(2) == ServiceState::StartPending &&
                      map_service_state(3) == ServiceState::StopPending &&
                      map_service_state(4) == ServiceState::Running &&
                      map_service_state(5) == ServiceState::StartPending &&
                      map_service_state(6) == ServiceState::StopPending &&
                      map_service_state(7) == ServiceState::Stopped,
                  "service_installer map_service_state");

            std::string bin_cmd =
                ServiceInstaller::build_service_binary_path(R"(C:\Program Files\Fenxiang\fenxiang.exe)");
            auto fw_cmds =
                ServiceInstaller::build_firewall_add_commands(R"(C:\Fenxiang\fenxiang.exe)");
            check(bin_cmd == R"("C:\Program Files\Fenxiang\fenxiang.exe" --service)" &&
                      fw_cmds.size() == 4 &&
                      fw_cmds[0].find("protocol=TCP") != std::string::npos &&
                      fw_cmds[1].find("protocol=UDP") != std::string::npos &&
                      fw_cmds[2].find("localport=5684") != std::string::npos &&
                      fw_cmds[3].find("localport=5684") != std::string::npos,
                  "service_installer binary path and firewall command construction");
        }

        // 57.4 windows_service_host: service name & status snapshot
        {
            ServiceStatusSnapshot snap = service_status_snapshot(16, 4, 5, 0, 0, 0, 0);
            check(std::string(WindowsServiceHost::SERVICE_NAME) ==
                          std::string(ServiceInstaller::SERVICE_NAME) &&
                      snap.service_type == 16 && snap.current_state == 4 &&
                      snap.controls_accepted == 5 && snap.win32_exit_code == 0 &&
                      snap.service_specific_exit_code == 0 && snap.checkpoint == 0 &&
                      snap.wait_hint == 0,
                  "service windows_service_host name and status_snapshot");
        }

        // 57.5 user_session_notifier: arg escaping, CLI formatting, OwnedHandle, in-process handler
        {
            check(UserSessionNotifier::escape_argument("a\"b") == "a\\\"b" &&
                      UserSessionNotifier::escape_argument("dir\\") == "dir\\\\" &&
                      UserSessionNotifier::escape_argument("plain") == "plain",
                  "service user_session_notifier escape_argument");

            check(UserSessionNotifier::build_notify_args("Title", "Body", std::nullopt, false) ==
                          "--notify --title \"Title\" --body \"Body\"" &&
                      UserSessionNotifier::build_notify_args("T", "B", std::string(""), false) ==
                          "--notify --title \"T\" --body \"B\"" &&
                      UserSessionNotifier::build_notify_args("T", "B", std::string("C:\\Out"),
                                                             true) ==
                          "--notify --title \"T\" --body \"B\" --open \"C:\\Out\" --persistent",
                  "service user_session_notifier build_notify_args");

            check(UserSessionNotifier::format_interactive_user("alice", "") == "alice" &&
                      UserSessionNotifier::format_interactive_user("alice", "DOMAIN") ==
                          "DOMAIN\\alice",
                  "service user_session_notifier format_interactive_user");

            check(!OwnedHandle::from_raw(nullptr).has_value() &&
                      !OwnedHandle::from_raw(INVALID_HANDLE_VALUE).has_value(),
                  "service user_session_notifier OwnedHandle rejects null and INVALID_HANDLE_VALUE");

            struct CapturedNotify {
                std::string title;
                std::string body;
                std::optional<std::string> open_dir;
                bool persistent = false;
                int count = 0;
            } captured;
            UserSessionNotifier::set_in_process_handler(
                [&](const std::string& title, const std::string& body,
                    const std::optional<std::string>& open_dir, bool persistent) -> bool {
                    captured.title = title;
                    captured.body = body;
                    captured.open_dir = open_dir;
                    captured.persistent = persistent;
                    captured.count++;
                    return true;
                });
            UserSessionNotifier::try_notify_core("Fenxiang", "file.txt", std::string("D:\\Desktop"),
                                                 true);
            UserSessionNotifier::set_in_process_handler(nullptr);
            check(captured.count == 1 && captured.title == "Fenxiang" &&
                      captured.body == "file.txt" && captured.open_dir == "D:\\Desktop" &&
                      captured.persistent,
                  "service user_session_notifier in-process handler captures and clears");
        }

        // 57.6 p2p_gc_probe: initial query, target selection, candidate variants, missing auth3
        {
            using namespace fenxiang::protocol;
            auto make_frame = [](std::vector<CcmpFrame> records) -> CcmpControlFrame {
                return CcmpControlFrame(0, CcmpFrame(0, {}), join_frames(records));
            };

            CcmpControlFrame valid = make_frame({
                CcmpFrame(1, {0x05}),
                CcmpFrame(3, utf8_bytes("0123456789AB")),
                CcmpFrame(5, {0x02}),
            });
            CcmpControlFrame wrong_header = valid;
            wrong_header.header = 4;
            CcmpControlFrame incomplete = make_frame({
                CcmpFrame(1, {0x05}),
                CcmpFrame(3, utf8_bytes("0123456789AB")),
            });
            CcmpControlFrame wrong_meta(0, CcmpFrame(0, {0x01}), valid.payload);
            CcmpControlFrame malformed(0, CcmpFrame(0, {}), {0xFF});

            check(is_initial_query(valid) && !is_initial_query(wrong_header) &&
                      !is_initial_query(incomplete) && !is_initial_query(wrong_meta) &&
                      !is_initial_query(malformed),
                  "service p2p_gc_probe is_initial_query");

            auto s0 = select_probe_target_indices({});
            auto s1 = select_probe_target_indices({true});
            auto s2 = select_probe_target_indices({false});
            auto s3 = select_probe_target_indices({false, false});
            auto s4 = select_probe_target_indices({false, true});
            auto s5 = select_probe_target_indices({true, true});
            auto s6 = select_probe_target_indices({false, true, false});
            check(!s0.selected_index.has_value() && s0.fe35_count == 0 && s0.all_count == 0 &&
                      s1.selected_index == 0 && s2.selected_index == 0 &&
                      !s3.selected_index.has_value() && s3.fe35_count == 0 && s3.all_count == 2 &&
                      s4.selected_index == 1 && !s5.selected_index.has_value() &&
                      s5.fe35_count == 2 && s5.all_count == 2 && s6.selected_index == 1,
                  "service p2p_gc_probe select_probe_target_indices");

            std::vector<uint8_t> summary = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
            std::vector<uint8_t> peer = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
            std::vector<uint8_t> ctx(32, 0x5A);
            bool variants_ok = true;
            for (int32_t v = 1; v <= 7; v++) {
                std::vector<uint8_t> frame = build_candidate(v, summary, peer, ctx);
                CcmpControlFrame decoded = decode_control_frame(frame);
                if (decoded.header != WIFI_ABILITY_HEADER || decoded.metadata.kind != 2) {
                    variants_ok = false;
                    break;
                }
            }
            bool v0_rejected = false;
            try {
                (void)build_candidate(0, summary, peer, ctx);
            } catch (const ServiceEngineError& e) {
                v0_rejected = e.kind() == ServiceEngineError::Kind::ArgumentOutOfRange;
            }
            bool v8_rejected = false;
            try {
                (void)build_candidate(8, summary, peer, ctx);
            } catch (const ServiceEngineError& e) {
                v8_rejected = e.kind() == ServiceEngineError::Kind::ArgumentOutOfRange;
            }
            check(variants_ok && v0_rejected && v8_rejected,
                  "service p2p_gc_probe build_candidate variants 1..7 and bounds check");

            fenxiang::AppConfig cfg = fenxiang::AppConfig::defaults();
            cfg.auth3_key_path = "definitely-missing-auth3-file";
            std::vector<std::string> lines;
            CancellationToken ct;
            int32_t code = run_probe(
                cfg, std::nullopt, "send", 0, 10,
                [&](const std::string& line) { lines.push_back(line); }, ct);
            check(code == 2 && lines.size() == 1 && lines[0] == "probe_err: missing_auth3",
                  "service p2p_gc_probe missing auth3 returns exit code 2 without radio access");
        }
    }

    // -----------------------------------------------------------------------
    // 58. service: share_send_engine & share_receive_engine
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::service;
        using namespace fenxiang::protocol;

        struct ScopedTempDir {
            fs::path path;
            explicit ScopedTempDir(const std::string& tag) {
                static std::atomic<uint64_t> seq{0};
                std::error_code ec;
                fs::path base = fs::temp_directory_path(ec);
                path = base / ("fenxiang-cpp-svc-" + tag + "-" +
                               std::to_string(::GetCurrentProcessId()) + "-" +
                               std::to_string(seq.fetch_add(1)));
                fs::create_directories(path, ec);
            }
            ~ScopedTempDir() {
                std::error_code ec;
                fs::remove_all(path, ec);
            }
        };

        // 58.1 share_send_engine: prepare_files accepts valid file
        {
            ScopedTempDir dir("send-valid");
            fs::path file = dir.path / L"a.txt";
            {
                std::ofstream ofs(file, std::ios::binary);
                ofs.write("hello", 5);
            }
            std::wstring fw = file.wstring();
            int n = ::WideCharToMultiByte(CP_UTF8, 0, fw.data(), static_cast<int>(fw.size()),
                                          nullptr, 0, nullptr, nullptr);
            std::string file_utf8(static_cast<size_t>(n), '\0');
            ::WideCharToMultiByte(CP_UTF8, 0, fw.data(), static_cast<int>(fw.size()),
                                  file_utf8.data(), n, nullptr, nullptr);

            PreparedFiles prepared = ShareSendEngine::prepare_files({file_utf8});
            check(prepared.preview_files.size() == 1 && prepared.resolved_paths.size() == 1 &&
                      prepared.total_bytes == 5 && prepared.preview_files[0].file_id == 1 &&
                      prepared.preview_files[0].name == utf8_bytes("a.txt") &&
                      prepared.preview_files[0].source_path == utf8_bytes("/ShareLab/a.txt"),
                  "share_send_engine prepare_files accepts valid file");
        }

        // 58.2 share_send_engine: prepare_files rejects empty, blank, missing, directory, >500
        {
            bool empty_rejected = false;
            try {
                (void)ShareSendEngine::prepare_files({});
            } catch (const ServiceEngineError& e) {
                empty_rejected = e.kind() == ServiceEngineError::Kind::Argument;
            }

            bool blank_rejected = false;
            try {
                (void)ShareSendEngine::prepare_files({"   "});
            } catch (const ServiceEngineError& e) {
                blank_rejected = e.kind() == ServiceEngineError::Kind::Argument;
            }

            std::string missing =
                join(temp_dir("send-missing-" + std::to_string(::GetCurrentProcessId())),
                     "fenxiang-send-missing-file.exe");
            bool missing_rejected = false;
            try {
                (void)ShareSendEngine::prepare_files({missing});
            } catch (const ServiceEngineError& e) {
                missing_rejected = e.kind() == ServiceEngineError::Kind::FileNotFound;
            }

            ScopedTempDir dir("send-dir");
            std::wstring dw = dir.path.wstring();
            int n = ::WideCharToMultiByte(CP_UTF8, 0, dw.data(), static_cast<int>(dw.size()),
                                          nullptr, 0, nullptr, nullptr);
            std::string dir_utf8(static_cast<size_t>(n), '\0');
            ::WideCharToMultiByte(CP_UTF8, 0, dw.data(), static_cast<int>(dw.size()),
                                  dir_utf8.data(), n, nullptr, nullptr);
            bool dir_rejected = false;
            try {
                (void)ShareSendEngine::prepare_files({dir_utf8});
            } catch (const ServiceEngineError& e) {
                dir_rejected = e.kind() == ServiceEngineError::Kind::Argument;
            }

            std::vector<std::string> too_many(MAX_FILES + 1, std::string());
            bool too_many_rejected = false;
            try {
                (void)ShareSendEngine::prepare_files(too_many);
            } catch (const ServiceEngineError& e) {
                too_many_rejected = e.kind() == ServiceEngineError::Kind::Argument;
            }

            check(empty_rejected && blank_rejected && missing_rejected && dir_rejected &&
                      too_many_rejected,
                  "share_send_engine prepare_files rejects empty, blank, missing, directory, and >500 files");
        }

        // 58.3 share_send_engine: classify_error matches C# / Rust codes
        {
            auto e_fnf = ServiceEngineError::file_not_found("x");
            auto e_unauth = ServiceEngineError::unauthorized("x");
            auto e_radio = ServiceEngineError::from_radio(
                fenxiang::radio::RadioError::bluetooth_unavailable("x"));
            auto e_df_tmo = ServiceEngineError::from_protocol(dfile_timeout_error("x"));
            auto e_df_proto = ServiceEngineError::from_protocol(dfile_protocol_error("x"));
            auto e_df_fnf = ServiceEngineError::from_protocol(dfile_file_not_found_error("x"));
            auto e_df_other = ServiceEngineError::from_protocol(dfile_transport_error("x"));
            auto e_dt_tmo = ServiceEngineError::from_protocol(dtcp_timeout_error("x"));
            auto e_dt_rej = ServiceEngineError::from_protocol(dtcp_peer_rejected_error("x"));
            auto e_dt_other = ServiceEngineError::from_protocol(dtcp_protocol_error("x"));
            auto e_net = ServiceEngineError::network("x");
            auto e_pr_rej = ServiceEngineError::from_protocol(unsupported_error("x"));
            auto e_pr_ccmp = ServiceEngineError::from_protocol(ccmp_error("x"));
            auto e_pr_inc = ServiceEngineError::from_protocol(incomplete_error("x"));
            auto e_pr_cry = ServiceEngineError::from_protocol(crypto_error("x"));
            auto e_pr_arg = ServiceEngineError::from_protocol(argument_plain_error("x"));
            auto e_tmo = ServiceEngineError::timeout("x");
            auto e_cancel = ServiceEngineError::cancelled();
            auto e_int = ServiceEngineError::internal("x");

            check(classify_error(e_fnf) == "file_not_found" &&
                      classify_error(e_unauth) == "file_unreadable" &&
                      classify_error(e_radio) == "radio_bluetoothunavailable" &&
                      classify_error(e_df_tmo) == "dfile_timeout" &&
                      classify_error(e_df_proto) == "dfile_protocol" &&
                      classify_error(e_df_fnf) == "file_not_found" &&
                      classify_error(e_df_other) == "dfile_failed" &&
                      classify_error(e_dt_tmo) == "dtcp_timeout" &&
                      classify_error(e_dt_rej) == "peer_rejected" &&
                      classify_error(e_dt_other) == "dtcp_failed" &&
                      classify_error(e_net) == "network_failed" &&
                      classify_error(e_pr_rej) == "protocol_rejected" &&
                      classify_error(e_pr_ccmp) == "protocol_invalid" &&
                      classify_error(e_pr_inc) == "protocol_invalid" &&
                      classify_error(e_pr_cry) == "crypto_failed" &&
                      classify_error(e_pr_arg) == "internal_error" &&
                      classify_error(e_tmo) == "timeout" &&
                      classify_error(e_cancel) == "timeout" &&
                      classify_error(e_int) == "internal_error",
                  "share_send_engine classify_error matches expected error codes");
        }

        // 58.4 share_send_engine: send_files returns validation failure for missing file & discover validates timeout
        {
            ShareSendEngine engine_none(std::nullopt);
            ShareSendEngine engine_blank(std::string("   "));
            ShareSendEngine engine_dir(std::string("C:\\fenxiang-data"));
            fenxiang::AppConfig cfg = fenxiang::AppConfig::defaults();
            CancellationToken ct;
            std::string missing =
                join(temp_dir("send-val-missing-" + std::to_string(::GetCurrentProcessId())),
                     "fenxiang-send-validation-missing.bin");
            SendResult res = engine_none.send_files(cfg, {missing}, nullptr, {}, ct);

            bool zero_timeout_rejected = false;
            try {
                (void)engine_none.discover(cfg, std::chrono::milliseconds(0), ct);
            } catch (const ServiceEngineError& e) {
                zero_timeout_rejected = e.kind() == ServiceEngineError::Kind::ArgumentOutOfRange;
            }

            check(!engine_none.data_directory().has_value() &&
                      !engine_blank.data_directory().has_value() &&
                      engine_dir.data_directory() == "C:\\fenxiang-data" && !res.ok &&
                      res.stage == "validate" && res.error_code == "file_invalid" &&
                      res.file_count == 0 && res.total_bytes == 0 && zero_timeout_rejected,
                  "share_send_engine send_files validation failure and discover timeout guard");
        }

        // 58.5 share_receive_engine: build_tcp_channel_response builds records 2/4/6
        {
            auto make_query = [&](uint8_t ver, const std::vector<uint8_t>& sum, uint8_t enc) {
                std::vector<CcmpFrame> recs = {
                    CcmpFrame(1, {ver}),
                    CcmpFrame(3, sum),
                    CcmpFrame(5, {enc}),
                };
                return CcmpControlFrame(0, CcmpFrame(0, {}), join_frames(recs));
            };

            std::vector<uint8_t> sum_nul = utf8_bytes("0123456789AB");
            sum_nul.push_back(0x00);
            CcmpControlFrame req1 = make_query(0x05, sum_nul, 0x02);
            std::vector<uint8_t> local_sum = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB};
            std::vector<uint8_t> resp1 = build_tcp_channel_response(req1, local_sum);
            CcmpControlFrame frame1 = decode_control_frame(resp1);
            std::vector<CcmpFrame> recs1 = decode_records(frame1.payload);

            CcmpControlFrame req2 = make_query(0x01, utf8_bytes("ABCDEF012345"), 0x01);
            std::vector<uint8_t> resp2 =
                build_tcp_channel_response(req2, std::vector<uint8_t>(6, 0));
            CcmpControlFrame frame2 = decode_control_frame(resp2);
            std::vector<CcmpFrame> recs2 = decode_records(frame2.payload);

            check(frame1.header == 0 && frame1.metadata.kind == 0 &&
                      frame1.metadata.body.empty() && recs1.size() == 3 && recs1[0].kind == 2 &&
                      recs1[0].body == std::vector<uint8_t>{0x01} && recs1[1].kind == 4 &&
                      recs1[1].body == utf8_bytes("0123456789AB") && recs1[2].kind == 6 &&
                      recs1[2].body == std::vector<uint8_t>{0x02} && recs2.size() == 3 &&
                      recs2[1].body == utf8_bytes("000000000000") &&
                      recs2[2].body == std::vector<uint8_t>{0x01},
                  "share_receive_engine build_tcp_channel_response builds records 2/4/6");
        }

        // 58.6 share_receive_engine: build_tcp_channel_response rejects malformed queries
        {
            CcmpControlFrame missing_rec(
                0, CcmpFrame(0, {}),
                join_frames({CcmpFrame(1, {0x05}), CcmpFrame(3, utf8_bytes("0123456789AB"))}));
            CcmpControlFrame bad_sum(
                0, CcmpFrame(0, {}),
                join_frames({CcmpFrame(1, {0x05}), CcmpFrame(3, utf8_bytes("NOTHEX")),
                             CcmpFrame(5, {0x02})}));
            CcmpControlFrame bad_ver(
                0, CcmpFrame(0, {}),
                join_frames({CcmpFrame(1, {0x09}), CcmpFrame(3, utf8_bytes("0123456789AB")),
                             CcmpFrame(5, {0x02})}));
            CcmpControlFrame bad_hdr(
                4, CcmpFrame(0, {}),
                join_frames({CcmpFrame(1, {0x05}), CcmpFrame(3, utf8_bytes("0123456789AB")),
                             CcmpFrame(5, {0x02})}));

            auto throws_proto = [](const CcmpControlFrame& f) {
                try {
                    (void)build_tcp_channel_response(f, std::vector<uint8_t>(6, 0));
                    return false;
                } catch (const ProtocolError&) {
                    return true;
                }
            };

            check(throws_proto(missing_rec) && throws_proto(bad_sum) && throws_proto(bad_ver) &&
                      throws_proto(bad_hdr),
                  "share_receive_engine build_tcp_channel_response rejects malformed queries");
        }

        // 58.7 share_receive_engine: is_receive_initial_query, session_token, received_batch_from_result
        {
            CcmpControlFrame valid(
                0, CcmpFrame(0, {}),
                join_frames({CcmpFrame(1, {0x05}), CcmpFrame(3, utf8_bytes("0123456789AB")),
                             CcmpFrame(5, {0x02})}));
            CcmpControlFrame wrong_hdr = valid;
            wrong_hdr.header = 4;
            CcmpControlFrame incomplete(
                0, CcmpFrame(0, {}),
                join_frames({CcmpFrame(1, {0x05}), CcmpFrame(3, utf8_bytes("0123456789AB"))}));

            bool tokens_ok = true;
            for (int i = 0; i < 32; i++) {
                std::vector<uint8_t> tok = build_session_token();
                if (tok.size() != 4) {
                    tokens_ok = false;
                    break;
                }
                int val = 0;
                for (uint8_t b : tok) {
                    if (b < '0' || b > '9') {
                        tokens_ok = false;
                        break;
                    }
                    val = val * 10 + (b - '0');
                }
                if (val < 1000 || val >= 10000) {
                    tokens_ok = false;
                    break;
                }
            }

            DfileReceiveResult dfile_res;
            dfile_res.trans_id = 7;
            dfile_res.protocol_complete = true;
            dfile_res.files.push_back(DfileReceivedFile{"C:\\out\\a.bin", "a.bin", 10, ""});
            dfile_res.files.push_back(DfileReceivedFile{"C:\\out\\b.bin", "b.bin", 32, ""});
            ReceivedBatchResult batch = received_batch_from_result(dfile_res);

            check(is_receive_initial_query(valid) && !is_receive_initial_query(wrong_hdr) &&
                      !is_receive_initial_query(incomplete) && tokens_ok && batch.trans_id == 7 &&
                      batch.file_count == 2 && batch.total_bytes == 42 &&
                      batch.file_paths == std::vector<std::string>{"C:\\out\\a.bin",
                                                                   "C:\\out\\b.bin"},
                  "share_receive_engine initial query, session token, and received_batch_from_result");
        }

        // 58.8 share_receive_engine: BatchSlot first value wins, cancel only when unset, timeout
        {
            BatchSlot<std::vector<uint8_t>> slot;
            CancellationToken ct;
            slot.try_set({1, 2, 3});
            slot.try_set({9});
            std::vector<uint8_t> got = slot.wait(ct);

            BatchSlot<int32_t> cancelled;
            cancelled.cancel();
            bool cancelled_threw = false;
            try {
                (void)cancelled.wait(ct);
            } catch (const ServiceEngineError& e) {
                cancelled_threw = e.is_cancelled();
            }
            cancelled.try_set(5);
            bool still_cancelled = false;
            try {
                (void)cancelled.wait(ct);
            } catch (const ServiceEngineError& e) {
                still_cancelled = e.is_cancelled();
            }

            BatchSlot<int32_t> tmo_slot;
            bool timed_out = false;
            try {
                (void)tmo_slot.wait_with_timeout(std::chrono::milliseconds(15), ct);
            } catch (const ServiceEngineError& e) {
                timed_out = e.kind() == ServiceEngineError::Kind::Timeout;
            }

            check(got == std::vector<uint8_t>{1, 2, 3} && cancelled_threw && still_cancelled &&
                      timed_out,
                  "share_receive_engine BatchSlot first value wins, cancel, and timeout");
        }

        // 58.9 share_receive_engine: state transitions, errors, and safe_code_receive
        {
            ShareReceiveEngine engine(std::nullopt);
            bool init_ok = !engine.is_running() && engine.status_text() == "已停止";

            std::mutex cap_mu;
            std::vector<std::string> statuses;
            engine.set_on_status_changed([&](std::string text) {
                std::lock_guard<std::mutex> lk(cap_mu);
                statuses.push_back(std::move(text));
            });

            engine.stop();
            bool stop_ok = false;
            {
                std::lock_guard<std::mutex> lk(cap_mu);
                stop_ok = !engine.is_running() && engine.status_text() == "已停止" &&
                          !statuses.empty() && statuses.back() == "已停止";
            }

            fenxiang::AppConfig cfg = fenxiang::AppConfig::defaults();
            CancellationToken ct;
            bool invalid_op = false;
            try {
                engine.start(cfg, ct);
            } catch (const ServiceEngineError& e) {
                invalid_op = e.kind() == ServiceEngineError::Kind::InvalidOperation;
            }

            engine.dispose();
            bool disposed_err = false;
            try {
                engine.start(cfg, ct);
            } catch (const ServiceEngineError& e) {
                disposed_err = e.kind() == ServiceEngineError::Kind::ObjectDisposed;
            }

            bool codes_ok =
                safe_code_receive(ServiceEngineError::from_protocol(unsupported_error("x"))) ==
                    "protocol_rejected" &&
                safe_code_receive(ServiceEngineError::from_protocol(ccmp_error("x"))) ==
                    "protocol_invalid" &&
                safe_code_receive(
                    ServiceEngineError::from_protocol(dfile_protocol_error("x"))) ==
                    "dfile_failed" &&
                safe_code_receive(ServiceEngineError::from_protocol(dtcp_protocol_error("x"))) ==
                    "dtcp_failed" &&
                safe_code_receive(ServiceEngineError::cancelled()) == "timeout" &&
                safe_code_receive(ServiceEngineError::internal("x")) == "internal_error";

            check(init_ok && stop_ok && invalid_op && disposed_err && codes_ok,
                  "share_receive_engine state transitions, disposed error, and safe_code_receive");
        }
    }

    // -----------------------------------------------------------------------
    // 59. service: modem_share_engine
    // -----------------------------------------------------------------------
    {
        using namespace fenxiang::service;
        using namespace fenxiang::service::modem_share_helpers;
        using namespace fenxiang::modem;

        struct ModemTempDir {
            fs::path path;
            explicit ModemTempDir(const std::string& tag) {
                static std::atomic<uint64_t> seq{0};
                std::error_code ec;
                fs::path base = fs::temp_directory_path(ec);
                path = base / ("fenxiang-cpp-modem-" + tag + "-" +
                               std::to_string(::GetCurrentProcessId()) + "-" +
                               std::to_string(seq.fetch_add(1)));
                fs::create_directories(path, ec);
            }
            std::string combine(const std::string& part) const {
                std::wstring pw = (path / part).wstring();
                int n = ::WideCharToMultiByte(CP_UTF8, 0, pw.data(), static_cast<int>(pw.size()),
                                              nullptr, 0, nullptr, nullptr);
                if (n <= 0) return {};
                std::string out(static_cast<size_t>(n), '\0');
                ::WideCharToMultiByte(CP_UTF8, 0, pw.data(), static_cast<int>(pw.size()),
                                      out.data(), n, nullptr, nullptr);
                return out;
            }
            ~ModemTempDir() {
                std::error_code ec;
                fs::remove_all(path, ec);
            }
        };

        auto fill_random = [](uint8_t* dst, size_t len) {
            if (len > 0) {
                ::BCryptGenRandom(nullptr, dst, static_cast<ULONG>(len),
                                  BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            }
        };

        // 59.1 snapshot_defaults_and_serialization_match_ipc_schema
        {
            ModemTempDir temp("snap-defaults");
            std::mutex trace_mu;
            std::vector<std::string> trace_tags;
            ModemShareEngine engine(temp.combine("modem_trust.json"),
                                    [&](const std::string& tag) {
                                        std::lock_guard<std::mutex> lk(trace_mu);
                                        trace_tags.push_back(tag);
                                    });
            fs::path trust_p(engine.trust_file_path());
            fenxiang::ModemStatusSnapshot snapshot = engine.get_snapshot();
            std::string json = fenxiang::serialize_modem_snapshot(snapshot);
            std::optional<fenxiang::ModemStatusSnapshot> decoded =
                fenxiang::parse_modem_snapshot(json);
            std::string json_lower = json;
            for (char& c : json_lower) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }

            check(trust_p.filename() == "modem_trust.json" && snapshot.state == "idle" &&
                      !snapshot.bound && !snapshot.ready_for_bluetooth &&
                      snapshot.message == "未连接" && decoded.has_value() &&
                      decoded->state == snapshot.state && decoded->bound == snapshot.bound &&
                      decoded->ready_for_bluetooth == snapshot.ready_for_bluetooth &&
                      decoded->peer_device_name == snapshot.peer_device_name &&
                      decoded->transport_mode == snapshot.transport_mode &&
                      decoded->peer_p2p_ip == snapshot.peer_p2p_ip &&
                      decoded->dns_summary == snapshot.dns_summary &&
                      decoded->mtu == snapshot.mtu && decoded->rx_bytes == snapshot.rx_bytes &&
                      decoded->tx_bytes == snapshot.tx_bytes &&
                      decoded->message == snapshot.message &&
                      json.find("\"state\":\"idle\"") != std::string::npos &&
                      json_lower.find("pin_session_key") == std::string::npos &&
                      json_lower.find("pinsessionkey") == std::string::npos,
                  "modem_share_engine snapshot_defaults_and_serialization_match_ipc_schema");
        }

        // 59.2 snapshot_serialization_redacts_trust_secrets
        {
            ModemTempDir temp("snap-redact");
            std::string trust_path = temp.combine("modem_trust.json");
            ModemTrustStore store(trust_path);
            std::vector<uint8_t> key(32, 0);
            fill_random(key.data(), key.size());
            std::string key_hex = hex_lower(key);
            std::string synthetic_bt_mac = "02:11:22:33:44:55";
            ModemTrustState trust;
            trust.local_udid = ModemTrustStore::generate_local_udid();
            trust.peer_device_name = "Mate 80";
            trust.peer_bt_mac = synthetic_bt_mac;
            trust.peer_lnn_cred_id = "peer-cred-id";
            trust.peer_access_user_sk_id = 1996915956;
            trust.pin_session_key_hex = key_hex;
            trust.lnn_psk_hex = key_hex;
            trust.tx_psk_hex = key_hex;
            store.save(trust);

            ModemShareEngine engine(trust_path);
            fenxiang::ModemStatusSnapshot snapshot = engine.get_snapshot();
            std::string json = fenxiang::serialize_modem_snapshot(snapshot);

            check(snapshot.bound && snapshot.ready_for_bluetooth &&
                      snapshot.peer_device_name == "Mate 80" &&
                      json.find(key_hex) == std::string::npos &&
                      json.find(synthetic_bt_mac) == std::string::npos,
                  "modem_share_engine snapshot_serialization_redacts_trust_secrets");
        }

        // 59.3 connect_without_trust_sets_error_state_without_touching_radios
        {
            ModemTempDir temp("connect-no-trust");
            ModemShareEngine engine(temp.combine("modem_trust.json"));
            CancellationToken ct;
            fenxiang::ModemStatusSnapshot snapshot = engine.connect("TestPC", true, ct);
            check(snapshot.state == "error" &&
                      snapshot.message == "尚未绑定手机，请先完成一次性连接码绑定。",
                  "modem_share_engine connect_without_trust_sets_error_state_without_touching_radios");
        }

        // 59.4 submit_pin_rejects_too_short_or_non_digit_pin
        {
            ModemTempDir temp("submit-pin-invalid");
            ModemShareEngine engine(temp.combine("modem_trust.json"));
            CancellationToken ct;
            fenxiang::ModemStatusSnapshot s1 = engine.submit_pin("12345", ct);
            fenxiang::ModemStatusSnapshot s2 = engine.submit_pin("12ab56", ct);
            fenxiang::ModemStatusSnapshot s3 = engine.submit_pin("123456", ct);
            check(s1.state == "awaiting_pin" && s1.message == "请输入有效的 6 位数字连接码。" &&
                      s2.state == "awaiting_pin" && s3.state == "error" &&
                      s3.message == "当前没有等待连接码的绑定会话。",
                  "modem_share_engine submit_pin_rejects_too_short_or_non_digit_pin");
        }

        // 59.5 start_pin_bind_rejects_invalid_ipv4
        {
            ModemTempDir temp("bind-bad-ip");
            ModemShareEngine engine(temp.combine("modem_trust.json"));
            CancellationToken ct;
            fenxiang::ModemStatusSnapshot snapshot =
                engine.start_pin_bind(std::string("not-an-ip"), 0, "TestPC", ct);
            check(snapshot.state == "error" && snapshot.message == "手机 IPv4 地址格式无效。",
                  "modem_share_engine start_pin_bind_rejects_invalid_ipv4");
        }

        // 59.6 cancel_pin_bind, unbind, disconnect idle, and dispose guard
        {
            ModemTempDir temp("lifecycle");
            std::string trust_path = temp.combine("modem_trust.json");
            ModemTrustStore store(trust_path);
            ModemTrustState trust;
            trust.local_udid = ModemTrustStore::generate_local_udid();
            trust.peer_device_name = "Phone";
            store.save(trust);

            ModemShareEngine engine(trust_path);
            fenxiang::ModemStatusSnapshot s_cancel = engine.cancel_pin_bind();
            fenxiang::ModemStatusSnapshot s_disc = engine.disconnect(std::nullopt);
            fenxiang::ModemStatusSnapshot s_unbind = engine.unbind();

            engine.dispose();
            bool connect_threw_disposed = false;
            try {
                CancellationToken ct;
                (void)engine.connect("TestPC", true, ct);
            } catch (const ServiceEngineError& e) {
                connect_threw_disposed = e.kind() == ServiceEngineError::Kind::ObjectDisposed;
            }

            bool blank_path_rejected = false;
            try {
                (void)ModemShareEngine("   ");
            } catch (const ServiceEngineError& e) {
                blank_path_rejected = e.kind() == ServiceEngineError::Kind::Argument;
            }

            check(s_cancel.state == "idle" && s_cancel.message == "已取消绑定。" &&
                      s_disc.state == "idle" && !store.exists() && s_unbind.state == "idle" &&
                      !s_unbind.bound && s_unbind.message == "已解除通信共享绑定。" &&
                      connect_threw_disposed && blank_path_rejected,
                  "modem_share_engine cancel_pin_bind, unbind, disconnect idle, and dispose guard");
        }

        // 59.7 unknown_mac_is_zero_and_device_json_contains_no_trailing_marker
        {
            std::vector<uint8_t> key(32, 0x42);
            std::string dev_id_json = build_device_id_json(
                "retAuthInfo", "uuid", "FE00ABCD", "192.168.1.2", 100, 7, key,
                "ohosAnonymousUid");
            std::vector<uint8_t> enc_true =
                SoftBusModemCrypto::encrypt_raw_aes_gcm(key, utf8_bytes("true"));
            std::string verify_json = "{\"normalizedData\":\"" + hex_upper(enc_true) + "\"}";

            std::string info = build_device_info_json(
                5, "PC", "FE00ABCD", "uuid", "netid", "192.168.137.1", "ohosAnonymousUid", 100,
                unknown_mac_address(), unknown_mac_address(), unknown_mac_address());

            check(unknown_mac_address() == "00:00:00:00:00:00" &&
                      dev_id_json.find("\"TECmd\":\"retAuthInfo\"") != std::string::npos &&
                      dev_id_json.find("\"normalizedData\":\"") != std::string::npos &&
                      verify_normalized_data_true(key, verify_json) &&
                      !verify_normalized_data_true(key, "{}") &&
                      info.find("\"AUTH_PORT\":39778") != std::string::npos &&
                      info.find("\"SESSION_PORT\":40742") != std::string::npos &&
                      info.find("\"PROXY_PORT\":40743") != std::string::npos &&
                      info.find("\"OFFLINE_CODE\":\"AAAAAA==\"") != std::string::npos,
                  "modem_share_engine unknown_mac_is_zero_and_device_json_contains_no_trailing_marker");
        }

        // 59.8 traffic_notification_redacts_raw_byte_counts_to_units
        {
            std::string text = format_traffic_notification(1024LL * 1024LL, 2048LL);
            std::string zero = format_traffic_notification(-5, 0);
            check(text.find("1.00 MB") != std::string::npos &&
                      text.find("2.0 KB") != std::string::npos &&
                      text.find("1048576") == std::string::npos &&
                      zero.find("0 B") != std::string::npos,
                  "modem_share_engine traffic_notification_redacts_raw_byte_counts_to_units");
        }

        // 59.9 tdc_aes_gcm_nonce_layout_round_trips_through_core_decrypt
        {
            std::vector<uint8_t> key(32, 0x11);
            std::array<uint8_t, 12> iv{};
            int32_t seq = 7;
            iv[0] = static_cast<uint8_t>(seq & 0xFF);
            iv[1] = static_cast<uint8_t>((seq >> 8) & 0xFF);
            iv[2] = static_cast<uint8_t>((seq >> 16) & 0xFF);
            iv[3] = static_cast<uint8_t>((seq >> 24) & 0xFF);
            std::vector<uint8_t> plain = utf8_bytes("tdc-test-payload");
            std::vector<uint8_t> tail = aes256_gcm_encrypt_nonce(key, iv, plain);
            std::vector<uint8_t> enc(iv.begin(), iv.end());
            enc.insert(enc.end(), tail.begin(), tail.end());
            std::vector<uint8_t> decrypted = SoftBusModemCrypto::decrypt_raw_aes_gcm(key, enc);

            std::vector<uint8_t> truncated(enc.begin(), enc.end() - 1);
            bool truncated_failed = false;
            try {
                (void)SoftBusModemCrypto::decrypt_raw_aes_gcm(key, truncated);
            } catch (const ModemError&) {
                truncated_failed = true;
            }
            check(decrypted == plain && truncated_failed,
                  "modem_share_engine tdc_aes_gcm_nonce_layout_round_trips_through_core_decrypt");
        }

        // 59.10 aes256_gcm_nonce_is_byte_compatible_with_core_golden_impl
        {
            std::vector<size_t> lengths = {0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 63, 64, 127, 255,
                                           1024};
            uint32_t prng = 0x13579BDFu;
            for (int i = 0; i < 64; i++) {
                prng = prng * 1664525u + 1013904223u;
                lengths.push_back(static_cast<size_t>(prng % 512u));
            }
            bool all_ok = true;
            for (size_t len : lengths) {
                std::vector<uint8_t> key(32, 0);
                fill_random(key.data(), key.size());
                std::vector<uint8_t> plain(len, 0);
                fill_random(plain.data(), plain.size());

                std::vector<uint8_t> golden =
                    SoftBusModemCrypto::encrypt_raw_aes_gcm(key, plain);
                std::array<uint8_t, 12> iv{};
                std::copy_n(golden.begin(), 12, iv.begin());
                std::vector<uint8_t> golden_tail(golden.begin() + 12, golden.end());
                std::vector<uint8_t> ours = aes256_gcm_encrypt_nonce(key, iv, plain);
                if (ours != golden_tail) {
                    all_ok = false;
                    break;
                }
                std::vector<uint8_t> wire(iv.begin(), iv.end());
                wire.insert(wire.end(), ours.begin(), ours.end());
                std::vector<uint8_t> decrypted =
                    SoftBusModemCrypto::decrypt_raw_aes_gcm(key, wire);
                if (decrypted != plain) {
                    all_ok = false;
                    break;
                }
            }
            check(all_ok,
                  "modem_share_engine aes256_gcm_nonce_is_byte_compatible_with_core_golden_impl");
        }

        // 59.11 wait_cell_concurrent_try_set_and_wait_never_loses_wakeup
        {
            size_t lost_wakeups = 0;
            for (size_t iteration = 0; iteration < 1000; iteration++) {
                WaitCell<size_t> cell;
                std::mutex bar_mu;
                std::condition_variable bar_cv;
                int arrived = 0;
                auto wait_barrier = [&]() {
                    std::unique_lock<std::mutex> lk(bar_mu);
                    arrived++;
                    if (arrived == 2) {
                        bar_cv.notify_all();
                    } else {
                        bar_cv.wait(lk, [&]() { return arrived >= 2; });
                    }
                };

                std::optional<size_t> got;
                std::thread waiter([&]() {
                    wait_barrier();
                    CancellationToken ct;
                    got = cell.wait_with_timeout(std::chrono::seconds(1), ct);
                });
                std::thread setter([&]() {
                    wait_barrier();
                    (void)cell.try_set(iteration);
                });
                waiter.join();
                setter.join();
                if (got != iteration) {
                    lost_wakeups++;
                }
            }

            WaitCell<int32_t> empty_cell;
            CancellationToken ct_timeout;
            std::optional<int32_t> timed_out =
                empty_cell.wait_with_timeout(std::chrono::milliseconds(15), ct_timeout);

            CancellationToken ct_cancel;
            ct_cancel.cancel();
            bool cancel_threw = false;
            try {
                (void)empty_cell.wait_with_timeout(std::chrono::seconds(1), ct_cancel);
            } catch (const ServiceEngineError& e) {
                cancel_threw = e.is_cancelled();
            }

            check(lost_wakeups == 0 && !timed_out.has_value() && cancel_threw,
                  "modem_share_engine wait_cell_concurrent_try_set_and_wait_never_loses_wakeup");
        }

        // 59.12 protocol frame & reply payload helpers
        {
            std::vector<uint8_t> dm_msg = utf8_bytes("{\"MSG_TYPE\":130,\"data\":\"abc\"}");
            dm_msg.push_back(0);
            dm_msg.push_back(0);
            std::vector<uint8_t> hb = utf8_bytes("{\"session_heartbeat\":1}");
            std::vector<uint8_t> not_hb = utf8_bytes("{\"session_heartbeat\":1,\"MSG_TYPE\":80}");

            std::vector<uint8_t> key(32, 0x2A);
            std::vector<uint8_t> enc_link = SoftBusModemCrypto::encrypt_with_key_index(
                key, 42, utf8_bytes("{\"KEY_RESULT\":0,\"KEY_IP\":\"192.168.137.42\"}"));
            WaitCell<std::string> link_cell;
            bool link_ok = try_handle_p2p_link_reply(key, enc_link, link_cell);

            std::vector<uint8_t> enc_offer = SoftBusModemCrypto::encrypt_with_key_index(
                key, 42,
                utf8_bytes("{\"KEY_COMMAND_TYPE\":9,\"KEY_CONTENT_TYPE\":1,"
                           "\"KEY_GROUP_CONFIG\":\"DIRECT-TEST\\n02:11:22:33:44:55\\nPass1234\\n5745\\n1\","
                           "\"KEY_GO_IP\":\"192.168.49.1\",\"KEY_GO_MAC\":\"02:11:22:33:44:55\","
                           "\"KEY_GO_PORT\":40741}"));
            std::string offer_ssid;
            bool offer_ok = try_handle_p2p_go_offer_reply(key, enc_offer, offer_ssid);

            std::vector<uint8_t> enc_verify = SoftBusModemCrypto::encrypt_with_key_index(
                key, 42,
                utf8_bytes("{\"P2P_IP\":\"192.168.49.1\",\"P2P_PORT\":40741,\"ERR_CODE\":0}"));
            std::optional<std::string> v_ip;
            int32_t v_port = 0;
            int32_t v_err = -1;
            bool verify_ok = try_handle_verify_p2p_reply(key, enc_verify, v_ip, v_port, v_err);

            check(decode_null_trimmed_utf8(dm_msg) == "{\"MSG_TYPE\":130,\"data\":\"abc\"}" &&
                      try_get_msg_type(dm_msg) == std::optional<int32_t>{130} &&
                      is_heartbeat_payload(hb) && !is_heartbeat_payload(not_hb) && link_ok &&
                      link_cell.is_completed() && link_cell.wait() == "192.168.137.42" &&
                      offer_ok && offer_ssid == "DIRECT-TEST" && verify_ok &&
                      v_ip == std::optional<std::string>{"192.168.49.1"} && v_port == 40741 &&
                      v_err == 0,
                  "modem_share_engine protocol frame and reply payload helpers");
        }
    }

    // 60. service: background_runner
    {
        using namespace fenxiang::service;

        // 60.1 single_broadcast_policy_matrix_matches_lan_preference
        {
            check(should_pause_receive_for_lan(true, true, true, 1),
                  "background_runner pause_for_lan all true");
            check(!should_pause_receive_for_lan(false, true, true, 1),
                  "background_runner pause_for_lan pref false");
            check(!should_pause_receive_for_lan(true, false, true, 1),
                  "background_runner pause_for_lan no engine");
            check(!should_pause_receive_for_lan(true, true, false, 1),
                  "background_runner pause_for_lan no discovery");
            check(!should_pause_receive_for_lan(true, true, true, 0),
                  "background_runner pause_for_lan zero subnets");

            check(decide_receive_start(true, true, true, 1, false) ==
                      ReceiveStartDecision::PauseForLan,
                  "background_runner decide PauseForLan");
            check(decide_receive_start(true, true, false, 1, true) ==
                      ReceiveStartDecision::Start,
                  "background_runner decide Start without lan discovery");
            check(decide_receive_start(false, true, true, 1, false) ==
                      ReceiveStartDecision::SkipNoKey,
                  "background_runner decide SkipNoKey");
            check(decide_receive_start(false, true, true, 1, true) ==
                      ReceiveStartDecision::Start,
                  "background_runner decide Start with key");
        }

        // 60.2 ipc_command_routes_match_every_known_command
        {
            const std::pair<const char*, CommandRoute> cases[] = {
                {"status", CommandRoute::Status},
                {"reload", CommandRoute::Reload},
                {"discover", CommandRoute::Discover},
                {"send", CommandRoute::Send},
                {"enqueue_send", CommandRoute::EnqueueSend},
                {"clear_log", CommandRoute::ClearLog},
                {"modem_connect", CommandRoute::ModemConnect},
                {"modem_disconnect", CommandRoute::ModemDisconnect},
                {"modem_bind_start", CommandRoute::ModemBindStart},
                {"modem_bind_pin", CommandRoute::ModemBindPin},
                {"modem_bind_cancel", CommandRoute::ModemBindCancel},
                {"modem_unbind", CommandRoute::ModemUnbind},
                {"unknown", CommandRoute::Unknown},
                {"", CommandRoute::Unknown},
                {"STATUS", CommandRoute::Unknown},
            };
            bool all_ok = true;
            for (const auto& [cmd, expected] : cases) {
                if (route_command(cmd) != expected) {
                    all_ok = false;
                }
            }
            check(all_ok, "background_runner ipc_command_routes_match_every_known_command");
        }

        // 60.3 reconcile_defers_while_modem_connecting_and_resumes_after_guard_drop
        {
            const std::string tdir = temp_dir("bg-runner-defer");
            std::error_code ec;
            fs::remove_all(fs::path(wpath(tdir)), ec);
            {
                BackgroundRunner runner(tdir, "fenxiang-test-defer-pipe", IPC_MODE_EMBEDDED);
                runner.set_modem_connecting_for_test(true);
                check(runner.is_modem_connecting_for_test() &&
                          !runner.is_deferred_network_change_for_test(),
                      "background_runner modem_connecting initial");

                CancellationToken ct;
                runner.reconcile_receive_channel(ct);
                check(runner.is_deferred_network_change_for_test(),
                      "background_runner reconcile defers while modem connecting");

                runner.set_modem_connecting_for_test(false);
                check(!runner.is_modem_connecting_for_test() &&
                          !runner.is_deferred_network_change_for_test(),
                      "background_runner guard release consumes deferred network change");
            }
            fs::remove_all(fs::path(wpath(tdir)), ec);
        }

        // 60.4 ipc_request_routing_returns_expected_responses_without_system_access
        {
            const std::string tdir = temp_dir("bg-runner-ipc");
            std::error_code ec;
            fs::remove_all(fs::path(wpath(tdir)), ec);
            {
                BackgroundRunner runner(tdir, "fenxiang-test-route-pipe", IPC_MODE_EMBEDDED);
                CancellationToken ct;

                fenxiang::ServiceIpcRequest req_bogus;
                req_bogus.command = "bogus";
                auto r_bogus = runner.handle_request(req_bogus, ct);
                check(!r_bogus.ok && r_bogus.error == std::optional<std::string>{"unknown_command"},
                      "background_runner unknown command");

                fenxiang::ServiceIpcRequest req_status;
                req_status.command = "status";
                auto r_status = runner.handle_request(req_status, ct);
                check(r_status.ok && r_status.status.has_value() && !r_status.status->running &&
                          !r_status.status->modem.has_value(),
                      "background_runner status snapshot");
                const std::string status_json = fenxiang::serialize_response(r_status);
                const auto parsed_status = fenxiang::parse_response(status_json);
                check(parsed_status.has_value() && parsed_status->ok &&
                          parsed_status->status.has_value() &&
                          parsed_status->status->status_text == r_status.status->status_text,
                      "background_runner status json roundtrip");

                fenxiang::ServiceIpcRequest req_send_empty;
                req_send_empty.command = "send";
                auto r_send_empty = runner.handle_request(req_send_empty, ct);
                check(!r_send_empty.ok &&
                          r_send_empty.error == std::optional<std::string>{"file_invalid"},
                      "background_runner send without files");

                fenxiang::ServiceIpcRequest req_enq_empty;
                req_enq_empty.command = "enqueue_send";
                auto r_enq_empty = runner.handle_request(req_enq_empty, ct);
                check(!r_enq_empty.ok &&
                          r_enq_empty.error == std::optional<std::string>{"file_invalid"},
                      "background_runner enqueue without files");

                fenxiang::ServiceIpcRequest req_enq_missing;
                req_enq_missing.command = "enqueue_send";
                req_enq_missing.files = std::vector<std::string>{join(tdir, "unused-missing.txt")};
                auto r_enq_missing = runner.handle_request(req_enq_missing, ct);
                check(!r_enq_missing.ok &&
                          r_enq_missing.error == std::optional<std::string>{"file_invalid"},
                      "background_runner enqueue missing files");

                fenxiang::ServiceIpcRequest req_clear;
                req_clear.command = "clear_log";
                auto r_clear = runner.handle_request(req_clear, ct);
                check(r_clear.ok, "background_runner clear_log ok");

                bool modem_all_unavail = true;
                for (const char* cmd : {"modem_connect", "modem_disconnect", "modem_bind_start",
                                        "modem_bind_pin", "modem_bind_cancel", "modem_unbind"}) {
                    fenxiang::ServiceIpcRequest mreq;
                    mreq.command = cmd;
                    auto mresp = runner.handle_request(mreq, ct);
                    if (mresp.ok || mresp.error != std::optional<std::string>{"modem_unavailable"}) {
                        modem_all_unavail = false;
                    }
                }
                check(modem_all_unavail, "background_runner modem commands unavailable before run");
            }
            fs::remove_all(fs::path(wpath(tdir)), ec);
        }

        // 60.5 collect_valid_files_dedups_case_insensitively_and_skips_directories
        {
            const std::string tdir = temp_dir("bg-runner-files");
            std::error_code ec;
            fs::remove_all(fs::path(wpath(tdir)), ec);
            fs::create_directories(fs::path(wpath(tdir)), ec);
            const std::string sample_file = join(tdir, "Sample.txt");
            {
                std::ofstream ofs(fs::path(wpath(sample_file)), std::ios::binary);
                ofs << "hello";
            }
            const std::string sub_dir = join(tdir, "folder");
            fs::create_directories(fs::path(wpath(sub_dir)), ec);

            std::string upper_file = sample_file;
            for (char& c : upper_file) {
                if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
            }
            std::vector<std::string> listed = {sample_file, upper_file, sub_dir, "", "   "};
            const auto valid = collect_valid_files(listed);
            std::string lower0 = valid.empty() ? std::string() : valid[0];
            for (char& c : lower0) {
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            }
            check(valid.size() == 1 && lower0.ends_with("sample.txt"),
                  "background_runner collect_valid_files dedups and skips directories");
            fs::remove_all(fs::path(wpath(tdir)), ec);
        }

        // 60.6 lan_trace_lines_and_traffic_notification_redact_paths_and_secrets
        {
            const std::string tx = format_lan_tx_done(2, 3 * 1024 * 1024, 1500);
            const std::string rx = format_lan_rx_done(1, 2 * 1024 * 1024, 0, 4000, "aes");
            const std::string rx_unknown = format_lan_rx_done(0, 0, 10, 0, "");
            const std::string body = format_traffic_notification(2048, 1024);

            check(tx == "lan_tx_done:files=2,mb=3.00,ms=1500,mbps=2.0",
                  "background_runner format_lan_tx_done");
            check(rx == "lan_rx_done:files=1,mb=2.00,ms=1,xfer_ms=4000,mbps=0.5,cipher=aes",
                  "background_runner format_lan_rx_done");
            check(rx_unknown.ends_with("cipher=unknown"),
                  "background_runner format_lan_rx_done empty cipher");
            check(body.find("3.0 KB") != std::string::npos &&
                      body.find("2.0 KB") != std::string::npos &&
                      body.find("1.0 KB") != std::string::npos,
                  "background_runner traffic notification redacts and formats");
            check(tx.find(":\\") == std::string::npos && rx.find(":\\") == std::string::npos &&
                      rx_unknown.find(":\\") == std::string::npos &&
                      body.find(":\\") == std::string::npos,
                  "background_runner trace lines contain no drive paths");
        }

        // 60.7 decide_auto_transport_mode 6-branch matrix
        {
            check(decide_auto_transport_mode(true, true, true, true, true) ==
                      AutoTransportDecision::OfflineDirectOnly,
                  "background_runner auto mode offline direct only");
            check(decide_auto_transport_mode(true, false, true, true, true) ==
                      AutoTransportDecision::LanFallbackNoKey,
                  "background_runner auto mode lan fallback no key");
            check(decide_auto_transport_mode(true, true, false, true, true) ==
                      AutoTransportDecision::LanFallbackNoBluetooth,
                  "background_runner auto mode lan fallback no bluetooth");
            check(decide_auto_transport_mode(true, true, true, false, true) ==
                      AutoTransportDecision::LanFallbackNoWlan,
                  "background_runner auto mode lan fallback no wlan");
            check(decide_auto_transport_mode(true, true, true, true, false) ==
                      AutoTransportDecision::LanFallbackUnsupported,
                  "background_runner auto mode lan fallback unsupported");
            check(decide_auto_transport_mode(false, false, false, false, false) ==
                      AutoTransportDecision::DualChannel,
                  "background_runner manual mode dual channel");
        }
    }

    // 61. app: cli, shell_send_pipe, dialogs, toast_notifier & tray
    {
        using namespace fenxiang::app;

        // 61.1 cli console attachment & headless detection
        {
            bool attach_ok = true;
            for (const char* cmd : {"--version", "--help", "-h", "--install-service",
                                    "--uninstall-service", "--import-dir", "--probe-bt",
                                    "--probe-lan", "--probe-p2p-gc", "--probe-modem", "--discover",
                                    "--send", "poc-radio"}) {
                if (!should_attach_parent_console({cmd}) || !is_headless_cli_invocation({cmd})) {
                    attach_ok = false;
                }
            }
            check(attach_ok, "app cli attaches console for CLI commands");
            check(!should_attach_parent_console({}) && !is_headless_cli_invocation({}),
                  "app cli empty args launches GUI");
            check(!should_attach_parent_console({"--minimized"}) &&
                      !is_headless_cli_invocation({"--minimized"}),
                  "app cli --minimized launches GUI");
            check(!should_attach_parent_console({"--service"}) &&
                      is_headless_cli_invocation({"--service"}),
                  "app cli --service is headless without console attach");
            check(!should_attach_parent_console({"--notify"}) &&
                      is_headless_cli_invocation({"--notify"}),
                  "app cli --notify is headless without console attach");
            check(!should_attach_parent_console({"--shell-send"}) &&
                      is_headless_cli_invocation({"--shell-send"}),
                  "app cli --shell-send is headless without console attach");
        }

        // 61.2 cli argument parsers
        {
            const auto na = parse_notify_args({"--notify", "--title", "Hello", "--body", "World",
                                               "--open", "C:\\Temp", "--persistent"});
            check(na.title == "Hello" && na.body == "World" && na.open_dir == "C:\\Temp" &&
                      na.persistent,
                  "app cli parse_notify_args");

            CliError err;
            const auto au = parse_apply_update_args(
                {"--apply-update", "--source", "C:\\stage", "--target", "C:\\app",
                 "--wait-pid", "1234", "--restart-service", "--reopen-ui"},
                &err);
            check(au.has_value() && au->source == std::optional<std::string>{"C:\\stage"} &&
                      au->target == std::optional<std::string>{"C:\\app"} &&
                      au->wait_pid == 1234 && au->restart_service && au->reopen_ui,
                  "app cli parse_apply_update_args valid");
            check(is_headless_cli_invocation({"--apply-update"}),
                  "app cli --apply-update is headless");

            {
                const std::string upd_dir = temp_dir("self-updater-copy");
                const std::string src_dir = join(upd_dir, "src");
                const std::string dst_dir = join(upd_dir, "dst");
                std::error_code ec;
                fs::create_directories(fs::path(wpath(join(src_dir, "Assets"))), ec);
                fs::create_directories(fs::path(wpath(dst_dir)), ec);
                {
                    std::ofstream(fs::path(wpath(join(src_dir, "Fenxiang.App.exe")))) << "new-exe";
                    std::ofstream(fs::path(wpath(join(src_dir, "Assets\\app.ico")))) << "ico";
                    std::ofstream(fs::path(wpath(join(src_dir, "debug.pdb")))) << "skip";
                    std::ofstream(fs::path(wpath(join(dst_dir, "Fenxiang.App.exe")))) << "old-exe";
                }
                std::string copy_err;
                const bool copied = SelfUpdater::copy_directory_with_retry(src_dir, dst_dir, &copy_err);
                std::string content;
                {
                    std::ifstream ifs(fs::path(wpath(join(dst_dir, "Fenxiang.App.exe"))));
                    std::getline(ifs, content);
                }
                check(copied && content == "new-exe" &&
                          fs::exists(fs::path(wpath(join(dst_dir, "Assets\\app.ico"))), ec) &&
                          !fs::exists(fs::path(wpath(join(dst_dir, "debug.pdb"))), ec),
                      "app self_updater copy_directory_with_retry overwrites and skips pdb");
            }

            const auto au_bad =
                parse_apply_update_args({"--apply-update", "--wait-pid", "abc"}, &err);
            check(!au_bad.has_value() && err.code == 2,
                  "app cli parse_apply_update_args rejects bad pid");

            check(parse_probe_lan_args({"--probe-lan"}) == 12 &&
                      parse_probe_lan_args({"--probe-lan", "--seconds", "45"}) == 45 &&
                      parse_probe_lan_args({"--probe-lan", "--seconds", "9999"}) == 12,
                  "app cli parse_probe_lan_args");

            const auto id = parse_import_dir_args(
                {"--import-dir", "C:\\Installer", "--data-dir", "C:\\Data"});
            check(id.directory_path == std::optional<std::string>{"C:\\Installer"} &&
                      id.data_dir == std::optional<std::string>{"C:\\Data"},
                  "app cli parse_import_dir_args");

            const auto p2p = parse_p2p_gc_args(
                {"--probe-p2p-gc", "--mode", "recv", "--variant", "3", "--seconds", "20", "--auth3",
                 "C:\\share.key"},
                &err);
            check(p2p.has_value() && p2p->mode == "recv" && p2p->variant == 3 &&
                      p2p->seconds == 20 &&
                      p2p->auth3_path == std::optional<std::string>{"C:\\share.key"},
                  "app cli parse_p2p_gc_args valid");

            const auto p2p_bad = parse_p2p_gc_args({"--probe-p2p-gc", "--variant", "99"}, &err);
            check(!p2p_bad.has_value() && err.code == 2,
                  "app cli parse_p2p_gc_args rejects out-of-range variant");
        }

        // 61.3 dialogs parse_open_file_buffer
        {
            std::wstring single = L"C:\\Temp\\one file.txt";
            single.push_back(L'\0');
            single.push_back(L'\0');
            const auto s_out = parse_open_file_buffer(single);
            check(s_out.size() == 1 && s_out[0] == "C:\\Temp\\one file.txt",
                  "app dialogs parse single file");

            std::wstring multi = L"C:\\Temp\\folder";
            multi.push_back(L'\0');
            multi += L"alpha.txt";
            multi.push_back(L'\0');
            multi += L"beta.txt";
            multi.push_back(L'\0');
            multi.push_back(L'\0');
            const auto m_out = parse_open_file_buffer(multi);
            check(m_out.size() == 2 && m_out[0] == "C:\\Temp\\folder\\alpha.txt" &&
                      m_out[1] == "C:\\Temp\\folder\\beta.txt",
                  "app dialogs parse multi file");

            const wchar_t empty_buf[4] = {0, 0, 0, 0};
            check(parse_open_file_buffer(empty_buf).empty(), "app dialogs parse empty buffer");
        }

        // 61.4 toast_notifier XML escaping & builder
        {
            check(NativeToastNotifier::escape_xml("a&b<c>\"d'e") ==
                      "a&amp;b&lt;c&gt;&quot;d&apos;e",
                  "app toast escape_xml");
            const std::string xml = NativeToastNotifier::build_toast_xml("Title <1>", "Body & 2");
            check(xml.find("<toast><visual>") == 0 &&
                      xml.find("<text>Title &lt;1&gt;</text>") != std::string::npos &&
                      xml.find("<text>Body &amp; 2</text>") != std::string::npos,
                  "app toast build_toast_xml without dir");

            const fs::path reveal_file = fs::path(temp_dir("toast_reveal")) / "toast-reveal-demo.txt";
            fs::create_directories(reveal_file.parent_path());
            {
                std::ofstream ofs(reveal_file, std::ios::binary);
                ofs << "demo";
            }
            const std::string reveal_xml = NativeToastNotifier::build_toast_xml(
                "Fenxiang — 已自动接收", "toast-reveal-demo.txt", reveal_file.string());
            check(reveal_xml.find("activationType=\"foreground\"") != std::string::npos &&
                      reveal_xml.find("launch=\"reveal\"") != std::string::npos &&
                      reveal_xml.find("打开文件夹") != std::string::npos,
                  "app toast build_toast_xml with file reveal");
        }

        // 61.5 tray modem menu decisions
        {
            check(modem_menu_action("connected", true) == ModemMenuAction::Disconnect &&
                      std::string(modem_menu_label("connected", true)) == "断开通信共享",
                  "app tray modem connected -> Disconnect");
            check(modem_menu_action("connecting", true) == ModemMenuAction::Disconnect,
                  "app tray modem connecting -> Disconnect");
            check(modem_menu_action("idle", true) == ModemMenuAction::Connect &&
                      std::string(modem_menu_label("idle", true)) == "开启通信共享",
                  "app tray modem idle+bound -> Connect");
            check(modem_menu_action("idle", false) == ModemMenuAction::Bind &&
                      std::string(modem_menu_label("idle", false)) == "通信共享（未绑定）",
                  "app tray modem idle+unbound -> Bind");

            TrayMenuStatus st;
            st.engine_running = true;
            st.engine_status = "后台引擎：离线直连已就绪";
            st.version = "v0.6.3";
            st.modem_state = "connected";
            st.modem_bound = true;
            st.modem_summary = "通信共享：已连接";
            st.auto_start = true;
            const auto connected_items = build_tray_menu_items(st);

            auto has_id = [](const std::vector<TrayMenuItemInfo>& items, std::string_view id) {
                for (const auto& item : items) {
                    if (item.id == id) return true;
                }
                return false;
            };
            bool has_send_or_open_settings = false;
            for (const auto& item : connected_items) {
                if (item.id == "send" || item.id == "open" ||
                    item.label.find("发送文件") != std::string::npos ||
                    item.label.find("打开设置") != std::string::npos) {
                    has_send_or_open_settings = true;
                }
            }
            check(!has_send_or_open_settings &&
                      has_id(connected_items, "header_engine") &&
                      has_id(connected_items, "header_modem") &&
                      has_id(connected_items, "modem") &&
                      has_id(connected_items, "modem_unbind") &&
                      has_id(connected_items, "auto_start") &&
                      has_id(connected_items, "pick_save_dir") &&
                      has_id(connected_items, "import_key") &&
                      has_id(connected_items, "check_update") &&
                      has_id(connected_items, "config_mirror") &&
                      has_id(connected_items, "open_logs") &&
                      has_id(connected_items, "clear_logs") &&
                      has_id(connected_items, "submit_feedback") &&
                      has_id(connected_items, "open_config") &&
                      has_id(connected_items, "exit"),
                  "app tray menu items pure-tray layout");

            const auto unbound_items = build_tray_menu_items("idle", false);
            check(!has_id(unbound_items, "modem_unbind"),
                  "app tray menu items omit modem_unbind when unbound");
        }

        // 61.6 shell_send_pipe loopback roundtrip, bad token, and 400ms debounce merge
        {
            const std::string tdir = temp_dir("app-shell-pipe");
            std::error_code ec;
            fs::remove_all(fs::path(wpath(tdir)), ec);
            const std::string desc_path = join(tdir, SHELL_IPC_DESCRIPTOR_FILE_NAME);

            std::mutex batch_mu;
            std::condition_variable batch_cv;
            std::vector<std::vector<std::string>> batches;

            ShellSendIpcServer server(desc_path, std::chrono::milliseconds(150),
                                      [&](std::vector<std::string> b) {
                                          {
                                              std::lock_guard<std::mutex> lk(batch_mu);
                                              batches.push_back(std::move(b));
                                          }
                                          batch_cv.notify_all();
                                      });

            const auto desc = ShellSendPipe::read_descriptor_at(desc_path);
            check(desc.has_value() && desc->port == static_cast<int32_t>(server.port()) &&
                      desc->token == server.token() && desc->token.size() == 32,
                  "app shell_send_pipe writes valid descriptor");

            check(ShellSendPipe::try_deliver_at(desc_path, {"alpha.txt"}, 1000),
                  "app shell_send_pipe deliver first");
            std::this_thread::sleep_for(std::chrono::milliseconds(40));
            check(ShellSendPipe::try_deliver_at(desc_path, {"beta.txt", "gamma.txt"}, 1000),
                  "app shell_send_pipe deliver second within debounce");

            {
                std::unique_lock<std::mutex> lk(batch_mu);
                batch_cv.wait_for(lk, std::chrono::seconds(2), [&]() { return !batches.empty(); });
            }
            check(batches.size() == 1 && batches[0].size() == 3 && batches[0][0] == "alpha.txt" &&
                      batches[0][1] == "beta.txt" && batches[0][2] == "gamma.txt",
                  "app shell_send_pipe merges sends within debounce window");

            // Bad token rejected
            const std::string bad_desc = join(tdir, "bad-ipc.json");
            {
                std::ofstream ofs(fs::path(wpath(bad_desc)), std::ios::binary | std::ios::trunc);
                ofs << "{\"port\":" << server.port() << ",\"token\":\"wrong\",\"pid\":1}";
            }
            check(!ShellSendPipe::try_deliver_at(bad_desc, {"ignored.txt"}, 1000),
                  "app shell_send_pipe rejects wrong token");

            server.dispose();
            check(!fs::exists(fs::path(wpath(desc_path)), ec),
                  "app shell_send_pipe removes owned descriptor on dispose");
            fs::remove_all(fs::path(wpath(tdir)), ec);
        }
    }

    std::printf("%d passed / %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
    }
    catch (const std::exception& ex) {
        std::fprintf(stderr, "UNHANDLED EXCEPTION: %s\n", ex.what());
        return 1;
    }
}
