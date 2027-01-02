#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "fenxiang/auth.h"
#include "fenxiang/config.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {

namespace {

// ---------------------------------------------------------------------------
// UTF-8 / UTF-16 helpers
// ---------------------------------------------------------------------------

std::wstring wide_from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string utf8_from_wide(const std::wstring& w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                  nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr,
                          nullptr);
    return out;
}

std::string temp_dir_utf8() {
    wchar_t buf[MAX_PATH + 1]{};
    DWORD n = ::GetTempPathW(MAX_PATH + 1, buf);
    if (n == 0 || n > MAX_PATH) return std::string();
    std::string out = utf8_from_wide(std::wstring(buf, n));
    while (!out.empty() && (out.back() == '\\' || out.back() == '/')) out.pop_back();
    return out;
}

std::optional<std::string> get_env(const wchar_t* name) {
    DWORD n = ::GetEnvironmentVariableW(name, nullptr, 0);
    if (n == 0) return std::nullopt;
    std::wstring buf(static_cast<size_t>(n), L'\0');
    DWORD got = ::GetEnvironmentVariableW(name, buf.data(), n);
    if (got == 0 || got >= n) return std::nullopt;
    buf.resize(static_cast<size_t>(got));
    int m = ::WideCharToMultiByte(CP_UTF8, 0, buf.data(), static_cast<int>(buf.size()), nullptr, 0,
                                  nullptr, nullptr);
    if (m <= 0) return std::nullopt;
    std::string out(static_cast<size_t>(m), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, buf.data(), static_cast<int>(buf.size()), out.data(), m,
                          nullptr, nullptr);
    return out;
}

std::string join_path(const std::string& base, const std::string& child) {
    if (base.empty()) return child;
    if (base.back() == '\\' || base.back() == '/') return base + child;
    return base + "\\" + child;
}

std::string trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && static_cast<unsigned char>(s[b]) <= ' ') b++;
    while (e > b && static_cast<unsigned char>(s[e - 1]) <= ' ') e--;
    return s.substr(b, e - b);
}

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string ascii_upper(std::string s) {
    for (char& c : s) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return s;
}

// ---------------------------------------------------------------------------
// File IO
// ---------------------------------------------------------------------------

std::optional<std::vector<uint8_t>> read_file(const std::string& path_utf8) {
    std::wstring w = wide_from_utf8(path_utf8);
    HANDLE h = ::CreateFileW(w.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::nullopt;
    std::vector<uint8_t> data;
    uint8_t buf[65536];
    DWORD read = 0;
    while (::ReadFile(h, buf, sizeof(buf), &read, nullptr) && read > 0) {
        data.insert(data.end(), buf, buf + read);
    }
    ::CloseHandle(h);
    return data;
}

bool write_file(const std::string& path_utf8, const std::vector<uint8_t>& data) {
    std::wstring w = wide_from_utf8(path_utf8);
    HANDLE h = ::CreateFileW(w.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = ::WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    ::CloseHandle(h);
    return ok && written == data.size();
}

bool ensure_dir(const std::string& path_utf8) {
    if (path_utf8.empty()) return false;
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(wide_from_utf8(path_utf8)), ec);
    return !ec;
}

bool file_exists(const std::string& path_utf8) {
    return ::GetFileAttributesW(wide_from_utf8(path_utf8).c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool is_dir(const std::string& path_utf8) {
    DWORD attr = ::GetFileAttributesW(wide_from_utf8(path_utf8).c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool delete_file(const std::string& path_utf8) {
    return ::DeleteFileW(wide_from_utf8(path_utf8).c_str()) != FALSE;
}

// Atomic write: write a temp sibling, then replace the destination.
bool write_atomic(const std::string& path_utf8, const std::vector<uint8_t>& data) {
    static std::atomic<uint64_t> counter{0};
    uint64_t uniq = static_cast<uint64_t>(::GetTickCount64()) ^
                    (static_cast<uint64_t>(::GetCurrentProcessId()) << 32) ^
                    (counter.fetch_add(1) << 8);
    std::string temp = path_utf8 + ".tmp-" + std::to_string(uniq);
    if (!write_file(temp, data)) {
        delete_file(temp);
        return false;
    }
    std::wstring tw = wide_from_utf8(temp);
    std::wstring pw = wide_from_utf8(path_utf8);
    if (!::MoveFileExW(tw.c_str(), pw.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        delete_file(temp);
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

int hex_val(uint8_t b) {
    if (b >= '0' && b <= '9') return b - '0';
    if (b >= 'a' && b <= 'f') return b - 'a' + 10;
    if (b >= 'A' && b <= 'F') return b - 'A' + 10;
    return -1;
}

std::optional<std::vector<uint8_t>> hex_decode(const std::string& s) {
    if (s.size() % 2 != 0) return std::nullopt;
    std::vector<uint8_t> out;
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        int hi = hex_val(static_cast<uint8_t>(s[i]));
        int lo = hex_val(static_cast<uint8_t>(s[i + 1]));
        if (hi < 0 || lo < 0) return std::nullopt;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::string hex_encode_upper(const std::vector<uint8_t>& bytes) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

std::string hex_encode_lower(const std::vector<uint8_t>& bytes) {
    std::string s = hex_encode_upper(bytes);
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::optional<int> base64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return std::nullopt;
}

std::optional<std::vector<uint8_t>> base64_decode(const std::string& input) {
    if (input.size() % 4 != 0) return std::nullopt;
    std::vector<uint8_t> out;
    out.reserve(input.size() / 4 * 3);
    for (size_t i = 0; i < input.size(); i += 4) {
        uint8_t vals[4] = {0, 0, 0, 0};
        int pad = 0;
        for (int k = 0; k < 4; k++) {
            char c = input[i + static_cast<size_t>(k)];
            if (c == '=') {
                if (k < 2) return std::nullopt;
                pad++;
            } else {
                if (pad > 0) return std::nullopt;
                auto v = base64_val(c);
                if (!v) return std::nullopt;
                vals[k] = static_cast<uint8_t>(*v);
            }
        }
        out.push_back(static_cast<uint8_t>((vals[0] << 2) | (vals[1] >> 4)));
        if (pad < 2) out.push_back(static_cast<uint8_t>((vals[1] << 4) | (vals[2] >> 2)));
        if (pad < 1) out.push_back(static_cast<uint8_t>((vals[2] << 6) | vals[3]));
    }
    return out;
}

std::string base64_encode(const std::vector<uint8_t>& bytes) {
    static const char* table =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    size_t i = 0;
    while (i + 3 <= bytes.size()) {
        uint32_t v = (static_cast<uint32_t>(bytes[i]) << 16) |
                     (static_cast<uint32_t>(bytes[i + 1]) << 8) | bytes[i + 2];
        out.push_back(table[(v >> 18) & 0x3F]);
        out.push_back(table[(v >> 12) & 0x3F]);
        out.push_back(table[(v >> 6) & 0x3F]);
        out.push_back(table[v & 0x3F]);
        i += 3;
    }
    size_t rem = bytes.size() - i;
    if (rem == 1) {
        uint32_t v = static_cast<uint32_t>(bytes[i]) << 16;
        out.push_back(table[(v >> 18) & 0x3F]);
        out.push_back(table[(v >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        uint32_t v = (static_cast<uint32_t>(bytes[i]) << 16) |
                     (static_cast<uint32_t>(bytes[i + 1]) << 8);
        out.push_back(table[(v >> 18) & 0x3F]);
        out.push_back(table[(v >> 12) & 0x3F]);
        out.push_back(table[(v >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

// ---------------------------------------------------------------------------
// INI parsing
// ---------------------------------------------------------------------------

// Mirrors `fenxiang_core::auth::read_ini_value`.
std::optional<std::string> read_ini_value(const std::string& text, const std::string& section,
                                          const std::string& key) {
    std::string t = text;
    if (t.size() >= 3 && static_cast<unsigned char>(t[0]) == 0xEF &&
        static_cast<unsigned char>(t[1]) == 0xBB && static_cast<unsigned char>(t[2]) == 0xBF) {
        t.erase(0, 3);
    }
    std::optional<std::string> current_section;
    size_t pos = 0;
    while (pos <= t.size()) {
        size_t nl = t.find('\n', pos);
        std::string raw = (nl == std::string::npos) ? t.substr(pos) : t.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? t.size() + 1 : nl + 1;
        if (!raw.empty() && raw.back() == '\r') raw.pop_back();
        std::string line = trim(raw);
        if (line.empty()) continue;
        char first = line[0];
        if (first == '#' || first == ';') continue;
        if (first == '[' && line.back() == ']' && line.size() >= 2) {
            current_section = trim(line.substr(1, line.size() - 2));
            continue;
        }
        if (current_section != section) continue;
        size_t delim = std::string::npos;
        for (size_t k = 0; k < line.size(); k++) {
            if (line[k] == '=' || line[k] == ':') {
                delim = k;
                break;
            }
        }
        if (delim == std::string::npos || delim == 0) continue;
        std::string name = trim(line.substr(0, delim));
        if (ascii_lower(name) != ascii_lower(key)) continue;
        return trim(line.substr(delim + 1));
    }
    return std::nullopt;
}

// ---------------------------------------------------------------------------
// Key block validation and Auth3 decoding
// ---------------------------------------------------------------------------

const std::string INVALID_KEY_FILE_MESSAGE =
    "The external key file must contain a [Nearby] section with valid Auth3, Seed1, Seed2 and BaseKey values";
const std::string INVALID_AUTH3_MESSAGE =
    "Auth3 must be an outer hex string that decodes to a 32-character hex seed";

std::vector<uint8_t> validate_block(std::vector<uint8_t> value, const std::string& name) {
    if (value.size() != AuthKeyLoader::KEY_LENGTH) {
        throw AuthError(AuthError::Kind::Argument,
                        name + " must contain exactly " + std::to_string(AuthKeyLoader::KEY_LENGTH) +
                            " bytes");
    }
    if (std::all_of(value.begin(), value.end(), [](uint8_t b) { return b == 0; })) {
        throw AuthError(AuthError::Kind::Argument, name + " must not be all zero");
    }
    return value;
}

// Decodes the Auth3 field: outer hex -> ASCII -> inner hex (compatible format).
std::optional<std::vector<uint8_t>> decode_auth3_compatible(const std::string& value) {
    auto outer = hex_decode(value);
    if (!outer) return std::nullopt;
    std::string ascii;
    ascii.reserve(outer->size());
    for (uint8_t b : *outer) {
        ascii.push_back(b <= 0x7f ? static_cast<char>(b) : '?');
    }
    return hex_decode(ascii);
}

std::vector<uint8_t> parse_seed(const std::optional<std::string>& value, const std::string& name) {
    if (!value) {
        throw AuthError(AuthError::Kind::Format,
                        "Missing required [" + name + "] value in the external key file");
    }
    auto seed = hex_decode(*value);
    if (!seed) {
        throw AuthError(AuthError::Kind::Format, "[" + name + "] must be a 32-character hexadecimal value");
    }
    if (seed->size() != AuthKeyLoader::KEY_LENGTH) {
        throw AuthError(AuthError::Kind::Format,
                        "[" + name + "] must decode to exactly " +
                            std::to_string(AuthKeyLoader::KEY_LENGTH) + " bytes");
    }
    return *seed;
}

std::string random_hex_token(size_t bytes) {
    static std::atomic<uint64_t> counter{0};
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(bytes * 2);
    uint64_t seed = static_cast<uint64_t>(::GetTickCount64()) ^
                    (static_cast<uint64_t>(::GetCurrentProcessId()) << 32) ^
                    (counter.fetch_add(1) << 8);
    for (size_t i = 0; i < bytes; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        uint8_t b = static_cast<uint8_t>(seed >> 56);
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Process helpers (archiver extraction)
// ---------------------------------------------------------------------------

bool path_is_file(const std::string& p) {
    DWORD attr = ::GetFileAttributesW(wide_from_utf8(p).c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::optional<std::string> find_executable(const std::string& file_name,
                                           const std::vector<std::string>& known_paths) {
    for (const auto& candidate : known_paths) {
        if (!candidate.empty() && path_is_file(candidate)) return candidate;
    }
    auto path_env = get_env(L"PATH");
    if (path_env && !path_env->empty()) {
        size_t pos = 0;
        while (pos <= path_env->size()) {
            size_t semi = path_env->find(';', pos);
            std::string dir = (semi == std::string::npos) ? path_env->substr(pos)
                                                          : path_env->substr(pos, semi - pos);
            pos = (semi == std::string::npos) ? path_env->size() + 1 : semi + 1;
            if (dir.empty()) continue;
            std::string full = join_path(dir, file_name);
            if (path_is_file(full)) return full;
        }
    }
    return std::nullopt;
}

std::vector<std::string> seven_zip_known_paths() {
    std::string pf = get_env(L"ProgramFiles").value_or(std::string());
    std::string pf86 = get_env(L"ProgramFiles(x86)").value_or(std::string());
    return {join_path(join_path(pf, "7-Zip"), "7z.exe"),
            join_path(join_path(pf86, "7-Zip"), "7z.exe")};
}

std::vector<std::string> winrar_known_paths() {
    std::string pf = get_env(L"ProgramFiles").value_or(std::string());
    std::string pf86 = get_env(L"ProgramFiles(x86)").value_or(std::string());
    return {join_path(join_path(pf, "WinRAR"), "WinRAR.exe"),
            join_path(join_path(pf86, "WinRAR"), "WinRAR.exe")};
}

std::string system_directory() {
    std::string root = get_env(L"SystemRoot").value_or(std::string("C:\\Windows"));
    return join_path(root, "System32");
}

// Runs `exe` with `args` (each already quoted where needed) with a bounded
// wait, returning true on a clean zero-exit.
bool run_archiver(const std::string& exe_path, const std::vector<std::string>& args,
                  DWORD timeout_ms) {
    std::string cmd = "\"" + exe_path + "\"";
    for (const auto& a : args) {
        cmd += " ";
        cmd += a;
    }
    std::wstring wcmd = wide_from_utf8(cmd);
    std::vector<wchar_t> mutable_cmd(wcmd.begin(), wcmd.end());
    mutable_cmd.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    BOOL ok = ::CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE,
                               CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (!ok) return false;

    DWORD wait = ::WaitForSingleObject(pi.hProcess, timeout_ms);
    if (wait == WAIT_TIMEOUT) {
        ::TerminateProcess(pi.hProcess, 1);
        ::WaitForSingleObject(pi.hProcess, INFINITE);
        ::CloseHandle(pi.hThread);
        ::CloseHandle(pi.hProcess);
        return false;
    }
    DWORD code = 0;
    ::GetExitCodeProcess(pi.hProcess, &code);
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    return wait == WAIT_OBJECT_0 && code == 0;
}

void delete_directory_recursive(const std::string& path_utf8) {
    std::error_code ec;
    std::filesystem::remove_all(std::filesystem::path(wide_from_utf8(path_utf8)), ec);
}

// ---------------------------------------------------------------------------
// ZIP extraction (STORED + DEFLATE)
// ---------------------------------------------------------------------------

// LSB-first bit reader over a byte range.
struct BitReader {
    const uint8_t* data;
    size_t size;
    size_t bit_pos = 0;

    bool read_bit(int& out) {
        if (bit_pos >= size * 8) return false;
        size_t byte = bit_pos >> 3;
        int bit = static_cast<int>(bit_pos & 7);
        out = (data[byte] >> bit) & 1;
        bit_pos++;
        return true;
    }

    bool read_bits(int n, uint32_t& out) {
        out = 0;
        for (int i = 0; i < n; i++) {
            int b;
            if (!read_bit(b)) return false;
            out |= static_cast<uint32_t>(b) << i;
        }
        return true;
    }

    void align_to_byte() {
        bit_pos = (bit_pos + 7) & ~static_cast<size_t>(7);
    }
};

struct HuffTable {
    int max_bits = 0;
    std::vector<int16_t> sym;
    std::vector<uint8_t> len;
};

bool build_huffman(const std::vector<uint8_t>& lengths, HuffTable& t) {
    int max_bits = 0;
    std::vector<int> bl_count(16, 0);
    for (uint8_t l : lengths) {
        if (l == 0) continue;
        if (l > 15) return false;
        bl_count[l]++;
        if (static_cast<int>(l) > max_bits) max_bits = static_cast<int>(l);
    }
    if (max_bits == 0) return false;

    std::vector<int> next_code(16, 0);
    int code = 0;
    for (int bits = 1; bits <= 15; bits++) {
        code = (code + bl_count[bits - 1]) << 1;
        next_code[bits] = code;
    }

    const size_t table_size = static_cast<size_t>(1) << max_bits;
    t.max_bits = max_bits;
    t.sym.assign(table_size, -1);
    t.len.assign(table_size, 0);

    for (size_t symbol = 0; symbol < lengths.size(); symbol++) {
        int len = lengths[symbol];
        if (len == 0) continue;
        int c = next_code[len]++;
        int shift = max_bits - len;
        int start = c << shift;
        int end = (c + 1) << shift;
        for (int idx = start; idx < end; idx++) {
            t.sym[static_cast<size_t>(idx)] = static_cast<int16_t>(symbol);
            t.len[static_cast<size_t>(idx)] = static_cast<uint8_t>(len);
        }
    }
    return true;
}

// Peeks up to `n` bits (n <= 15) without advancing.
bool peek_bits(BitReader& br, int n, int& out) {
    if (br.bit_pos + static_cast<size_t>(n) > br.size * 8) return false;
    out = 0;
    for (int i = 0; i < n; i++) {
        size_t byte = (br.bit_pos + static_cast<size_t>(i)) >> 3;
        int bit = static_cast<int>((br.bit_pos + static_cast<size_t>(i)) & 7);
        out |= ((br.data[byte] >> bit) & 1) << i;
    }
    return true;
}

bool decode_symbol(BitReader& br, const HuffTable& t, int& symbol) {
    int bits;
    if (!peek_bits(br, t.max_bits, bits)) return false;
    int16_t s = t.sym[static_cast<size_t>(bits)];
    uint8_t l = t.len[static_cast<size_t>(bits)];
    if (s < 0 || l == 0) return false;
    br.bit_pos += l;
    symbol = s;
    return true;
}

// Length base/extra for codes 257..285 (index = code - 257).
const uint16_t LENGTH_BASE[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11, 13, 15, 17, 19, 23, 27,
                                  31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
const uint8_t LENGTH_EXTRA[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                  2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
const uint16_t DIST_BASE[30] = {1,   2,   3,   4,   5,   7,    9,    13,   17,   25,
                                33,  49,  65,  97,  129, 193,  257,  385,  513,  769,
                                1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
const uint8_t DIST_EXTRA[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6,
                                6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

// Inflates a single deflate block using fixed Huffman tables.
bool fixed_huffman_block(BitReader& br, std::vector<uint8_t>& out) {
    std::vector<uint8_t> lit_len(288, 0);
    for (int i = 0; i < 144; i++) lit_len[static_cast<size_t>(i)] = 8;
    for (int i = 144; i < 256; i++) lit_len[static_cast<size_t>(i)] = 9;
    for (int i = 256; i < 280; i++) lit_len[static_cast<size_t>(i)] = 7;
    for (int i = 280; i < 288; i++) lit_len[static_cast<size_t>(i)] = 8;
    HuffTable lit, dist;
    if (!build_huffman(lit_len, lit)) return false;
    std::vector<uint8_t> dist_len(30, 5);
    if (!build_huffman(dist_len, dist)) return false;

    while (true) {
        int symbol;
        if (!decode_symbol(br, lit, symbol)) return false;
        if (symbol < 256) {
            out.push_back(static_cast<uint8_t>(symbol));
        } else if (symbol == 256) {
            return true;
        } else {
            int li = symbol - 257;
            if (li < 0 || li >= 29) return false;
            uint32_t extra;
            if (!br.read_bits(LENGTH_EXTRA[li], extra)) return false;
            uint32_t length = static_cast<uint32_t>(LENGTH_BASE[li]) + extra;
            int dsym;
            if (!decode_symbol(br, dist, dsym)) return false;
            if (dsym < 0 || dsym >= 30) return false;
            if (!br.read_bits(DIST_EXTRA[dsym], extra)) return false;
            uint32_t distance = static_cast<uint32_t>(DIST_BASE[dsym]) + extra;
            if (distance == 0 || distance > out.size()) return false;
            for (uint32_t k = 0; k < length; k++) {
                out.push_back(out[out.size() - distance]);
            }
        }
    }
}

// Inflates a single deflate block using dynamic Huffman tables.
bool dynamic_huffman_block(BitReader& br, std::vector<uint8_t>& out) {
    uint32_t hlit, hdist, hclen;
    if (!br.read_bits(5, hlit) || !br.read_bits(5, hdist) || !br.read_bits(4, hclen)) return false;
    hlit += 257;
    hdist += 1;
    hclen += 4;

    const uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    std::vector<uint8_t> cl_len(19, 0);
    for (uint32_t i = 0; i < hclen; i++) {
        uint32_t v;
        if (!br.read_bits(3, v)) return false;
        cl_len[order[i]] = static_cast<uint8_t>(v);
    }
    HuffTable cl;
    if (!build_huffman(cl_len, cl)) return false;

    std::vector<uint8_t> lengths;
    lengths.reserve(hlit + hdist);
    while (lengths.size() < hlit + hdist) {
        int symbol;
        if (!decode_symbol(br, cl, symbol)) return false;
        if (symbol < 16) {
            lengths.push_back(static_cast<uint8_t>(symbol));
        } else if (symbol == 16) {
            uint32_t rep;
            if (!br.read_bits(2, rep)) return false;
            if (lengths.empty()) return false;
            uint8_t prev = lengths.back();
            for (uint32_t k = 0; k < rep + 3; k++) lengths.push_back(prev);
        } else if (symbol == 17) {
            uint32_t rep;
            if (!br.read_bits(3, rep)) return false;
            for (uint32_t k = 0; k < rep + 3; k++) lengths.push_back(0);
        } else if (symbol == 18) {
            uint32_t rep;
            if (!br.read_bits(7, rep)) return false;
            for (uint32_t k = 0; k < rep + 11; k++) lengths.push_back(0);
        } else {
            return false;
        }
    }
    if (lengths.size() < hlit + hdist) return false;
    lengths.resize(hlit + hdist);

    std::vector<uint8_t> lit_len(lengths.begin(), lengths.begin() + static_cast<std::ptrdiff_t>(hlit));
    std::vector<uint8_t> dist_len(lengths.begin() + static_cast<std::ptrdiff_t>(hlit), lengths.end());
    if (lit_len.size() != hlit || dist_len.size() != hdist) return false;

    HuffTable lit, dist;
    if (!build_huffman(lit_len, lit)) return false;
    if (!build_huffman(dist_len, dist)) return false;

    while (true) {
        int symbol;
        if (!decode_symbol(br, lit, symbol)) return false;
        if (symbol < 256) {
            out.push_back(static_cast<uint8_t>(symbol));
        } else if (symbol == 256) {
            return true;
        } else {
            int li = symbol - 257;
            if (li < 0 || li >= 29) return false;
            uint32_t extra;
            if (!br.read_bits(LENGTH_EXTRA[li], extra)) return false;
            uint32_t length = static_cast<uint32_t>(LENGTH_BASE[li]) + extra;
            int dsym;
            if (!decode_symbol(br, dist, dsym)) return false;
            if (dsym < 0 || dsym >= 30) return false;
            if (!br.read_bits(DIST_EXTRA[dsym], extra)) return false;
            uint32_t distance = static_cast<uint32_t>(DIST_BASE[dsym]) + extra;
            if (distance == 0 || distance > out.size()) return false;
            for (uint32_t k = 0; k < length; k++) {
                out.push_back(out[out.size() - distance]);
            }
        }
    }
}

// Inflates a raw deflate stream (RFC 1951) into `out`.
bool inflate_raw(const uint8_t* data, size_t size, std::vector<uint8_t>& out) {
    BitReader br{data, size, 0};
    bool final = false;
    while (!final) {
        int bfinal;
        if (!br.read_bit(bfinal)) return false;
        final = bfinal != 0;
        uint32_t bt;
        if (!br.read_bits(2, bt)) return false;
        if (bt == 0) {
            br.align_to_byte();
            if (br.bit_pos / 8 + 4 > size) return false;
            size_t off = br.bit_pos / 8;
            uint32_t len = static_cast<uint32_t>(data[off]) | (static_cast<uint32_t>(data[off + 1]) << 8);
            uint32_t nlen = static_cast<uint32_t>(data[off + 2]) | (static_cast<uint32_t>(data[off + 3]) << 8);
            if ((len ^ 0xFFFF) != nlen) return false;
            if (off + 4 + len > size) return false;
            out.insert(out.end(), data + off + 4, data + off + 4 + len);
            br.bit_pos = (off + 4 + len) * 8;
        } else if (bt == 1) {
            if (!fixed_huffman_block(br, out)) return false;
        } else if (bt == 2) {
            if (!dynamic_huffman_block(br, out)) return false;
        } else {
            return false;
        }
    }
    return true;
}

// Inflates a zlib-wrapped stream (RFC 1950 + 1951).
bool zlib_inflate(const std::vector<uint8_t>& src, std::vector<uint8_t>& out) {
    if (src.size() < 2) return false;
    uint32_t cmf = src[0];
    uint32_t flg = src[1];
    if ((cmf & 0x0F) != 8) return false;
    if (((cmf << 8) | flg) % 31 != 0) return false;
    if (flg & 0x20) return false;  // preset dictionary not supported
    return inflate_raw(src.data() + 2, src.size() - 2, out);
}

uint32_t read_u32_le(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) | (static_cast<uint32_t>(b[off + 3]) << 24);
}

uint16_t read_u16_le(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint16_t>(b[off]) | (static_cast<uint16_t>(b[off + 1]) << 8);
}

// Extracts every entry of a ZIP archive into `dest_dir` (UTF-8 path).
bool extract_zip_archive(const std::string& archive_path, const std::string& dest_dir) {
    auto bytes = read_file(archive_path);
    if (!bytes || bytes->size() < 22) return false;
    const std::vector<uint8_t>& b = *bytes;

    // Locate the End of Central Directory record.
    size_t eocd = std::string::npos;
    for (size_t i = b.size() - 22 + 1; i > 0; i--) {
        size_t idx = i - 1;
        if (b[idx] == 0x50 && b[idx + 1] == 0x4B && b[idx + 2] == 0x05 && b[idx + 3] == 0x06) {
            eocd = idx;
            break;
        }
    }
    if (eocd == std::string::npos) return false;
    uint16_t entry_count = read_u16_le(b, eocd + 10);
    uint32_t cd_offset = read_u32_le(b, eocd + 16);

    size_t pos = cd_offset;
    for (uint16_t i = 0; i < entry_count; i++) {
        if (pos + 46 > b.size() || b[pos] != 0x50 || b[pos + 1] != 0x4B || b[pos + 2] != 0x01 ||
            b[pos + 3] != 0x02) {
            return false;
        }
        uint16_t method = read_u16_le(b, pos + 10);
        uint32_t comp_size = read_u32_le(b, pos + 20);
        uint32_t uncomp_size = read_u32_le(b, pos + 24);
        uint16_t name_len = read_u16_le(b, pos + 28);
        uint16_t extra_len = read_u16_le(b, pos + 30);
        uint16_t comment_len = read_u16_le(b, pos + 32);
        uint32_t local_offset = read_u32_le(b, pos + 42);
        std::string name(reinterpret_cast<const char*>(b.data() + pos + 46), name_len);

        // Read the local header to find the compressed data.
        size_t lh = local_offset;
        if (lh + 30 > b.size() || b[lh] != 0x50 || b[lh + 1] != 0x4B || b[lh + 2] != 0x03 ||
            b[lh + 3] != 0x04) {
            return false;
        }
        uint16_t l_name_len = read_u16_le(b, lh + 26);
        uint16_t l_extra_len = read_u16_le(b, lh + 28);
        size_t data_start = lh + 30 + l_name_len + l_extra_len;
        if (data_start + comp_size > b.size()) return false;

        std::vector<uint8_t> content;
        if (method == 0) {
            content.assign(b.begin() + static_cast<std::ptrdiff_t>(data_start),
                           b.begin() + static_cast<std::ptrdiff_t>(data_start + comp_size));
        } else if (method == 8) {
            std::vector<uint8_t> comp(b.begin() + static_cast<std::ptrdiff_t>(data_start),
                                      b.begin() + static_cast<std::ptrdiff_t>(data_start + comp_size));
            if (!zlib_inflate(comp, content)) return false;
        } else {
            return false;  // unsupported compression method
        }
        if (content.size() != uncomp_size) return false;

        if (!name.empty() && name.back() == '/') {
            continue;  // directory entry
        }
        std::string out_path = join_path(dest_dir, name);
        // Prevent path traversal.
        {
            std::string norm = out_path;
            std::replace(norm.begin(), norm.end(), '/', '\\');
            // Reject any component that escapes the destination root.
            if (norm.find("..\\") != std::string::npos || norm.rfind("\\..", 0) == 0) return false;
        }
        size_t slash = out_path.find_last_of("/\\");
        if (slash != std::string::npos) {
            if (!ensure_dir(out_path.substr(0, slash))) return false;
        }
        if (!write_file(out_path, content)) return false;
        pos += 46 + name_len + extra_len + comment_len;
    }
    return true;
}

// ---------------------------------------------------------------------------
// PE parsing (mirrors fenxiang_core::auth)
// ---------------------------------------------------------------------------

struct SectionInfo {
    std::string name;
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t pointer_to_raw_data = 0;
    uint32_t size_of_raw_data = 0;
};

std::vector<SectionInfo> parse_sections(const std::vector<uint8_t>& pe) {
    if (pe.size() < 0x40 || pe[0] != 'M' || pe[1] != 'Z') {
        throw AuthError(AuthError::Kind::Format, "Not a PE image (missing MZ header).");
    }
    int32_t pe_offset =
        static_cast<int32_t>(pe[0x3C]) | (static_cast<int32_t>(pe[0x3D]) << 8) |
        (static_cast<int32_t>(pe[0x3E]) << 16) | (static_cast<int32_t>(pe[0x3F]) << 24);
    if (pe_offset < 0 || static_cast<size_t>(pe_offset) + 4 + 20 > pe.size()) {
        throw AuthError(AuthError::Kind::Format, "Invalid PE header offset.");
    }
    size_t off = static_cast<size_t>(pe_offset);
    if (pe[off] != 'P' || pe[off + 1] != 'E' || pe[off + 2] != 0 || pe[off + 3] != 0) {
        throw AuthError(AuthError::Kind::Format, "Not a PE image (missing PE signature).");
    }
    size_t coff = off + 4;
    uint16_t number_of_sections = static_cast<uint16_t>(pe[coff + 2]) |
                                  (static_cast<uint16_t>(pe[coff + 3]) << 8);
    uint16_t size_of_optional_header = static_cast<uint16_t>(pe[coff + 16]) |
                                       (static_cast<uint16_t>(pe[coff + 17]) << 8);
    size_t optional = coff + 20;
    if (optional + 2 > pe.size()) {
        throw AuthError(AuthError::Kind::Format, "Truncated optional header.");
    }
    uint16_t magic = static_cast<uint16_t>(pe[optional]) | (static_cast<uint16_t>(pe[optional + 1]) << 8);
    if (magic != 0x20B) {
        throw AuthError(AuthError::Kind::Format, "Not a PE32+ (PE64) image.");
    }
    size_t section_table = optional + size_of_optional_header;
    if (number_of_sections == 0) {
        throw AuthError(AuthError::Kind::Format, "PE image has no sections.");
    }
    std::vector<SectionInfo> sections;
    for (size_t i = 0; i < number_of_sections; i++) {
        size_t s = section_table + i * 40;
        if (s + 40 > pe.size()) {
            throw AuthError(AuthError::Kind::Format, "Truncated section table.");
        }
        size_t name_len = 0;
        while (name_len < 8 && pe[s + name_len] != 0) name_len++;
        SectionInfo info;
        info.name.assign(reinterpret_cast<const char*>(pe.data() + s), name_len);
        info.virtual_size = read_u32_le(pe, s + 8);
        info.virtual_address = read_u32_le(pe, s + 12);
        info.size_of_raw_data = read_u32_le(pe, s + 16);
        info.pointer_to_raw_data = read_u32_le(pe, s + 20);
        sections.push_back(std::move(info));
    }
    return sections;
}

const SectionInfo& find_section(const std::vector<SectionInfo>& sections, const std::string& name) {
    for (const auto& s : sections) {
        if (s.name == name) return s;
    }
    throw AuthError(AuthError::Kind::Format, "Required PE section " + name + " not found.");
}

std::optional<std::pair<size_t, size_t>> raw_data_range(const SectionInfo& section, size_t pe_len) {
    if (section.size_of_raw_data == 0 || section.pointer_to_raw_data >= pe_len) return std::nullopt;
    size_t start = section.pointer_to_raw_data;
    size_t end = static_cast<size_t>(
        std::min<uint64_t>(static_cast<uint64_t>(section.pointer_to_raw_data) +
                               section.size_of_raw_data,
                           static_cast<uint64_t>(pe_len)));
    if (end <= start) return std::nullopt;
    return std::pair<size_t, size_t>{start, end};
}

bool is_base64_char(uint8_t v) {
    return (v >= 'A' && v <= 'Z') || (v >= 'a' && v <= 'z') || (v >= '0' && v <= '9') || v == '+' ||
           v == '/';
}

std::vector<uint8_t> extract_base_key(const std::vector<uint8_t>& pe, const SectionInfo& rdata) {
    auto range = raw_data_range(rdata, pe.size());
    if (!range) {
        throw AuthError(AuthError::Kind::Format, "The .rdata section has no raw data.");
    }
    std::vector<std::vector<uint8_t>> hits;
    for (size_t index = range->first; index + 24 <= range->second; index++) {
        if (index != range->first && pe[index - 1] != 0) continue;
        size_t after = index + 24;
        if (after >= range->second || pe[after] != 0) continue;
        bool ok = true;
        for (size_t off = 0; off < 22; off++) {
            if (!is_base64_char(pe[index + off])) {
                ok = false;
                break;
            }
        }
        if (!ok) continue;
        if (pe[index + 22] != '=' || pe[index + 23] != '=') continue;
        std::string candidate(reinterpret_cast<const char*>(pe.data() + index), 24);
        auto decoded = base64_decode(candidate);
        if (!decoded) continue;
        if (decoded->size() != AuthKeyLoader::KEY_LENGTH ||
            std::all_of(decoded->begin(), decoded->end(), [](uint8_t x) { return x == 0; })) {
            continue;
        }
        hits.push_back(std::move(*decoded));
        index += 23;
    }
    if (hits.size() != 1) {
        throw AuthError(AuthError::Kind::Format,
                        "Expected exactly one Base64 BaseKey literal in .rdata, found " +
                            std::to_string(hits.size()) + ".");
    }
    return hits[0];
}

std::vector<std::pair<uint32_t, std::vector<uint8_t>>> extract_seed_candidates(
    const std::vector<uint8_t>& pe, const SectionInfo& data) {
    auto range = raw_data_range(data, pe.size());
    if (!range) {
        throw AuthError(AuthError::Kind::Format, "The .data section has no raw data.");
    }
    std::vector<std::pair<uint32_t, std::vector<uint8_t>>> candidates;
    for (size_t index = range->first; index + 32 <= range->second; index++) {
        if (index != range->first && pe[index - 1] != 0) continue;
        size_t after = index + 32;
        if (after >= range->second || pe[after] != 0) continue;
        bool ok = true;
        for (size_t off = 0; off < 32; off++) {
            uint8_t v = pe[index + off];
            if (!((v >= '0' && v <= '9') || (v >= 'A' && v <= 'F'))) {
                ok = false;
                break;
            }
        }
        if (!ok) continue;
        std::string s(reinterpret_cast<const char*>(pe.data() + index), 32);
        auto bytes = hex_decode(s);
        if (!bytes) throw AuthError(AuthError::Kind::Format, "invalid hex");
        uint32_t rva = data.virtual_address + static_cast<uint32_t>(index - range->first);
        candidates.emplace_back(rva, std::move(*bytes));
        index += 31;
    }
    return candidates;
}

std::pair<std::vector<uint8_t>, std::vector<uint8_t>> order_seeds(
    const std::vector<uint8_t>& pe, const SectionInfo& text,
    const std::vector<std::pair<uint32_t, std::vector<uint8_t>>>& candidates) {
    if (candidates.size() < 2) {
        throw AuthError(AuthError::Kind::Format,
                        "Fewer than two 32-character seed candidates were found in .data.");
    }
    auto range = raw_data_range(text, pe.size());
    if (!range) {
        throw AuthError(AuthError::Kind::Format, "The .text section has no raw data.");
    }
    std::vector<int> position_by_candidate(candidates.size(), -1);
    for (size_t index = range->first; index + 7 <= range->second; index++) {
        if (pe[index] != 0x0F || pe[index + 1] != 0x10 || pe[index + 2] != 0x05) continue;
        int32_t disp = static_cast<int32_t>(pe[index + 3]) | (static_cast<int32_t>(pe[index + 4]) << 8) |
                       (static_cast<int32_t>(pe[index + 5]) << 16) | (static_cast<int32_t>(pe[index + 6]) << 24);
        uint32_t instruction_rva = text.virtual_address + static_cast<uint32_t>(index - range->first);
        int64_t target = static_cast<int64_t>(instruction_rva) + 7 + disp;
        if (target < 0 || target > static_cast<int64_t>(UINT32_MAX)) continue;
        uint32_t target_rva = static_cast<uint32_t>(target);
        for (size_t ci = 0; ci < candidates.size(); ci++) {
            if (candidates[ci].first != target_rva) continue;
            if (position_by_candidate[ci] < 0 ||
                static_cast<int>(index - range->first) < position_by_candidate[ci]) {
                position_by_candidate[ci] = static_cast<int>(index - range->first);
            }
            break;
        }
    }
    std::vector<std::pair<size_t, int>> ordered;
    for (size_t ci = 0; ci < position_by_candidate.size(); ci++) {
        if (position_by_candidate[ci] >= 0) ordered.emplace_back(ci, position_by_candidate[ci]);
    }
    std::sort(ordered.begin(), ordered.end(),
              [](const auto& a, const auto& b) { return a.second < b.second; });
    for (size_t i = 1; i < ordered.size(); i++) {
        const auto& first = ordered[i - 1];
        const auto& second = ordered[i];
        if (second.second > first.second && second.second - first.second <= 256 &&
            first.first != second.first) {
            return {candidates[first.first].second, candidates[second.first].second};
        }
    }
    throw AuthError(AuthError::Kind::Format,
                    "Could not determine the Seed1/Seed2 load order from the .text section.");
}

// ---------------------------------------------------------------------------
// Directory enumeration
// ---------------------------------------------------------------------------

void enumerate_files_bounded(const std::string& dir, size_t depth, size_t max_depth,
                             std::vector<std::string>& results) {
    std::wstring w = wide_from_utf8(dir);
    std::error_code ec;
    std::filesystem::directory_iterator it(std::filesystem::path(w), ec);
    std::filesystem::directory_iterator end;
    if (ec) return;
    std::vector<std::string> subdirs;
    for (; it != end; it.increment(ec)) {
        if (ec) break;
        auto path = it->path();
        std::error_code mec;
        auto status = it->symlink_status(mec);
        if (mec) continue;
        if (std::filesystem::is_symlink(status)) continue;
        if (status.type() == std::filesystem::file_type::directory) {
            if (depth < max_depth) subdirs.push_back(path.string());
        } else if (status.type() == std::filesystem::file_type::regular) {
            results.push_back(path.string());
        }
    }
    for (const auto& sub : subdirs) {
        enumerate_files_bounded(sub, depth + 1, max_depth, results);
    }
}

std::string file_extension(const std::string& path) {
    size_t slash = path.find_last_of("/\\");
    size_t dot = path.find_last_of('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) return "";
    return ascii_lower(path.substr(dot + 1));
}

std::string file_stem(const std::string& path) {
    size_t slash = path.find_last_of("/\\");
    size_t base = (slash == std::string::npos) ? 0 : slash + 1;
    size_t dot = path.find_last_of('.');
    if (dot == std::string::npos || dot < base) return path.substr(base);
    return path.substr(base, dot - base);
}

bool is_parseable_key_file(const std::string& path) {
    auto bytes = read_file(path);
    if (!bytes) return false;
    std::string text(bytes->begin(), bytes->end());
    return read_ini_value(text, "Nearby", "Auth3").has_value();
}

std::vector<uint8_t> parse_extract_auth3(const std::string& text) {
    auto value = read_ini_value(text, "Nearby", "Auth3");
    if (!value) {
        throw AuthError(AuthError::Kind::Format,
                        "The key file is missing a [Nearby] Auth3 value.");
    }
    auto seed = decode_auth3_compatible(trim(*value));
    if (!seed) {
        throw AuthError(AuthError::Kind::Format,
                        "Auth3 must be an outer hex string that decodes to a hex seed.");
    }
    if (seed->size() != AuthKeyLoader::KEY_LENGTH) {
        throw AuthError(AuthError::Kind::Format,
                        "Auth3 must decode to exactly " + std::to_string(AuthKeyLoader::KEY_LENGTH) + " bytes.");
    }
    if (std::all_of(seed->begin(), seed->end(), [](uint8_t b) { return b == 0; })) {
        throw AuthError(AuthError::Kind::Format, "Auth3 must not be all zero.");
    }
    return *seed;
}

std::vector<uint8_t> parse_auth3(const std::optional<std::string>& value) {
    if (!value) {
        throw AuthError(AuthError::Kind::Format, INVALID_AUTH3_MESSAGE);
    }
    auto seed = decode_auth3_compatible(*value);
    if (!seed) {
        throw AuthError(AuthError::Kind::Format, INVALID_AUTH3_MESSAGE);
    }
    return *seed;
}

std::string absolute_path(const std::string& path) {
    std::error_code ec;
    auto abs = std::filesystem::absolute(std::filesystem::path(wide_from_utf8(path)), ec);
    if (ec) return path;
    return abs.string();
}

bool same_path_ignore_case(const std::string& a, const std::string& b) {
    return ascii_lower(a) == ascii_lower(b);
}

}  // namespace

// ---------------------------------------------------------------------------
// AuthKeyBundle
// ---------------------------------------------------------------------------

AuthKeyBundle AuthKeyBundle::create(std::vector<uint8_t> auth3, std::vector<uint8_t> seed1,
                                    std::vector<uint8_t> seed2, std::vector<uint8_t> base_key) {
    AuthKeyBundle b;
    b.auth3 = validate_block(std::move(auth3), "auth3");
    b.seed1 = validate_block(std::move(seed1), "seed1");
    b.seed2 = validate_block(std::move(seed2), "seed2");
    b.base_key = validate_block(std::move(base_key), "baseKey");
    return b;
}

// ---------------------------------------------------------------------------
// AuthKeyLoader
// ---------------------------------------------------------------------------

AuthKeyBundle AuthKeyLoader::load_key_bundle(const std::string& path) {
    if (trim(path).empty()) {
        throw AuthError(AuthError::Kind::Argument, "path must not be blank");
    }
    auto bytes = read_file(path);
    if (!bytes) {
        throw AuthError(AuthError::Kind::Format, INVALID_KEY_FILE_MESSAGE);
    }
    std::string text(bytes->begin(), bytes->end());

    auto auth3 = parse_auth3(read_ini_value(text, "Nearby", "Auth3"));
    auto seed1 = parse_seed(read_ini_value(text, "Nearby", "Seed1"), "Seed1");
    auto seed2 = parse_seed(read_ini_value(text, "Nearby", "Seed2"), "Seed2");
    auto base_key = parse_seed(read_ini_value(text, "Nearby", "BaseKey"), "BaseKey");
    return AuthKeyBundle::create(std::move(auth3), std::move(seed1), std::move(seed2),
                                 std::move(base_key));
}

std::string AuthKeyLoader::default_app_data_dir() {
    return join_path(get_env(L"LOCALAPPDATA").value_or(std::string()), "Fenxiang");
}

std::string AuthKeyLoader::save_key_bundle(const AuthKeyBundle& bundle,
                                           const std::optional<std::string>& app_data_dir) {
    std::string dir = (app_data_dir && !trim(*app_data_dir).empty())
                          ? *app_data_dir
                          : SharedDataPaths::default_program_data_dir();
    std::string auth_dir = join_path(dir, "auth");
    if (!ensure_dir(auth_dir)) {
        throw AuthError(AuthError::Kind::Io, "Failed to create auth directory.");
    }
    std::string target = join_path(auth_dir, "share.key");

    std::string inner_hex = hex_encode_upper(bundle.auth3);
    std::string outer_hex = hex_encode_upper(std::vector<uint8_t>(inner_hex.begin(), inner_hex.end()));
    std::string content = "[Nearby]\r\n";
    content += "Auth3=" + outer_hex + "\r\n";
    content += "Seed1=" + hex_encode_upper(bundle.seed1) + "\r\n";
    content += "Seed2=" + hex_encode_upper(bundle.seed2) + "\r\n";
    content += "BaseKey=" + hex_encode_upper(bundle.base_key) + "\r\n";

    std::vector<uint8_t> data(content.begin(), content.end());
    if (!write_atomic(target, data)) {
        throw AuthError(AuthError::Kind::Io, "Failed to write key file.");
    }
    // Round-trip validation.
    (void)load_key_bundle(target);
    return absolute_path(target);
}

std::string AuthKeyLoader::import_key_file(const std::string& source_path,
                                           const std::optional<std::string>& app_data_dir) {
    if (trim(source_path).empty()) {
        throw AuthError(AuthError::Kind::Argument, "sourcePath must not be blank");
    }
    (void)load_key_bundle(source_path);

    std::string dir = (app_data_dir && !trim(*app_data_dir).empty())
                          ? *app_data_dir
                          : default_app_data_dir();
    std::string auth_dir = join_path(dir, "auth");
    if (!ensure_dir(auth_dir)) {
        throw AuthError(AuthError::Kind::Io, "Failed to create auth directory.");
    }
    std::string target = join_path(auth_dir, "share.key");

    std::string source_full = absolute_path(source_path);
    std::string target_full = absolute_path(target);
    if (same_path_ignore_case(source_full, target_full)) return target_full;

    auto bytes = read_file(source_path);
    if (!bytes) throw AuthError(AuthError::Kind::Io, "Failed to read source key file.");
    if (!write_atomic(target, *bytes)) {
        throw AuthError(AuthError::Kind::Io, "Failed to copy key file.");
    }
    return target_full;
}

bool AuthKeyLoader::exists(const std::string& path) {
    return !trim(path).empty() && file_exists(path);
}

bool AuthKeyLoader::has_key(const std::optional<std::string>& app_data_dir) {
    std::string dir = (app_data_dir && !trim(*app_data_dir).empty())
                          ? *app_data_dir
                          : default_app_data_dir();
    std::string target = join_path(join_path(dir, "auth"), "share.key");
    if (!file_exists(target)) return false;
    try {
        (void)load_key_bundle(target);
        return true;
    } catch (const AuthError&) {
        return false;
    }
}

std::optional<std::vector<uint8_t>> AuthKeyLoader::parse_auth3_hex(const std::string& value) {
    auto out = hex_decode(trim(value));
    if (!out || out->size() != KEY_LENGTH) return std::nullopt;
    if (std::all_of(out->begin(), out->end(), [](uint8_t b) { return b == 0; })) return std::nullopt;
    return out;
}

std::optional<std::vector<uint8_t>> AuthKeyLoader::parse_auth3_base64(const std::string& value) {
    auto out = base64_decode(trim(value));
    if (!out || out->size() != KEY_LENGTH) return std::nullopt;
    if (std::all_of(out->begin(), out->end(), [](uint8_t b) { return b == 0; })) return std::nullopt;
    return out;
}

std::optional<std::vector<uint8_t>> AuthKeyLoader::parse_auth3_compatible(const std::string& value) {
    auto out = decode_auth3_compatible(trim(value));
    if (!out || out->size() != KEY_LENGTH) return std::nullopt;
    if (std::all_of(out->begin(), out->end(), [](uint8_t b) { return b == 0; })) return std::nullopt;
    return out;
}

// ---------------------------------------------------------------------------
// LocalKeyExtractor
// ---------------------------------------------------------------------------

LocalKeyExtractor::Derivation LocalKeyExtractor::extract_derivation_from_pe64(
    const std::vector<uint8_t>& pe_bytes) {
    auto sections = parse_sections(pe_bytes);
    const SectionInfo& text = find_section(sections, ".text");
    const SectionInfo& rdata = find_section(sections, ".rdata");
    const SectionInfo& data = find_section(sections, ".data");

    auto base_key = extract_base_key(pe_bytes, rdata);
    auto candidates = extract_seed_candidates(pe_bytes, data);
    auto seeds = order_seeds(pe_bytes, text, candidates);
    return Derivation{seeds.first, seeds.second, base_key};
}

AuthKeyBundle LocalKeyExtractor::extract_from_files(const std::string& key_file_path,
                                                    const std::string& nearby_dll_path) {
    if (trim(key_file_path).empty()) {
        throw AuthError(AuthError::Kind::Argument, "keyFilePath must not be blank");
    }
    if (trim(nearby_dll_path).empty()) {
        throw AuthError(AuthError::Kind::Argument, "nearbyDllPath must not be blank");
    }
    auto key_bytes = read_file(key_file_path);
    if (!key_bytes) {
        throw AuthError(AuthError::Kind::Format, "Cannot read the key file.");
    }
    std::string text(key_bytes->begin(), key_bytes->end());
    auto auth3 = parse_extract_auth3(text);
    auto pe = read_file(nearby_dll_path);
    if (!pe) {
        throw AuthError(AuthError::Kind::Io, "Cannot read the nearby DLL.");
    }
    auto derivation = extract_derivation_from_pe64(*pe);
    return AuthKeyBundle::create(std::move(auth3), std::move(derivation.seed1),
                                 std::move(derivation.seed2), std::move(derivation.base_key));
}

AuthKeyBundle LocalKeyExtractor::extract_from_directory(const std::string& directory_path) {
    if (trim(directory_path).empty()) {
        throw AuthError(AuthError::Kind::Argument, "directoryPath must not be blank");
    }
    if (!is_dir(directory_path)) {
        throw AuthError(AuthError::Kind::Format, "The selected directory does not exist.");
    }
    std::vector<std::string> files;
    enumerate_files_bounded(directory_path, 0, 4, files);

    std::vector<std::string> components;
    std::vector<std::string> key_files;
    for (const auto& p : files) {
        if (file_extension(p) == "dll" && ascii_lower(file_stem(p)) == "nearby") {
            components.push_back(p);
        }
        if (file_extension(p) == "key" && is_parseable_key_file(p)) {
            key_files.push_back(p);
        }
    }
    std::sort(components.begin(), components.end(), [](const auto& a, const auto& b) {
        return ascii_lower(a) < ascii_lower(b);
    });
    std::sort(key_files.begin(), key_files.end(), [](const auto& a, const auto& b) {
        return ascii_lower(a) < ascii_lower(b);
    });

    if (components.empty()) {
        throw AuthError(AuthError::Kind::Format,
                        "No companion native component (Nearby.dll) found in the directory.");
    }
    if (key_files.empty()) {
        throw AuthError(AuthError::Kind::Format,
                        "No .key file with a parseable [Nearby] Auth3 value found in the directory.");
    }
    for (const auto& component : components) {
        for (const auto& key_file : key_files) {
            try {
                return extract_from_files(key_file, component);
            } catch (const AuthError&) {
                // Try the next combination.
            }
        }
    }
    throw AuthError(AuthError::Kind::Format,
                    "Could not extract a key bundle from the selected directory.");
}

std::string LocalKeyExtractor::write_key_bundle_file(
    const AuthKeyBundle& bundle, const std::optional<std::string>& app_data_dir) {
    return AuthKeyLoader::save_key_bundle(bundle, app_data_dir);
}

std::string LocalKeyExtractor::import_from_directory(
    const std::string& directory_path, const std::optional<std::string>& app_data_dir) {
    auto bundle = extract_from_directory(directory_path);
    return write_key_bundle_file(bundle, app_data_dir);
}

std::string LocalKeyExtractor::import_from_archive_or_installer(
    const std::string& archive_path, const std::optional<std::string>& app_data_dir) {
    if (trim(archive_path).empty()) {
        throw AuthError(AuthError::Kind::Argument, "archivePath must not be blank");
    }
    if (!path_is_file(archive_path)) {
        throw AuthError(AuthError::Kind::Format, "所选安装包或压缩包不存在。");
    }
    std::string ext = file_extension(archive_path);
    std::string temp_dir = join_path(temp_dir_utf8(), "fenxiang-extract-" + random_hex_token(16));
    if (!ensure_dir(temp_dir)) {
        throw AuthError(AuthError::Kind::Io, "Failed to create temporary extraction directory.");
    }

    try {
        if (ext == "zip") {
            if (!extract_zip_archive(archive_path, temp_dir)) {
                throw AuthError(AuthError::Kind::Format, "zip: 解压失败");
            }
        } else {
            // Use an installed archiver for EXE / 7z and friends.
            std::string archive_quoted = "\"" + archive_path + "\"";
            std::string out_quoted = "\"-o" + temp_dir + "\"";
            auto seven = find_executable("7z.exe", seven_zip_known_paths());
            if (seven) {
                if (run_archiver(*seven,
                                 {"e", "-y", "-r", out_quoted, archive_quoted, "*.key", "*Nearby.dll"},
                                 120000) ||
                    run_archiver(*seven, {"x", "-y", out_quoted, archive_quoted}, 120000)) {
                    // ok
                } else {
                    throw AuthError(AuthError::Kind::ArchiverNotFound,
                                    "未检测到 7-Zip 等解压工具，请先安装 7-Zip 后再拖入安装包，或手动解压后直接将文件夹拖入本窗口。");
                }
            } else {
                std::string pf = get_env(L"ProgramFiles").value_or(std::string());
                auto bandizip = find_executable("bz.exe", {join_path(join_path(pf, "Bandizip"), "bz.exe")});
                if (bandizip &&
                    run_archiver(*bandizip, {"x", "-y", "\"-o:" + temp_dir + "\"", archive_quoted},
                                 120000)) {
                    // ok
                } else {
                    auto winrar = find_executable("WinRAR.exe", winrar_known_paths());
                    if (winrar &&
                        run_archiver(*winrar,
                                     {"e", "-y", archive_quoted, "*.key", "*Nearby.dll",
                                      "\"" + temp_dir + "\\"},
                                     120000)) {
                        // ok
                    } else if (ext == "7z") {
                        std::string tar = join_path(system_directory(), "tar.exe");
                        if (path_is_file(tar) &&
                            run_archiver(tar, {"-xf", archive_quoted, "-C", "\"" + temp_dir + "\""},
                                         120000)) {
                            // ok
                        } else {
                            throw AuthError(AuthError::Kind::ArchiverNotFound,
                                            "未检测到 7-Zip 等解压工具，请先安装 7-Zip 后再拖入安装包，或手动解压后直接将文件夹拖入本窗口。");
                        }
                    } else {
                        throw AuthError(AuthError::Kind::ArchiverNotFound,
                                        "未检测到 7-Zip 等解压工具，请先安装 7-Zip 后再拖入安装包，或手动解压后直接将文件夹拖入本窗口。");
                    }
                }
            }
        }
        auto written = import_from_directory(temp_dir, app_data_dir);
        delete_directory_recursive(temp_dir);
        return written;
    } catch (...) {
        delete_directory_recursive(temp_dir);
        throw;
    }
}

KeyExtractionOutcome LocalKeyExtractor::extract_to_share_key(
    const std::string& source_path, const std::optional<std::string>& app_data_dir) {
    KeyExtractionOutcome outcome;
    try {
        std::string written;
        if (is_dir(source_path)) {
            written = import_from_directory(source_path, app_data_dir);
        } else {
            written = import_from_archive_or_installer(source_path, app_data_dir);
        }
        outcome.success = true;
        outcome.key_path = written;
        outcome.message = "已成功提取离线互传密钥";
        return outcome;
    } catch (const AuthError& e) {
        outcome.success = false;
        outcome.message = e.what();
        return outcome;
    } catch (const std::exception& e) {
        outcome.success = false;
        outcome.message = e.what();
        return outcome;
    }
}

}  // namespace fenxiang
