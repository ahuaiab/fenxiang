#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include "starriver_engine_internal.h"
#include "../lan/lan_internal.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace fenxiang {
namespace starriver {

namespace fs = std::filesystem;

std::string format_bytes(int64_t bytes) {
    char buf[64];
    if (bytes >= int64_t{1024} * 1024 * 1024) {
        std::snprintf(buf, sizeof(buf), "%.2f GB",
                      static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
        return buf;
    }
    if (bytes >= int64_t{1024} * 1024) {
        std::snprintf(buf, sizeof(buf), "%.1f MB",
                      static_cast<double>(bytes) / (1024.0 * 1024.0));
        return buf;
    }
    if (bytes >= 1024) {
        std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(bytes) / 1024.0);
        return buf;
    }
    return std::to_string(bytes) + " B";
}

namespace detail {

namespace {

const char* const kGalleryExts[] = {
    "jpg", "jpeg", "png", "gif", "webp", "bmp", "heic", "heif", "dng", "tif", "tiff", "avif",
    "mp4", "mov",  "mkv", "avi", "3gp",  "m4v", "webm", "flv",  "wmv", "mpg", "mpeg", "ts",
};

const char* const kReservedWinNames[] = {
    "CON",  "PRN",  "AUX",  "NUL",  "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3",
    "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
};

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool ascii_iequal(const std::string& a, const std::string& b) {
    return ascii_lower(a) == ascii_lower(b);
}

bool decode_utf8_code_point(const std::string& s, size_t& i, uint32_t& cp) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80) {
        cp = c;
        i += 1;
        return true;
    }
    size_t n = 0;
    uint32_t val = 0;
    if ((c & 0xE0) == 0xC0) {
        n = 2;
        val = c & 0x1F;
    } else if ((c & 0xF0) == 0xE0) {
        n = 3;
        val = c & 0x0F;
    } else if ((c & 0xF8) == 0xF0) {
        n = 4;
        val = c & 0x07;
    } else {
        return false;
    }
    if (i + n > s.size()) return false;
    for (size_t k = 1; k < n; k++) {
        unsigned char cc = static_cast<unsigned char>(s[i + k]);
        if ((cc & 0xC0) != 0x80) return false;
        val = (val << 6) | (cc & 0x3F);
    }
    cp = val;
    i += n;
    return true;
}

void append_utf8_cp(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

std::string path_extension_trimmed(const std::string& name) {
    size_t slash = name.find_last_of("/\\");
    std::string base = (slash == std::string::npos) ? name : name.substr(slash + 1);
    size_t dot = base.rfind('.');
    if (dot != std::string::npos && dot + 1 < base.size()) {
        return base.substr(dot + 1);
    }
    return {};
}

std::string sanitize_segment(const std::string& seg) {
    std::string sb;
    sb.reserve(seg.size());
    size_t i = 0;
    while (i < seg.size()) {
        uint32_t cp = 0;
        unsigned char c = static_cast<unsigned char>(seg[i]);
        if (c < 0x80) {
            cp = c;
            i += 1;
            bool bad = (cp < 32) || cp == '<' || cp == '>' || cp == ':' || cp == '"' ||
                       cp == '/' || cp == '\\' || cp == '|' || cp == '?' || cp == '*';
            sb.push_back(bad ? '_' : static_cast<char>(cp));
        } else {
            size_t start = i;
            if (decode_utf8_code_point(seg, i, cp)) {
                sb.append(seg, start, i - start);
            } else {
                sb.push_back('_');
                i += 1;
            }
        }
    }
    std::string clean = fenxiang::lan::detail::trim(sb);
    while (!clean.empty() && clean.back() == '.') clean.pop_back();
    if (clean.empty() || clean == "." || clean == "..") {
        return "received.bin";
    }
    std::string stem = utf8_from_fs_path(fs_path_from_utf8(clean).stem());
    for (const char* res : kReservedWinNames) {
        if (ascii_iequal(stem, res)) {
            clean = "_" + clean;
            break;
        }
    }
    // Truncate to at most 120 Unicode code points.
    size_t cp_count = 0;
    size_t byte_end = 0;
    while (byte_end < clean.size() && cp_count < 120) {
        uint32_t cp = 0;
        size_t next = byte_end;
        if (!decode_utf8_code_point(clean, next, cp)) {
            byte_end += 1;
        } else {
            byte_end = next;
        }
        cp_count++;
    }
    if (byte_end < clean.size()) {
        clean.resize(byte_end);
    }
    return clean;
}

void walk_dir(const fs::path& dir, const std::string& prefix, size_t depth,
              std::vector<OutgoingItem>& list) {
    if (depth > 24 || list.size() >= 4096) return;
    std::error_code ec;
    std::vector<fs::path> files;
    std::vector<fs::path> subdirs;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        const fs::path p = it->path();
        std::error_code fec;
        if (fs::is_regular_file(p, fec)) {
            files.push_back(p);
        } else if (fs::is_directory(p, fec)) {
            subdirs.push_back(p);
        }
    }
    auto ci_less = [](const fs::path& a, const fs::path& b) {
        return ascii_lower(utf8_from_fs_path(a)) < ascii_lower(utf8_from_fs_path(b));
    };
    std::sort(files.begin(), files.end(), ci_less);
    std::sort(subdirs.begin(), subdirs.end(), ci_less);

    for (const fs::path& f : files) {
        if (list.size() >= 4096) return;
        std::string name = utf8_from_fs_path(f.filename());
        std::error_code sec;
        uintmax_t sz = fs::file_size(f, sec);
        OutgoingItem item;
        item.id = static_cast<uint16_t>(list.size() + 1);
        item.name = name;
        item.rel_path = prefix + "/" + name;
        item.full_path = utf8_from_fs_path(f);
        item.size = sec ? 0 : static_cast<int64_t>(sz);
        list.push_back(std::move(item));
    }

    for (const fs::path& sub : subdirs) {
        std::string sn = utf8_from_fs_path(sub.filename());
        walk_dir(sub, prefix + "/" + sn, depth + 1, list);
    }
}

}  // namespace

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int needed = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                       nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed,
                          nullptr, nullptr);
    return out;
}

fs::path fs_path_from_utf8(const std::string& s) {
    return fs::path(utf8_to_wide(s));
}

std::string utf8_from_fs_path(const fs::path& p) {
    return wide_to_utf8(p.wstring());
}

std::string default_computer_name() {
    DWORD len = ::GetEnvironmentVariableW(L"COMPUTERNAME", nullptr, 0);
    if (len == 0) {
        len = ::GetEnvironmentVariableW(L"HOSTNAME", nullptr, 0);
        if (len == 0) return {};
        std::wstring buf(static_cast<size_t>(len), L'\0');
        DWORD got = ::GetEnvironmentVariableW(L"HOSTNAME", buf.data(), len);
        if (got == 0 || got >= len) return {};
        buf.resize(static_cast<size_t>(got));
        return wide_to_utf8(buf);
    }
    std::wstring buf(static_cast<size_t>(len), L'\0');
    DWORD got = ::GetEnvironmentVariableW(L"COMPUTERNAME", buf.data(), len);
    if (got == 0 || got >= len) return {};
    buf.resize(static_cast<size_t>(got));
    return wide_to_utf8(buf);
}

std::vector<uint8_t> random_bytes(size_t n) {
    std::vector<uint8_t> out(n);
    if (n > 0) {
        NTSTATUS st = ::BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(n),
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st != 0) {
            throw cryptographic_error("BCryptGenRandom failed");
        }
    }
    return out;
}

uint64_t random_u64() {
    std::vector<uint8_t> b = random_bytes(8);
    uint64_t v = 0;
    for (size_t i = 0; i < 8; i++) {
        v |= static_cast<uint64_t>(b[i]) << (8 * i);
    }
    return v;
}

std::string random_hex(size_t nbytes) {
    static const char* hex = "0123456789abcdef";
    std::vector<uint8_t> bytes = random_bytes(nbytes);
    std::string out;
    out.reserve(nbytes * 2);
    for (uint8_t b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

std::vector<uint8_t> concat_bytes(const std::vector<std::vector<uint8_t>>& parts) {
    size_t total = 0;
    for (const auto& p : parts) total += p.size();
    std::vector<uint8_t> out;
    out.reserve(total);
    for (const auto& p : parts) {
        out.insert(out.end(), p.begin(), p.end());
    }
    return out;
}

std::vector<uint8_t> ascii_bytes(const std::string& s) {
    std::vector<uint8_t> out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        uint32_t cp = 0;
        if (decode_utf8_code_point(s, i, cp)) {
            out.push_back(cp < 0x80 ? static_cast<uint8_t>(cp) : static_cast<uint8_t>('?'));
        } else {
            out.push_back(static_cast<uint8_t>('?'));
            i += 1;
        }
    }
    return out;
}

std::string ascii_string(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(len);
    for (size_t i = 0; i < len; i++) {
        out.push_back(data[i] < 0x80 ? static_cast<char>(data[i]) : '?');
    }
    return out;
}

std::string ascii_string(const std::vector<uint8_t>& bytes) {
    return ascii_string(bytes.data(), bytes.size());
}

std::string utf8_lossy(const uint8_t* data, size_t len) {
    return std::string(reinterpret_cast<const char*>(data), len);
}

std::string utf8_lossy(const std::vector<uint8_t>& bytes) {
    return utf8_lossy(bytes.data(), bytes.size());
}

const char* cs_bool(bool v) { return v ? "True" : "False"; }

std::string base64_encode(const std::vector<uint8_t>& data) {
    static const char* kTable =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((data.size() + 2) / 3 * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t n = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTable[(n >> 18) & 0x3F]);
        out.push_back(kTable[(n >> 12) & 0x3F]);
        out.push_back(kTable[(n >> 6) & 0x3F]);
        out.push_back(kTable[n & 0x3F]);
        i += 3;
    }
    size_t rem = data.size() - i;
    if (rem == 1) {
        uint32_t n = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(kTable[(n >> 18) & 0x3F]);
        out.push_back(kTable[(n >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        uint32_t n = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(kTable[(n >> 18) & 0x3F]);
        out.push_back(kTable[(n >> 12) & 0x3F]);
        out.push_back(kTable[(n >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

std::vector<uint8_t> base64_decode(const std::string& s) {
    std::vector<uint8_t> values;
    values.reserve(s.size());
    for (unsigned char b : s) {
        if (b == ' ' || b == '\t' || b == '\r' || b == '\n') continue;
        if (b == '=') {
            values.push_back(64);
            continue;
        }
        uint8_t v = 0;
        if (b >= 'A' && b <= 'Z') {
            v = static_cast<uint8_t>(b - 'A');
        } else if (b >= 'a' && b <= 'z') {
            v = static_cast<uint8_t>(b - 'a' + 26);
        } else if (b >= '0' && b <= '9') {
            v = static_cast<uint8_t>(b - '0' + 52);
        } else if (b == '+') {
            v = 62;
        } else if (b == '/') {
            v = 63;
        } else {
            throw format_error("The input is not a valid Base-64 string.");
        }
        values.push_back(v);
    }
    if (values.size() % 4 != 0) {
        throw format_error("The input is not a valid Base-64 string.");
    }
    std::vector<uint8_t> out;
    out.reserve(values.size() / 4 * 3);
    for (size_t i = 0; i < values.size(); i += 4) {
        size_t pad = 0;
        for (size_t k = 0; k < 4; k++) {
            if (values[i + k] == 64) pad++;
        }
        if (pad > 2) {
            throw format_error("The input is not a valid Base-64 string.");
        }
        uint32_t a = values[i];
        uint32_t b = values[i + 1];
        uint32_t c = (values[i + 2] == 64) ? 0u : values[i + 2];
        uint32_t d = (values[i + 3] == 64) ? 0u : values[i + 3];
        if (a >= 64 || b >= 64) {
            throw format_error("The input is not a valid Base-64 string.");
        }
        uint32_t n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push_back(static_cast<uint8_t>((n >> 16) & 0xFF));
        if (pad < 2) out.push_back(static_cast<uint8_t>((n >> 8) & 0xFF));
        if (pad < 1) out.push_back(static_cast<uint8_t>(n & 0xFF));
    }
    return out;
}

const char* dfile_cipher_name(DFileCipher cipher) {
    switch (cipher) {
        case DFileCipher::Clear: return "Clear";
        case DFileCipher::Aes128Gcm: return "Aes128Gcm";
        case DFileCipher::ChaCha20Poly1305: return "ChaCha20Poly1305";
    }
    return "Clear";
}

const char* peer_kind_name(StarRiverPeerKind kind) {
    switch (kind) {
        case StarRiverPeerKind::Harmony: return "Harmony";
        case StarRiverPeerKind::Apple: return "Apple";
    }
    return "Harmony";
}

uint16_t load16be(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t load32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t load64be(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

void store16be(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

std::string json_serialize_string(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 2);
    out.push_back('"');
    size_t i = 0;
    while (i < value.size()) {
        uint32_t cp = 0;
        unsigned char c = static_cast<unsigned char>(value[i]);
        if (c < 0x80) {
            cp = c;
            i += 1;
        } else if (!decode_utf8_code_point(value, i, cp)) {
            cp = 0xFFFD;
            i += 1;
        }
        switch (cp) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (cp == '<' || cp == '>' || cp == '&' || cp == '\'' || cp == '+' ||
                    cp == '`') {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04X", static_cast<unsigned int>(cp));
                    out += buf;
                } else if (cp < 0x20 || cp > 0x7E) {
                    if (cp <= 0xFFFF) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04X",
                                      static_cast<unsigned int>(cp));
                        out += buf;
                    } else {
                        uint32_t v = cp - 0x10000;
                        uint32_t hi = 0xD800 + (v >> 10);
                        uint32_t lo = 0xDC00 + (v & 0x3FF);
                        char buf[16];
                        std::snprintf(buf, sizeof(buf), "\\u%04X\\u%04X", hi, lo);
                        out += buf;
                    }
                } else {
                    out.push_back(static_cast<char>(cp));
                }
        }
    }
    out.push_back('"');
    return out;
}

std::string trim_trailing_nul(const uint8_t* data, size_t len) {
    while (len > 0 && data[len - 1] == 0) {
        len--;
    }
    return std::string(reinterpret_cast<const char*>(data), len);
}

int32_t parse_secure_version(const std::vector<uint8_t>& cap_resp) {
    try {
        Envelope env = open_envelope_with_meta(cap_resp);
        if (env.mode != 0) return 1;
        std::vector<uint8_t> fields = require_tlv(env.body, 3);
        size_t off = 0;
        uint64_t tag = varint_decode(fields, off);
        uint64_t len_u = varint_decode(fields, off);
        if (tag != 1 || len_u > 10 || off + static_cast<size_t>(len_u) > fields.size()) {
            return 1;
        }
        std::string s = ascii_string(fields.data() + off, static_cast<size_t>(len_u));
        std::string trimmed = fenxiang::lan::detail::trim(s);
        if (trimmed.empty()) return 0;
        auto parsed = fenxiang::lan::detail::parse_i64_invariant(trimmed);
        if (!parsed.has_value()) return 0;
        return static_cast<int32_t>(*parsed & 1);
    } catch (...) {
        return 1;
    }
}

std::vector<uint8_t> build_offer_tlv(const std::vector<std::string>& names, int64_t total_bytes,
                                     const std::string& display_name, bool is_apple,
                                     int32_t top_dirs) {
    bool all_gallery = true;
    for (const std::string& n : names) {
        std::string ext = ascii_lower(path_extension_trimmed(n));
        bool match = false;
        for (const char* g : kGalleryExts) {
            if (ext == g) {
                match = true;
                break;
            }
        }
        if (!match) {
            all_gallery = false;
            break;
        }
    }
    const std::string send_type = (top_dirs > 0) ? "4" : (all_gallery ? "0" : "3");

    std::map<std::string, int32_t> hist;
    for (const std::string& n : names) {
        std::string ext = ascii_lower(path_extension_trimmed(n));
        hist[ext] += 1;
    }
    std::string summary;
    if (is_apple) {
        summary = "{  ";
        bool first = true;
        for (const auto& [k, v] : hist) {
            if (!first) summary += ", ";
            first = false;
            if (k.empty()) {
                summary += "\"\": " + std::to_string(v);
            } else {
                summary += "\"." + k + "\" : " + std::to_string(v);
            }
        }
        summary += "}";
    } else {
        summary = "{";
        bool first = true;
        for (const auto& [k, v] : hist) {
            if (!first) summary += ",";
            first = false;
            summary += "\"" + k + "\":" + std::to_string(v);
        }
        summary += "}";
    }

    const std::pair<uint64_t, std::string> pairs[8] = {
        {1, send_type},
        {2, display_name},
        {3, std::to_string(names.size())},
        {4, std::to_string(total_bytes)},
        {5, std::to_string(top_dirs)},
        {6, std::to_string(names.size())},
        {7, summary},
        {16, is_apple ? "1" : "0"},
    };
    std::vector<uint8_t> ms;
    for (const auto& [t, v] : pairs) {
        std::vector<uint8_t> item = tlv_encode(t, std::vector<uint8_t>(v.begin(), v.end()));
        ms.insert(ms.end(), item.begin(), item.end());
    }
    return tlv_encode(7, ms);
}

std::vector<uint8_t> build_tag4_offer(const std::string& local_ip) {
    return tlv_encode(4, concat_bytes({
                             tlv_encode(1, {}),
                             tlv_encode(2, {}),
                             tlv_encode(3, {}),
                             tlv_encode(4, ascii_bytes(local_ip)),
                         }));
}

std::vector<uint8_t> build_tag5_reply(const std::string& local_ip) {
    return tlv_encode(5, concat_bytes({
                             tlv_encode(1, {}),
                             tlv_encode(2, {}),
                             tlv_encode(3, std::vector<uint8_t>{'t', 'r', 'u', 'e'}),
                             tlv_encode(4, ascii_bytes(local_ip)),
                         }));
}

std::vector<uint8_t> build_tag10_addr(const std::string& local_ip) {
    return tlv_encode(10, tlv_encode(1, ascii_bytes(local_ip)));
}

std::string build_meta_info_json(const std::string& display_name, const std::string& node_hex,
                                 bool apple) {
    std::string safe_name = json_serialize_string(display_name);
    if (apple) {
        return "{\"DEVICE_NAME\":" + safe_name + ",\"DEVICE_TYPE_ID\":" +
               std::to_string(DEVICE_TYPE_PC) +
               ",\"FLAG\":100,\"META_AUTH_CAPA\":1,\"META_NODE_ID\":\"" + node_hex +
               "\",\"TOKEN_ID\":"
               "\"0000000000000000000000000000000000000000000000000000000000000001\"}";
    }
    return "{\"DEVICE_NAME\":" + safe_name + ",\"DEVICE_TYPE_ID\":" +
           std::to_string(DEVICE_TYPE_PC) + ",\"META_NODE_ID\":\"" + node_hex +
           "\",\"FLAG\":100}";
}

std::vector<uint8_t> build_byte_handshake(const std::vector<uint8_t>& session_key,
                                          const std::string& identity, const std::string& node_id,
                                          const std::vector<uint8_t>& byte_key,
                                          StarRiverPeerKind kind) {
    const bool apple = (kind == StarRiverPeerKind::Apple);
    const std::string& dev_id = apple ? node_id : identity;
    const std::string cbus =
        apple ? ("IShareSenderBytesSession_" + identity) : "IShareSenderBytesSession";
    const uint32_t tc = apple ? 19u : 0u;
    const uint32_t bt = apple ? 2u : 1u;
    const uint32_t flags = apple ? 0x90u : 0x94u;
    std::string json =
        "{\"CODE\":1,\"API_VERSION\":2,\"BUS_NAME\":\"IShareReceiverBytesSession\","
        "\"CLIENT_BUS_NAME\":\"" +
        cbus + "\",\"PKG_NAME\":\"" + std::string(PKG_NAME) +
        "\",\"MTU_SIZE\":4194304,\"TRANS_CAPABILITY\":" + std::to_string(tc) +
        ",\"ROUTE_TYPE\":2,\"DEVICE_ID\":\"" + dev_id +
        "\",\"BUSINESS_TYPE\":" + std::to_string(bt) +
        ",\"TRANS_FLAGS\":2,\"SESSION_KEY\":\"" + base64_encode(byte_key) + "\"}";
    json.push_back('\0');
    std::vector<uint8_t> json_bytes(json.begin(), json.end());
    std::vector<uint8_t> wire = seal_channel_frame(
        session_key, std::make_tuple(FRAME_MAGIC_WORD, 6u, random_u64(), flags, 0u), json_bytes,
        0);
    return std::vector<uint8_t>(wire.begin() + FRAME_HEADER_SIZE, wire.end());
}

std::vector<uint8_t> build_file_channel_request(const std::string& local_ip,
                                                const std::string& identity,
                                                const std::string& node_id,
                                                const std::vector<uint8_t>& file_key,
                                                StarRiverPeerKind kind) {
    const std::string k64 = base64_encode(file_key);
    const bool apple = (kind == StarRiverPeerKind::Apple);
    const std::string& dev_id = apple ? node_id : identity;
    std::string json;
    if (apple) {
        json = "{\"MY_CHANNEL_ID\":2,\"MY_IP\":\"" + local_ip + "\",\"DEVICE_ID\":\"" + dev_id +
               "\",\"CODE\":1538,\"API_VERSION\":2,\"CHANNEL_TYPE\":1,\"STREAM_TYPE\":0,"
               "\"UDP_CONN_TYPE\":1,\"BUS_NAME\":\"IShareReceiverFileSession\",\"BUSINESS_TYPE\":3,"
               "\"CLIENT_BUS_NAME\":\"IShareSenderFileSession_" +
               identity + "\",\"PKG_NAME\":\"" + std::string(PKG_NAME) +
               "\",\"TRANS_CAPABILITY\":19,\"UDP_CHANNEL_CAPABILITY\":0,\"SESSION_KEY\":\"" + k64 +
               "\"}";
    } else {
        json = "{\"MY_CHANNEL_ID\":1,\"MY_IP\":\"" + local_ip + "\",\"DEVICE_ID\":\"" + dev_id +
               "\",\"CODE\":1538,\"API_VERSION\":2,\"BUSINESS_TYPE\":3,\"STREAM_TYPE\":255,"
               "\"CHANNEL_TYPE\":1,\"UDP_CONN_TYPE\":1,\"BUS_NAME\":\"IShareReceiverFileSession\","
               "\"CLIENT_BUS_NAME\":\"IShareSenderFileSession\",\"PKG_NAME\":\"" +
               std::string(PKG_NAME) + "\",\"TRANS_CAPABILITY\":0,\"SESSION_KEY\":\"" + k64 +
               "\"}";
    }
    json.push_back('\0');
    return std::vector<uint8_t>(json.begin(), json.end());
}

std::string format_local_datetime(int64_t millis) {
    auto div_euclid = [](int64_t a, int64_t b) -> int64_t {
        int64_t q = a / b;
        int64_t r = a % b;
        if (r < 0) q -= 1;
        return q;
    };
    auto rem_euclid = [](int64_t a, int64_t b) -> int64_t {
        int64_t r = a % b;
        if (r < 0) r += b;
        return r;
    };
    int64_t secs = div_euclid(millis, 1000);
    int64_t days = div_euclid(secs, 86400);
    int64_t rem = rem_euclid(secs, 86400);
    int64_t hh = rem / 3600;
    int64_t mm = (rem % 3600) / 60;
    int64_t ss = rem % 60;
    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t d = doy - (153 * mp + 2) / 5 + 1;
    int64_t m = mp < 10 ? mp + 3 : mp - 9;
    int64_t year = m <= 2 ? y + 1 : y;
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04lld:%02lld:%02lld %02lld:%02lld:%02lld",
                  static_cast<long long>(year), static_cast<long long>(m),
                  static_cast<long long>(d), static_cast<long long>(hh),
                  static_cast<long long>(mm), static_cast<long long>(ss));
    return buf;
}

std::vector<uint8_t> build_preview_payload(const std::vector<OutgoingItem>& files) {
    std::string joined;
    std::string stamps_csv;
    std::string details_csv;
    for (size_t i = 0; i < files.size(); i++) {
        if (i > 0) {
            joined.push_back('|');
            stamps_csv.push_back(',');
            details_csv.push_back(',');
        }
        joined += files[i].name;

        int64_t millis = 0;
        std::error_code ec;
        auto ftime = fs::last_write_time(fs_path_from_utf8(files[i].full_path), ec);
        if (!ec) {
            auto sys_tp = std::chrono::clock_cast<std::chrono::system_clock>(ftime);
            millis = std::chrono::duration_cast<std::chrono::milliseconds>(
                         sys_tp.time_since_epoch())
                         .count();
        } else {
            millis = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
        }
        stamps_csv += std::to_string(millis);
        details_csv += "\"" + format_local_datetime(millis) + "\"";
    }
    const std::string meta = "{\"date_added\":[" + stamps_csv + "],\"date_taken\":[" + stamps_csv +
                             "],\"detail_time\":[" + details_csv + "]}";
    return tlv_encode(8, concat_bytes({
                             tlv_encode(11, std::vector<uint8_t>(joined.begin(), joined.end())),
                             tlv_encode(13, std::vector<uint8_t>(meta.begin(), meta.end())),
                         }));
}

void merge_manifest(std::vector<std::tuple<uint16_t, int64_t, std::string>>& expected,
                    std::vector<std::pair<uint16_t, std::string>>& empty,
                    const std::vector<uint8_t>& data) {
    if (data.size() < 2) return;
    std::set<uint16_t> seen;
    for (const auto& e : expected) seen.insert(std::get<0>(e));
    for (const auto& e : empty) seen.insert(e.first);

    size_t off = 2;
    while (off + 12 <= data.size()) {
        uint16_t id = load16be(data.data() + off);
        int64_t fsize = static_cast<int64_t>(load64be(data.data() + off + 2));
        size_t nlen = load16be(data.data() + off + 10);
        off += 12;
        if (off + nlen > data.size()) break;
        std::string name = utf8_lossy(data.data() + off, nlen);
        off += nlen;
        if (!seen.insert(id).second) continue;
        if (fsize == 0) {
            empty.emplace_back(id, std::move(name));
            continue;
        }
        if (fenxiang::lan::detail::trim(name).empty()) continue;
        if (expected.size() + empty.size() >= 4096) break;
        expected.emplace_back(id, fsize, std::move(name));
    }
}

std::vector<uint16_t> parse_ids(const std::vector<uint8_t>& inner) {
    std::vector<uint16_t> ids;
    if (inner.size() <= 8) return ids;
    for (size_t i = 8; i + 2 <= inner.size(); i += 2) {
        ids.push_back(load16be(inner.data() + i));
    }
    return ids;
}

std::pair<std::vector<OutgoingItem>, int32_t> collect_outgoing_files(
    const std::vector<std::string>& paths) {
    std::vector<OutgoingItem> list;
    int32_t top_dirs = 0;
    for (const std::string& p : paths) {
        fs::path wp = fs_path_from_utf8(p);
        std::error_code ec;
        if (fs::is_directory(wp, ec)) {
            std::string trimmed = p;
            while (!trimmed.empty() && (trimmed.back() == '\\' || trimmed.back() == '/')) {
                trimmed.pop_back();
            }
            std::string root_name = utf8_from_fs_path(fs_path_from_utf8(trimmed).filename());
            if (root_name.empty()) continue;
            size_t before = list.size();
            walk_dir(wp, root_name, 0, list);
            if (list.size() > before) top_dirs += 1;
        } else if (fs::is_regular_file(wp, ec)) {
            std::error_code sec;
            uintmax_t sz = fs::file_size(wp, sec);
            if (sec) continue;
            std::string name = utf8_from_fs_path(wp.filename());
            std::error_code cec;
            fs::path canon = fs::canonical(wp, cec);
            std::string full = cec ? p : utf8_from_fs_path(canon);
            OutgoingItem item;
            item.id = static_cast<uint16_t>(list.size() + 1);
            item.name = name;
            item.rel_path = name;
            item.full_path = full;
            item.size = static_cast<int64_t>(sz);
            list.push_back(std::move(item));
        }
    }
    return {std::move(list), top_dirs};
}

bool is_clipboard_file_name(const std::string& name) {
    size_t slash = name.find_last_of("/\\");
    std::string base_name =
        fenxiang::lan::detail::trim((slash == std::string::npos) ? name : name.substr(slash + 1));
    return ascii_iequal(base_name, "Huawei Share.txt");
}

std::string decode_clipboard_bytes(const std::vector<uint8_t>& raw) {
    if (raw.size() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) {
        return std::string(reinterpret_cast<const char*>(raw.data() + 3), raw.size() - 3);
    }
    auto decode_utf16 = [](const uint8_t* ptr, size_t len, bool big_endian) -> std::string {
        std::string out;
        size_t i = 0;
        while (i + 1 < len) {
            uint16_t u = big_endian
                             ? static_cast<uint16_t>((static_cast<uint16_t>(ptr[i]) << 8) | ptr[i + 1])
                             : static_cast<uint16_t>(ptr[i] | (static_cast<uint16_t>(ptr[i + 1]) << 8));
            i += 2;
            uint32_t cp = u;
            if (u >= 0xD800 && u <= 0xDBFF) {
                if (i + 1 < len) {
                    uint16_t u2 =
                        big_endian
                            ? static_cast<uint16_t>((static_cast<uint16_t>(ptr[i]) << 8) | ptr[i + 1])
                            : static_cast<uint16_t>(ptr[i] | (static_cast<uint16_t>(ptr[i + 1]) << 8));
                    if (u2 >= 0xDC00 && u2 <= 0xDFFF) {
                        cp = 0x10000 + ((static_cast<uint32_t>(u) - 0xD800) << 10) +
                             (static_cast<uint32_t>(u2) - 0xDC00);
                        i += 2;
                    } else {
                        cp = 0xFFFD;
                    }
                } else {
                    cp = 0xFFFD;
                }
            } else if (u >= 0xDC00 && u <= 0xDFFF) {
                cp = 0xFFFD;
            }
            append_utf8_cp(out, cp);
        }
        return out;
    };
    if (raw.size() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        return decode_utf16(raw.data() + 2, raw.size() - 2, false);
    }
    if (raw.size() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF) {
        return decode_utf16(raw.data() + 2, raw.size() - 2, true);
    }
    return utf8_lossy(raw);
}

std::string ensure_unique_path(const std::string& path) {
    const std::string part = path + ".part";
    std::error_code ec1, ec2;
    if (!fs::exists(fs_path_from_utf8(path), ec1) &&
        !fs::exists(fs_path_from_utf8(part), ec2)) {
        return path;
    }
    const fs::path p = fs_path_from_utf8(path);
    const fs::path dir = p.has_parent_path() ? p.parent_path() : fs::path(L".");
    const std::string stem = utf8_from_fs_path(p.stem());
    const std::string ext = utf8_from_fs_path(p.extension());
    for (int i = 1; i < 10000; i++) {
        const std::string cand_name = stem + " (" + std::to_string(i) + ")" + ext;
        const std::string cand = utf8_from_fs_path(dir / fs_path_from_utf8(cand_name));
        const std::string cand_part = cand + ".part";
        std::error_code c1, c2;
        if (!fs::exists(fs_path_from_utf8(cand), c1) &&
            !fs::exists(fs_path_from_utf8(cand_part), c2)) {
            return cand;
        }
    }
    const std::string fallback_name = stem + "_" + random_hex(3) + ext;
    return utf8_from_fs_path(dir / fs_path_from_utf8(fallback_name));
}

std::string resolve_safe_destination(const std::string& dest_root, const std::string& rel_name) {
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= rel_name.size()) {
        size_t sep = rel_name.find_first_of("/\\", start);
        std::string seg = (sep == std::string::npos) ? rel_name.substr(start)
                                                     : rel_name.substr(start, sep - start);
        if (!seg.empty() && seg != "." && seg != ".." &&
            !(seg.size() == 2 && seg[1] == ':')) {
            parts.push_back(sanitize_segment(seg));
        }
        if (sep == std::string::npos) break;
        start = sep + 1;
    }
    if (parts.empty()) {
        parts.push_back("received.bin");
    }
    fs::path full = fs_path_from_utf8(dest_root);
    for (const std::string& part : parts) {
        full /= fs_path_from_utf8(part);
    }
    return ensure_unique_path(utf8_from_fs_path(full));
}

}  // namespace detail
}  // namespace starriver
}  // namespace fenxiang
