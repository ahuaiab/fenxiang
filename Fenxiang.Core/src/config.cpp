#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "fenxiang/config.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <map>
#include <random>
#include <string>
#include <vector>

namespace fenxiang {

namespace {

// ---------------------------------------------------------------------------
// UTF-8 / UTF-16 helpers (all std::string values are UTF-8 at the API edge).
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
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::optional<std::string> get_env(const wchar_t* name) {
    DWORD n = ::GetEnvironmentVariableW(name, nullptr, 0);
    if (n == 0) return std::nullopt;
    std::wstring buf(static_cast<size_t>(n), L'\0');
    DWORD got = ::GetEnvironmentVariableW(name, buf.data(), n);
    if (got == 0 || got >= n) return std::nullopt;
    buf.resize(static_cast<size_t>(got));
    return utf8_from_wide(buf);
}

std::string join_path(const std::string& base, const std::string& child) {
    if (base.empty()) return child;
    if (base.back() == '\\' || base.back() == '/') return base + child;
    return base + "\\" + child;
}

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && static_cast<unsigned char>(s[b]) <= ' ') b++;
    while (e > b && static_cast<unsigned char>(s[e - 1]) <= ' ') e--;
    return s.substr(b, e - b);
}

// ---------------------------------------------------------------------------
// UTF-8 code-point decoding
// ---------------------------------------------------------------------------

struct CodePoint {
    uint32_t cp;
    size_t byte_len;
};

CodePoint decode_utf8(const std::string& s, size_t i) {
    unsigned char b = static_cast<unsigned char>(s[i]);
    if (b < 0x80) return {b, 1};
    size_t len;
    uint32_t cp;
    if ((b & 0xE0) == 0xC0) { len = 2; cp = b & 0x1Fu; }
    else if ((b & 0xF0) == 0xE0) { len = 3; cp = b & 0x0Fu; }
    else if ((b & 0xF8) == 0xF0) { len = 4; cp = b & 0x07u; }
    else return {b, 1};  // invalid lead byte: pass through as a single byte
    if (i + len > s.size()) return {b, 1};
    for (size_t k = 1; k < len; k++) {
        unsigned char c = static_cast<unsigned char>(s[i + k]);
        if ((c & 0xC0) != 0x80) return {b, 1};
        cp = (cp << 6) | (c & 0x3Fu);
    }
    return {cp, len};
}

void append_utf8(std::string& out, uint32_t cp) {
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

bool is_control_cp(uint32_t cp) {
    return cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F);
}

bool is_whitespace_cp(uint32_t cp) {
    switch (cp) {
        case 0x09: case 0x0A: case 0x0B: case 0x0C: case 0x0D: case 0x20:
        case 0x85: case 0xA0: case 0x1680:
        case 0x2000: case 0x2001: case 0x2002: case 0x2003: case 0x2004:
        case 0x2005: case 0x2006: case 0x2007: case 0x2008: case 0x2009:
        case 0x200A: case 0x2028: case 0x2029: case 0x202F: case 0x205F:
        case 0x3000:
            return true;
        default:
            return false;
    }
}

// ---------------------------------------------------------------------------
// Minimal JSON value + parser (zero third-party dependencies).
// ---------------------------------------------------------------------------

struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool b = false;
    double num = 0.0;
    std::string s;
    std::vector<JsonValue> arr;
    std::vector<std::pair<std::string, JsonValue>> obj;
};

class JsonParser {
public:
    explicit JsonParser(const std::string& text) : text_(text), pos_(0) {}

    bool parse(JsonValue& out) {
        skip_ws();
        if (!parse_value(out)) return false;
        skip_ws();
        return pos_ == text_.size();
    }

private:
    const std::string& text_;
    size_t pos_;

    static bool is_ws_byte(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    void skip_ws() {
        while (pos_ < text_.size() && is_ws_byte(text_[pos_])) pos_++;
    }

    bool parse_value(JsonValue& out) {
        if (pos_ >= text_.size()) return false;
        char c = text_[pos_];
        switch (c) {
            case 'n': return parse_literal("null", out, JsonValue::Type::Null, false);
            case 't': return parse_literal("true", out, JsonValue::Type::Bool, true);
            case 'f': return parse_literal("false", out, JsonValue::Type::Bool, false);
            case '"':
                out.type = JsonValue::Type::String;
                return parse_string(out.s);
            case '[': return parse_array(out);
            case '{': return parse_object(out);
            default:
                if (c == '-' || (c >= '0' && c <= '9')) {
                    out.type = JsonValue::Type::Number;
                    return parse_number();
                }
                return false;
        }
    }

    bool parse_literal(const char* lit, JsonValue& out, JsonValue::Type t, bool val) {
        size_t len = std::char_traits<char>::length(lit);
        if (pos_ + len > text_.size()) return false;
        if (text_.compare(pos_, len, lit) != 0) return false;
        pos_ += len;
        out.type = t;
        out.b = val;
        return true;
    }

    bool parse_hex4(uint32_t& out) {
        if (pos_ + 4 > text_.size()) return false;
        uint32_t v = 0;
        for (int k = 0; k < 4; k++) {
            char c = text_[pos_ + k];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        pos_ += 4;
        out = v;
        return true;
    }

    bool parse_string(std::string& out) {
        if (pos_ >= text_.size() || text_[pos_] != '"') return false;
        pos_++;
        out.clear();
        while (pos_ < text_.size()) {
            unsigned char c = static_cast<unsigned char>(text_[pos_]);
            if (c == '"') { pos_++; return true; }
            if (c == '\\') {
                pos_++;
                if (pos_ >= text_.size()) return false;
                char e = text_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp;
                        if (!parse_hex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (pos_ + 1 < text_.size() && text_[pos_] == '\\' && text_[pos_ + 1] == 'u') {
                                pos_ += 2;
                                uint32_t lo;
                                if (!parse_hex4(lo)) return false;
                                if (lo >= 0xDC00 && lo <= 0xDFFF) {
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                } else {
                                    cp = 0xFFFD;
                                }
                            } else {
                                cp = 0xFFFD;
                            }
                        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                            cp = 0xFFFD;
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default: return false;
                }
            } else if (c < 0x20) {
                return false;  // unescaped control character
            } else {
                out.push_back(static_cast<char>(c));
                pos_++;
            }
        }
        return false;  // unterminated string
    }

    bool parse_array(JsonValue& out) {
        out.type = JsonValue::Type::Array;
        out.arr.clear();
        pos_++;  // consume '['
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') { pos_++; return true; }
        while (true) {
            skip_ws();
            JsonValue v;
            if (!parse_value(v)) return false;
            out.arr.push_back(std::move(v));
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') { pos_++; continue; }
            if (pos_ < text_.size() && text_[pos_] == ']') { pos_++; return true; }
            return false;
        }
    }

    bool parse_object(JsonValue& out) {
        out.type = JsonValue::Type::Object;
        out.obj.clear();
        pos_++;  // consume '{'
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') { pos_++; return true; }
        while (true) {
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != '"') return false;
            std::string key;
            if (!parse_string(key)) return false;
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != ':') return false;
            pos_++;
            skip_ws();
            JsonValue v;
            if (!parse_value(v)) return false;
            out.obj.emplace_back(std::move(key), std::move(v));
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') { pos_++; continue; }
            if (pos_ < text_.size() && text_[pos_] == '}') { pos_++; return true; }
            return false;
        }
    }

    bool parse_number() {
        size_t start = pos_;
        if (pos_ < text_.size() && text_[pos_] == '-') pos_++;
        bool any_digit = false;
        while (pos_ < text_.size()) {
            char c = text_[pos_];
            if (c >= '0' && c <= '9') { any_digit = true; pos_++; }
            else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') pos_++;
            else break;
        }
        return any_digit && pos_ > start;
    }
};

// Strips // and /* */ comments outside strings, then trailing commas before
// `}` or `]`. Returns nullopt only for an unterminated block comment.
std::optional<std::string> strip_comments_and_trailing_commas(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    size_t i = 0;
    bool in_string = false;
    bool escaped = false;
    while (i < input.size()) {
        char c = input[i];
        if (in_string) {
            out.push_back(c);
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') in_string = false;
            i++;
            continue;
        }
        if (c == '"') { in_string = true; out.push_back(c); i++; continue; }
        if (c == '/' && i + 1 < input.size() && input[i + 1] == '/') {
            i += 2;
            while (i < input.size() && input[i] != '\n') i++;
            continue;
        }
        if (c == '/' && i + 1 < input.size() && input[i + 1] == '*') {
            i += 2;
            while (i + 1 < input.size() && !(input[i] == '*' && input[i + 1] == '/')) i++;
            if (i + 1 >= input.size()) return std::nullopt;
            i += 2;
            continue;
        }
        out.push_back(c);
        i++;
    }

    std::string result;
    result.reserve(out.size());
    i = 0;
    in_string = false;
    escaped = false;
    while (i < out.size()) {
        char c = out[i];
        if (in_string) {
            result.push_back(c);
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') in_string = false;
            i++;
            continue;
        }
        if (c == '"') { in_string = true; result.push_back(c); i++; continue; }
        if (c == ',') {
            size_t j = i + 1;
            while (j < out.size() && (out[j] == ' ' || out[j] == '\t' || out[j] == '\r' || out[j] == '\n')) j++;
            if (j < out.size() && (out[j] == '}' || out[j] == ']')) { i++; continue; }
        }
        result.push_back(c);
        i++;
    }
    return result;
}

std::string json_quote(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

std::string serialize_config_json(const AppConfig& c) {
    const auto opt_str = [](const std::optional<std::string>& v) {
        return v ? json_quote(*v) : std::string("null");
    };
    std::string out;
    out.reserve(512);
    out += "{\n";
    out += "  \"saveDirectory\": " + json_quote(c.save_directory) + ",\n";
    out += "  \"deviceName\": " + json_quote(c.device_name) + ",\n";
    out += "  \"autoStart\": " + std::string(c.auto_start ? "true" : "false") + ",\n";
    out += "  \"auth3KeyPath\": " + opt_str(c.auth3_key_path) + ",\n";
    out += "  \"peerPolicy\": " + json_quote(c.peer_policy) + ",\n";
    out += "  \"autoAcceptInbound\": " + std::string(c.auto_accept_inbound ? "true" : "false") + ",\n";
    out += "  \"singleBroadcastPreferLan\": " + std::string(c.single_broadcast_prefer_lan ? "true" : "false") + ",\n";
    out += "  \"shellContextMenu\": " + std::string(c.shell_context_menu ? "true" : "false") + ",\n";
    out += "  \"closeToTray\": " + std::string(c.close_to_tray ? "true" : "false") + ",\n";
    out += "  \"skippedUpdateVersion\": " + opt_str(c.skipped_update_version) + ",\n";
    out += "  \"updateMirrorPrefix\": " + opt_str(c.update_mirror_prefix) + "\n";
    out += "}";
    return out;
}

std::optional<AppConfig> parse_config_json(const std::string& json) {
    auto cleaned = strip_comments_and_trailing_commas(json);
    if (!cleaned) return std::nullopt;

    JsonValue root;
    JsonParser parser(*cleaned);
    if (!parser.parse(root)) return std::nullopt;
    if (root.type != JsonValue::Type::Object) return std::nullopt;

    std::map<std::string, const JsonValue*> index;  // last duplicate wins
    for (const auto& [k, v] : root.obj) {
        index[ascii_lower(k)] = &v;
    }

    const auto get = [&](const char* key) -> const JsonValue* {
        auto it = index.find(key);
        return it == index.end() ? nullptr : it->second;
    };

    AppConfig cfg = AppConfig::defaults();

    const JsonValue* v;
    if ((v = get("savedirectory")) != nullptr) {
        if (v->type == JsonValue::Type::String) cfg.save_directory = v->s;
        else if (v->type != JsonValue::Type::Null) return std::nullopt;
    }
    if ((v = get("devicename")) != nullptr) {
        if (v->type == JsonValue::Type::String) cfg.device_name = v->s;
        else if (v->type != JsonValue::Type::Null) return std::nullopt;
    }
    if ((v = get("autostart")) != nullptr) {
        if (v->type == JsonValue::Type::Bool) cfg.auto_start = v->b;
        else return std::nullopt;
    }
    if ((v = get("auth3keypath")) != nullptr) {
        if (v->type == JsonValue::Type::String) cfg.auth3_key_path = v->s;
        else if (v->type == JsonValue::Type::Null) cfg.auth3_key_path = std::nullopt;
        else return std::nullopt;
    }
    if ((v = get("peerpolicy")) != nullptr) {
        if (v->type == JsonValue::Type::String) cfg.peer_policy = v->s;
        else if (v->type != JsonValue::Type::Null) return std::nullopt;
    }
    if ((v = get("autoacceptinbound")) != nullptr) {
        if (v->type == JsonValue::Type::Bool) cfg.auto_accept_inbound = v->b;
        else return std::nullopt;
    }
    if ((v = get("singlebroadcastpreferlan")) != nullptr) {
        if (v->type == JsonValue::Type::Bool) cfg.single_broadcast_prefer_lan = v->b;
        else return std::nullopt;
    }
    if ((v = get("shellcontextmenu")) != nullptr) {
        if (v->type == JsonValue::Type::Bool) cfg.shell_context_menu = v->b;
        else return std::nullopt;
    }
    if ((v = get("closetotray")) != nullptr) {
        if (v->type == JsonValue::Type::Bool) cfg.close_to_tray = v->b;
        else return std::nullopt;
    }
    if ((v = get("skippedupdateversion")) != nullptr) {
        if (v->type == JsonValue::Type::String) cfg.skipped_update_version = v->s;
        else if (v->type == JsonValue::Type::Null) cfg.skipped_update_version = std::nullopt;
        else return std::nullopt;
    }
    if ((v = get("updatemirrorprefix")) != nullptr) {
        if (v->type == JsonValue::Type::String) cfg.update_mirror_prefix = v->s;
        else if (v->type == JsonValue::Type::Null) cfg.update_mirror_prefix = std::nullopt;
        else return std::nullopt;
    }

    return cfg;
}

void normalize_config(AppConfig& c) {
    if (trim(c.save_directory).empty()) {
        c.save_directory = AppConfig::default_save_directory();
    }
    if (trim(c.device_name).empty()) {
        c.device_name = AppConfig::default_device_name();
    } else {
        c.device_name = AppConfig::sanitize_device_name(c.device_name, MAX_DEVICE_NAME_UTF8_BYTES);
    }
    if (trim(c.peer_policy).empty()) {
        c.peer_policy = OPEN_PEER_POLICY;
    }
}

std::string random_hex(size_t bytes) {
    static const char* hex = "0123456789abcdef";
    std::random_device rd;
    std::string out;
    out.reserve(bytes * 2);
    for (size_t i = 0; i < bytes; i++) {
        unsigned char b = static_cast<unsigned char>(rd() & 0xFF);
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

bool read_file_utf8(const std::wstring& path, std::string& out) {
    HANDLE h = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    out.clear();
    std::vector<char> buf;
    buf.resize(1 << 16);
    DWORD read = 0;
    while (::ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr) && read > 0) {
        out.append(buf.data(), read);
    }
    ::CloseHandle(h);
    return true;
}

bool write_file_utf8(const std::wstring& path, const std::string& data) {
    HANDLE h = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = ::WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    ::CloseHandle(h);
    return ok && written == data.size();
}

bool ensure_dir(const std::wstring& path) {
    if (path.empty()) return false;
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path), ec);
    return !ec;
}

}  // namespace

// ---------------------------------------------------------------------------
// AppConfig
// ---------------------------------------------------------------------------

AppConfig AppConfig::defaults() {
    AppConfig c;
    c.save_directory = AppConfig::default_save_directory();
    c.device_name = AppConfig::default_device_name();
    c.auto_start = false;
    c.auth3_key_path = std::nullopt;
    c.peer_policy = OPEN_PEER_POLICY;
    c.auto_accept_inbound = true;
    c.single_broadcast_prefer_lan = false;
    c.shell_context_menu = true;
    c.close_to_tray = true;
    c.skipped_update_version = std::nullopt;
    c.update_mirror_prefix = std::nullopt;
    return c;
}

std::string AppConfig::default_save_directory() {
    std::string profile = get_env(L"USERPROFILE").value_or(std::string());
    return join_path(join_path(profile, "Downloads"), "Fenxiang");
}

std::string AppConfig::default_device_name() {
    std::string machine = get_env(L"COMPUTERNAME")
                              .value_or(get_env(L"HOSTNAME").value_or(std::string()));
    return AppConfig::sanitize_device_name(machine, MAX_DEVICE_NAME_UTF8_BYTES);
}

std::string AppConfig::sanitize_device_name(const std::string& raw, std::size_t max_utf8_bytes) {
    const std::size_t max = (max_utf8_bytes == 0) ? MAX_DEVICE_NAME_UTF8_BYTES : max_utf8_bytes;

    // Drop control characters and collect code points.
    std::vector<uint32_t> cps;
    size_t i = 0;
    while (i < raw.size()) {
        CodePoint d = decode_utf8(raw, i);
        i += d.byte_len;
        if (!is_control_cp(d.cp)) cps.push_back(d.cp);
    }

    // Trim leading/trailing whitespace.
    size_t begin = 0;
    size_t end = cps.size();
    while (begin < end && is_whitespace_cp(cps[begin])) begin++;
    while (end > begin && is_whitespace_cp(cps[end - 1])) end--;
    if (begin == end) return "Fenxiang";

    // Collapse runs of whitespace into single spaces.
    std::string cleaned;
    bool pending_space = false;
    for (size_t k = begin; k < end; k++) {
        if (is_whitespace_cp(cps[k])) {
            pending_space = true;
        } else {
            if (pending_space && !cleaned.empty()) cleaned.push_back(' ');
            pending_space = false;
            append_utf8(cleaned, cps[k]);
        }
    }
    if (cleaned.empty()) return "Fenxiang";

    // Truncate to max bytes at a code-point boundary.
    std::string truncated;
    size_t used = 0;
    for (size_t k = 0; k < cleaned.size();) {
        CodePoint d = decode_utf8(cleaned, k);
        if (used + d.byte_len > max) break;
        truncated.append(cleaned, k, d.byte_len);
        used += d.byte_len;
        k += d.byte_len;
    }

    // Drop any trailing whitespace introduced by truncation.
    while (!truncated.empty()) {
        unsigned char last = static_cast<unsigned char>(truncated.back());
        if (last == ' ' || last == '\t' || last == '\r' || last == '\n') truncated.pop_back();
        else break;
    }
    if (truncated.empty()) return "Fenxiang";
    return truncated;
}

// ---------------------------------------------------------------------------
// SharedDataPaths
// ---------------------------------------------------------------------------

bool is_fully_qualified(const std::string& path) {
    if (path.size() >= 3 && std::isalpha(static_cast<unsigned char>(path[0])) &&
        path[1] == ':' && (path[2] == '\\' || path[2] == '/')) {
        return true;
    }
    if (path.size() >= 2 && (path[0] == '\\' || path[0] == '/') && path[0] == path[1]) {
        return true;  // UNC
    }
    return false;
}

bool is_volume_root(const std::string& path) {
    // A path is a volume root when it has no normal component below the root.
    std::string p = trim(path);
    // Strip the drive prefix and root separator.
    size_t idx = 0;
    if (p.size() >= 2 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':') idx = 2;
    if (idx < p.size() && (p[idx] == '\\' || p[idx] == '/')) idx++;
    // Any remaining character that is not a separator denotes a normal component.
    for (size_t k = idx; k < p.size(); k++) {
        if (p[k] != '\\' && p[k] != '/') return false;
    }
    return true;
}

std::string SharedDataPaths::normalize_directory(const std::string& path) {
    if (trim(path).empty()) {
        throw SharedDataError(SharedDataError::Kind::InvalidArgument,
                              "The path must be fully qualified.");
    }
    if (!is_fully_qualified(path)) {
        throw SharedDataError(SharedDataError::Kind::InvalidArgument,
                              "The path must be fully qualified.");
    }
    std::string p = trim(path);
    while (p.size() > 3 && (p.back() == '\\' || p.back() == '/')) p.pop_back();
    if (is_volume_root(p)) {
        throw SharedDataError(SharedDataError::Kind::InvalidArgument,
                              "The path must name a directory below a volume root.");
    }
    return p;
}

std::string SharedDataPaths::default_program_data_dir() {
    return join_path(get_env(L"PROGRAMDATA").value_or(std::string()), DIRECTORY_NAME);
}

std::string SharedDataPaths::default_user_data_dir() {
    return join_path(get_env(L"LOCALAPPDATA").value_or(std::string()), DIRECTORY_NAME);
}

std::string SharedDataPaths::config_path(const std::string& program_data_dir) {
    return join_path(normalize_directory(program_data_dir), CONFIG_FILE_NAME);
}

std::string SharedDataPaths::auth_directory(const std::string& program_data_dir) {
    return join_path(normalize_directory(program_data_dir), AUTH_DIRECTORY_NAME);
}

std::string SharedDataPaths::auth_key_path(const std::string& program_data_dir) {
    return join_path(auth_directory(program_data_dir), AUTH_KEY_FILE_NAME);
}

std::string SharedDataPaths::keys_directory(const std::string& program_data_dir) {
    return join_path(normalize_directory(program_data_dir), KEYS_DIRECTORY_NAME);
}

std::string SharedDataPaths::ipc_path(const std::string& program_data_dir) {
    return join_path(normalize_directory(program_data_dir), IPC_FILE_NAME);
}

std::string SharedDataPaths::service_log_path(const std::string& program_data_dir) {
    return join_path(normalize_directory(program_data_dir), SERVICE_LOG_FILE_NAME);
}

std::string SharedDataPaths::modem_trust_path(const std::string& program_data_dir) {
    return join_path(normalize_directory(program_data_dir), MODEM_TRUST_FILE_NAME);
}

std::string SharedDataPaths::ensure_created(const std::string& program_data_dir) {
    std::string root = normalize_directory(program_data_dir);
    std::wstring root_w = wide_from_utf8(root);
    if (!ensure_dir(root_w)) {
        throw SharedDataError(SharedDataError::Kind::Io, "Failed to create shared data directory.");
    }
    if (!ensure_dir(wide_from_utf8(join_path(root, AUTH_DIRECTORY_NAME)))) {
        throw SharedDataError(SharedDataError::Kind::Io, "Failed to create auth directory.");
    }
    if (!ensure_dir(wide_from_utf8(join_path(root, KEYS_DIRECTORY_NAME)))) {
        throw SharedDataError(SharedDataError::Kind::Io, "Failed to create keys directory.");
    }
    return root;
}

// ---------------------------------------------------------------------------
// AppConfigStore
// ---------------------------------------------------------------------------

std::string AppConfigStore::default_app_data_dir() {
    return join_path(get_env(L"LOCALAPPDATA").value_or(std::string()), DIRECTORY_NAME);
}

AppConfigStore::AppConfigStore(const std::string& app_data_dir) {
    std::string dir = app_data_dir;
    if (trim(dir).empty()) dir = AppConfigStore::default_app_data_dir();
    this->app_data_dir = dir;
    this->config_path = join_path(dir, CONFIG_FILE_NAME);
}

AppConfig AppConfigStore::load() const {
    std::wstring cfg_w = wide_from_utf8(config_path);
    if (::GetFileAttributesW(cfg_w.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return AppConfig::defaults();
    }
    std::string json;
    if (!read_file_utf8(cfg_w, json)) {
        return AppConfig::defaults();
    }
    if (trim(json).empty()) {
        return AppConfig::defaults();
    }
    std::optional<AppConfig> parsed = parse_config_json(json);
    if (!parsed) {
        return AppConfig::defaults();
    }
    normalize_config(*parsed);
    return *parsed;
}

bool AppConfigStore::save(AppConfig& config) const {
    normalize_config(config);
    std::string json = serialize_config_json(config);

    std::wstring dir_w = wide_from_utf8(app_data_dir);
    if (!ensure_dir(dir_w)) return false;

    std::wstring cfg_w = wide_from_utf8(config_path);
    std::wstring tmp_w = cfg_w + L".tmp-" + wide_from_utf8(random_hex(16));

    if (!write_file_utf8(tmp_w, json)) {
        ::DeleteFileW(tmp_w.c_str());
        return false;
    }
    if (!::MoveFileExW(tmp_w.c_str(), cfg_w.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        ::DeleteFileW(tmp_w.c_str());
        return false;
    }
    return true;
}

}  // namespace fenxiang
