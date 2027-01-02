#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <winhttp.h>

#include "fenxiang/update.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "winhttp.lib")

namespace fenxiang {

namespace {

// ---------------------------------------------------------------------------
// String helpers
// ---------------------------------------------------------------------------

std::wstring wide_from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && static_cast<unsigned char>(s[b]) <= ' ') b++;
    while (e > b && static_cast<unsigned char>(s[e - 1]) <= ' ') e--;
    return s.substr(b, e - b);
}

char ascii_lower_char(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string ascii_lower(std::string s) {
    for (char& c : s) c = ascii_lower_char(c);
    return s;
}

bool ascii_ieq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        if (ascii_lower_char(a[i]) != ascii_lower_char(b[i])) return false;
    }
    return true;
}

bool starts_with_ci(const std::string& s, const std::string& prefix) {
    if (s.size() < prefix.size()) return false;
    return ascii_ieq(s.substr(0, prefix.size()), prefix);
}

bool ends_with_ci(const std::string& s, const std::string& suffix) {
    if (s.size() < suffix.size()) return false;
    return ascii_ieq(s.substr(s.size() - suffix.size()), suffix);
}

// ---------------------------------------------------------------------------
// Minimal JSON value + parser (no third-party dependencies).
// ---------------------------------------------------------------------------

struct Json {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool b = false;
    double num = 0.0;
    int64_t int_val = 0;
    std::string s;
    std::vector<Json> arr;
    std::vector<std::pair<std::string, Json>> obj;
};

class JsonParser {
public:
    explicit JsonParser(const std::string& text) : text_(text), pos_(0) {}

    bool parse(Json& out) {
        skip_ws();
        if (!parse_value(out)) return false;
        skip_ws();
        return pos_ == text_.size();
    }

private:
    const std::string& text_;
    size_t pos_;

    static bool is_ws(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    void skip_ws() {
        while (pos_ < text_.size() && is_ws(text_[pos_])) pos_++;
    }

    bool parse_value(Json& out) {
        if (pos_ >= text_.size()) return false;
        char c = text_[pos_];
        switch (c) {
            case 'n': return parse_literal("null", out, Json::Type::Null, false);
            case 't': return parse_literal("true", out, Json::Type::Bool, true);
            case 'f': return parse_literal("false", out, Json::Type::Bool, false);
            case '"':
                out.type = Json::Type::String;
                return parse_string(out.s);
            case '[': return parse_array(out);
            case '{': return parse_object(out);
            default:
                if (c == '-' || (c >= '0' && c <= '9')) {
                    out.type = Json::Type::Number;
                    return parse_number(out);
                }
                return false;
        }
    }

    bool parse_literal(const char* lit, Json& out, Json::Type t, bool val) {
        size_t len = std::char_traits<char>::length(lit);
        if (pos_ + len > text_.size() || text_.compare(pos_, len, lit) != 0) return false;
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

    static void append_utf8(std::string& out, uint32_t cp) {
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

    bool parse_string(std::string& out) {
        if (pos_ >= text_.size() || text_[pos_] != '"') return false;
        pos_++;
        out.clear();
        while (pos_ < text_.size()) {
            unsigned char c = static_cast<unsigned char>(text_[pos_]);
            if (c == '"') {
                pos_++;
                return true;
            }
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
                        uint32_t cp = 0;
                        if (!parse_hex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (pos_ + 1 < text_.size() && text_[pos_] == '\\' && text_[pos_ + 1] == 'u') {
                                pos_ += 2;
                                uint32_t lo = 0;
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
        return false;
    }

    bool parse_array(Json& out) {
        out.type = Json::Type::Array;
        out.arr.clear();
        pos_++;  // '['
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            pos_++;
            return true;
        }
        while (true) {
            skip_ws();
            Json v;
            if (!parse_value(v)) return false;
            out.arr.push_back(std::move(v));
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == ']') {
                pos_++;
                return true;
            }
            return false;
        }
    }

    bool parse_object(Json& out) {
        out.type = Json::Type::Object;
        out.obj.clear();
        pos_++;  // '{'
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            pos_++;
            return true;
        }
        while (true) {
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != '"') return false;
            std::string key;
            if (!parse_string(key)) return false;
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != ':') return false;
            pos_++;
            skip_ws();
            Json v;
            if (!parse_value(v)) return false;
            out.obj.emplace_back(std::move(key), std::move(v));
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == '}') {
                pos_++;
                return true;
            }
            return false;
        }
    }

    bool parse_number(Json& out) {
        size_t start = pos_;
        bool negative = false;
        if (pos_ < text_.size() && text_[pos_] == '-') {
            negative = true;
            pos_++;
        }
        int64_t int_val = 0;
        bool any_digit = false;
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
            any_digit = true;
            int d = text_[pos_] - '0';
            if (int_val > (INT64_MAX - d) / 10) {
                int_val = INT64_MAX;
            } else {
                int_val = int_val * 10 + d;
            }
            pos_++;
        }
        if (!any_digit) return false;
        // Consume any fractional/exponent suffix (the integer part above is
        // what callers such as asset `size` use).
        if (pos_ < text_.size() && (text_[pos_] == '.' || text_[pos_] == 'e' || text_[pos_] == 'E')) {
            pos_++;
            while (pos_ < text_.size() &&
                   ((text_[pos_] >= '0' && text_[pos_] <= '9') || text_[pos_] == '+' || text_[pos_] == '-')) {
                pos_++;
            }
        }
        out.num = static_cast<double>(negative ? -int_val : int_val);
        out.int_val = negative ? -int_val : int_val;
        return pos_ > start;
    }
};

const Json* json_get(const Json& obj, const char* key) {
    if (obj.type != Json::Type::Object) return nullptr;
    for (const auto& [k, v] : obj.obj) {
        if (k == key) return &v;
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// Version parsing
// ---------------------------------------------------------------------------

std::optional<Version> parse_version(const std::string& span) {
    if (span.empty()) return std::nullopt;
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t dot = span.find('.', start);
        parts.push_back((dot == std::string::npos) ? span.substr(start)
                                                   : span.substr(start, dot - start));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    if (parts.size() < 2 || parts.size() > 4) return std::nullopt;
    std::vector<int32_t> nums;
    for (const auto& p : parts) {
        if (p.empty()) return std::nullopt;
        int64_t n = 0;
        for (char c : p) {
            if (c < '0' || c > '9') return std::nullopt;
            n = n * 10 + (c - '0');
            if (n > 0x7FFFFFFF) return std::nullopt;
        }
        nums.push_back(static_cast<int32_t>(n));
    }
    int32_t build = nums.size() >= 3 ? std::max(nums[2], 0) : 0;
    return Version{nums[0], nums[1], build};
}

struct ParsedHttpUrl {
    bool secure = true;
    std::string host;
    DWORD port = INTERNET_DEFAULT_HTTPS_PORT;
    std::string path;
};

std::optional<ParsedHttpUrl> parse_http_url(const std::string& url, std::string& err_out) {
    size_t scheme_sep = url.find("://");
    if (scheme_sep == std::string::npos) {
        err_out = "invalid url";
        return std::nullopt;
    }
    std::string scheme = ascii_lower(url.substr(0, scheme_sep));
    if (scheme != "https" && scheme != "http") {
        err_out = "unsupported scheme";
        return std::nullopt;
    }
    bool secure = (scheme == "https");

    std::string rest = url.substr(scheme_sep + 3);
    size_t authority_end = rest.find_first_of("/?#");
    if (authority_end == std::string::npos) authority_end = rest.size();
    std::string authority = rest.substr(0, authority_end);
    if (authority.empty()) {
        err_out = "invalid url";
        return std::nullopt;
    }
    size_t at = authority.rfind('@');
    std::string host_port = (at == std::string::npos) ? authority : authority.substr(at + 1);

    std::string host;
    std::string port_str;
    if (!host_port.empty() && host_port[0] == '[') {
        size_t close = host_port.find(']');
        if (close == std::string::npos) {
            err_out = "invalid host";
            return std::nullopt;
        }
        host = host_port.substr(1, close - 1);
        if (close + 1 < host_port.size() && host_port[close + 1] == ':') {
            port_str = host_port.substr(close + 2);
        }
    } else {
        size_t colon = host_port.find(':');
        host = (colon == std::string::npos) ? host_port : host_port.substr(0, colon);
        if (colon != std::string::npos) port_str = host_port.substr(colon + 1);
    }
    if (host.empty()) {
        err_out = "invalid host";
        return std::nullopt;
    }

    DWORD port = secure ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
    if (!port_str.empty()) {
        int parsed = std::atoi(port_str.c_str());
        if (parsed <= 0 || parsed > 65535) {
            err_out = "invalid port";
            return std::nullopt;
        }
        port = static_cast<DWORD>(parsed);
    }

    std::string path = rest.substr(authority_end);
    if (path.empty()) path = "/";
    return ParsedHttpUrl{secure, std::move(host), port, std::move(path)};
}

bool is_hex_digit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

}  // namespace

// ---------------------------------------------------------------------------
// Version
// ---------------------------------------------------------------------------

Version Version::make(int32_t major, int32_t minor, int32_t build) {
    return Version{major, minor, std::max(build, 0)};
}

Version Version::normalize(const Version& v) {
    return Version::make(v.major, v.minor, v.build);
}

std::string Version::to_string() const {
    return std::to_string(major) + "." + std::to_string(minor) + "." + std::to_string(build);
}

// ---------------------------------------------------------------------------
// ReleaseUpdateClient
// ---------------------------------------------------------------------------

std::optional<Version> ReleaseUpdateClient::try_parse_semver(
    const std::optional<std::string>& raw) {
    if (!raw) return std::nullopt;
    std::string span = trim(*raw);
    if (!span.empty() && (span[0] == 'v' || span[0] == 'V')) span = span.substr(1);

    size_t plus = span.find('+');
    size_t minus = span.find('-');
    size_t cut = std::string::npos;
    if (plus != std::string::npos) cut = plus;
    if (minus != std::string::npos && (cut == std::string::npos || minus < cut)) cut = minus;
    if (cut != std::string::npos) span = span.substr(0, cut);

    return parse_version(span);
}

bool ReleaseUpdateClient::is_trusted_download_url(const std::optional<std::string>& url_opt) {
    if (!url_opt) return false;
    const std::string& url = *url_opt;

    size_t scheme_sep = url.find("://");
    if (scheme_sep == std::string::npos) return false;
    std::string scheme = url.substr(0, scheme_sep);
    if (!ascii_ieq(scheme, "https")) return false;

    std::string rest = url.substr(scheme_sep + 3);
    if (rest.empty()) return false;

    size_t authority_end = rest.find_first_of("/?#");
    if (authority_end == std::string::npos) authority_end = rest.size();
    std::string authority = rest.substr(0, authority_end);
    if (authority.empty()) return false;

    std::string host_port = authority;
    size_t at = authority.rfind('@');
    if (at != std::string::npos) host_port = authority.substr(at + 1);

    std::string host;
    if (!host_port.empty() && host_port[0] == '[') {
        size_t close = host_port.find(']');
        if (close == std::string::npos) return false;
        host = host_port.substr(1, close - 1);
    } else {
        size_t colon = host_port.find(':');
        host = (colon == std::string::npos) ? host_port : host_port.substr(0, colon);
    }
    if (host.empty()) return false;

    std::string path_section = rest.substr(authority_end);
    size_t path_end = path_section.find_first_of("?#");
    if (path_end == std::string::npos) path_end = path_section.size();
    std::string path = (path_end == 0) ? "/" : path_section.substr(0, path_end);

    if (ascii_ieq(host, "github.com")) {
        return starts_with_ci(path, "/ahuaiab/fenxiang/");
    }
    return ascii_ieq(host, "objects.githubusercontent.com") ||
           ascii_ieq(host, "release-assets.githubusercontent.com") ||
           ascii_ieq(host, "github-releases.githubusercontent.com");
}

std::optional<std::string> ReleaseUpdateClient::normalize_mirror_prefix(
    const std::optional<std::string>& raw) {
    if (!raw) return std::nullopt;
    std::string s = trim(*raw);
    if (s.empty()) return std::nullopt;
    for (unsigned char c : s) {
        if (c <= ' ') return std::nullopt;
    }
    if (!starts_with_ci(s, "https://") && !starts_with_ci(s, "http://")) {
        return std::nullopt;
    }
    const size_t sep = s.find("://");
    if (sep == std::string::npos || sep + 3 >= s.size() || s[sep + 3] == '/') {
        return std::nullopt;
    }
    if (s.back() != '/') {
        s.push_back('/');
    }
    return s;
}

std::string ReleaseUpdateClient::apply_mirror_prefix(
    const std::string& url, const std::optional<std::string>& mirror_prefix) {
    auto norm = normalize_mirror_prefix(mirror_prefix);
    if (!norm) return url;
    return *norm + url;
}

std::optional<std::string> ReleaseUpdateClient::parse_sha256_for_asset(
    const std::string& checksums_text, const std::string& asset_name) {
    if (asset_name.empty()) return std::nullopt;
    size_t pos = 0;
    while (pos < checksums_text.size()) {
        size_t eol = checksums_text.find('\n', pos);
        std::string line = (eol == std::string::npos)
                               ? checksums_text.substr(pos)
                               : checksums_text.substr(pos, eol - pos);
        pos = (eol == std::string::npos) ? checksums_text.size() : (eol + 1);
        line = trim(line);
        if (line.size() < 66) continue;

        bool hex_ok = true;
        for (size_t i = 0; i < 64; i++) {
            if (!is_hex_digit(line[i])) {
                hex_ok = false;
                break;
            }
        }
        if (!hex_ok) continue;
        if (line[64] != ' ' && line[64] != '\t') continue;

        std::string name = trim(line.substr(65));
        if (!name.empty() && name[0] == '*') name = name.substr(1);
        if (starts_with_ci(name, "./")) name = name.substr(2);
        if (ascii_ieq(name, asset_name)) {
            return ascii_lower(line.substr(0, 64));
        }
    }
    return std::nullopt;
}

std::optional<std::string> ReleaseUpdateClient::compute_file_sha256_hex(
    const std::string& file_path) {
    const std::wstring wpath = wide_from_utf8(file_path);
    if (wpath.empty()) return std::nullopt;

    HANDLE file = ::CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return std::nullopt;

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::optional<std::string> result;

    if (::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        DWORD obj_len = 0;
        DWORD res_len = 0;
        if (::BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len),
                                sizeof(obj_len), &res_len, 0) == 0 &&
            obj_len > 0) {
            std::vector<uint8_t> hash_obj(obj_len);
            if (::BCryptCreateHash(alg, &hash, hash_obj.data(), obj_len, nullptr, 0, 0) == 0) {
                std::vector<uint8_t> buf(65536);
                DWORD read_bytes = 0;
                bool ok = true;
                while (::ReadFile(file, buf.data(), static_cast<DWORD>(buf.size()), &read_bytes,
                                  nullptr)) {
                    if (read_bytes == 0) break;
                    if (::BCryptHashData(hash, buf.data(), read_bytes, 0) != 0) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    uint8_t digest[32]{};
                    if (::BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0) {
                        static constexpr char kHex[] = "0123456789abcdef";
                        std::string hex;
                        hex.reserve(64);
                        for (uint8_t b : digest) {
                            hex.push_back(kHex[b >> 4]);
                            hex.push_back(kHex[b & 0x0F]);
                        }
                        result = std::move(hex);
                    }
                }
                ::BCryptDestroyHash(hash);
            }
        }
        ::BCryptCloseAlgorithmProvider(alg, 0);
    }

    ::CloseHandle(file);
    return result;
}

std::optional<ReleaseUpdateInfo> ReleaseUpdateClient::parse_latest_release_json(
    const std::string& json, PublishVariant preferred_variant) {
    Json root;
    JsonParser parser(json);
    if (!parser.parse(root)) return std::nullopt;
    if (root.type != Json::Type::Object) return std::nullopt;

    if (const Json* draft = json_get(root, "draft")) {
        if (draft->type == Json::Type::Bool && draft->b) return std::nullopt;
    }
    if (const Json* prerelease = json_get(root, "prerelease")) {
        if (prerelease->type == Json::Type::Bool && prerelease->b) return std::nullopt;
    }

    const Json* tag_node = json_get(root, "tag_name");
    if (!tag_node || tag_node->type != Json::Type::String) return std::nullopt;
    const std::string tag_name = tag_node->s;
    std::optional<Version> version = try_parse_semver(std::string(tag_name));
    if (!version) return std::nullopt;

    std::string release_name = tag_name;
    if (const Json* name = json_get(root, "name")) {
        if (name->type == Json::Type::String && !name->s.empty()) release_name = name->s;
    }

    std::string body;
    if (const Json* body_node = json_get(root, "body")) {
        if (body_node->type == Json::Type::String) body = body_node->s;
    }
    std::string html_url;
    if (const Json* url_node = json_get(root, "html_url")) {
        if (url_node->type == Json::Type::String) html_url = url_node->s;
    }

    std::optional<std::string> checksums_url;
    std::optional<ReleaseUpdateInfo> preferred;
    std::optional<ReleaseUpdateInfo> fallback;

    const Json* assets = json_get(root, "assets");
    if (assets && assets->type == Json::Type::Array) {
        for (const auto& asset : assets->arr) {
            if (asset.type != Json::Type::Object) continue;
            const Json* name_node = json_get(asset, "name");
            const Json* url_node = json_get(asset, "browser_download_url");
            if (!name_node || name_node->type != Json::Type::String || name_node->s.empty()) continue;
            if (!url_node || url_node->type != Json::Type::String || url_node->s.empty()) continue;

            const std::string& asset_name = name_node->s;
            const std::string& asset_url = url_node->s;

            int64_t asset_size = 0;
            if (const Json* size_node = json_get(asset, "size")) {
                if (size_node->type == Json::Type::Number) {
                    asset_size = size_node->int_val;
                }
            }

            if (ascii_ieq(asset_name, "SHA256SUMS.txt")) {
                checksums_url = asset_url;
            }

            std::string lowered = ascii_lower(asset_name);
            // Current static /MT Win32 build ships *-win-x64.exe; also accept
            // *-win-x64.zip and legacy .NET asset names.
            const bool is_single_exe = ends_with_ci(lowered, "-win-x64.exe");
            const bool is_zip = ends_with_ci(lowered, "-win-x64.zip");
            bool is_preferred = (preferred_variant == PublishVariant::Fdd)
                                    ? (is_single_exe || ends_with_ci(lowered, "-win-x64-fdd.exe") || is_zip)
                                    : (is_single_exe || ends_with_ci(lowered, "-win-x64-standalone.exe") || is_zip);

            auto make_info = [&]() {
                ReleaseUpdateInfo info;
                info.version = *version;
                info.tag_name = tag_name;
                info.release_name = release_name;
                info.release_notes = body;
                info.html_url = html_url;
                info.asset_name = asset_name;
                info.asset_download_url = asset_url;
                info.asset_size_bytes = asset_size;
                return info;
            };

            if (is_preferred && !preferred) {
                preferred = make_info();
            } else if (!fallback &&
                       (ends_with_ci(lowered, ".exe") || ends_with_ci(lowered, ".zip"))) {
                fallback = make_info();
            }
        }
    }

    std::optional<ReleaseUpdateInfo> chosen = preferred ? preferred : fallback;
    if (!chosen) return std::nullopt;

    if (!is_trusted_download_url(std::string(chosen->asset_download_url))) return std::nullopt;
    if (checksums_url && !is_trusted_download_url(std::string(*checksums_url))) return std::nullopt;

    chosen->checksums_download_url = checksums_url;
    return chosen;
}

UpdateCheckResult ReleaseUpdateClient::check_latest(const HttpGetFn& client,
                                                    Version current_version,
                                                    PublishVariant preferred_variant,
                                                    const std::optional<std::string>& api_url) {
    return check_latest(client, current_version, preferred_variant, api_url, std::nullopt);
}

UpdateCheckResult ReleaseUpdateClient::check_latest(
    const HttpGetFn& client, Version current_version, PublishVariant preferred_variant,
    const std::optional<std::string>& api_url, const std::optional<std::string>& mirror_prefix) {
    Version normalized = Version::normalize(current_version);
    std::string base_url = api_url.value_or(DEFAULT_LATEST_RELEASE_API_URL);
    std::string user_agent = "Fenxiang/" + normalized.to_string();

    std::string request_url = apply_mirror_prefix(base_url, mirror_prefix);
    HttpResult res = client(request_url, user_agent, "application/vnd.github+json");
    if (std::holds_alternative<UpdateTransportError>(res) && request_url != base_url) {
        res = client(base_url, user_agent, "application/vnd.github+json");
    }

    if (const auto* err = std::get_if<UpdateTransportError>(&res)) {
        UpdateCheckResult result;
        result.has_update = false;
        result.current_version = normalized;
        if (err->kind == UpdateTransportErrorKind::Timeout) {
            result.error_message = "更新检查超时，请稍后重试。";
        } else {
            result.error_message = "无法连接到更新服务器，请检查网络后重试。";
        }
        return result;
    }

    const auto& data = std::get<HttpResponseData>(res);
    std::string json(data.bytes.begin(), data.bytes.end());

    auto latest = parse_latest_release_json(json, preferred_variant);
    UpdateCheckResult result;
    result.current_version = normalized;
    if (!latest) {
        result.has_update = false;
        result.error_message = "未找到可用的正式发布版本。";
        return result;
    }
    result.has_update = latest->version > normalized;
    result.latest = std::move(latest);
    return result;
}

HttpResult ReleaseUpdateClient::winhttp_get(const std::string& url,
                                            const std::optional<std::string>& user_agent,
                                            const std::optional<std::string>& accept) {
    std::string parse_err;
    auto parsed = parse_http_url(url, parse_err);
    if (!parsed) {
        return UpdateTransportError{UpdateTransportErrorKind::Network, parse_err};
    }

    std::wstring ua = wide_from_utf8(user_agent.value_or("Fenxiang"));
    HINTERNET session = ::WinHttpOpen(ua.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        return UpdateTransportError{UpdateTransportErrorKind::Network, "WinHttpOpen failed"};
    }
    std::wstring whost = wide_from_utf8(parsed->host);
    HINTERNET conn = ::WinHttpConnect(session, whost.c_str(),
                                      static_cast<INTERNET_PORT>(parsed->port), 0);
    if (!conn) {
        ::WinHttpCloseHandle(session);
        return UpdateTransportError{UpdateTransportErrorKind::Network, "WinHttpConnect failed"};
    }
    std::wstring wpath = wide_from_utf8(parsed->path);
    HINTERNET req = ::WinHttpOpenRequest(conn, L"GET", wpath.c_str(), nullptr, WINHTTP_NO_REFERER,
                                         WINHTTP_DEFAULT_ACCEPT_TYPES,
                                         parsed->secure ? WINHTTP_FLAG_SECURE : 0);
    if (!req) {
        ::WinHttpCloseHandle(conn);
        ::WinHttpCloseHandle(session);
        return UpdateTransportError{UpdateTransportErrorKind::Network, "WinHttpOpenRequest failed"};
    }

    // Bounded timeouts (resolve/connect/send/receive, in milliseconds).
    ::WinHttpSetTimeouts(req, 10000, 10000, 10000, 15000);

    if (accept && !accept->empty()) {
        std::wstring header = L"Accept: " + wide_from_utf8(*accept) + L"\r\n";
        ::WinHttpAddRequestHeaders(req, header.c_str(), static_cast<DWORD>(header.size()),
                                   WINHTTP_ADDREQ_FLAG_ADD);
    }

    HttpResult result = HttpResponseData{};
    bool sent = ::WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                     WINHTTP_NO_REQUEST_DATA, 0, 0, 0) != FALSE;
    bool received = sent && ::WinHttpReceiveResponse(req, nullptr) != FALSE;
    if (!received) {
        result = UpdateTransportError{UpdateTransportErrorKind::Network, "request failed"};
    } else {
        DWORD status = 0;
        DWORD status_size = sizeof(status);
        if (::WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                  WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                                  WINHTTP_NO_HEADER_INDEX) &&
            status != 200) {
            result = UpdateTransportError{UpdateTransportErrorKind::Status, "http status",
                                          static_cast<uint16_t>(status)};
        } else {
            std::vector<uint8_t> body;
            DWORD avail = 0;
            while (::WinHttpQueryDataAvailable(req, &avail) && avail > 0) {
                std::vector<uint8_t> chunk(avail);
                DWORD read = 0;
                if (!::WinHttpReadData(req, chunk.data(), avail, &read) || read == 0) break;
                body.insert(body.end(), chunk.begin(), chunk.begin() + read);
            }
            HttpResponseData data;
            data.bytes = std::move(body);
            data.content_length = std::nullopt;
            result = data;
        }
    }

    ::WinHttpCloseHandle(req);
    ::WinHttpCloseHandle(conn);
    ::WinHttpCloseHandle(session);
    return result;
}

std::optional<UpdateTransportError> ReleaseUpdateClient::winhttp_download_file(
    const std::string& url, const std::string& dest_path,
    const std::optional<std::string>& user_agent, const DownloadProgressFn& on_progress) {
    std::string parse_err;
    auto parsed = parse_http_url(url, parse_err);
    if (!parsed) {
        return UpdateTransportError{UpdateTransportErrorKind::Network, parse_err};
    }

    const std::wstring wdest = wide_from_utf8(dest_path);
    if (wdest.empty()) {
        return UpdateTransportError{UpdateTransportErrorKind::Other, "invalid destination path"};
    }
    {
        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(wdest).parent_path(), ec);
    }

    std::wstring ua = wide_from_utf8(user_agent.value_or("Fenxiang"));
    HINTERNET session = ::WinHttpOpen(ua.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        return UpdateTransportError{UpdateTransportErrorKind::Network, "WinHttpOpen failed"};
    }
    std::wstring whost = wide_from_utf8(parsed->host);
    HINTERNET conn = ::WinHttpConnect(session, whost.c_str(),
                                      static_cast<INTERNET_PORT>(parsed->port), 0);
    if (!conn) {
        ::WinHttpCloseHandle(session);
        return UpdateTransportError{UpdateTransportErrorKind::Network, "WinHttpConnect failed"};
    }
    std::wstring wpath = wide_from_utf8(parsed->path);
    HINTERNET req = ::WinHttpOpenRequest(conn, L"GET", wpath.c_str(), nullptr, WINHTTP_NO_REFERER,
                                         WINHTTP_DEFAULT_ACCEPT_TYPES,
                                         parsed->secure ? WINHTTP_FLAG_SECURE : 0);
    if (!req) {
        ::WinHttpCloseHandle(conn);
        ::WinHttpCloseHandle(session);
        return UpdateTransportError{UpdateTransportErrorKind::Network, "WinHttpOpenRequest failed"};
    }

    ::WinHttpSetTimeouts(req, 10000, 15000, 15000, 60000);

    std::optional<UpdateTransportError> err;
    bool sent = ::WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                     WINHTTP_NO_REQUEST_DATA, 0, 0, 0) != FALSE;
    bool received = sent && ::WinHttpReceiveResponse(req, nullptr) != FALSE;
    if (!received) {
        err = UpdateTransportError{UpdateTransportErrorKind::Network, "download request failed"};
    } else {
        DWORD status = 0;
        DWORD status_size = sizeof(status);
        if (::WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                  WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                                  WINHTTP_NO_HEADER_INDEX) &&
            status != 200) {
            err = UpdateTransportError{UpdateTransportErrorKind::Status,
                                       "http status " + std::to_string(status),
                                       static_cast<uint16_t>(status)};
        } else {
            uint64_t total_bytes = 0;
            wchar_t len_buf[32]{};
            DWORD len_size = sizeof(len_buf);
            if (::WinHttpQueryHeaders(req, WINHTTP_QUERY_CONTENT_LENGTH,
                                      WINHTTP_HEADER_NAME_BY_INDEX, len_buf, &len_size,
                                      WINHTTP_NO_HEADER_INDEX)) {
                total_bytes = _wcstoui64(len_buf, nullptr, 10);
            }

            HANDLE file = ::CreateFileW(wdest.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                        FILE_ATTRIBUTE_NORMAL, nullptr);
            if (file == INVALID_HANDLE_VALUE) {
                err = UpdateTransportError{UpdateTransportErrorKind::Other,
                                           "failed to create destination file"};
            } else {
                std::vector<uint8_t> buf(65536);
                uint64_t downloaded = 0;
                for (;;) {
                    DWORD avail = 0;
                    if (!::WinHttpQueryDataAvailable(req, &avail)) {
                        err = UpdateTransportError{UpdateTransportErrorKind::Network,
                                                   "WinHttpQueryDataAvailable failed"};
                        break;
                    }
                    if (avail == 0) break;
                    DWORD to_read = std::min<DWORD>(avail, static_cast<DWORD>(buf.size()));
                    DWORD read_bytes = 0;
                    if (!::WinHttpReadData(req, buf.data(), to_read, &read_bytes)) {
                        err = UpdateTransportError{UpdateTransportErrorKind::Network,
                                                   "WinHttpReadData failed"};
                        break;
                    }
                    if (read_bytes == 0) break;
                    DWORD written = 0;
                    if (!::WriteFile(file, buf.data(), read_bytes, &written, nullptr) ||
                        written != read_bytes) {
                        err = UpdateTransportError{UpdateTransportErrorKind::Other,
                                                   "failed to write downloaded bytes"};
                        break;
                    }
                    downloaded += read_bytes;
                    if (on_progress) {
                        on_progress(downloaded, total_bytes);
                    }
                }
                ::CloseHandle(file);
                if (err.has_value()) {
                    ::DeleteFileW(wdest.c_str());
                }
            }
        }
    }

    ::WinHttpCloseHandle(req);
    ::WinHttpCloseHandle(conn);
    ::WinHttpCloseHandle(session);
    return err;
}

}  // namespace fenxiang
