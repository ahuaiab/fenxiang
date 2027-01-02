#pragma once

#include "fenxiang/lan/error.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace lan {
namespace detail {

// ---------------------------------------------------------------------------
// ASCII string helpers
// ---------------------------------------------------------------------------

inline std::string trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && static_cast<unsigned char>(s[b]) <= ' ') b++;
    while (e > b && static_cast<unsigned char>(s[e - 1]) <= ' ') e--;
    return s.substr(b, e - b);
}

inline std::string ascii_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

inline bool ascii_iequal(const std::string& a, const std::string& b) {
    return ascii_lower(a) == ascii_lower(b);
}

inline bool is_ascii_alnum(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

// Whole-token match: returns true when `token` appears in `text` bounded on
// both sides by non-alphanumeric characters (or the text boundary).
inline bool contains_ascii_token(const std::string& text, const std::string& token) {
    if (token.empty()) return false;
    size_t search = 0;
    while (search <= text.size()) {
        size_t idx = text.find(token, search);
        if (idx == std::string::npos) return false;
        bool before_boundary = idx == 0 || !is_ascii_alnum(text[idx - 1]);
        size_t after_idx = idx + token.size();
        bool after_boundary = after_idx >= text.size() || !is_ascii_alnum(text[after_idx]);
        if (before_boundary && after_boundary) return true;
        search = idx + 1;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Little-endian integer access
// ---------------------------------------------------------------------------

inline uint32_t read_u32_le(const std::vector<uint8_t>& b, size_t off) {
    return (static_cast<uint32_t>(b[off])) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}

inline int32_t read_i32_le(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<int32_t>(read_u32_le(b, off));
}

inline int64_t read_i64_le(const std::vector<uint8_t>& b, size_t off) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= static_cast<uint64_t>(b[off + static_cast<size_t>(i)]) << (8 * i);
    }
    return static_cast<int64_t>(v);
}

inline void write_u32_le(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFF);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    b[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    b[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

inline void write_i32_le(std::vector<uint8_t>& b, size_t off, int32_t v) {
    write_u32_le(b, off, static_cast<uint32_t>(v));
}

inline void write_i64_le(std::vector<uint8_t>& b, size_t off, int64_t v) {
    uint64_t u = static_cast<uint64_t>(v);
    for (int i = 0; i < 8; i++) {
        b[off + static_cast<size_t>(i)] = static_cast<uint8_t>((u >> (8 * i)) & 0xFF);
    }
}

// ---------------------------------------------------------------------------
// Hex encoding
// ---------------------------------------------------------------------------

inline std::string hex_upper(const std::vector<uint8_t>& bytes) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

// ---------------------------------------------------------------------------
// JSON string quoting (compact, matching serde_json escaping)
// ---------------------------------------------------------------------------

inline std::string json_quote(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 2);
    out.push_back('"');
    for (unsigned char c : value) {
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

// ---------------------------------------------------------------------------
// Minimal JSON value + parser
// ---------------------------------------------------------------------------

struct JsonNode {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;
    bool boolean = false;
    std::string number;
    std::string string;
    std::vector<JsonNode> array;
    std::vector<std::pair<std::string, JsonNode>> object;
};

class JsonParser {
public:
    explicit JsonParser(std::string text) : text_(std::move(text)) {}

    bool parse(JsonNode& out) {
        skip_ws();
        if (!parse_value(out)) return false;
        skip_ws();
        return pos_ == text_.size();
    }

private:
    std::string text_;
    size_t pos_ = 0;

    static bool is_ws(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

    void skip_ws() {
        while (pos_ < text_.size() && is_ws(text_[pos_])) pos_++;
    }

    bool parse_value(JsonNode& out) {
        if (pos_ >= text_.size()) return false;
        char c = text_[pos_];
        switch (c) {
            case 'n': return parse_literal("null", out, JsonNode::Type::Null, false);
            case 't': return parse_literal("true", out, JsonNode::Type::Bool, true);
            case 'f': return parse_literal("false", out, JsonNode::Type::Bool, false);
            case '"':
                out.type = JsonNode::Type::String;
                return parse_string(out.string);
            case '[': return parse_array(out);
            case '{': return parse_object(out);
            default:
                if (c == '-' || (c >= '0' && c <= '9')) {
                    out.type = JsonNode::Type::Number;
                    return parse_number(out.number);
                }
                return false;
        }
    }

    bool parse_literal(const char* lit, JsonNode& out, JsonNode::Type type, bool value) {
        size_t len = std::char_traits<char>::length(lit);
        if (pos_ + len > text_.size()) return false;
        if (text_.compare(pos_, len, lit) != 0) return false;
        pos_ += len;
        out.type = type;
        out.boolean = value;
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
                        uint32_t cp;
                        if (!parse_hex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (pos_ + 1 < text_.size() && text_[pos_] == '\\' &&
                                text_[pos_ + 1] == 'u') {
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
                return false;
            } else {
                out.push_back(static_cast<char>(c));
                pos_++;
            }
        }
        return false;
    }

    bool parse_array(JsonNode& out) {
        out.type = JsonNode::Type::Array;
        out.array.clear();
        pos_++;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            pos_++;
            return true;
        }
        while (true) {
            skip_ws();
            JsonNode v;
            if (!parse_value(v)) return false;
            out.array.push_back(std::move(v));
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

    bool parse_object(JsonNode& out) {
        out.type = JsonNode::Type::Object;
        out.object.clear();
        pos_++;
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
            JsonNode v;
            if (!parse_value(v)) return false;
            out.object.emplace_back(std::move(key), std::move(v));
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

    bool parse_number(std::string& out) {
        size_t start = pos_;
        if (pos_ < text_.size() && text_[pos_] == '-') pos_++;
        bool any_digit = false;
        while (pos_ < text_.size()) {
            char c = text_[pos_];
            if (c >= '0' && c <= '9') {
                any_digit = true;
                pos_++;
            } else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                pos_++;
            } else {
                break;
            }
        }
        if (!any_digit || pos_ == start) return false;
        out = text_.substr(start, pos_ - start);
        return true;
    }
};

// Exact (case-sensitive) member lookup.
inline const JsonNode* find_member(const JsonNode& node, const char* key) {
    if (node.type != JsonNode::Type::Object) return nullptr;
    for (const auto& [k, v] : node.object) {
        if (k == key) return &v;
    }
    return nullptr;
}

// Case-insensitive member lookup.
inline const JsonNode* find_member_ci(const JsonNode& node, const char* key) {
    if (node.type != JsonNode::Type::Object) return nullptr;
    std::string needle = ascii_lower(key);
    for (const auto& [k, v] : node.object) {
        if (ascii_lower(k) == needle) return &v;
    }
    return nullptr;
}

inline std::optional<std::string> node_string(const JsonNode* n) {
    if (!n || n->type != JsonNode::Type::String) return std::nullopt;
    return n->string;
}

inline std::optional<int64_t> node_int64(const JsonNode* n) {
    if (!n || n->type != JsonNode::Type::Number) return std::nullopt;
    try {
        size_t pos = 0;
        long long v = std::stoll(n->number, &pos);
        if (pos != n->number.size()) return std::nullopt;
        return static_cast<int64_t>(v);
    } catch (...) {
        return std::nullopt;
    }
}

// ---------------------------------------------------------------------------
// Strict i64 parsing (invariant culture)
// ---------------------------------------------------------------------------

inline std::optional<int64_t> parse_i64_invariant(const std::string& text) {
    std::string t = trim(text);
    if (t.empty()) return std::nullopt;
    size_t start = (t[0] == '+' || t[0] == '-') ? 1 : 0;
    if (start >= t.size()) return std::nullopt;
    for (size_t i = start; i < t.size(); i++) {
        if (t[i] < '0' || t[i] > '9') return std::nullopt;
    }
    try {
        size_t pos = 0;
        long long v = std::stoll(t, &pos);
        if (pos != t.size()) return std::nullopt;
        return static_cast<int64_t>(v);
    } catch (...) {
        return std::nullopt;
    }
}

// ---------------------------------------------------------------------------
// IPv4 parsing / canonicalization (dotted-quad octets)
// ---------------------------------------------------------------------------

inline std::optional<std::array<uint8_t, 4>> parse_ipv4_octets(const std::string& text) {
    std::array<uint8_t, 4> out{};
    size_t start = 0;
    for (int i = 0; i < 4; i++) {
        size_t dot = text.find('.', start);
        std::string part = (dot == std::string::npos) ? text.substr(start)
                                                      : text.substr(start, dot - start);
        if (part.empty() || part.size() > 3) return std::nullopt;
        if (part.size() > 1 && part[0] == '0') return std::nullopt;
        int value = 0;
        for (char c : part) {
            if (c < '0' || c > '9') return std::nullopt;
            value = value * 10 + (c - '0');
        }
        if (value > 255) return std::nullopt;
        out[static_cast<size_t>(i)] = static_cast<uint8_t>(value);
        if (i < 3) {
            if (dot == std::string::npos) return std::nullopt;
            start = dot + 1;
        } else if (dot != std::string::npos) {
            return std::nullopt;
        }
    }
    return out;
}

inline std::string format_ipv4(const std::array<uint8_t, 4>& octets) {
    return std::to_string(static_cast<int>(octets[0])) + "." +
           std::to_string(static_cast<int>(octets[1])) + "." +
           std::to_string(static_cast<int>(octets[2])) + "." +
           std::to_string(static_cast<int>(octets[3]));
}

}  // namespace detail
}  // namespace lan
}  // namespace fenxiang
