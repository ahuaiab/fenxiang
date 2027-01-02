#pragma once

#include "fenxiang/modem/error.h"

#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace modem {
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

// ---------------------------------------------------------------------------
// Little-endian integer access
// ---------------------------------------------------------------------------

inline uint16_t read_u16_le(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint16_t>(static_cast<uint32_t>(b[off]) |
                                 (static_cast<uint32_t>(b[off + 1]) << 8));
}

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

inline void write_u16_le(std::vector<uint8_t>& b, size_t off, uint16_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFF);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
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
// Minimal ordered JSON value (mirrors the Rust `modem::JsonValue` builder)
// ---------------------------------------------------------------------------

class JsonValue {
public:
    enum class Tag { Str, Int, Bool, Raw, Array };

    static JsonValue str(std::string value) {
        JsonValue v(Tag::Str);
        v.text_ = std::move(value);
        return v;
    }

    static JsonValue integer(int64_t value) {
        JsonValue v(Tag::Int);
        v.num_ = value;
        return v;
    }

    static JsonValue boolean(bool value) {
        JsonValue v(Tag::Bool);
        v.flag_ = value;
        return v;
    }

    static JsonValue raw(std::string value) {
        JsonValue v(Tag::Raw);
        v.text_ = std::move(value);
        return v;
    }

    static JsonValue array(std::vector<JsonValue> items) {
        JsonValue v(Tag::Array);
        v.items_ = std::move(items);
        return v;
    }

    std::string render() const {
        switch (tag_) {
            case Tag::Str: return json_quote(text_);
            case Tag::Int: return std::to_string(num_);
            case Tag::Bool: return flag_ ? "true" : "false";
            case Tag::Raw: return text_;
            case Tag::Array: {
                std::string out = "[";
                for (size_t i = 0; i < items_.size(); i++) {
                    if (i) out += ",";
                    out += items_[i].render();
                }
                out += "]";
                return out;
            }
        }
        return "";
    }

private:
    explicit JsonValue(Tag tag) : tag_(tag) {}

    Tag tag_;
    std::string text_;
    int64_t num_ = 0;
    bool flag_ = false;
    std::vector<JsonValue> items_;
};

// Builds a compact JSON object with the given (ordered) fields.
inline std::string json_object(const std::vector<std::pair<std::string, JsonValue>>& fields) {
    std::string out = "{";
    for (size_t i = 0; i < fields.size(); i++) {
        if (i) out += ",";
        out += json_quote(fields[i].first);
        out += ":";
        out += fields[i].second.render();
    }
    out += "}";
    return out;
}

// ---------------------------------------------------------------------------
// Hex decoding (throws ModemError on odd length or invalid digit)
// ---------------------------------------------------------------------------

inline std::vector<uint8_t> decode_hex(const std::string& text) {
    auto hex_digit = [](unsigned char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    if (text.size() % 2 != 0) {
        throw invalid_data_error("Hex string has an odd length.");
    }
    std::vector<uint8_t> out;
    out.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        int hi = hex_digit(static_cast<unsigned char>(text[i]));
        int lo = hex_digit(static_cast<unsigned char>(text[i + 1]));
        if (hi < 0 || lo < 0) {
            throw invalid_data_error("The input is not a valid Hex string.");
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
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
    explicit JsonParser(const std::string& text) : text_(text) {}

    bool parse(JsonNode& out) {
        skip_ws();
        if (!parse_value(out)) return false;
        skip_ws();
        return pos_ == text_.size();
    }

private:
    const std::string& text_;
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

inline std::optional<int32_t> node_int32(const JsonNode* n) {
    auto v = node_int64(n);
    if (!v) return std::nullopt;
    if (*v < INT32_MIN || *v > INT32_MAX) return std::nullopt;
    return static_cast<int32_t>(*v);
}

// ---------------------------------------------------------------------------
// IPv4 parsing / canonicalization
// ---------------------------------------------------------------------------

inline std::optional<std::string> try_parse_ipv4(const std::string& text) {
    std::string t = trim(text);
    if (t.empty()) return std::nullopt;
    std::vector<int> octets;
    size_t start = 0;
    while (start <= t.size()) {
        size_t dot = t.find('.', start);
        std::string part = (dot == std::string::npos) ? t.substr(start)
                                                      : t.substr(start, dot - start);
        if (part.empty() || part.size() > 3) return std::nullopt;
        if (part.size() > 1 && part[0] == '0') return std::nullopt;
        int value = 0;
        for (char c : part) {
            if (c < '0' || c > '9') return std::nullopt;
            value = value * 10 + (c - '0');
        }
        if (value > 255) return std::nullopt;
        octets.push_back(value);
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    if (octets.size() != 4) return std::nullopt;
    return std::to_string(octets[0]) + "." + std::to_string(octets[1]) + "." +
           std::to_string(octets[2]) + "." + std::to_string(octets[3]);
}

// ---------------------------------------------------------------------------
// Strict i32 parsing (invariant culture, no whitespace tolerance)
// ---------------------------------------------------------------------------

inline std::optional<int32_t> parse_i32_invariant(const std::string& text) {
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
        if (v < INT32_MIN || v > INT32_MAX) return std::nullopt;
        return static_cast<int32_t>(v);
    } catch (...) {
        return std::nullopt;
    }
}

// ---------------------------------------------------------------------------
// Standard base64 (with padding)
// ---------------------------------------------------------------------------

inline std::string base64_encode(const std::vector<uint8_t>& data) {
    static const char* table =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(table[(v >> 18) & 0x3F]);
        out.push_back(table[(v >> 12) & 0x3F]);
        out.push_back(table[(v >> 6) & 0x3F]);
        out.push_back(table[v & 0x3F]);
        i += 3;
    }
    size_t rem = data.size() - i;
    if (rem == 1) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(table[(v >> 18) & 0x3F]);
        out.push_back(table[(v >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(table[(v >> 18) & 0x3F]);
        out.push_back(table[(v >> 12) & 0x3F]);
        out.push_back(table[(v >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

}  // namespace detail
}  // namespace modem
}  // namespace fenxiang
