#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>

#include "fenxiang/ipc.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace fenxiang {

namespace {

constexpr size_t MAX_REQUEST_LINE_BYTES = 1024 * 1024;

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

std::string hex_encode_lower(const std::vector<uint8_t>& bytes) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

std::string random_hex_token_lower(size_t bytes) {
    std::vector<uint8_t> buf(bytes);
    if (::BCryptGenRandom(nullptr, buf.data(), static_cast<ULONG>(buf.size()),
                          BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        static std::atomic<uint64_t> counter{0};
        uint64_t s = static_cast<uint64_t>(::GetTickCount64()) ^
                     (static_cast<uint64_t>(::GetCurrentProcessId()) << 32) ^
                     (counter.fetch_add(1) << 8);
        for (size_t i = 0; i < bytes; i++) {
            s = s * 6364136223846793005ULL + 1442695040888963407ULL;
            buf[i] = static_cast<uint8_t>(s >> 56);
        }
    }
    return hex_encode_lower(buf);
}

// ---------------------------------------------------------------------------
// Minimal JSON value + parser
// ---------------------------------------------------------------------------

struct Jv {
    enum class T { Null, Bool, Number, String, Array, Object };
    T t = T::Null;
    bool b = false;
    std::string num;
    std::string s;
    std::vector<Jv> arr;
    std::vector<std::pair<std::string, Jv>> obj;
};

class Jp {
public:
    explicit Jp(const std::string& text) : text_(text) {}

    bool parse(Jv& out) {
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

    bool parse_value(Jv& out) {
        if (pos_ >= text_.size()) return false;
        char c = text_[pos_];
        switch (c) {
            case 'n': return parse_literal("null", out, Jv::T::Null, false);
            case 't': return parse_literal("true", out, Jv::T::Bool, true);
            case 'f': return parse_literal("false", out, Jv::T::Bool, false);
            case '"':
                out.t = Jv::T::String;
                return parse_string(out.s);
            case '[': return parse_array(out);
            case '{': return parse_object(out);
            default:
                if (c == '-' || (c >= '0' && c <= '9')) {
                    out.t = Jv::T::Number;
                    return parse_number(out.num);
                }
                return false;
        }
    }

    bool parse_literal(const char* lit, Jv& out, Jv::T t, bool val) {
        size_t len = std::char_traits<char>::length(lit);
        if (pos_ + len > text_.size()) return false;
        if (text_.compare(pos_, len, lit) != 0) return false;
        pos_ += len;
        out.t = t;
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
                return false;
            } else {
                out.push_back(static_cast<char>(c));
                pos_++;
            }
        }
        return false;
    }

    bool parse_array(Jv& out) {
        out.t = Jv::T::Array;
        out.arr.clear();
        pos_++;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            pos_++;
            return true;
        }
        while (true) {
            skip_ws();
            Jv v;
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

    bool parse_object(Jv& out) {
        out.t = Jv::T::Object;
        out.obj.clear();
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
            Jv v;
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

// ---------------------------------------------------------------------------
// JSON quoting (compact, matching serde_json escaping)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Typed accessors over a parsed object
// ---------------------------------------------------------------------------

const Jv* find_key(const Jv& obj, const char* key) {
    if (obj.t != Jv::T::Object) return nullptr;
    std::string needle = ascii_lower(key);
    for (const auto& [k, v] : obj.obj) {
        if (ascii_lower(k) == needle) return &v;
    }
    return nullptr;
}

std::optional<std::string> get_string(const Jv* v) {
    if (!v) return std::nullopt;
    if (v->t == Jv::T::String) return v->s;
    if (v->t == Jv::T::Null) return std::nullopt;
    return std::nullopt;
}

std::optional<bool> get_bool(const Jv* v) {
    if (!v || v->t != Jv::T::Bool) return std::nullopt;
    return v->b;
}

std::optional<int64_t> get_i64(const Jv* v) {
    if (!v) return std::nullopt;
    if (v->t == Jv::T::Number) {
        char* end = nullptr;
        long long r = std::strtoll(v->num.c_str(), &end, 10);
        if (end == v->num.c_str()) return std::nullopt;
        return static_cast<int64_t>(r);
    }
    return std::nullopt;
}

std::optional<int32_t> get_i32(const Jv* v) {
    auto r = get_i64(v);
    if (!r) return std::nullopt;
    return static_cast<int32_t>(*r);
}

std::optional<std::vector<std::string>> get_string_array(const Jv* v) {
    if (!v) return std::nullopt;
    if (v->t == Jv::T::Null) return std::nullopt;
    if (v->t != Jv::T::Array) return std::nullopt;
    std::vector<std::string> out;
    for (const auto& e : v->arr) {
        auto s = get_string(&e);
        if (!s) return std::nullopt;
        out.push_back(std::move(*s));
    }
    return out;
}

// Parses a ModemStatusSnapshot from an already-parsed object node. Missing
// fields fall back to the Rust serde defaults.
std::optional<ModemStatusSnapshot> parse_modem_snapshot_obj(const Jv* root) {
    if (!root || root->t != Jv::T::Object) return std::nullopt;
    ModemStatusSnapshot m;
    if (auto v = get_string(find_key(*root, "state"))) m.state = *v;
    if (auto v = get_bool(find_key(*root, "bound"))) m.bound = *v;
    if (auto v = get_bool(find_key(*root, "readyForBluetooth"))) m.ready_for_bluetooth = *v;
    if (auto v = get_string(find_key(*root, "peerDeviceName"))) m.peer_device_name = *v;
    if (auto v = get_string(find_key(*root, "transportMode"))) m.transport_mode = *v;
    if (auto v = get_string(find_key(*root, "peerP2pIp"))) m.peer_p2p_ip = *v;
    if (auto v = get_string(find_key(*root, "dnsSummary"))) m.dns_summary = *v;
    if (auto v = get_i32(find_key(*root, "mtu"))) m.mtu = *v;
    if (auto v = get_i64(find_key(*root, "rxBytes"))) m.rx_bytes = *v;
    if (auto v = get_i64(find_key(*root, "txBytes"))) m.tx_bytes = *v;
    if (auto v = get_string(find_key(*root, "message"))) m.message = *v;
    return m;
}

}  // namespace

// ---------------------------------------------------------------------------
// Serialization
// ---------------------------------------------------------------------------

std::string serialize_request(const ServiceIpcRequest& r) {
    std::string out = "{";
    out += "\"token\":" + json_quote(r.token);
    out += ",\"command\":" + json_quote(r.command);
    if (r.files) {
        out += ",\"files\":[";
        for (size_t i = 0; i < r.files->size(); i++) {
            if (i) out += ",";
            out += json_quote((*r.files)[i]);
        }
        out += "]";
    }
    if (r.target_summary_hex) out += ",\"targetSummaryHex\":" + json_quote(*r.target_summary_hex);
    if (r.scan_timeout_ms) out += ",\"scanTimeoutMs\":" + std::to_string(*r.scan_timeout_ms);
    if (r.accept_timeout_seconds) out += ",\"acceptTimeoutSeconds\":" + std::to_string(*r.accept_timeout_seconds);
    if (r.modem_target_ip) out += ",\"modemTargetIp\":" + json_quote(*r.modem_target_ip);
    if (r.modem_target_port) out += ",\"modemTargetPort\":" + std::to_string(*r.modem_target_port);
    if (r.modem_pin) out += ",\"modemPin\":" + json_quote(*r.modem_pin);
    out += "}";
    return out;
}

std::string serialize_modem_snapshot(const ModemStatusSnapshot& m) {
    std::string out = "{";
    out += "\"state\":" + json_quote(m.state);
    out += ",\"bound\":" + std::string(m.bound ? "true" : "false");
    out += ",\"readyForBluetooth\":" + std::string(m.ready_for_bluetooth ? "true" : "false");
    out += ",\"peerDeviceName\":" + json_quote(m.peer_device_name);
    out += ",\"transportMode\":" + json_quote(m.transport_mode);
    out += ",\"peerP2pIp\":" + json_quote(m.peer_p2p_ip);
    out += ",\"dnsSummary\":" + json_quote(m.dns_summary);
    out += ",\"mtu\":" + std::to_string(m.mtu);
    out += ",\"rxBytes\":" + std::to_string(m.rx_bytes);
    out += ",\"txBytes\":" + std::to_string(m.tx_bytes);
    out += ",\"message\":" + json_quote(m.message);
    out += "}";
    return out;
}

namespace {

std::string serialize_modem_disconnect(const ServiceModemDisconnectEvent& e) {
    std::string out = "{";
    out += "\"sequence\":" + std::to_string(e.sequence);
    out += ",\"rxBytes\":" + std::to_string(e.rx_bytes);
    out += ",\"txBytes\":" + std::to_string(e.tx_bytes);
    out += ",\"durationSeconds\":" + std::to_string(e.duration_seconds);
    out += ",\"peerDeviceName\":" + json_quote(e.peer_device_name);
    if (e.reason) out += ",\"reason\":" + json_quote(*e.reason);
    out += "}";
    return out;
}

std::string serialize_received_batch(const ServiceReceivedBatch& b) {
    std::string out = "{";
    out += "\"sequence\":" + std::to_string(b.sequence);
    out += ",\"fileCount\":" + std::to_string(b.file_count);
    out += ",\"totalBytes\":" + std::to_string(b.total_bytes);
    out += ",\"saveDirectory\":" + json_quote(b.save_directory);
    out += ",\"firstFileName\":" + json_quote(b.first_file_name);
    out += "}";
    return out;
}

std::string serialize_send_event(const ServiceSendEvent& e) {
    std::string out = "{";
    out += "\"sequence\":" + std::to_string(e.sequence);
    out += ",\"ok\":" + std::string(e.ok ? "true" : "false");
    out += ",\"stage\":" + json_quote(e.stage);
    if (e.error_code) out += ",\"errorCode\":" + json_quote(*e.error_code);
    out += ",\"sentFiles\":" + std::to_string(e.sent_files);
    out += ",\"totalBytes\":" + std::to_string(e.total_bytes);
    out += ",\"message\":" + json_quote(e.message);
    out += "}";
    return out;
}

std::string serialize_send_summary(const ServiceSendSummary& s) {
    std::string out = "{";
    out += "\"ok\":" + std::string(s.ok ? "true" : "false");
    out += ",\"targetSummaryHex\":" + json_quote(s.target_summary_hex);
    out += ",\"fileCount\":" + std::to_string(s.file_count);
    out += ",\"totalBytes\":" + std::to_string(s.total_bytes);
    out += ",\"dfilePercent100\":" + std::string(s.dfile_percent100 ? "true" : "false");
    out += ",\"stage\":" + json_quote(s.stage);
    if (s.error_code) out += ",\"errorCode\":" + json_quote(*s.error_code);
    out += "}";
    return out;
}

std::string serialize_discovered_device(const ServiceDiscoveredDevice& d) {
    std::string out = "{";
    out += "\"summaryHex\":" + json_quote(d.summary_hex);
    out += ",\"deviceName\":" + json_quote(d.device_name);
    out += ",\"hasFe35\":" + std::string(d.has_fe35 ? "true" : "false");
    out += ",\"bestRssiDbm\":" + std::to_string(d.best_rssi_dbm);
    out += ",\"seenCount\":" + std::to_string(d.seen_count);
    out += "}";
    return out;
}

std::string serialize_status_snapshot(const ServiceStatusSnapshot& s) {
    std::string out = "{";
    out += "\"running\":" + std::string(s.running ? "true" : "false");
    out += ",\"sending\":" + std::string(s.sending ? "true" : "false");
    out += ",\"hasKey\":" + std::string(s.has_key ? "true" : "false");
    out += ",\"statusText\":" + json_quote(s.status_text);
    out += ",\"saveDirectory\":" + json_quote(s.save_directory);
    out += ",\"deviceName\":" + json_quote(s.device_name);
    out += ",\"receivedSequence\":" + std::to_string(s.received_sequence);
    if (s.last_received_batch) out += ",\"lastReceivedBatch\":" + serialize_received_batch(*s.last_received_batch);
    out += ",\"sendEventSequence\":" + std::to_string(s.send_event_sequence);
    if (s.last_send_event) out += ",\"lastSendEvent\":" + serialize_send_event(*s.last_send_event);
    if (s.modem) out += ",\"modem\":" + serialize_modem_snapshot(*s.modem);
    out += ",\"modemDisconnectSequence\":" + std::to_string(s.modem_disconnect_sequence);
    if (s.last_modem_disconnect) out += ",\"lastModemDisconnect\":" + serialize_modem_disconnect(*s.last_modem_disconnect);
    out += "}";
    return out;
}

}  // namespace

std::string serialize_response(const ServiceIpcResponse& r) {
    std::string out = "{";
    out += "\"ok\":" + std::string(r.ok ? "true" : "false");
    if (r.error) out += ",\"error\":" + json_quote(*r.error);
    if (r.status) out += ",\"status\":" + serialize_status_snapshot(*r.status);
    if (r.send_result) out += ",\"sendResult\":" + serialize_send_summary(*r.send_result);
    if (r.devices) {
        out += ",\"devices\":[";
        for (size_t i = 0; i < r.devices->size(); i++) {
            if (i) out += ",";
            out += serialize_discovered_device((*r.devices)[i]);
        }
        out += "]";
    }
    if (r.modem) out += ",\"modem\":" + serialize_modem_snapshot(*r.modem);
    if (r.modem_disconnect) out += ",\"modemDisconnect\":" + serialize_modem_disconnect(*r.modem_disconnect);
    out += "}";
    return out;
}

// ---------------------------------------------------------------------------
// Deserialization
// ---------------------------------------------------------------------------

std::optional<ServiceIpcRequest> parse_request(const std::string& json) {
    Jp parser(json);
    Jv root;
    if (!parser.parse(root) || root.t != Jv::T::Object) return std::nullopt;

    ServiceIpcRequest r;
    if (auto v = get_string(find_key(root, "token"))) r.token = *v;
    if (auto v = get_string(find_key(root, "command"))) r.command = *v;
    if (auto v = find_key(root, "files")) r.files = get_string_array(v);
    if (auto v = get_string(find_key(root, "targetSummaryHex"))) r.target_summary_hex = *v;
    if (auto v = get_i32(find_key(root, "scanTimeoutMs"))) r.scan_timeout_ms = *v;
    if (auto v = get_i32(find_key(root, "acceptTimeoutSeconds"))) r.accept_timeout_seconds = *v;
    if (auto v = get_string(find_key(root, "modemTargetIp"))) r.modem_target_ip = *v;
    if (auto v = get_i32(find_key(root, "modemTargetPort"))) r.modem_target_port = *v;
    if (auto v = get_string(find_key(root, "modemPin"))) r.modem_pin = *v;
    return r;
}

std::optional<ModemStatusSnapshot> parse_modem_snapshot(const std::string& json) {
    Jp parser(json);
    Jv root;
    if (!parser.parse(root)) return std::nullopt;
    return parse_modem_snapshot_obj(&root);
}

namespace {

std::optional<ServiceModemDisconnectEvent> parse_modem_disconnect(const Jv* root) {
    if (!root || root->t != Jv::T::Object) return std::nullopt;
    ServiceModemDisconnectEvent e;
    if (auto v = get_i64(find_key(*root, "sequence"))) e.sequence = *v;
    if (auto v = get_i64(find_key(*root, "rxBytes"))) e.rx_bytes = *v;
    if (auto v = get_i64(find_key(*root, "txBytes"))) e.tx_bytes = *v;
    if (auto v = get_i64(find_key(*root, "durationSeconds"))) e.duration_seconds = *v;
    if (auto v = get_string(find_key(*root, "peerDeviceName"))) e.peer_device_name = *v;
    if (auto v = get_string(find_key(*root, "reason"))) e.reason = *v;
    return e;
}

std::optional<ServiceReceivedBatch> parse_received_batch(const Jv* root) {
    if (!root || root->t != Jv::T::Object) return std::nullopt;
    ServiceReceivedBatch b;
    if (auto v = get_i64(find_key(*root, "sequence"))) b.sequence = *v;
    if (auto v = get_i32(find_key(*root, "fileCount"))) b.file_count = *v;
    if (auto v = get_i64(find_key(*root, "totalBytes"))) b.total_bytes = *v;
    if (auto v = get_string(find_key(*root, "saveDirectory"))) b.save_directory = *v;
    if (auto v = get_string(find_key(*root, "firstFileName"))) b.first_file_name = *v;
    return b;
}

std::optional<ServiceSendEvent> parse_send_event(const Jv* root) {
    if (!root || root->t != Jv::T::Object) return std::nullopt;
    ServiceSendEvent e;
    if (auto v = get_i64(find_key(*root, "sequence"))) e.sequence = *v;
    if (auto v = get_bool(find_key(*root, "ok"))) e.ok = *v;
    if (auto v = get_string(find_key(*root, "stage"))) e.stage = *v;
    if (auto v = get_string(find_key(*root, "errorCode"))) e.error_code = *v;
    if (auto v = get_i32(find_key(*root, "sentFiles"))) e.sent_files = *v;
    if (auto v = get_i64(find_key(*root, "totalBytes"))) e.total_bytes = *v;
    if (auto v = get_string(find_key(*root, "message"))) e.message = *v;
    return e;
}

std::optional<ServiceSendSummary> parse_send_summary(const Jv* root) {
    if (!root || root->t != Jv::T::Object) return std::nullopt;
    ServiceSendSummary s;
    if (auto v = get_bool(find_key(*root, "ok"))) s.ok = *v;
    if (auto v = get_string(find_key(*root, "targetSummaryHex"))) s.target_summary_hex = *v;
    if (auto v = get_i32(find_key(*root, "fileCount"))) s.file_count = *v;
    if (auto v = get_i64(find_key(*root, "totalBytes"))) s.total_bytes = *v;
    if (auto v = get_bool(find_key(*root, "dfilePercent100"))) s.dfile_percent100 = *v;
    if (auto v = get_string(find_key(*root, "stage"))) s.stage = *v;
    if (auto v = get_string(find_key(*root, "errorCode"))) s.error_code = *v;
    return s;
}

std::optional<std::vector<ServiceDiscoveredDevice>> parse_devices(const Jv* root) {
    if (!root || root->t != Jv::T::Array) return std::nullopt;
    std::vector<ServiceDiscoveredDevice> out;
    for (const auto& e : root->arr) {
        if (e.t != Jv::T::Object) return std::nullopt;
        ServiceDiscoveredDevice d;
        if (auto v = get_string(find_key(e, "summaryHex"))) d.summary_hex = *v;
        if (auto v = get_string(find_key(e, "deviceName"))) d.device_name = *v;
        if (auto v = get_bool(find_key(e, "hasFe35"))) d.has_fe35 = *v;
        if (auto v = get_i32(find_key(e, "bestRssiDbm"))) d.best_rssi_dbm = *v;
        if (auto v = get_i32(find_key(e, "seenCount"))) d.seen_count = *v;
        out.push_back(std::move(d));
    }
    return out;
}

std::optional<ServiceStatusSnapshot> parse_status_snapshot(const Jv* root) {
    if (!root || root->t != Jv::T::Object) return std::nullopt;
    ServiceStatusSnapshot s;
    if (auto v = get_bool(find_key(*root, "running"))) s.running = *v;
    if (auto v = get_bool(find_key(*root, "sending"))) s.sending = *v;
    if (auto v = get_bool(find_key(*root, "hasKey"))) s.has_key = *v;
    if (auto v = get_string(find_key(*root, "statusText"))) s.status_text = *v;
    if (auto v = get_string(find_key(*root, "saveDirectory"))) s.save_directory = *v;
    if (auto v = get_string(find_key(*root, "deviceName"))) s.device_name = *v;
    if (auto v = get_i64(find_key(*root, "receivedSequence"))) s.received_sequence = *v;
    if (auto v = find_key(*root, "lastReceivedBatch")) s.last_received_batch = parse_received_batch(v);
    if (auto v = get_i64(find_key(*root, "sendEventSequence"))) s.send_event_sequence = *v;
    if (auto v = find_key(*root, "lastSendEvent")) s.last_send_event = parse_send_event(v);
    if (auto v = find_key(*root, "modem")) s.modem = parse_modem_snapshot_obj(v);
    if (auto v = get_i64(find_key(*root, "modemDisconnectSequence"))) s.modem_disconnect_sequence = *v;
    if (auto v = find_key(*root, "lastModemDisconnect")) s.last_modem_disconnect = parse_modem_disconnect(v);
    return s;
}

}  // namespace

std::optional<ServiceIpcResponse> parse_response(const std::string& json) {
    Jp parser(json);
    Jv root;
    if (!parser.parse(root) || root.t != Jv::T::Object) return std::nullopt;

    ServiceIpcResponse r;
    if (auto v = get_bool(find_key(root, "ok"))) r.ok = *v;
    if (auto v = get_string(find_key(root, "error"))) r.error = *v;
    if (auto v = find_key(root, "status")) r.status = parse_status_snapshot(v);
    if (auto v = find_key(root, "sendResult")) r.send_result = parse_send_summary(v);
    if (auto v = find_key(root, "devices")) r.devices = parse_devices(v);
    if (auto v = find_key(root, "modem")) r.modem = parse_modem_snapshot_obj(v);
    if (auto v = find_key(root, "modemDisconnect")) r.modem_disconnect = parse_modem_disconnect(v);
    return r;
}

ServiceIpcResponse ServiceIpcResponse::failure(const std::string& error) {
    ServiceIpcResponse r;
    r.ok = false;
    r.error = error;
    return r;
}

// ---------------------------------------------------------------------------
// Named-pipe server / client
// ---------------------------------------------------------------------------

namespace {

bool constant_time_eq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); i++) diff |= static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i]);
    return diff == 0;
}

std::string normalize_pipe_name(const std::string& name) {
    std::string n = trim(name);
    std::string lower = ascii_lower(n);
    const std::string prefix = "\\\\.\\pipe\\";
    if (lower.compare(0, prefix.size(), prefix) == 0) return n;
    return prefix + n;
}

bool write_all(HANDLE pipe, const std::string& data) {
    size_t off = 0;
    while (off < data.size()) {
        OVERLAPPED ov{};
        ov.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - off, 1 << 20));
        DWORD written = 0;
        BOOL ok = ::WriteFile(pipe, data.data() + off, chunk, &written, &ov);
        if (!ok && ::GetLastError() == ERROR_IO_PENDING) {
            ok = ::GetOverlappedResult(pipe, &ov, &written, TRUE);
        }
        ::CloseHandle(ov.hEvent);
        if (!ok || written == 0) return false;
        off += written;
    }
    return true;
}

void write_response(HANDLE pipe, const ServiceIpcResponse& response) {
    std::string json = serialize_response(response);
    json.push_back('\n');
    (void)write_all(pipe, json);
}

bool read_line(HANDLE pipe, std::string& line) {
    char buf[4096];
    while (line.size() <= MAX_REQUEST_LINE_BYTES) {
        OVERLAPPED ov{};
        ov.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;
        DWORD n = 0;
        BOOL ok = ::ReadFile(pipe, buf, sizeof(buf), &n, &ov);
        if (!ok && ::GetLastError() == ERROR_IO_PENDING) {
            ok = ::GetOverlappedResult(pipe, &ov, &n, TRUE);
        }
        ::CloseHandle(ov.hEvent);
        if (!ok) return false;
        if (n == 0) return false;
        line.append(buf, n);
        if (line.find('\n') != std::string::npos) return true;
    }
    return false;
}

void handle_client(HANDLE pipe, const ServiceIpcServer::Handler& handler, const std::string& token) {
    std::string line;
    if (!read_line(pipe, line)) {
        write_response(pipe, ServiceIpcResponse::failure("invalid_request"));
        return;
    }
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();

    if (trim(line).empty() || line.size() > MAX_REQUEST_LINE_BYTES) {
        write_response(pipe, ServiceIpcResponse::failure("invalid_request"));
        return;
    }
    auto request = parse_request(line);
    if (!request || trim(request->command).empty()) {
        write_response(pipe, ServiceIpcResponse::failure("invalid_request"));
        return;
    }
    if (!constant_time_eq(request->token, token)) {
        write_response(pipe, ServiceIpcResponse::failure("invalid_token"));
        return;
    }
    ServiceIpcResponse response;
    try {
        response = handler(*request);
    } catch (...) {
        response = ServiceIpcResponse::failure("internal_error");
    }
    write_response(pipe, response);
}

}  // namespace

struct ServiceIpcServer::Impl {
    std::string full_name;
    std::string bare_name;
    std::string token;
    Handler handler;
    HANDLE stop_event = nullptr;
    HANDLE ready_event = nullptr;
    std::thread accept_thread;
    std::atomic<bool> disposed{false};
};

ServiceIpcServer::ServiceIpcServer(std::string pipe_name, Handler handler) {
    if (trim(pipe_name).empty()) {
        throw IpcError(IpcError::Kind::InvalidArgument, "pipeName must not be blank");
    }
    impl_ = std::make_unique<Impl>();
    impl_->bare_name = trim(pipe_name);
    impl_->full_name = normalize_pipe_name(impl_->bare_name);
    impl_->handler = std::move(handler);
    impl_->token = random_hex_token_lower(16);
    impl_->stop_event = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!impl_->stop_event) {
        throw IpcError(IpcError::Kind::Io, "Failed to create stop event.");
    }
    impl_->ready_event = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!impl_->ready_event) {
        ::CloseHandle(impl_->stop_event);
        impl_->stop_event = nullptr;
        throw IpcError(IpcError::Kind::Io, "Failed to create ready event.");
    }

    Impl* p = impl_.get();
    try {
        impl_->accept_thread = std::thread([p]() {
            // The service runs as LocalSystem, whose default named-pipe DACL only
            // grants SYSTEM/Administrators. The settings UI runs unelevated as the
            // interactive user, so grant Authenticated Users read/write explicitly
            // (access is still gated by the per-instance IPC token).
            SECURITY_ATTRIBUTES sa{};
            sa.nLength = sizeof(sa);
            PSECURITY_DESCRIPTOR pipe_sd = nullptr;
            if (::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)", SDDL_REVISION_1,
                    &pipe_sd, nullptr)) {
                sa.lpSecurityDescriptor = pipe_sd;
            } else {
                pipe_sd = nullptr;
            }
            bool first = true;
            while (!p->disposed.load()) {
                OVERLAPPED ov{};
                ov.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
                if (!ov.hEvent) break;
                HANDLE pipe = ::CreateNamedPipeW(
                    wide_from_utf8(p->full_name).c_str(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0,
                    pipe_sd != nullptr ? &sa : nullptr);
                if (pipe == INVALID_HANDLE_VALUE) {
                    ::CloseHandle(ov.hEvent);
                    break;
                }
                if (first) {
                    first = false;
                    ::SetEvent(p->ready_event);
                }
                BOOL ok = ::ConnectNamedPipe(pipe, &ov);
                if (!ok) {
                    DWORD err = ::GetLastError();
                    if (err == ERROR_IO_PENDING) {
                        HANDLE handles[2] = {ov.hEvent, p->stop_event};
                        DWORD w = ::WaitForMultipleObjects(2, handles, FALSE, INFINITE);
                        if (w == WAIT_OBJECT_0 + 1) {
                            ::CancelIoEx(pipe, &ov);
                            ::CloseHandle(pipe);
                            ::CloseHandle(ov.hEvent);
                            break;
                        }
                    } else if (err != ERROR_PIPE_CONNECTED) {
                        ::CloseHandle(pipe);
                        ::CloseHandle(ov.hEvent);
                        break;
                    }
                }
                handle_client(pipe, p->handler, p->token);
                ::FlushFileBuffers(pipe);
                ::DisconnectNamedPipe(pipe);
                ::CloseHandle(pipe);
                ::CloseHandle(ov.hEvent);
            }
            if (pipe_sd != nullptr) ::LocalFree(pipe_sd);
        });
    } catch (...) {
        ::CloseHandle(impl_->stop_event);
        ::CloseHandle(impl_->ready_event);
        impl_->stop_event = nullptr;
        impl_->ready_event = nullptr;
        throw;
    }

    // Wait until the accept thread has created the first named-pipe instance,
    // so a client's WaitNamedPipeW cannot race the server startup.
    ::WaitForSingleObject(impl_->ready_event, 5000);
}

ServiceIpcServer::~ServiceIpcServer() {
    dispose();
}

void ServiceIpcServer::dispose() {
    if (!impl_) return;
    if (impl_->disposed.exchange(true)) return;
    ::SetEvent(impl_->stop_event);
    if (impl_->accept_thread.joinable()) impl_->accept_thread.join();
    ::CloseHandle(impl_->stop_event);
    impl_->stop_event = nullptr;
    ::CloseHandle(impl_->ready_event);
    impl_->ready_event = nullptr;
}

const std::string& ServiceIpcServer::pipe_name() const {
    return impl_->bare_name;
}

const std::string& ServiceIpcServer::token() const {
    return impl_->token;
}

std::optional<ServiceIpcResponse> ServiceIpcClient::try_send(const std::string& pipe_name,
                                                             const std::string& token,
                                                             ServiceIpcRequest& request,
                                                             int32_t timeout_ms) {
    int32_t timeout = timeout_ms <= 0 ? 800 : timeout_ms;
    std::string full = normalize_pipe_name(pipe_name);
    std::wstring full_w = wide_from_utf8(full);

    if (!::WaitNamedPipeW(full_w.c_str(), static_cast<DWORD>(timeout))) return std::nullopt;

    HANDLE pipe = ::CreateFileW(full_w.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return std::nullopt;

    request.token = token;
    std::string json = serialize_request(request);
    json.push_back('\n');

    DWORD written = 0;
    if (!::WriteFile(pipe, json.data(), static_cast<DWORD>(json.size()), &written, nullptr) ||
        written != json.size()) {
        ::CloseHandle(pipe);
        return std::nullopt;
    }

    uint64_t deadline = ::GetTickCount64() + static_cast<uint64_t>(timeout);
    std::string line;
    char buf[4096];
    bool eof = false;
    while (line.find('\n') == std::string::npos) {
        DWORD avail = 0;
        if (::PeekNamedPipe(pipe, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD chunk = std::min<DWORD>(avail, sizeof(buf));
            DWORD n = 0;
            if (!::ReadFile(pipe, buf, chunk, &n, nullptr) || n == 0) {
                eof = true;
                break;
            }
            line.append(buf, n);
        } else {
            if (::GetTickCount64() > deadline) {
                ::CloseHandle(pipe);
                return std::nullopt;
            }
            ::Sleep(1);
        }
    }
    ::CloseHandle(pipe);
    if (eof) return std::nullopt;
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
    if (line.empty()) return std::nullopt;
    return parse_response(line);
}

}  // namespace fenxiang
