#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include "fenxiang/service/modem_share_engine.h"

#include "fenxiang/lan/discovery_service.h"
#include "fenxiang/lan/error.h"
#include "modem_share_internal.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace fenxiang {
namespace service {

namespace {

// ---- BCrypt AES-256 ECB & GCM helpers -------------------------------------

std::string status_hex(NTSTATUS status) {
    static constexpr char HEX[] = "0123456789ABCDEF";
    std::string out = "0x";
    for (int i = 28; i >= 0; i -= 4) {
        out.push_back(HEX[(static_cast<uint32_t>(status) >> i) & 0x0Fu]);
    }
    return out;
}

void nt_ok(NTSTATUS status, const char* what) {
    if (status != 0) {
        throw ServiceEngineError::internal(std::string(what) + " (" + status_hex(status) + ")");
    }
}

class Aes256Block {
public:
    explicit Aes256Block(const std::vector<uint8_t>& key) {
        nt_ok(::BCryptOpenAlgorithmProvider(&alg_, BCRYPT_AES_ALGORITHM, nullptr, 0),
              "BCryptOpenAlgorithmProvider(AES)");
        try {
            wchar_t mode[] = BCRYPT_CHAIN_MODE_ECB;
            nt_ok(::BCryptSetProperty(alg_, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(mode),
                                      static_cast<ULONG>(sizeof(mode)), 0),
                  "BCryptSetProperty(BCRYPT_CHAIN_MODE_ECB)");
            nt_ok(::BCryptGenerateSymmetricKey(alg_, &key_, nullptr, 0,
                                               const_cast<PUCHAR>(key.data()),
                                               static_cast<ULONG>(key.size()), 0),
                  "BCryptGenerateSymmetricKey");
        } catch (...) {
            if (key_) {
                ::BCryptDestroyKey(key_);
                key_ = nullptr;
            }
            if (alg_) {
                ::BCryptCloseAlgorithmProvider(alg_, 0);
                alg_ = nullptr;
            }
            throw;
        }
    }

    ~Aes256Block() {
        if (key_) {
            ::BCryptDestroyKey(key_);
        }
        if (alg_) {
            ::BCryptCloseAlgorithmProvider(alg_, 0);
        }
    }

    Aes256Block(const Aes256Block&) = delete;
    Aes256Block& operator=(const Aes256Block&) = delete;

    void encrypt_block(const uint8_t in[16], uint8_t out[16]) const {
        ULONG written = 0;
        nt_ok(::BCryptEncrypt(key_, const_cast<PUCHAR>(in), 16, nullptr, nullptr, 0, out, 16,
                              &written, 0),
              "BCryptEncrypt(AES block)");
    }

private:
    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_KEY_HANDLE key_ = nullptr;
};

struct U128 {
    uint64_t lo = 0;
    uint64_t hi = 0;
};

int u128_bit(const U128& x, int bit) noexcept {
    if (bit >= 64) {
        return static_cast<int>((x.hi >> (bit - 64)) & 1ULL);
    }
    return static_cast<int>((x.lo >> bit) & 1ULL);
}

U128 u128_xor(const U128& a, const U128& b) noexcept {
    return U128{a.lo ^ b.lo, a.hi ^ b.hi};
}

U128 gf_mul(const U128& x, const U128& y) noexcept {
    U128 z{0, 0};
    U128 v = y;
    for (int i = 0; i < 128; i++) {
        if (u128_bit(x, 127 - i)) {
            z = u128_xor(z, v);
        }
        const uint64_t lsb = v.lo & 1ULL;
        v.lo = (v.lo >> 1) | (v.hi << 63);
        v.hi >>= 1;
        if (lsb != 0) {
            v.hi ^= 0xE100000000000000ULL;
        }
    }
    return z;
}

U128 be_bytes_to_u128(const uint8_t b[16]) noexcept {
    U128 r{0, 0};
    for (int i = 0; i < 8; i++) {
        r.hi = (r.hi << 8) | b[i];
    }
    for (int i = 8; i < 16; i++) {
        r.lo = (r.lo << 8) | b[i];
    }
    return r;
}

std::array<uint8_t, 16> u128_to_be_bytes(const U128& v) noexcept {
    std::array<uint8_t, 16> out{};
    for (int i = 0; i < 8; i++) {
        out[static_cast<std::size_t>(i)] = static_cast<uint8_t>(v.hi >> (8 * (7 - i)));
    }
    for (int i = 0; i < 8; i++) {
        out[static_cast<std::size_t>(8 + i)] = static_cast<uint8_t>(v.lo >> (8 * (7 - i)));
    }
    return out;
}

std::array<uint8_t, 16> ghash(const U128& h, const std::vector<uint8_t>& ciphertext) noexcept {
    U128 y{0, 0};
    for (std::size_t off = 0; off < ciphertext.size(); off += 16) {
        const std::size_t n =
            (ciphertext.size() - off >= 16) ? 16 : (ciphertext.size() - off);
        uint8_t block[16] = {0};
        for (std::size_t i = 0; i < n; i++) {
            block[i] = ciphertext[off + i];
        }
        y = u128_xor(y, be_bytes_to_u128(block));
        y = gf_mul(y, h);
    }
    uint8_t lb[16] = {0};
    const uint64_t bits = static_cast<uint64_t>(ciphertext.size()) * 8ULL;
    for (int i = 0; i < 8; i++) {
        lb[8 + i] = static_cast<uint8_t>(bits >> (8 * (7 - i)));
    }
    y = u128_xor(y, be_bytes_to_u128(lb));
    y = gf_mul(y, h);
    return u128_to_be_bytes(y);
}

void inc32(std::array<uint8_t, 16>& counter) noexcept {
    uint32_t v = (static_cast<uint32_t>(counter[12]) << 24) |
                 (static_cast<uint32_t>(counter[13]) << 16) |
                 (static_cast<uint32_t>(counter[14]) << 8) |
                 static_cast<uint32_t>(counter[15]);
    v++;
    counter[12] = static_cast<uint8_t>(v >> 24);
    counter[13] = static_cast<uint8_t>(v >> 16);
    counter[14] = static_cast<uint8_t>(v >> 8);
    counter[15] = static_cast<uint8_t>(v);
}

std::vector<uint8_t> aes_ctr_xor(const Aes256Block& cipher,
                                 const std::array<uint8_t, 16>& j0,
                                 const std::vector<uint8_t>& input) {
    std::array<uint8_t, 16> counter = j0;
    std::vector<uint8_t> out;
    out.reserve(input.size());
    for (std::size_t off = 0; off < input.size(); off += 16) {
        inc32(counter);
        uint8_t block[16] = {0};
        cipher.encrypt_block(counter.data(), block);
        const std::size_t n = (input.size() - off >= 16) ? 16 : (input.size() - off);
        for (std::size_t i = 0; i < n; i++) {
            out.push_back(static_cast<uint8_t>(input[off + i] ^ block[i]));
        }
    }
    return out;
}

// ---- Minimal JSON parser --------------------------------------------------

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
        if (!parse_value(out)) {
            return false;
        }
        skip_ws();
        return pos_ == text_.size();
    }

private:
    const std::string& text_;
    std::size_t pos_ = 0;

    static bool is_ws(char c) noexcept {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    void skip_ws() noexcept {
        while (pos_ < text_.size() && is_ws(text_[pos_])) {
            pos_++;
        }
    }

    bool parse_value(JsonNode& out) {
        if (pos_ >= text_.size()) {
            return false;
        }
        const char c = text_[pos_];
        switch (c) {
            case 'n':
                return parse_literal("null", out, JsonNode::Type::Null, false);
            case 't':
                return parse_literal("true", out, JsonNode::Type::Bool, true);
            case 'f':
                return parse_literal("false", out, JsonNode::Type::Bool, false);
            case '"':
                out.type = JsonNode::Type::String;
                return parse_string(out.string);
            case '[':
                return parse_array(out);
            case '{':
                return parse_object(out);
            default:
                if (c == '-' || (c >= '0' && c <= '9')) {
                    out.type = JsonNode::Type::Number;
                    return parse_number(out.number);
                }
                return false;
        }
    }

    bool parse_literal(const char* lit, JsonNode& out, JsonNode::Type type, bool value) {
        const std::size_t len = std::char_traits<char>::length(lit);
        if (pos_ + len > text_.size()) {
            return false;
        }
        if (text_.compare(pos_, len, lit) != 0) {
            return false;
        }
        pos_ += len;
        out.type = type;
        out.boolean = value;
        return true;
    }

    bool parse_hex4(uint32_t& out) {
        if (pos_ + 4 > text_.size()) {
            return false;
        }
        uint32_t v = 0;
        for (int k = 0; k < 4; k++) {
            const char c = text_[pos_ + static_cast<std::size_t>(k)];
            v <<= 4;
            if (c >= '0' && c <= '9') {
                v |= static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                v |= static_cast<uint32_t>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                v |= static_cast<uint32_t>(c - 'A' + 10);
            } else {
                return false;
            }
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
        if (pos_ >= text_.size() || text_[pos_] != '"') {
            return false;
        }
        pos_++;
        out.clear();
        while (pos_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[pos_]);
            if (c == '"') {
                pos_++;
                return true;
            }
            if (c == '\\') {
                pos_++;
                if (pos_ >= text_.size()) {
                    return false;
                }
                const char e = text_[pos_++];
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
                        if (!parse_hex4(cp)) {
                            return false;
                        }
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (pos_ + 1 < text_.size() && text_[pos_] == '\\' &&
                                text_[pos_ + 1] == 'u') {
                                pos_ += 2;
                                uint32_t lo = 0;
                                if (!parse_hex4(lo)) {
                                    return false;
                                }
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
                    default:
                        return false;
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
        for (;;) {
            skip_ws();
            JsonNode v;
            if (!parse_value(v)) {
                return false;
            }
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
        for (;;) {
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != '"') {
                return false;
            }
            std::string key;
            if (!parse_string(key)) {
                return false;
            }
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != ':') {
                return false;
            }
            pos_++;
            skip_ws();
            JsonNode v;
            if (!parse_value(v)) {
                return false;
            }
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
        const std::size_t start = pos_;
        if (pos_ < text_.size() && text_[pos_] == '-') {
            pos_++;
        }
        bool any_digit = false;
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c >= '0' && c <= '9') {
                any_digit = true;
                pos_++;
            } else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                pos_++;
            } else {
                break;
            }
        }
        if (!any_digit || pos_ == start) {
            return false;
        }
        out = text_.substr(start, pos_ - start);
        return true;
    }
};

const JsonNode* find_member(const JsonNode& node, const char* key) {
    if (node.type != JsonNode::Type::Object) {
        return nullptr;
    }
    for (const auto& [k, v] : node.object) {
        if (k == key) {
            return &v;
        }
    }
    return nullptr;
}

std::string json_quote(const std::string& value) {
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
                    char buf[8]{};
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

std::string utf8_from_wide(const std::wstring& w) {
    if (w.empty()) {
        return {};
    }
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                        nullptr, 0, nullptr, nullptr);
    if (n <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n,
                          nullptr, nullptr);
    return out;
}

int hex_digit_val(unsigned char byte) {
    if (byte >= '0' && byte <= '9') {
        return byte - '0';
    }
    if (byte >= 'a' && byte <= 'f') {
        return byte - 'a' + 10;
    }
    if (byte >= 'A' && byte <= 'F') {
        return byte - 'A' + 10;
    }
    throw ServiceEngineError::invalid_data("The input is not a valid Hex string.");
}

uint32_t read_u32_le(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

void write_u32_le(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void write_i32_le(uint8_t* p, int32_t v) noexcept {
    write_u32_le(p, static_cast<uint32_t>(v));
}

void handle_inbound_client(std::shared_ptr<modem_internal::SharedTcpSocket> client, int32_t port,
                           std::string local_uuid, ModemShareEngine::TraceCallback trace,
                           CancellationToken cancel, std::atomic<int32_t>& auth_seq,
                           std::mutex& key_mutex, std::optional<std::vector<uint8_t>>& lnn_key,
                           std::atomic<std::size_t>& rx_logged) {
    auto emit_trace = [&trace](const std::string& tag) {
        if (trace) {
            try {
                trace(tag);
            } catch (...) {
            }
        }
    };

    for (;;) {
        std::vector<uint8_t> head(fenxiang::modem::CONN_HEAD_SIZE, 0);
        const auto head_res =
            modem_internal::read_exact_ct(*client, head.data(), head.size(), cancel);
        if (head_res.status != modem_internal::StreamReadStatus::Ok) {
            if (!cancel.is_cancelled() &&
                head_res.status != modem_internal::StreamReadStatus::Cancelled) {
                emit_trace("modem_inbound_closed:port=" + std::to_string(port) + ":" +
                           head_res.describe_close());
            }
            return;
        }
        const auto h = fenxiang::modem::try_unpack_conn_header(head);
        if (!h.has_value()) {
            if (rx_logged.fetch_add(1, std::memory_order_seq_cst) < 50) {
                emit_trace("modem_inbound_bad_head:port=" + std::to_string(port));
            }
            continue;
        }
        if (rx_logged.fetch_add(1, std::memory_order_seq_cst) < 50) {
            emit_trace("modem_inbound_rx:port=" + std::to_string(port) +
                       ",mod=" + std::to_string(h->module) + ",flag=" + std::to_string(h->flag) +
                       ",len=" + std::to_string(h->len));
        }
        const std::size_t len = static_cast<std::size_t>(h->len);
        std::vector<uint8_t> payload(len, 0);
        if (len > 0) {
            const auto body_res =
                modem_internal::read_exact_ct(*client, payload.data(), len, cancel);
            if (body_res.status != modem_internal::StreamReadStatus::Ok) {
                if (!cancel.is_cancelled() &&
                    body_res.status != modem_internal::StreamReadStatus::Cancelled) {
                    emit_trace("modem_inbound_closed:port=" + std::to_string(port) + ":" +
                               body_res.describe_close());
                }
                return;
            }
        }
        std::optional<std::vector<uint8_t>> key;
        {
            std::lock_guard<std::mutex> lk(key_mutex);
            key = lnn_key;
        }
        if (port != modem_internal::LOCAL_SESSION_PORT ||
            h->module != fenxiang::modem::MODULE_SESSION || !key.has_value() ||
            payload.size() < 32) {
            continue;
        }
        try {
            const auto [plain, _unused] =
                fenxiang::modem::SoftBusModemCrypto::decrypt_with_key_index(*key, payload);
            (void)_unused;
            const std::string text = modem_internal::decode_null_trimmed_utf8(plain);
            if (modem_internal::try_get_json_int32(text, "CODE") !=
                std::optional<int32_t>{fenxiang::modem::CODE_OPEN_CHANNEL}) {
                continue;
            }
            const std::string rsp_json = modem_internal::j_obj({
                {"CODE", modem_internal::J::i(1)},
                {"API_VERSION", modem_internal::J::i(2)},
                {"DEVICE_ID", modem_internal::J::s(local_uuid)},
                {"UID", modem_internal::J::i(0)},
                {"PID", modem_internal::J::i(1000)},
                {"TRANS_CAPABILITY", modem_internal::J::i(0)},
                {"MTU_SIZE", modem_internal::J::i(65536)},
                {"FIRST_DATA_SIZE", modem_internal::J::i(0)},
                {"PKG_NAME", modem_internal::J::s(std::string())},
                {"AUTH_STATE", modem_internal::J::s(std::string())},
                {"MY_HANDLE_ID", modem_internal::J::i(0)},
                {"PEER_HANDLE_ID", modem_internal::J::i(-1)},
            });
            const std::vector<uint8_t> rsp_bytes(rsp_json.begin(), rsp_json.end());
            const std::vector<uint8_t> enc_rsp =
                fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                    *key, auth_seq.load(std::memory_order_seq_cst), rsp_bytes);
            const int32_t reply_flag = static_cast<int32_t>(static_cast<uint32_t>(h->flag) |
                                                            fenxiang::modem::FLAG_REPLY);
            const std::vector<uint8_t> pkt = fenxiang::modem::pack_conn_frame(
                fenxiang::modem::MODULE_SESSION, h->seq, reply_flag, enc_rsp);
            modem_internal::send_raw_ct(*client, pkt.data(), pkt.size(), cancel);
        } catch (...) {
        }
    }
}

}  // namespace

// ===========================================================================
// modem_internal implementations
// ===========================================================================

namespace modem_internal {

bool ensure_wsa_startup() {
    static const bool ok = [] {
        WSADATA data{};
        return ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ok;
}

std::string trim_copy(const std::string& s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) {
        b++;
    }
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) {
        e--;
    }
    return s.substr(b, e - b);
}

const char* csharp_bool(bool value) noexcept {
    return value ? "True" : "False";
}

std::string machine_name() {
    auto read_env = [](const wchar_t* name) -> std::string {
        const DWORD len = ::GetEnvironmentVariableW(name, nullptr, 0);
        if (len == 0) {
            return {};
        }
        std::wstring buf(static_cast<std::size_t>(len), L'\0');
        const DWORD got = ::GetEnvironmentVariableW(name, buf.data(), len);
        if (got == 0 || got >= len) {
            return {};
        }
        buf.resize(static_cast<std::size_t>(got));
        return utf8_from_wide(buf);
    };
    std::string name = read_env(L"COMPUTERNAME");
    if (!name.empty()) {
        return name;
    }
    return read_env(L"HOSTNAME");
}

std::vector<uint8_t> random_bytes(std::size_t length) {
    std::vector<uint8_t> out(length, 0);
    if (length > 0) {
        nt_ok(::BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(length),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG),
              "BCryptGenRandom");
    }
    return out;
}

int32_t random_i32_range(int32_t start, int32_t end) {
    if (end <= start) {
        return start;
    }
    uint64_t val = 0;
    const std::vector<uint8_t> bytes = random_bytes(sizeof(val));
    std::memcpy(&val, bytes.data(), sizeof(val));
    const uint64_t span = static_cast<uint64_t>(static_cast<int64_t>(end) -
                                                static_cast<int64_t>(start));
    return static_cast<int32_t>(static_cast<int64_t>(start) +
                                static_cast<int64_t>(val % span));
}

int64_t random_i64_range(int64_t start, int64_t end) {
    if (end <= start) {
        return start;
    }
    uint64_t val = 0;
    const std::vector<uint8_t> bytes = random_bytes(sizeof(val));
    std::memcpy(&val, bytes.data(), sizeof(val));
    const uint64_t span = static_cast<uint64_t>(end - start);
    return start + static_cast<int64_t>(val % span);
}

int64_t now_ms() {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

std::string hex_lower(const uint8_t* data, std::size_t len) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; i++) {
        const uint8_t b = data[i];
        out.push_back(HEX[(b >> 4) & 0x0Fu]);
        out.push_back(HEX[b & 0x0Fu]);
    }
    return out;
}

std::string hex_lower(const std::vector<uint8_t>& bytes) {
    return hex_lower(bytes.empty() ? nullptr : bytes.data(), bytes.size());
}

std::string hex_upper(const uint8_t* data, std::size_t len) {
    static constexpr char HEX[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; i++) {
        const uint8_t b = data[i];
        out.push_back(HEX[(b >> 4) & 0x0Fu]);
        out.push_back(HEX[b & 0x0Fu]);
    }
    return out;
}

std::string hex_upper(const std::vector<uint8_t>& bytes) {
    return hex_upper(bytes.empty() ? nullptr : bytes.data(), bytes.size());
}

std::vector<uint8_t> decode_hex(const std::string& text) {
    if (text.size() % 2 != 0) {
        throw ServiceEngineError::invalid_data("Hex string has an odd length.");
    }
    std::vector<uint8_t> out;
    out.reserve(text.size() / 2);
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const int hi = hex_digit_val(static_cast<unsigned char>(text[i]));
        const int lo = hex_digit_val(static_cast<unsigned char>(text[i + 1]));
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::string base64_encode(const std::vector<uint8_t>& data) {
    static constexpr char TABLE[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < data.size(); i += 3) {
        const std::size_t rem = data.size() - i;
        const uint32_t b0 = data[i];
        const uint32_t b1 = rem > 1 ? data[i + 1] : 0;
        const uint32_t b2 = rem > 2 ? data[i + 2] : 0;
        const uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(TABLE[(triple >> 18) & 0x3Fu]);
        out.push_back(TABLE[(triple >> 12) & 0x3Fu]);
        out.push_back(rem > 1 ? TABLE[(triple >> 6) & 0x3Fu] : '=');
        out.push_back(rem > 2 ? TABLE[triple & 0x3Fu] : '=');
    }
    return out;
}

std::vector<uint8_t> base64_decode(const std::string& text) {
    std::string clean;
    clean.reserve(text.size());
    for (unsigned char c : text) {
        if (!std::isspace(c)) {
            clean.push_back(static_cast<char>(c));
        }
    }
    if (clean.size() % 4 != 0) {
        throw ServiceEngineError::invalid_data("Invalid Base64 length.");
    }
    auto val = [](char b) -> uint32_t {
        if (b >= 'A' && b <= 'Z') {
            return static_cast<uint32_t>(b - 'A');
        }
        if (b >= 'a' && b <= 'z') {
            return static_cast<uint32_t>(b - 'a' + 26);
        }
        if (b >= '0' && b <= '9') {
            return static_cast<uint32_t>(b - '0' + 52);
        }
        if (b == '+') {
            return 62u;
        }
        if (b == '/') {
            return 63u;
        }
        throw ServiceEngineError::invalid_data("Invalid Base64 character.");
    };

    std::vector<uint8_t> out;
    out.reserve((clean.size() / 4) * 3);
    for (std::size_t i = 0; i < clean.size(); i += 4) {
        std::size_t pad = 0;
        for (std::size_t j = 0; j < 4; j++) {
            if (clean[i + j] == '=') {
                pad++;
            }
        }
        const uint32_t v0 = clean[i] == '=' ? 0u : val(clean[i]);
        const uint32_t v1 = clean[i + 1] == '=' ? 0u : val(clean[i + 1]);
        const uint32_t v2 = clean[i + 2] == '=' ? 0u : val(clean[i + 2]);
        const uint32_t v3 = clean[i + 3] == '=' ? 0u : val(clean[i + 3]);
        const uint32_t triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push_back(static_cast<uint8_t>((triple >> 16) & 0xFFu));
        if (pad < 2) {
            out.push_back(static_cast<uint8_t>((triple >> 8) & 0xFFu));
        }
        if (pad < 1) {
            out.push_back(static_cast<uint8_t>(triple & 0xFFu));
        }
    }
    return out;
}

std::vector<uint8_t> compute_sha256_bytes(const uint8_t* data, std::size_t len) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    nt_ok(::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0),
          "BCryptOpenAlgorithmProvider(SHA256)");
    std::vector<uint8_t> out(32, 0);
    NTSTATUS st = ::BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0);
    if (st == 0) {
        if (len > 0 && data != nullptr) {
            st = ::BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0);
        }
        if (st == 0) {
            st = ::BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
        }
        ::BCryptDestroyHash(hash);
    }
    ::BCryptCloseAlgorithmProvider(alg, 0);
    nt_ok(st, "BCrypt SHA256");
    return out;
}

std::string compute_sha256_lower_hex(const std::string& text) {
    const std::vector<uint8_t> digest =
        compute_sha256_bytes(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    return hex_lower(digest);
}

std::optional<std::string> try_parse_ipv4_canon(const std::string& text) {
    const std::string trimmed = trim_copy(text);
    if (trimmed.empty()) {
        return std::nullopt;
    }
    in_addr addr{};
    if (::inet_pton(AF_INET, trimmed.c_str(), &addr) != 1) {
        return std::nullopt;
    }
    char buf[INET_ADDRSTRLEN]{};
    if (::inet_ntop(AF_INET, &addr, buf, sizeof(buf)) == nullptr) {
        return std::nullopt;
    }
    return std::string(buf);
}

std::string j_obj(const std::vector<std::pair<std::string, J>>& items) {
    std::string out = "{";
    for (std::size_t idx = 0; idx < items.size(); idx++) {
        if (idx > 0) {
            out.push_back(',');
        }
        out += json_quote(items[idx].first);
        out.push_back(':');
        const J& v = items[idx].second;
        switch (v.tag) {
            case J::Tag::Str:
                out += json_quote(v.str_val);
                break;
            case J::Tag::Int:
                out += std::to_string(v.int_val);
                break;
            case J::Tag::Bool:
                out += (v.bool_val ? "true" : "false");
                break;
            case J::Tag::Raw:
                out += v.str_val;
                break;
        }
    }
    out.push_back('}');
    return out;
}

std::string decode_null_trimmed_utf8(const std::vector<uint8_t>& bytes) {
    std::size_t len = bytes.size();
    while (len > 0 && bytes[len - 1] == 0) {
        len--;
    }
    std::string out;
    out.reserve(len);
    for (std::size_t i = 0; i < len; i++) {
        if (bytes[i] != 0) {
            out.push_back(static_cast<char>(bytes[i]));
        }
    }
    return out;
}

std::optional<std::string> try_get_json_string(const std::string& json, const char* prop) {
    JsonParser parser(json);
    JsonNode root;
    if (!parser.parse(root)) {
        return std::nullopt;
    }
    const JsonNode* val = find_member(root, prop);
    if (!val) {
        return std::nullopt;
    }
    if (val->type == JsonNode::Type::String) {
        return val->string;
    }
    if (val->type == JsonNode::Type::Number) {
        return val->number;
    }
    return std::nullopt;
}

std::optional<int32_t> try_get_json_int32(const std::string& json, const char* prop) {
    JsonParser parser(json);
    JsonNode root;
    if (!parser.parse(root)) {
        return std::nullopt;
    }
    const JsonNode* val = find_member(root, prop);
    if (!val) {
        return std::nullopt;
    }
    std::string num_str;
    if (val->type == JsonNode::Type::Number) {
        num_str = val->number;
    } else if (val->type == JsonNode::Type::String) {
        num_str = trim_copy(val->string);
    } else {
        return std::nullopt;
    }
    if (num_str.empty()) {
        return std::nullopt;
    }
    try {
        std::size_t pos = 0;
        const long long parsed = std::stoll(num_str, &pos);
        if (pos != num_str.size()) {
            return std::nullopt;
        }
        if (parsed < INT32_MIN || parsed > INT32_MAX) {
            return std::nullopt;
        }
        return static_cast<int32_t>(parsed);
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<int32_t> try_get_msg_type(const std::vector<uint8_t>& payload) {
    return try_get_json_int32(decode_null_trimmed_utf8(payload), "MSG_TYPE");
}

bool is_heartbeat(const std::vector<uint8_t>& payload) {
    const std::string text = decode_null_trimmed_utf8(payload);
    JsonParser parser(text);
    JsonNode root;
    if (!parser.parse(root) || root.type != JsonNode::Type::Object) {
        return false;
    }
    return find_member(root, "session_heartbeat") != nullptr &&
           find_member(root, "MSG_TYPE") == nullptr;
}

std::string describe_error_for_trace(const ServiceEngineError& err) {
    if (err.kind() == ServiceEngineError::Kind::Radio && err.radio_reason().has_value()) {
        return std::string("RadioException(reason=") +
               fenxiang::radio::to_string(*err.radio_reason()) + ",native=0)";
    }
    return err.type_name();
}

std::string describe_connect_error_for_trace(const ServiceEngineError& err) {
    if (err.kind() == ServiceEngineError::Kind::Timeout) {
        return "TimeoutException";
    }
    if (err.kind() == ServiceEngineError::Kind::Cancelled) {
        return "OperationCanceledException";
    }
    if (err.kind() == ServiceEngineError::Kind::Io &&
        err.message().rfind("wsa=", 0) == 0) {
        return "IOException," + err.message();
    }
    return err.type_name();
}

std::string describe_br_close(const fenxiang::radio::modem::RfcommError& err) {
    using K = fenxiang::radio::modem::RfcommError::Kind;
    switch (err.kind()) {
        case K::Io:
        case K::EndOfStream:
            if (err.wsa_error() != 0) {
                return "IOException,wsa=" + std::to_string(err.wsa_error());
            }
            return "IOException";
        case K::Radio:
            if (err.radio_reason().has_value()) {
                return fenxiang::radio::to_string(*err.radio_reason());
            }
            return "Unknown";
        case K::Cancelled:
            return "OperationCanceledException";
        case K::Disposed:
            return "ObjectDisposedException";
        default:
            return err.what();
    }
}

ServiceEngineError map_modem_error(const fenxiang::modem::ModemError& err) {
    using K = fenxiang::modem::ModemError::Kind;
    switch (err.kind()) {
        case K::Argument:
        case K::ArgumentOutOfRange:
            return ServiceEngineError::argument(err.what());
        case K::InvalidData:
            return ServiceEngineError::invalid_data(err.what());
        case K::InvalidOperation:
            return ServiceEngineError::invalid_operation(err.what());
        case K::Cryptographic:
            return ServiceEngineError::from_protocol(fenxiang::protocol::crypto_error(err.what()));
        case K::Io:
            return ServiceEngineError::io(err.what());
    }
    return ServiceEngineError::internal(err.what());
}

ServiceEngineError map_rfcomm_error(const fenxiang::radio::modem::RfcommError& err) {
    using K = fenxiang::radio::modem::RfcommError::Kind;
    switch (err.kind()) {
        case K::Radio:
            return ServiceEngineError::from_radio(fenxiang::radio::RadioError::with_native(
                err.radio_reason().value_or(fenxiang::radio::RadioFailureReason::BluetoothUnavailable),
                err.what(), err.wsa_error()));
        case K::Cancelled:
            return ServiceEngineError::cancelled();
        case K::Disposed:
            return ServiceEngineError::object_disposed("The RFCOMM client is disposed.");
        default:
            return ServiceEngineError::io(err.what());
    }
}

ServiceEngineError map_go_error(const fenxiang::radio::modem::GoError& err) {
    using K = fenxiang::radio::modem::GoError::Kind;
    switch (err.kind()) {
        case K::Radio:
            return ServiceEngineError::from_radio(fenxiang::radio::RadioError::with_native(
                err.radio_reason().value_or(fenxiang::radio::RadioFailureReason::WifiDirectFailed),
                err.what(), err.native_error_code()));
        case K::Cancelled:
            return ServiceEngineError::cancelled();
        case K::Disposed:
            return ServiceEngineError::object_disposed("The Wi-Fi Direct GO host is disposed.");
        default:
            return ServiceEngineError::internal(err.what());
    }
}

ServiceEngineError map_gc_error(const fenxiang::radio::modem::GcError& err) {
    using K = fenxiang::radio::modem::GcError::Kind;
    switch (err.kind()) {
        case K::Radio:
            return ServiceEngineError::from_radio(fenxiang::radio::RadioError::with_native(
                err.radio_reason().value_or(fenxiang::radio::RadioFailureReason::WifiDirectFailed),
                err.what(), err.native_error_code()));
        case K::Cancelled:
            return ServiceEngineError::cancelled();
        case K::Disposed:
            return ServiceEngineError::object_disposed("The Wi-Fi Direct GC client is disposed.");
        default:
            return ServiceEngineError::internal(err.what());
    }
}

void delay_ct(std::chrono::milliseconds duration, const CancellationToken& ct) {
    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }
    if (ct.wait_for(duration)) {
        throw ServiceEngineError::cancelled();
    }
}

CancelBridge::CancelBridge(const CancellationToken& ct) {
    if (ct.is_cancelled()) {
        radio_token.cancel();
        return;
    }
    if (ct.is_none()) {
        return;
    }
    watcher = std::thread([this, ct]() {
        while (!stop.load(std::memory_order_acquire)) {
            if (ct.wait_for(std::chrono::milliseconds(50))) {
                radio_token.cancel();
                return;
            }
        }
    });
}

CancelBridge::~CancelBridge() {
    stop.store(true, std::memory_order_release);
    if (watcher.joinable()) {
        watcher.join();
    }
}

// ---- SharedTcpSocket & Winsock2 helpers -----------------------------------

SharedTcpSocket::SharedTcpSocket(SOCKET s) noexcept : sock_(s) {}

SharedTcpSocket::~SharedTcpSocket() {
    close_now();
}

SOCKET SharedTcpSocket::get() const noexcept {
    return sock_.load(std::memory_order_acquire);
}

bool SharedTcpSocket::is_valid() const noexcept {
    return get() != INVALID_SOCKET;
}

bool SharedTcpSocket::is_shutdown() const noexcept {
    return shutdown_called_.load(std::memory_order_acquire);
}

void SharedTcpSocket::shutdown() noexcept {
    shutdown_called_.store(true, std::memory_order_release);
    std::lock_guard<std::mutex> lk(close_mutex_);
    const SOCKET s = sock_.load(std::memory_order_acquire);
    if (s != INVALID_SOCKET) {
        ::shutdown(s, SD_BOTH);
    }
}

void SharedTcpSocket::close_now() noexcept {
    shutdown_called_.store(true, std::memory_order_release);
    SOCKET s = INVALID_SOCKET;
    {
        std::lock_guard<std::mutex> lk(close_mutex_);
        s = sock_.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
    }
    if (s != INVALID_SOCKET) {
        ::shutdown(s, SD_BOTH);
        ::closesocket(s);
    }
}

std::optional<std::string> SharedTcpSocket::local_ipv4_string() const {
    const SOCKET s = get();
    if (s == INVALID_SOCKET) {
        return std::nullopt;
    }
    sockaddr_storage ss{};
    int len = static_cast<int>(sizeof(ss));
    if (::getsockname(s, reinterpret_cast<sockaddr*>(&ss), &len) == SOCKET_ERROR) {
        return std::nullopt;
    }
    if (ss.ss_family == AF_INET) {
        const auto* addr4 = reinterpret_cast<const sockaddr_in*>(&ss);
        char buf[INET_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET, &addr4->sin_addr, buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    } else if (ss.ss_family == AF_INET6) {
        const auto* addr6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr)) {
            in_addr mapped{};
            std::memcpy(&mapped, &addr6->sin6_addr.u.Byte[12], 4);
            char buf[INET_ADDRSTRLEN]{};
            if (::inet_ntop(AF_INET, &mapped, buf, sizeof(buf)) != nullptr) {
                return std::string(buf);
            }
        }
    }
    return std::nullopt;
}

std::string StreamReadResult::describe_close() const {
    if (status == StreamReadStatus::Eof) {
        return "eof";
    }
    if (status == StreamReadStatus::Cancelled) {
        return "canceled";
    }
    if (wsa_error != 0) {
        return "sock:" + std::to_string(wsa_error);
    }
    return "io_err";
}

void configure_modem_tcp_keepalive(SOCKET s) {
    if (s == INVALID_SOCKET) {
        return;
    }
    const BOOL ka_on = TRUE;
    (void)::setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&ka_on),
                       static_cast<int>(sizeof(ka_on)));

    tcp_keepalive ka{};
    ka.onoff = 1;
    ka.keepalivetime = TDC_KEEPALIVE_TIME_SECS * 1000u;
    ka.keepaliveinterval = TDC_KEEPALIVE_INTERVAL_SECS * 1000u;
    DWORD bytes_returned = 0;
    (void)::WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, static_cast<DWORD>(sizeof(ka)), nullptr, 0,
                     &bytes_returned, nullptr, nullptr);

#ifdef TCP_KEEPCNT
    const DWORD retries = TDC_KEEPALIVE_RETRIES;
    (void)::setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, reinterpret_cast<const char*>(&retries),
                       static_cast<int>(sizeof(retries)));
#endif
}

std::shared_ptr<SharedTcpSocket> connect_tcp_with_timeout(
    const std::string& target_ip, int32_t target_port, std::chrono::milliseconds timeout,
    const std::optional<std::string>& local_bind_ip, const CancellationToken& ct,
    const char*& out_stage) {
    out_stage = "bind";
    if (!ensure_wsa_startup()) {
        throw ServiceEngineError::io("WSAStartup failed");
    }
    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }

    const SOCKET raw = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (raw == INVALID_SOCKET) {
        throw ServiceEngineError::io("wsa=" + std::to_string(::WSAGetLastError()));
    }
    auto holder = std::make_shared<SharedTcpSocket>(raw);

    if (local_bind_ip.has_value()) {
        in_addr bind_addr{};
        if (::inet_pton(AF_INET, local_bind_ip->c_str(), &bind_addr) != 1) {
            throw ServiceEngineError::argument("Local bind IP is invalid.");
        }
        sockaddr_in bsa{};
        bsa.sin_family = AF_INET;
        bsa.sin_addr = bind_addr;
        bsa.sin_port = 0;
        if (::bind(raw, reinterpret_cast<const sockaddr*>(&bsa), static_cast<int>(sizeof(bsa))) ==
            SOCKET_ERROR) {
            throw ServiceEngineError::io("wsa=" + std::to_string(::WSAGetLastError()));
        }
    }

    out_stage = "connect";
    if (target_port <= 0 || target_port > 65535) {
        throw ServiceEngineError::argument("Target port is invalid.");
    }
    in_addr target_addr{};
    if (::inet_pton(AF_INET, target_ip.c_str(), &target_addr) != 1) {
        throw ServiceEngineError::argument("Target IP is invalid.");
    }

    u_long nonblock = 1;
    if (::ioctlsocket(raw, FIONBIO, &nonblock) == SOCKET_ERROR) {
        throw ServiceEngineError::io("wsa=" + std::to_string(::WSAGetLastError()));
    }

    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr = target_addr;
    sa.sin_port = ::htons(static_cast<uint16_t>(target_port));

    const int rc = ::connect(raw, reinterpret_cast<const sockaddr*>(&sa),
                             static_cast<int>(sizeof(sa)));
    if (rc == SOCKET_ERROR) {
        const int err = ::WSAGetLastError();
        if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
            throw ServiceEngineError::io("wsa=" + std::to_string(err));
        }

        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;) {
            if (ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                throw ServiceEngineError::timeout("connect_timeout");
            }
            const auto rem_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            const long slice_ms = rem_ms > 50 ? 50L : static_cast<long>(rem_ms);
            fd_set write_fds;
            fd_set except_fds;
            FD_ZERO(&write_fds);
            FD_ZERO(&except_fds);
            FD_SET(raw, &write_fds);
            FD_SET(raw, &except_fds);
            timeval tv{};
            tv.tv_sec = 0;
            tv.tv_usec = slice_ms * 1000L;
            const int sel = ::select(0, nullptr, &write_fds, &except_fds, &tv);
            if (sel < 0) {
                const int sel_err = ::WSAGetLastError();
                if (sel_err == WSAEINTR) {
                    continue;
                }
                throw ServiceEngineError::io("wsa=" + std::to_string(sel_err));
            }
            if (sel > 0) {
                int so_err = 0;
                int so_len = static_cast<int>(sizeof(so_err));
                if (::getsockopt(raw, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err),
                                 &so_len) == SOCKET_ERROR) {
                    throw ServiceEngineError::io("wsa=" + std::to_string(::WSAGetLastError()));
                }
                if (so_err != 0) {
                    throw ServiceEngineError::io("wsa=" + std::to_string(so_err));
                }
                break;
            }
        }
    }

    const BOOL nodelay = TRUE;
    (void)::setsockopt(raw, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay),
                       static_cast<int>(sizeof(nodelay)));
    configure_modem_tcp_keepalive(raw);
    return holder;
}

std::shared_ptr<SharedTcpSocket> bind_tcp_listener(int32_t port, int32_t& out_wsa_error) {
    out_wsa_error = 0;
    if (!ensure_wsa_startup()) {
        out_wsa_error = WSASYSNOTREADY;
        return nullptr;
    }
    const SOCKET raw = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (raw == INVALID_SOCKET) {
        out_wsa_error = ::WSAGetLastError();
        return nullptr;
    }
    auto holder = std::make_shared<SharedTcpSocket>(raw);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = ::htonl(INADDR_ANY);
    sa.sin_port = ::htons(static_cast<uint16_t>(port));
    if (::bind(raw, reinterpret_cast<const sockaddr*>(&sa), static_cast<int>(sizeof(sa))) ==
        SOCKET_ERROR) {
        out_wsa_error = ::WSAGetLastError();
        return nullptr;
    }
    if (::listen(raw, SOMAXCONN) == SOCKET_ERROR) {
        out_wsa_error = ::WSAGetLastError();
        return nullptr;
    }
    u_long nonblock = 1;
    (void)::ioctlsocket(raw, FIONBIO, &nonblock);
    return holder;
}

std::shared_ptr<SharedTcpSocket> accept_tcp_nonblocking(
    SharedTcpSocket& listener, const CancellationToken& ct,
    std::optional<std::string>* out_peer_ip) {
    for (;;) {
        if (ct.is_cancelled() || listener.is_shutdown()) {
            return nullptr;
        }
        const SOCKET raw_listener = listener.get();
        if (raw_listener == INVALID_SOCKET) {
            return nullptr;
        }
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(raw_listener, &read_fds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 50'000;
        const int sel = ::select(0, &read_fds, nullptr, nullptr, &tv);
        if (sel < 0) {
            if (::WSAGetLastError() == WSAEINTR) {
                continue;
            }
            return nullptr;
        }
        if (sel == 0) {
            continue;
        }
        sockaddr_in peer_sa{};
        int peer_len = static_cast<int>(sizeof(peer_sa));
        const SOCKET client =
            ::accept(raw_listener, reinterpret_cast<sockaddr*>(&peer_sa), &peer_len);
        if (client == INVALID_SOCKET) {
            const int err = ::WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
                continue;
            }
            return nullptr;
        }
        u_long nonblock = 1;
        (void)::ioctlsocket(client, FIONBIO, &nonblock);
        if (out_peer_ip != nullptr) {
            char buf[INET_ADDRSTRLEN]{};
            if (::inet_ntop(AF_INET, &peer_sa.sin_addr, buf, sizeof(buf)) != nullptr) {
                *out_peer_ip = std::string(buf);
            } else {
                out_peer_ip->reset();
            }
        }
        return std::make_shared<SharedTcpSocket>(client);
    }
}

void send_raw_ct(SharedTcpSocket& sock, const uint8_t* data, std::size_t len,
                 const CancellationToken& ct) {
    std::size_t sent_total = 0;
    while (sent_total < len) {
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        if (sock.is_shutdown()) {
            throw ServiceEngineError::object_disposed("Socket is closed.");
        }
        const SOCKET raw = sock.get();
        if (raw == INVALID_SOCKET) {
            throw ServiceEngineError::object_disposed("Socket is closed.");
        }
        fd_set write_fds;
        FD_ZERO(&write_fds);
        FD_SET(raw, &write_fds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 50'000;
        const int sel = ::select(0, nullptr, &write_fds, nullptr, &tv);
        if (sel < 0) {
            const int err = ::WSAGetLastError();
            if (err == WSAEINTR) {
                continue;
            }
            throw ServiceEngineError::io("wsa=" + std::to_string(err));
        }
        if (sel == 0) {
            continue;
        }
        const int chunk = static_cast<int>(
            std::min<std::size_t>(len - sent_total, static_cast<std::size_t>(INT_MAX)));
        const int n =
            ::send(raw, reinterpret_cast<const char*>(data + sent_total), chunk, 0);
        if (n == SOCKET_ERROR) {
            const int err = ::WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
                continue;
            }
            throw ServiceEngineError::io("wsa=" + std::to_string(err));
        }
        if (n == 0) {
            throw ServiceEngineError::io("Socket send returned 0.");
        }
        sent_total += static_cast<std::size_t>(n);
    }
}

StreamReadResult read_exact_ct(SharedTcpSocket& sock, uint8_t* buffer, std::size_t len,
                               const CancellationToken& ct) {
    std::size_t offset = 0;
    while (offset < len) {
        if (ct.is_cancelled()) {
            return {StreamReadStatus::Cancelled, 0};
        }
        if (sock.is_shutdown()) {
            return {StreamReadStatus::Eof, 0};
        }
        const SOCKET raw = sock.get();
        if (raw == INVALID_SOCKET) {
            return {StreamReadStatus::Eof, 0};
        }
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(raw, &read_fds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 50'000;
        const int sel = ::select(0, &read_fds, nullptr, nullptr, &tv);
        if (sel < 0) {
            const int err = ::WSAGetLastError();
            if (err == WSAEINTR) {
                continue;
            }
            return {StreamReadStatus::IoError, err};
        }
        if (sel == 0) {
            continue;
        }
        const int want = static_cast<int>(
            std::min<std::size_t>(len - offset, static_cast<std::size_t>(INT_MAX)));
        const int n =
            ::recv(raw, reinterpret_cast<char*>(buffer + offset), want, 0);
        if (n == 0) {
            return {StreamReadStatus::Eof, 0};
        }
        if (n < 0) {
            const int err = ::WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
                continue;
            }
            if (err == WSAECONNRESET || err == WSAESHUTDOWN) {
                return {StreamReadStatus::IoError, err};
            }
            return {StreamReadStatus::IoError, err};
        }
        offset += static_cast<std::size_t>(n);
    }
    return {StreamReadStatus::Ok, 0};
}

bool read_exact_timeout_ct(SharedTcpSocket& sock, uint8_t* buffer, std::size_t len,
                           std::chrono::milliseconds timeout, const CancellationToken& ct) {
    if (timeout.count() <= 0) {
        return len == 0;
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::size_t offset = 0;
    while (offset < len) {
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        if (sock.is_shutdown()) {
            return false;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return false;
        }
        const auto rem_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const long slice_ms = rem_ms > 50 ? 50L : static_cast<long>(rem_ms);
        const SOCKET raw = sock.get();
        if (raw == INVALID_SOCKET) {
            return false;
        }
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(raw, &read_fds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = slice_ms * 1000L;
        const int sel = ::select(0, &read_fds, nullptr, nullptr, &tv);
        if (sel < 0) {
            if (::WSAGetLastError() == WSAEINTR) {
                continue;
            }
            return false;
        }
        if (sel == 0) {
            continue;
        }
        const int want = static_cast<int>(
            std::min<std::size_t>(len - offset, static_cast<std::size_t>(INT_MAX)));
        const int n =
            ::recv(raw, reinterpret_cast<char*>(buffer + offset), want, 0);
        if (n == 0) {
            return false;
        }
        if (n < 0) {
            const int err = ::WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
                continue;
            }
            return false;
        }
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

void send_conn_frame_writer(SharedTcpSocket& sock, int32_t module, int64_t seq, int32_t flag,
                            const std::vector<uint8_t>& payload, const CancellationToken& ct) {
    const std::vector<uint8_t> frame =
        fenxiang::modem::pack_conn_frame(module, seq, flag, payload);
    send_raw_ct(sock, frame.data(), frame.size(), ct);
}

void send_dm_msg(SharedTcpSocket& sock, int64_t seq, const std::string& body,
                 const CancellationToken& ct) {
    const std::vector<uint8_t> bytes(body.begin(), body.end());
    send_conn_frame_writer(sock, fenxiang::modem::MODULE_AUTH_MSG, seq, 0, bytes, ct);
}

std::optional<ConnFrame> read_conn_frame_timed(SharedTcpSocket& sock,
                                               std::optional<std::chrono::milliseconds> timeout,
                                               const CancellationToken& ct) {
    if (timeout.has_value() && timeout->count() <= 0) {
        return std::nullopt;
    }
    const auto deadline = timeout.has_value()
                              ? std::optional<std::chrono::steady_clock::time_point>(
                                    std::chrono::steady_clock::now() + *timeout)
                              : std::nullopt;

    std::vector<uint8_t> head(fenxiang::modem::CONN_HEAD_SIZE, 0);
    try {
        if (deadline.has_value()) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                *deadline - std::chrono::steady_clock::now());
            if (!read_exact_timeout_ct(sock, head.data(), head.size(), rem, ct)) {
                return std::nullopt;
            }
        } else {
            const auto res = read_exact_ct(sock, head.data(), head.size(), ct);
            if (res.status != StreamReadStatus::Ok) {
                return std::nullopt;
            }
        }

        const auto h = fenxiang::modem::try_unpack_conn_header(head);
        if (!h.has_value()) {
            return std::nullopt;
        }
        const std::size_t len = static_cast<std::size_t>(h->len);
        if (len > static_cast<std::size_t>(fenxiang::modem::MAX_PACKET_SIZE)) {
            return std::nullopt;
        }
        std::vector<uint8_t> payload(len, 0);
        if (len > 0) {
            if (deadline.has_value()) {
                const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                    *deadline - std::chrono::steady_clock::now());
                if (!read_exact_timeout_ct(sock, payload.data(), len, rem, ct)) {
                    return std::nullopt;
                }
            } else {
                const auto res = read_exact_ct(sock, payload.data(), len, ct);
                if (res.status != StreamReadStatus::Ok) {
                    return std::nullopt;
                }
            }
        }
        return ConnFrame{h->module, h->seq, h->flag, std::move(payload)};
    } catch (const ServiceEngineError& err) {
        if (err.is_cancelled()) {
            return std::nullopt;
        }
        throw;
    }
}

std::optional<ConnFrame> read_next_dm_msg(SharedTcpSocket& sock,
                                          std::chrono::milliseconds timeout,
                                          const CancellationToken& ct) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!ct.is_cancelled()) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            break;
        }
        const auto rem =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        if (rem.count() <= 0) {
            break;
        }
        auto frame = read_conn_frame_timed(sock, rem, ct);
        if (!frame.has_value()) {
            return std::nullopt;
        }
        if (is_heartbeat(frame->payload)) {
            continue;
        }
        return frame;
    }
    return std::nullopt;
}

std::pair<std::optional<ConnFrame>, std::optional<std::string>> read_conn_frame_detailed(
    SharedTcpSocket& sock, const CancellationToken& ct) {
    std::vector<uint8_t> head(fenxiang::modem::CONN_HEAD_SIZE, 0);
    const auto head_res = read_exact_ct(sock, head.data(), head.size(), ct);
    if (head_res.status != StreamReadStatus::Ok) {
        return {std::nullopt, head_res.describe_close()};
    }
    const auto h = fenxiang::modem::try_unpack_conn_header(head);
    if (!h.has_value()) {
        return {std::nullopt, std::string("bad_head")};
    }
    const std::size_t len = static_cast<std::size_t>(h->len);
    std::vector<uint8_t> payload(len, 0);
    if (len > 0) {
        const auto body_res = read_exact_ct(sock, payload.data(), len, ct);
        if (body_res.status != StreamReadStatus::Ok) {
            return {std::nullopt, body_res.describe_close()};
        }
    }
    return {ConnFrame{h->module, h->seq, h->flag, std::move(payload)}, std::nullopt};
}

// ---- BgGroup & RemoteCallbackSlot -----------------------------------------

BgGroup::~BgGroup() {
    if (armed) {
        stop_and_join();
    }
}

void BgGroup::push(std::thread t) {
    threads.push_back(std::move(t));
}

void BgGroup::transfer_to(BgGroup& dst) noexcept {
    dst.cancel = std::move(cancel);
    dst.threads = std::move(threads);
    dst.armed = true;
    armed = false;
}

void BgGroup::stop_and_join() {
    cancel.cancel();
    for (auto& t : threads) {
        if (t.joinable()) {
            t.join();
        }
    }
    threads.clear();
}

void RemoteCallbackSlot::set(std::function<void()> callback) {
    std::lock_guard<std::mutex> lk(mutex_);
    callback_ = std::move(callback);
}

void RemoteCallbackSlot::invoke() const {
    std::function<void()> cb;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        cb = callback_;
    }
    if (cb) {
        try {
            cb();
        } catch (...) {
        }
    }
}

// ---- TdcChannel -----------------------------------------------------------

TdcChannel::TdcChannel(std::shared_ptr<SharedTcpSocket> socket,
                       std::vector<uint8_t> channel_key, std::string channel_name,
                       ModemShareEngine::TraceCallback trace)
    : socket_(std::move(socket)),
      channel_key_(std::move(channel_key)),
      channel_name_(std::move(channel_name)),
      trace_(std::move(trace)) {}

TdcChannel::~TdcChannel() {
    is_open_.store(false, std::memory_order_seq_cst);
}

void TdcChannel::trace_tag(const std::string& tag) const {
    if (trace_) {
        try {
            trace_(tag);
        } catch (...) {
        }
    }
}

bool TdcChannel::is_open() const noexcept {
    return is_open_.load(std::memory_order_seq_cst);
}

std::optional<std::string> TdcChannel::last_read_close_reason() const {
    std::lock_guard<std::mutex> lk(close_reason_mutex_);
    return last_read_close_reason_;
}

std::shared_ptr<TdcChannel> TdcChannel::open(
    const std::vector<uint8_t>& lnn_session_key, int32_t auth_seq,
    const std::string& local_uuid, const std::string& session_name,
    const std::string& channel_name, const std::string& target_ip, int32_t target_port,
    int32_t route_type, uint32_t open_flags, const std::optional<std::string>& local_bind_ip,
    const ModemShareEngine::TraceCallback& trace, const CancellationToken& ct) {
    const char* stage = "bind";
    try {
        auto sock = connect_tcp_with_timeout(target_ip, target_port, std::chrono::seconds(5),
                                             local_bind_ip, ct, stage);

        stage = "write";
        const std::vector<uint8_t> channel_key = random_bytes(32);
        const std::string req_json = fenxiang::modem::build_tdc_open_channel_json(
            session_name, local_uuid, channel_key, route_type, DEFAULT_PKG_NAME);
        const std::vector<uint8_t> req_bytes(req_json.begin(), req_json.end());
        const std::vector<uint8_t> enc_req =
            fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                lnn_session_key, auth_seq, req_bytes);
        const std::vector<uint8_t> pkt = fenxiang::modem::pack_conn_frame(
            fenxiang::modem::MODULE_SESSION, 2, static_cast<int32_t>(open_flags), enc_req);
        send_raw_ct(*sock, pkt.data(), pkt.size(), ct);

        stage = "read_head";
        const auto read_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        std::vector<uint8_t> head(fenxiang::modem::CONN_HEAD_SIZE, 0);
        const auto head_rem = std::chrono::duration_cast<std::chrono::milliseconds>(
            read_deadline - std::chrono::steady_clock::now());
        if (head_rem.count() <= 0 ||
            !read_exact_timeout_ct(*sock, head.data(), head.size(), head_rem, ct)) {
            if (ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            throw ServiceEngineError::timeout("read_head_timeout");
        }
        const auto h = fenxiang::modem::try_unpack_conn_header(head);
        if (!h.has_value()) {
            if (trace) {
                try {
                    trace("modem_tdc_fail:bad_header");
                } catch (...) {
                }
            }
            return nullptr;
        }

        stage = "read_body";
        const std::size_t len = static_cast<std::size_t>(h->len);
        std::vector<uint8_t> enc_rsp(len, 0);
        if (len > 0) {
            const auto body_rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                read_deadline - std::chrono::steady_clock::now());
            if (body_rem.count() <= 0 ||
                !read_exact_timeout_ct(*sock, enc_rsp.data(), len, body_rem, ct)) {
                if (ct.is_cancelled()) {
                    throw ServiceEngineError::cancelled();
                }
                throw ServiceEngineError::timeout("read_body_timeout");
            }
        }
        const auto [plain_rsp, _unused] =
            fenxiang::modem::SoftBusModemCrypto::decrypt_with_key_index(
                lnn_session_key, enc_rsp);
        (void)_unused;
        const std::string rsp_text = decode_null_trimmed_utf8(plain_rsp);
        if (const auto err_code = try_get_json_int32(rsp_text, "ERR_CODE")) {
            if (*err_code != 0) {
                if (trace) {
                    try {
                        trace("modem_tdc_fail:err=" + std::to_string(*err_code));
                    } catch (...) {
                    }
                }
                return nullptr;
            }
        }

        return std::shared_ptr<TdcChannel>(
            new TdcChannel(std::move(sock), channel_key, channel_name, trace));
    } catch (const fenxiang::modem::ModemError& err) {
        const ServiceEngineError mapped = map_modem_error(err);
        if (trace) {
            try {
                trace("modem_tdc_fail:" + std::string(stage) + ":" +
                      describe_connect_error_for_trace(mapped));
            } catch (...) {
            }
        }
        return nullptr;
    } catch (const ServiceEngineError& err) {
        if (trace) {
            try {
                trace("modem_tdc_fail:" + std::string(stage) + ":" +
                      describe_connect_error_for_trace(err));
            } catch (...) {
            }
        }
        return nullptr;
    }
}

void TdcChannel::send_bytes(const std::vector<uint8_t>& plain_payload,
                            const CancellationToken& ct) {
    const int32_t seq = tx_seq_.fetch_add(1, std::memory_order_seq_cst) + 1;
    const std::vector<uint8_t> rand_iv = random_bytes(12);
    std::array<uint8_t, 12> iv{};
    std::copy_n(rand_iv.data(), 12, iv.data());
    write_i32_le(iv.data(), seq);

    const std::vector<uint8_t> encrypted_tail =
        modem_share_helpers::aes256_gcm_encrypt_nonce(channel_key_, iv, plain_payload);
    std::vector<uint8_t> enc;
    enc.reserve(12 + encrypted_tail.size());
    enc.insert(enc.end(), iv.begin(), iv.end());
    enc.insert(enc.end(), encrypted_tail.begin(), encrypted_tail.end());

    std::vector<uint8_t> pkt(fenxiang::modem::TDC_DATA_HEAD_SIZE + enc.size(), 0);
    write_u32_le(pkt.data(), fenxiang::modem::MAGIC);
    write_i32_le(pkt.data() + 4, seq);
    write_u32_le(pkt.data() + 8, fenxiang::modem::FLAG_BYTES);
    write_u32_le(pkt.data() + 12, static_cast<uint32_t>(enc.size()));
    std::copy(enc.begin(), enc.end(), pkt.data() + fenxiang::modem::TDC_DATA_HEAD_SIZE);

    std::lock_guard<std::mutex> lk(write_mutex_);
    if (!socket_ || !is_open_.load(std::memory_order_seq_cst)) {
        throw ServiceEngineError::object_disposed("TDC channel write half is closed.");
    }
    send_raw_ct(*socket_, pkt.data(), pkt.size(), ct);
}

std::optional<std::vector<uint8_t>> TdcChannel::read_bytes(const CancellationToken& ct) {
    std::lock_guard<std::mutex> lk(read_mutex_);
    if (!socket_) {
        is_open_.store(false, std::memory_order_seq_cst);
        return std::nullopt;
    }
    for (;;) {
        std::array<uint8_t, fenxiang::modem::TDC_DATA_HEAD_SIZE> head{};
        const auto head_res = read_exact_ct(*socket_, head.data(), head.size(), ct);
        if (head_res.status != StreamReadStatus::Ok) {
            {
                std::lock_guard<std::mutex> rlk(close_reason_mutex_);
                last_read_close_reason_ = head_res.describe_close();
            }
            is_open_.store(false, std::memory_order_seq_cst);
            return std::nullopt;
        }
        const uint32_t magic = read_u32_le(head.data());
        const uint32_t flags = read_u32_le(head.data() + 8);
        const uint32_t data_len = read_u32_le(head.data() + 12);
        if (magic != fenxiang::modem::MAGIC ||
            data_len > static_cast<uint32_t>(fenxiang::modem::MAX_PACKET_SIZE)) {
            char buf[96]{};
            std::snprintf(buf, sizeof(buf), "bad_head:magic=0x%08X,flag=%u,len=%u", magic, flags,
                          data_len);
            {
                std::lock_guard<std::mutex> rlk(close_reason_mutex_);
                last_read_close_reason_ = std::string(buf);
            }
            is_open_.store(false, std::memory_order_seq_cst);
            return std::nullopt;
        }
        std::vector<uint8_t> enc(data_len, 0);
        if (data_len > 0) {
            const auto body_res = read_exact_ct(*socket_, enc.data(), data_len, ct);
            if (body_res.status != StreamReadStatus::Ok) {
                {
                    std::lock_guard<std::mutex> rlk(close_reason_mutex_);
                    last_read_close_reason_ = body_res.describe_close();
                }
                is_open_.store(false, std::memory_order_seq_cst);
                return std::nullopt;
            }
        }
        const std::size_t min_cipher_len =
            fenxiang::modem::SoftBusModemCrypto::IV_LENGTH +
            fenxiang::modem::SoftBusModemCrypto::TAG_LENGTH;
        if (data_len == 0 || static_cast<std::size_t>(data_len) < min_cipher_len ||
            (flags != fenxiang::modem::FLAG_BYTES && flags != 2u)) {
            trace_tag("modem_tdc_ctrl_skip:" + channel_name_ + ":flag=" + std::to_string(flags) +
                      ",len=" + std::to_string(data_len));
            continue;
        }
        try {
            return fenxiang::modem::SoftBusModemCrypto::decrypt_raw_aes_gcm(channel_key_, enc);
        } catch (const fenxiang::modem::ModemError& err) {
            const ServiceEngineError mapped = map_modem_error(err);
            {
                std::lock_guard<std::mutex> rlk(close_reason_mutex_);
                last_read_close_reason_ = "err:" + mapped.type_name();
            }
            is_open_.store(false, std::memory_order_seq_cst);
            return std::nullopt;
        }
    }
}

void TdcChannel::shutdown() {
    is_open_.store(false, std::memory_order_seq_cst);
    if (socket_) {
        socket_->shutdown();
    }
}

void TdcChannel::dispose() {
    shutdown();
}

// ---- InboundSoftBusServer -------------------------------------------------

InboundSoftBusServer::InboundSoftBusServer(std::string local_uuid,
                                           ModemShareEngine::TraceCallback trace)
    : local_uuid_(std::move(local_uuid)), trace_(std::move(trace)) {}

InboundSoftBusServer::~InboundSoftBusServer() {
    stop();
}

void InboundSoftBusServer::trace_tag(const std::string& tag) const {
    if (trace_) {
        try {
            trace_(tag);
        } catch (...) {
        }
    }
}

void InboundSoftBusServer::start() {
    if (started_.exchange(true, std::memory_order_seq_cst)) {
        return;
    }
    const std::array<int32_t, 3> ports = {LOCAL_AUTH_PORT, LOCAL_SESSION_PORT, LOCAL_PROXY_PORT};
    for (int32_t port : ports) {
        int32_t wsa_err = 0;
        auto listener = bind_tcp_listener(port, wsa_err);
        if (!listener) {
            trace_tag("modem_inbound_skip:" + std::to_string(port) + ":wsa=" +
                      std::to_string(wsa_err));
            continue;
        }
        {
            std::lock_guard<std::mutex> lk(listeners_mutex_);
            sockets_.push_back(listener);
        }
        std::thread accept_thread([this, port, listener]() {
            for (;;) {
                if (cancel_.is_cancelled()) {
                    break;
                }
                auto client = accept_tcp_nonblocking(*listener, cancel_);
                if (!client) {
                    break;
                }
                if (accept_logged_.fetch_add(1, std::memory_order_seq_cst) < 30) {
                    trace_tag("modem_inbound_accept:port=" + std::to_string(port));
                }
                std::lock_guard<std::mutex> lk(listeners_mutex_);
                if (cancel_.is_cancelled()) {
                    client->close_now();
                    break;
                }
                sockets_.push_back(client);
                client_threads_.emplace_back([this, client, port]() {
                    handle_inbound_client(client, port, local_uuid_, trace_, cancel_,
                                          auth_seq_, key_mutex_, lnn_key_, rx_logged_);
                });
            }
        });
        {
            std::lock_guard<std::mutex> lk(listeners_mutex_);
            accept_threads_.push_back(std::move(accept_thread));
        }
    }
}

void InboundSoftBusServer::attach_auth(int32_t auth_seq, const std::vector<uint8_t>& lnn_key) {
    auth_seq_.store(auth_seq, std::memory_order_seq_cst);
    std::lock_guard<std::mutex> lk(key_mutex_);
    lnn_key_ = lnn_key;
}

void InboundSoftBusServer::stop() {
    cancel_.cancel();
    std::vector<std::shared_ptr<SharedTcpSocket>> sock_copy;
    std::vector<std::thread> accept_list;
    {
        std::lock_guard<std::mutex> lk(listeners_mutex_);
        sock_copy = sockets_;
        accept_list = std::move(accept_threads_);
        accept_threads_.clear();
    }
    for (auto& s : sock_copy) {
        if (s) {
            s->shutdown();
        }
    }
    for (auto& t : accept_list) {
        if (t.joinable()) {
            t.join();
        }
    }
    std::vector<std::thread> client_list;
    {
        std::lock_guard<std::mutex> lk(listeners_mutex_);
        sock_copy = sockets_;
        client_list = std::move(client_threads_);
        client_threads_.clear();
    }
    for (auto& s : sock_copy) {
        if (s) {
            s->shutdown();
        }
    }
    for (auto& t : client_list) {
        if (t.joinable()) {
            t.join();
        }
    }
    std::lock_guard<std::mutex> lk(listeners_mutex_);
    sockets_.clear();
}

// ---- ActiveBindSession / ActiveModemSession -------------------------------

void ActiveBindSession::dispose() noexcept {
    if (tcp) {
        tcp->close_now();
        tcp.reset();
    }
}

void ActiveModemSession::attach_low_latency_guard(
    std::optional<fenxiang::radio::modem::WlanLowLatencyGuard> guard) {
    std::optional<fenxiang::radio::modem::WlanLowLatencyGuard> previous;
    {
        std::lock_guard<std::mutex> lk(low_latency_mutex);
        previous = std::move(low_latency_guard);
        low_latency_guard = std::move(guard);
    }
    previous.reset();
}

void ActiveModemSession::release_low_latency_guard() {
    std::optional<fenxiang::radio::modem::WlanLowLatencyGuard> previous;
    {
        std::lock_guard<std::mutex> lk(low_latency_mutex);
        previous = std::move(low_latency_guard);
        low_latency_guard.reset();
    }
    previous.reset();
}

ActiveModemSession::~ActiveModemSession() {
    if (ch_user) {
        ch_user->shutdown();
    }
    if (ch_signal) {
        ch_signal->shutdown();
    }
    if (ch_manual) {
        ch_manual->shutdown();
    }
    if (p2p_auth_stream) {
        p2p_auth_stream->shutdown();
    }
    if (lan_stream) {
        lan_stream->shutdown();
    }
    if (br_client) {
        br_client->dispose();
    }
    bg_group.stop_and_join();
}

}  // namespace modem_internal

// ===========================================================================
// Public pure helpers (modem_share_helpers & format_traffic_notification)
// ===========================================================================

std::string format_traffic_notification(int64_t rx_bytes, int64_t tx_bytes) {
    const int64_t rx = rx_bytes > 0 ? rx_bytes : 0;
    const int64_t tx = tx_bytes > 0 ? tx_bytes : 0;
    const int64_t total =
        (rx > INT64_MAX - tx) ? INT64_MAX : (rx + tx);
    return "本次使用流量 " + fenxiang::modem::format_traffic_bytes(total) + "，下行 " +
           fenxiang::modem::format_traffic_bytes(rx) + "，上行 " +
           fenxiang::modem::format_traffic_bytes(tx);
}

namespace modem_share_helpers {

std::string unknown_mac_address() {
    return "00:00:00:00:00:00";
}

std::string build_device_id_json(const std::string& te_cmd, const std::string& local_uuid,
                                 const std::string& local_udid, const std::string& local_ip,
                                 int32_t local_user_id, int32_t peer_access_user_sk_id,
                                 const std::vector<uint8_t>& derived_key,
                                 const std::string& local_account_id) {
    return modem_internal::build_device_id_json_impl(
        te_cmd, local_uuid, local_udid, local_ip, local_user_id, peer_access_user_sk_id,
        derived_key, local_account_id);
}

std::string build_device_info_json(int32_t code, const std::string& local_device_name,
                                   const std::string& local_udid, const std::string& local_uuid,
                                   const std::string& local_network_id,
                                   const std::string& local_ip,
                                   const std::string& local_account_id, int32_t local_user_id,
                                   const std::string& bt_mac, const std::string& p2p_mac,
                                   const std::string& hml_mac) {
    return modem_internal::build_device_info_json_impl(
        code, local_device_name, local_udid, local_uuid, local_network_id, local_ip,
        local_account_id, local_user_id, bt_mac, p2p_mac, hml_mac);
}

bool verify_normalized_data_true(const std::vector<uint8_t>& derived_key,
                                 const std::string& reply_json) {
    return modem_internal::verify_normalized_data_true_impl(derived_key, reply_json);
}

std::vector<uint8_t> aes256_gcm_encrypt_nonce(const std::vector<uint8_t>& key,
                                              const std::array<uint8_t, 12>& nonce,
                                              const std::vector<uint8_t>& plaintext) {
    if (key.size() != 32) {
        throw ServiceEngineError::argument("Key must be 32 bytes.");
    }
    const Aes256Block cipher(key);
    uint8_t zero[16] = {0};
    uint8_t hb[16] = {0};
    cipher.encrypt_block(zero, hb);
    const U128 h = be_bytes_to_u128(hb);
    std::array<uint8_t, 16> j0{};
    std::copy_n(nonce.data(), 12, j0.data());
    j0[15] = 1;
    std::vector<uint8_t> ciphertext = aes_ctr_xor(cipher, j0, plaintext);
    std::array<uint8_t, 16> tag = ghash(h, ciphertext);
    uint8_t s0[16] = {0};
    cipher.encrypt_block(j0.data(), s0);
    for (std::size_t i = 0; i < 16; i++) {
        tag[i] ^= s0[i];
    }
    ciphertext.insert(ciphertext.end(), tag.begin(), tag.end());
    return ciphertext;
}

std::optional<int32_t> try_get_msg_type(const std::vector<uint8_t>& payload) {
    return modem_internal::try_get_msg_type(payload);
}

bool is_heartbeat_payload(const std::vector<uint8_t>& payload) {
    return modem_internal::is_heartbeat(payload);
}

std::string decode_null_trimmed_utf8(const std::vector<uint8_t>& bytes) {
    return modem_internal::decode_null_trimmed_utf8(bytes);
}

bool try_handle_p2p_link_reply(const std::vector<uint8_t>& derived_key,
                               const std::vector<uint8_t>& body,
                               WaitCell<std::string>& cell) {
    return modem_internal::handle_p2p_link_reply(derived_key, body, cell);
}

bool try_handle_p2p_go_offer_reply(const std::vector<uint8_t>& derived_key,
                                   const std::vector<uint8_t>& body,
                                   std::string& out_ssid) {
    WaitCell<fenxiang::modem::P2pGoOffer> cell;
    const auto offer = modem_internal::handle_p2p_go_offer_reply(derived_key, body, cell);
    if (!offer.has_value()) {
        return false;
    }
    out_ssid = offer->ssid;
    return true;
}

bool try_handle_verify_p2p_reply(const std::vector<uint8_t>& derived_key,
                                 const std::vector<uint8_t>& body,
                                 std::optional<std::string>& out_ip, int32_t& out_port,
                                 int32_t& out_err_code) {
    WaitCell<modem_internal::VerifyP2pReply> cell;
    const auto reply = modem_internal::handle_verify_p2p_reply(derived_key, body, cell);
    if (!reply.has_value()) {
        return false;
    }
    out_ip = reply->p2p_ip;
    out_port = reply->p2p_port;
    out_err_code = reply->err_code;
    return true;
}

}  // namespace modem_share_helpers

// ===========================================================================
// ModemShareEngine::Impl core & PIN bind
// ===========================================================================

namespace {

fenxiang::modem::ModemTrustStore make_trust_store(const std::string& trust_file_path) {
    try {
        return fenxiang::modem::ModemTrustStore(trust_file_path);
    } catch (const fenxiang::modem::ModemError& err) {
        throw modem_internal::map_modem_error(err);
    }
}

}  // namespace

ModemShareEngine::Impl::Impl(const std::string& trust_file_path, TraceCallback trace)
    : trust_store(make_trust_store(trust_file_path)), trace_cb(std::move(trace)) {}

ModemShareEngine::Impl::~Impl() {
    disposed.store(true, std::memory_order_seq_cst);
    dispose_bind_session();
    std::unique_ptr<modem_internal::ActiveModemSession> session;
    {
        std::lock_guard<std::mutex> lk(active_mutex);
        session = std::move(active_session);
    }
    route_manager.rollback();
    if (session) {
        tear_down_session(std::move(session), false);
    }
}

void ModemShareEngine::Impl::trace(const std::string& tag) const {
    if (trace_cb) {
        try {
            trace_cb(tag);
        } catch (...) {
        }
    }
}

void ModemShareEngine::Impl::set_state(const std::string& state_val,
                                       const std::string& transport_mode,
                                       const std::string& peer_p2p_ip,
                                       const std::string& dns_summary, int32_t mtu,
                                       const std::string& message) {
    std::lock_guard<std::mutex> lk(state_mutex);
    state.state = state_val;
    state.transport_mode = transport_mode;
    state.peer_p2p_ip = peer_p2p_ip;
    state.dns_summary = dns_summary;
    state.mtu = mtu;
    state.message = message;
    if (state_val != "connected") {
        state.has_baseline_counters = false;
    }
}

void ModemShareEngine::Impl::throw_if_disposed() const {
    if (disposed.load(std::memory_order_seq_cst)) {
        throw ServiceEngineError::object_disposed(
            "Cannot access a disposed object: ModemShareEngine.");
    }
}

void ModemShareEngine::Impl::dispose_bind_session() {
    std::unique_ptr<modem_internal::ActiveBindSession> session;
    {
        std::lock_guard<std::mutex> lk(bind_mutex);
        session = std::move(bind_session);
    }
    if (session) {
        session->dispose();
    }
}

ModemStatusSnapshot ModemShareEngine::Impl::get_snapshot() const {
    const auto trust = trust_store.load();
    int64_t rx_delta = 0;
    int64_t tx_delta = 0;

    std::string cur_state;
    std::string cur_transport_mode;
    std::string cur_local_p2p_ip;
    std::string cur_peer_p2p_ip;
    std::string cur_dns_summary;
    int32_t cur_mtu = 0;
    std::string cur_message;
    bool cur_has_baseline = false;
    int64_t cur_base_rx = 0;
    int64_t cur_base_tx = 0;
    {
        std::lock_guard<std::mutex> lk(state_mutex);
        cur_state = state.state;
        cur_transport_mode = state.transport_mode;
        cur_local_p2p_ip = state.local_p2p_ip;
        cur_peer_p2p_ip = state.peer_p2p_ip;
        cur_dns_summary = state.dns_summary;
        cur_mtu = state.mtu;
        cur_message = state.message;
        cur_has_baseline = state.has_baseline_counters;
        cur_base_rx = state.base_rx_bytes;
        cur_base_tx = state.base_tx_bytes;
    }

    if (cur_state == "connected" && cur_has_baseline &&
        !modem_internal::trim_copy(cur_local_p2p_ip).empty()) {
        const auto counters =
            fenxiang::radio::modem::ModemWifiDirectGoHost::try_get_traffic_counters(
                cur_local_p2p_ip);
        if (counters.has_value()) {
            rx_delta = std::max<int64_t>(0, counters->first - cur_base_rx);
            tx_delta = std::max<int64_t>(0, counters->second - cur_base_tx);
            std::lock_guard<std::mutex> lk(state_mutex);
            if (state.state == "connected") {
                state.last_observed_rx_delta =
                    (std::max)(state.last_observed_rx_delta, rx_delta);
                state.last_observed_tx_delta =
                    (std::max)(state.last_observed_tx_delta, tx_delta);
            }
        }
    }

    ModemStatusSnapshot snap;
    snap.state = std::move(cur_state);
    snap.bound = trust.has_value();
    snap.ready_for_bluetooth = trust.has_value() && trust->is_complete_for_br_connect();
    snap.peer_device_name = trust.has_value() ? trust->peer_device_name : std::string();
    snap.transport_mode = std::move(cur_transport_mode);
    snap.peer_p2p_ip = std::move(cur_peer_p2p_ip);
    snap.dns_summary = std::move(cur_dns_summary);
    snap.mtu = cur_mtu;
    snap.rx_bytes = rx_delta;
    snap.tx_bytes = tx_delta;
    snap.message = std::move(cur_message);
    return snap;
}

ModemStatusSnapshot ModemShareEngine::Impl::start_pin_bind(
    const std::optional<std::string>& peer_ip, int32_t peer_port,
    const std::string& local_device_name, const CancellationToken& ct) {
    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }
    std::unique_lock<std::mutex> op_guard(op_lock);
    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }

    try {
        throw_if_disposed();
        disconnect_internal(std::nullopt);
        dispose_bind_session();

        set_state("binding", "", "", "", 0, "正在查找或连接手机…");
        std::string resolved_ip =
            peer_ip.has_value() ? modem_internal::trim_copy(*peer_ip) : std::string();
        const int32_t resolved_port =
            peer_port > 0 ? peer_port : DEFAULT_MODEM_AUTH_PORT;

        if (resolved_ip.empty()) {
            const auto discovered = try_discover_peer_lan_ip(
                local_device_name, std::chrono::seconds(3), ct);
            if (!discovered.has_value() ||
                modem_internal::trim_copy(*discovered).empty()) {
                set_state("error", "", "", "", 0,
                          "未发现手机，请填写手机局域网 IP 后重试。");
                return get_snapshot();
            }
            resolved_ip = *discovered;
        }

        const auto parsed_ip = modem_internal::try_parse_ipv4_canon(resolved_ip);
        if (!parsed_ip.has_value()) {
            set_state("error", "", "", "", 0, "手机 IPv4 地址格式无效。");
            return get_snapshot();
        }

        const std::string trimmed_name = modem_internal::trim_copy(local_device_name);
        const std::string safe_device_name =
            trimmed_name.empty() ? modem_internal::machine_name() : trimmed_name;
        const std::string local_udid =
            fenxiang::modem::ModemTrustStore::generate_local_udid();
        const std::string device_id_hash =
            fenxiang::modem::DmHash::get_udid_hash(local_udid);
        const std::string account_id_hash =
            fenxiang::modem::DmHash::get_account_id_hash16(modem_internal::DEFAULT_ACCOUNT_ID);
        const std::string token_id_hash = fenxiang::modem::DmHash::get_token_id_hash(
            std::to_string(modem_internal::DEFAULT_TOKEN_ID));
        const int32_t logical_session_id =
            modem_internal::random_i32_range(100'000'000, 999'999'999);
        const std::string req_id = std::to_string(
            modem_internal::random_i64_range(1'000'000'000LL, 9'999'999'999LL));

        const char* stage = nullptr;
        std::shared_ptr<modem_internal::SharedTcpSocket> tcp;
        try {
            tcp = modem_internal::connect_tcp_with_timeout(
                *parsed_ip, resolved_port, std::chrono::seconds(5), std::nullopt, ct, stage);
            (void)stage;
        } catch (const ServiceEngineError& e) {
            if (e.kind() == ServiceEngineError::Kind::Timeout) {
                throw ServiceEngineError::cancelled();
            }
            throw;
        }
        trace("modem_bind_tcp_ok");

        const std::string open_json = modem_internal::j_obj({
            {"CODE", modem_internal::J::i(4)},
            {"DEVICE_ID", modem_internal::J::s(local_udid)},
            {"PEER_NETWORK_ID", modem_internal::J::s(std::string())},
            {"PKG_NAME", modem_internal::J::s("ohos.distributedhardware.devicemanager")},
            {"SRC_BUS_NAME",
             modem_internal::J::s("ohos.distributedhardware.devicemanager.resident")},
            {"DST_BUS_NAME",
             modem_internal::J::s("ohos.distributedhardware.devicemanager.resident")},
            {"REQ_ID", modem_internal::J::s(req_id)},
            {"MTU_SIZE", modem_internal::J::i(4096)},
            {"API_VERSION", modem_internal::J::i(2)},
            {"ROUTE_TYPE", modem_internal::J::i(2)},
        });
        std::vector<uint8_t> open_bytes(open_json.begin(), open_json.end());
        open_bytes.push_back(0);
        modem_internal::send_conn_frame_writer(
            *tcp, fenxiang::modem::MODULE_AUTH_CHANNEL, 1, 0, open_bytes, ct);

        const auto open_reply = modem_internal::read_conn_frame_timed(
            *tcp, std::chrono::seconds(5), ct);
        if (!open_reply.has_value()) {
            throw ServiceEngineError::io("bind_open_timeout");
        }

        const std::string nego_json = modem_internal::j_obj({
            {"MSG_TYPE", modem_internal::J::i(80)},
            {"logicalSessionId", modem_internal::J::i(logical_session_id)},
            {"dmVersion", modem_internal::J::s(std::string())},
            {"edition", modem_internal::J::s("5.0.5")},
            {"dmVersionV2", modem_internal::J::s(modem_internal::DM_VERSION)},
            {"pkgName", modem_internal::J::s(modem_internal::DEFAULT_PKG_NAME)},
            {"PEER_PKG_NAME", modem_internal::J::s(modem_internal::DEFAULT_PKG_NAME)},
            {"bundleNameV2", modem_internal::J::s(modem_internal::DEFAULT_PKG_NAME)},
            {"PEER_BUNDLE_NAME_V2", modem_internal::J::s(modem_internal::DEFAULT_PKG_NAME)},
            {"userId", modem_internal::J::i(modem_internal::DEFAULT_USER_ID)},
            {"deviceName", modem_internal::J::s(safe_device_name)},
            {"deviceIdHash", modem_internal::J::s(device_id_hash)},
            {"accountIdHash", modem_internal::J::s(account_id_hash)},
            {"tokenIdHash", modem_internal::J::s(token_id_hash)},
            {"extraInfo", modem_internal::J::s("{}")},
            {"ultrasonicSide", modem_internal::J::i(0)},
            {"peerDisplayId", modem_internal::J::i(0)},
            {"hostPkgLabel", modem_internal::J::s("Fenxiang")},
            {"business_id", modem_internal::J::s(std::string())},
        });
        const std::vector<uint8_t> nego_bytes(nego_json.begin(), nego_json.end());
        modem_internal::send_conn_frame_writer(
            *tcp, fenxiang::modem::MODULE_AUTH_MSG, 2, 0, nego_bytes, ct);

        const auto nego_reply =
            modem_internal::read_next_dm_msg(*tcp, std::chrono::seconds(5), ct);
        if (!nego_reply.has_value() ||
            modem_internal::try_get_msg_type(nego_reply->payload) != std::optional<int32_t>{90}) {
            throw ServiceEngineError::invalid_operation("bind_acl_negotiate_failed");
        }
        const std::string nego_text =
            modem_internal::decode_null_trimmed_utf8(nego_reply->payload);
        const std::string peer_network_id =
            modem_internal::try_get_json_string(nego_text, "networkId").value_or("");
        const std::string peer_device_name =
            modem_internal::try_get_json_string(nego_text, "deviceName").value_or("");

        const std::string confirm_json = modem_internal::j_obj({
            {"MSG_TYPE", modem_internal::J::i(100)},
            {"logicalSessionId", modem_internal::J::i(logical_session_id)},
            {"AUTHTYPE", modem_internal::J::i(1)},
            {"aclTypeList", modem_internal::J::s("null")},
            {"certTypeList", modem_internal::J::s("null")},
            {"DEVICETYPE", modem_internal::J::i(17)},
            {"deviceName", modem_internal::J::s(safe_device_name)},
            {"extraInfo", modem_internal::J::s("{}")},
            {"CUSTOMDESC", modem_internal::J::s("Fenxiang 通信共享")},
        });
        const std::vector<uint8_t> confirm_bytes(confirm_json.begin(), confirm_json.end());
        modem_internal::send_conn_frame_writer(
            *tcp, fenxiang::modem::MODULE_AUTH_MSG, 3, 0, confirm_bytes, ct);

        set_state("binding", "", "", "", 0,
                  "请在手机上点击「始终信任」，等待显示 6 位连接码…");
        const auto confirm_reply =
            modem_internal::read_next_dm_msg(*tcp, std::chrono::seconds(90), ct);
        if (!confirm_reply.has_value() ||
            modem_internal::try_get_msg_type(confirm_reply->payload) !=
                std::optional<int32_t>{110}) {
            throw ServiceEngineError::invalid_operation("bind_user_confirm_rejected");
        }

        auto bind_sess = std::make_unique<modem_internal::ActiveBindSession>();
        bind_sess->tcp = std::move(tcp);
        bind_sess->peer_ip = *parsed_ip;
        bind_sess->peer_port = resolved_port;
        bind_sess->local_udid = local_udid;
        bind_sess->local_device_name = safe_device_name;
        bind_sess->logical_session_id = logical_session_id;
        bind_sess->peer_network_id = peer_network_id;
        bind_sess->peer_device_name = peer_device_name;
        {
            std::lock_guard<std::mutex> lk(bind_mutex);
            bind_session = std::move(bind_sess);
        }
        set_state("awaiting_pin", "", "", "", 0,
                  "手机已确认，请输入屏幕上显示的 6 位连接码。");
        trace("modem_bind_ready_for_pin");
        return get_snapshot();
    } catch (const ServiceEngineError& err) {
        if (err.is_cancelled()) {
            set_state("idle", "", "", "", 0, "已取消绑定。");
            return get_snapshot();
        }
        trace("modem_bind_start_failed:" + err.type_name());
        set_state("error", "", "", "", 0,
                  "发起绑定失败，请确认手机已开启通信共享且处于同一局域网。");
        return get_snapshot();
    } catch (...) {
        trace("modem_bind_start_failed:Exception");
        set_state("error", "", "", "", 0,
                  "发起绑定失败，请确认手机已开启通信共享且处于同一局域网。");
        return get_snapshot();
    }
}

ModemStatusSnapshot ModemShareEngine::Impl::submit_pin(const std::string& pin_code,
                                                       const CancellationToken& ct) {
    const std::string cleaned_pin = modem_internal::trim_copy(pin_code);
    bool all_digits = !cleaned_pin.empty();
    for (unsigned char c : cleaned_pin) {
        if (!std::isdigit(c)) {
            all_digits = false;
            break;
        }
    }
    if (cleaned_pin.size() < 6 || !all_digits) {
        set_state("awaiting_pin", "", "", "", 0, "请输入有效的 6 位数字连接码。");
        return get_snapshot();
    }

    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }
    std::unique_lock<std::mutex> op_guard(op_lock);
    if (ct.is_cancelled()) {
        throw ServiceEngineError::cancelled();
    }

    std::unique_ptr<modem_internal::ActiveBindSession> session;
    {
        std::lock_guard<std::mutex> lk(bind_mutex);
        session = std::move(bind_session);
    }

    try {
        throw_if_disposed();
        if (!session) {
            set_state("error", "", "", "", 0, "当前没有等待连接码的绑定会话。");
            return get_snapshot();
        }

        set_state("binding", "", "", "", 0, "正在校验连接码并保存信任关系…");
        const int32_t logical_session_id = session->logical_session_id;

        fenxiang::modem::HiChainPinClient hi_chain;
        const std::string start_hi_chain = hi_chain.build_start_packet(logical_session_id);
        const std::string msg120 = modem_internal::j_obj({
            {"MSG_TYPE", modem_internal::J::i(120)},
            {"logicalSessionId", modem_internal::J::i(logical_session_id)},
            {"data", modem_internal::J::s(start_hi_chain)},
        });
        modem_internal::send_dm_msg(*session->tcp, 4, msg120, ct);

        const auto reply130 =
            modem_internal::read_next_dm_msg(*session->tcp, std::chrono::seconds(15), ct);
        if (!reply130.has_value() ||
            modem_internal::try_get_msg_type(reply130->payload) != std::optional<int32_t>{130}) {
            throw ServiceEngineError::invalid_operation("bind_pin_130_failed");
        }
        const auto data130 = modem_internal::try_get_json_string(
            modem_internal::decode_null_trimmed_utf8(reply130->payload), "data");
        if (!data130.has_value()) {
            throw ServiceEngineError::invalid_data("missing_130_data");
        }
        const std::string finish_hi_chain =
            hi_chain.process_server_start_and_build_finish(*data130, cleaned_pin, std::nullopt);
        const std::string msg121 = modem_internal::j_obj({
            {"MSG_TYPE", modem_internal::J::i(121)},
            {"logicalSessionId", modem_internal::J::i(logical_session_id)},
            {"data", modem_internal::J::s(finish_hi_chain)},
        });
        modem_internal::send_dm_msg(*session->tcp, 5, msg121, ct);

        const auto reply131 =
            modem_internal::read_next_dm_msg(*session->tcp, std::chrono::seconds(15), ct);
        if (!reply131.has_value() ||
            modem_internal::try_get_msg_type(reply131->payload) != std::optional<int32_t>{131}) {
            throw ServiceEngineError::invalid_operation("bind_pin_131_failed");
        }
        const auto data131 = modem_internal::try_get_json_string(
            modem_internal::decode_null_trimmed_utf8(reply131->payload), "data");
        if (!data131.has_value()) {
            throw ServiceEngineError::invalid_data("missing_131_data");
        }
        const std::vector<uint8_t> pin_session_key =
            hi_chain.verify_server_finish(*data131, true);

        const auto [lnn_priv, lnn_pub] =
            fenxiang::modem::generate_ed25519_agreement_key_pair();
        const auto [tx_priv, tx_pub] =
            fenxiang::modem::generate_ed25519_agreement_key_pair();
        const std::string plain140 = modem_internal::j_obj({
            {"lnnPublicKey",
             modem_internal::J::s(fenxiang::modem::HiChainPinClient::to_lower_hex(lnn_pub))},
            {"transmitPublicKey",
             modem_internal::J::s(fenxiang::modem::HiChainPinClient::to_lower_hex(tx_pub))},
            {"DEVICEID", modem_internal::J::s(session->local_udid)},
            {"peerUserSpaceId", modem_internal::J::i(modem_internal::DEFAULT_USER_ID)},
            {"tokenId", modem_internal::J::i(modem_internal::DEFAULT_TOKEN_ID)},
        });
        const std::string enc140 =
            fenxiang::modem::DmCryptoMgr::encrypt_message(pin_session_key, plain140);
        const std::string msg140 = modem_internal::j_obj({
            {"MSG_TYPE", modem_internal::J::i(140)},
            {"logicalSessionId", modem_internal::J::i(logical_session_id)},
            {"data", modem_internal::J::s(enc140)},
        });
        modem_internal::send_dm_msg(*session->tcp, 6, msg140, ct);

        const auto reply150 =
            modem_internal::read_next_dm_msg(*session->tcp, std::chrono::seconds(15), ct);
        if (!reply150.has_value() ||
            modem_internal::try_get_msg_type(reply150->payload) != std::optional<int32_t>{150}) {
            throw ServiceEngineError::invalid_operation("bind_cred_150_failed");
        }

        std::string peer_udid;
        std::optional<std::vector<uint8_t>> lnn_psk;
        std::optional<std::vector<uint8_t>> tx_psk;
        const auto enc150 = modem_internal::try_get_json_string(
            modem_internal::decode_null_trimmed_utf8(reply150->payload), "data");
        if (enc150.has_value() && !enc150->empty()) {
            const std::string plain150 =
                fenxiang::modem::DmCryptoMgr::decrypt_message(pin_session_key, *enc150);
            peer_udid =
                modem_internal::try_get_json_string(plain150, "DEVICEID").value_or("");
            if (const auto peer_lnn_pub_hex =
                    modem_internal::try_get_json_string(plain150, "lnnPublicKey")) {
                if (!modem_internal::trim_copy(*peer_lnn_pub_hex).empty()) {
                    const std::vector<uint8_t> peer_pub =
                        modem_internal::decode_hex(*peer_lnn_pub_hex);
                    lnn_psk = fenxiang::modem::ed25519_agree_shared_secret(lnn_priv, peer_pub);
                }
            }
            if (const auto peer_tx_pub_hex =
                    modem_internal::try_get_json_string(plain150, "transmitPublicKey")) {
                if (!modem_internal::trim_copy(*peer_tx_pub_hex).empty()) {
                    const std::vector<uint8_t> peer_pub =
                        modem_internal::decode_hex(*peer_tx_pub_hex);
                    tx_psk = fenxiang::modem::ed25519_agree_shared_secret(tx_priv, peer_pub);
                }
            }
        }

        static constexpr const char* LOCAL_LNN_CRED_ID = "fenxiang_lnn_cred_001";
        static constexpr const char* LOCAL_TX_CRED_ID = "fenxiang_tx_cred_001";
        const std::string plain141 = modem_internal::j_obj({
            {"transmitCredentialId", modem_internal::J::s(LOCAL_TX_CRED_ID)},
            {"lnnCredentialId", modem_internal::J::s(LOCAL_LNN_CRED_ID)},
        });
        const std::string enc141 =
            fenxiang::modem::DmCryptoMgr::encrypt_message(pin_session_key, plain141);
        const std::string msg141 = modem_internal::j_obj({
            {"MSG_TYPE", modem_internal::J::i(141)},
            {"logicalSessionId", modem_internal::J::i(logical_session_id)},
            {"data", modem_internal::J::s(enc141)},
        });
        modem_internal::send_dm_msg(*session->tcp, 7, msg141, ct);

        const auto reply151 =
            modem_internal::read_next_dm_msg(*session->tcp, std::chrono::seconds(15), ct);
        if (!reply151.has_value() ||
            modem_internal::try_get_msg_type(reply151->payload) != std::optional<int32_t>{151}) {
            throw ServiceEngineError::invalid_operation("bind_sk_151_failed");
        }

        std::string peer_lnn_cred_id;
        std::string peer_tx_cred_id;
        const auto enc151 = modem_internal::try_get_json_string(
            modem_internal::decode_null_trimmed_utf8(reply151->payload), "data");
        if (enc151.has_value() && !enc151->empty()) {
            const std::string plain151 =
                fenxiang::modem::DmCryptoMgr::decrypt_message(pin_session_key, *enc151);
            peer_lnn_cred_id =
                modem_internal::try_get_json_string(plain151, "lnnCredentialId").value_or("");
            peer_tx_cred_id =
                modem_internal::try_get_json_string(plain151, "transmitCredentialId")
                    .value_or("");
        }

        const int64_t now_ms_value = modem_internal::now_ms();
        const std::string dm_access_json = modem_internal::j_obj({
            {"deviceName", modem_internal::J::s(session->local_device_name)},
            {"deviceNameFull", modem_internal::J::s(session->local_device_name)},
            {"deviceId", modem_internal::J::s(session->local_udid)},
            {"userId", modem_internal::J::i(modem_internal::DEFAULT_USER_ID)},
            {"accountId", modem_internal::J::s(modem_internal::DEFAULT_ACCOUNT_ID)},
            {"tokenId", modem_internal::J::i(modem_internal::DEFAULT_TOKEN_ID)},
            {"bundleName", modem_internal::J::s(modem_internal::DEFAULT_PKG_NAME)},
            {"pkgName", modem_internal::J::s(modem_internal::DEFAULT_PKG_NAME)},
            {"bindLevel", modem_internal::J::i(2)},
            {"sessionKeyId", modem_internal::J::i(1)},
            {"skTimeStamp", modem_internal::J::i(now_ms_value)},
        });
        const std::string sync_msg_str = modem_internal::j_obj({
            {"accessAppSKId", modem_internal::J::s("1")},
            {"accessAppSKTimeStamp", modem_internal::J::i(now_ms_value)},
            {"transmitCredentialId", modem_internal::J::s(LOCAL_TX_CRED_ID)},
            {"accessUserSKId",
             modem_internal::J::s(std::to_string(modem_internal::LOCAL_ACCESS_USER_SK_ID))},
            {"accessUserSKTimeStamp", modem_internal::J::i(now_ms_value)},
            {"lnnCredentialId", modem_internal::J::s(LOCAL_LNN_CRED_ID)},
            {"dmVersion", modem_internal::J::s(modem_internal::DM_VERSION)},
            {"dmAccess", modem_internal::J::raw(dm_access_json)},
            {"proxy", modem_internal::J::s(std::string())},
            {"aclCheckSum",
             modem_internal::J::s("[{\"aclHashList\":\"[]\",\"aclVersion\":\"5.1.0\"}]")},
            {"isCommonFlag", modem_internal::J::b(true)},
            {"dmCertChain", modem_internal::J::s("common")},
        });
        const std::vector<uint8_t> sync_bytes(sync_msg_str.begin(), sync_msg_str.end());
        const std::string plain180 = modem_internal::j_obj({
            {"compressOriLen", modem_internal::J::i(static_cast<int64_t>(sync_bytes.size()))},
            {"compressMsg",
             modem_internal::J::s(modem_internal::base64_encode(
                 fenxiang::modem::DmCryptoMgr::zlib_compress(sync_bytes)))},
        });
        const std::string enc180 =
            fenxiang::modem::DmCryptoMgr::encrypt_message(pin_session_key, plain180);
        const std::string msg180 = modem_internal::j_obj({
            {"MSG_TYPE", modem_internal::J::i(180)},
            {"logicalSessionId", modem_internal::J::i(logical_session_id)},
            {"syncMessage", modem_internal::J::s(enc180)},
        });
        modem_internal::send_dm_msg(*session->tcp, 8, msg180, ct);

        const auto reply190 =
            modem_internal::read_next_dm_msg(*session->tcp, std::chrono::seconds(15), ct);
        if (!reply190.has_value() ||
            modem_internal::try_get_msg_type(reply190->payload) != std::optional<int32_t>{190}) {
            throw ServiceEngineError::invalid_operation("bind_sync_190_failed");
        }

        int32_t peer_access_user_sk_id = 0;
        int32_t peer_access_app_sk_id = 0;
        const auto enc190 = modem_internal::try_get_json_string(
            modem_internal::decode_null_trimmed_utf8(reply190->payload), "syncMessage");
        if (enc190.has_value() && !enc190->empty()) {
            const std::string plain190_wrap =
                fenxiang::modem::DmCryptoMgr::decrypt_message(pin_session_key, *enc190);
            const auto compress_b64 =
                modem_internal::try_get_json_string(plain190_wrap, "compressMsg");
            std::string plain190;
            if (compress_b64.has_value() && !compress_b64->empty()) {
                const std::vector<uint8_t> compressed =
                    modem_internal::base64_decode(*compress_b64);
                const std::vector<uint8_t> plain_bytes =
                    fenxiang::modem::DmCryptoMgr::zlib_decompress(compressed);
                plain190.assign(plain_bytes.begin(), plain_bytes.end());
            } else {
                plain190 = plain190_wrap;
            }
            peer_access_user_sk_id =
                modem_internal::try_get_json_int32(plain190, "accessUserSKId").value_or(0);
            peer_access_app_sk_id =
                modem_internal::try_get_json_int32(plain190, "accessAppSKId").value_or(0);
            if (const auto v =
                    modem_internal::try_get_json_string(plain190, "lnnCredentialId")) {
                peer_lnn_cred_id = *v;
            }
            if (const auto v =
                    modem_internal::try_get_json_string(plain190, "transmitCredentialId")) {
                peer_tx_cred_id = *v;
            }
        }

        const std::string msg200 = modem_internal::j_obj({
            {"MSG_TYPE", modem_internal::J::i(200)},
            {"logicalSessionId", modem_internal::J::i(logical_session_id)},
            {"REPLY", modem_internal::J::i(0)},
            {"reason", modem_internal::J::i(0)},
            {"remainingFrozenTime", modem_internal::J::i(0)},
        });
        modem_internal::send_dm_msg(*session->tcp, 9, msg200, ct);
        (void)modem_internal::read_next_dm_msg(*session->tcp, std::chrono::seconds(10), ct);

        fenxiang::modem::ModemTrustState trust;
        trust.local_udid = session->local_udid;
        trust.local_device_name = session->local_device_name;
        trust.local_account_id = modem_internal::DEFAULT_ACCOUNT_ID;
        trust.local_token_id = modem_internal::DEFAULT_TOKEN_ID;
        trust.local_user_id = modem_internal::DEFAULT_USER_ID;
        trust.local_lnn_cred_id = LOCAL_LNN_CRED_ID;
        trust.local_tx_cred_id = LOCAL_TX_CRED_ID;
        trust.peer_device_name = session->peer_device_name;
        trust.peer_udid = std::move(peer_udid);
        trust.peer_network_id = session->peer_network_id;
        trust.peer_last_lan_ip = session->peer_ip;
        trust.peer_last_lan_port = session->peer_port;
        trust.peer_lnn_cred_id = std::move(peer_lnn_cred_id);
        trust.peer_tx_cred_id = std::move(peer_tx_cred_id);
        trust.peer_access_user_sk_id = peer_access_user_sk_id;
        trust.peer_access_app_sk_id = peer_access_app_sk_id;
        trust.pin_session_key_hex =
            fenxiang::modem::HiChainPinClient::to_lower_hex(pin_session_key);
        if (lnn_psk.has_value()) {
            trust.lnn_psk_hex = fenxiang::modem::HiChainPinClient::to_lower_hex(*lnn_psk);
        }
        if (tx_psk.has_value()) {
            trust.tx_psk_hex = fenxiang::modem::HiChainPinClient::to_lower_hex(*tx_psk);
        }

        session->dispose();
        session.reset();

        populate_peer_metadata_over_lan(trust, ct);
        trust_store.save(trust);
        const bool br_ready = trust.is_complete_for_br_connect();
        trace(br_ready ? "modem_bind_ok:br_ready" : "modem_bind_ok:lan_only");
        set_state("idle", "", "", "", 0,
                  br_ready ? "绑定成功，已支持脱离路由器通过纯蓝牙触发通信共享。"
                           : "绑定成功。");
        return get_snapshot();
    } catch (const fenxiang::modem::ModemError& err) {
        if (session) {
            session->dispose();
            session.reset();
        }
        const ServiceEngineError mapped = modem_internal::map_modem_error(err);
        trace("modem_bind_pin_failed:" + mapped.type_name());
        set_state("error", "", "", "", 0,
                  "连接码校验失败或绑定超时，请重新发起绑定。");
        return get_snapshot();
    } catch (const ServiceEngineError& err) {
        if (session) {
            session->dispose();
            session.reset();
        }
        trace("modem_bind_pin_failed:" + err.type_name());
        set_state("error", "", "", "", 0,
                  "连接码校验失败或绑定超时，请重新发起绑定。");
        return get_snapshot();
    } catch (...) {
        if (session) {
            session->dispose();
            session.reset();
        }
        trace("modem_bind_pin_failed:Exception");
        set_state("error", "", "", "", 0,
                  "连接码校验失败或绑定超时，请重新发起绑定。");
        return get_snapshot();
    }
}

ModemStatusSnapshot ModemShareEngine::Impl::cancel_pin_bind() {
    std::lock_guard<std::mutex> op_guard(op_lock);
    dispose_bind_session();
    bool has_active = false;
    {
        std::lock_guard<std::mutex> lk(active_mutex);
        has_active = (active_session != nullptr);
    }
    if (!has_active) {
        set_state("idle", "", "", "", 0, "已取消绑定。");
    }
    return get_snapshot();
}

ModemStatusSnapshot ModemShareEngine::Impl::unbind() {
    std::lock_guard<std::mutex> op_guard(op_lock);
    dispose_bind_session();
    disconnect_internal(std::nullopt);
    try {
        trust_store.remove();
    } catch (const fenxiang::modem::ModemError& err) {
        throw modem_internal::map_modem_error(err);
    }
    trace("modem_unbound");
    set_state("idle", "", "", "", 0, "已解除通信共享绑定。");
    return get_snapshot();
}

void ModemShareEngine::Impl::populate_peer_metadata_over_lan(
    fenxiang::modem::ModemTrustState& trust, const CancellationToken& ct) {
    if (!trust.is_complete_for_lan_connect()) {
        return;
    }
    try {
        const std::vector<uint8_t> pin_session_key =
            modem_internal::decode_hex(trust.pin_session_key_hex);
        const std::vector<uint8_t> derived_key =
            fenxiang::modem::DmHash::derive_normalized_lnn_key(
                pin_session_key, trust.local_lnn_cred_id, trust.peer_lnn_cred_id);
        const std::string local_uuid =
            modem_internal::compute_sha256_lower_hex("fenxiang-uuid-" + trust.local_udid);
        const std::string local_network_id =
            modem_internal::compute_sha256_lower_hex("fenxiang-netid-" + trust.local_udid);
        const int32_t auth_seq =
            modem_internal::random_i32_range(1'000'000, 999'999'999) & ~1;

        const char* stage = nullptr;
        std::shared_ptr<modem_internal::SharedTcpSocket> tcp;
        try {
            tcp = modem_internal::connect_tcp_with_timeout(
                trust.peer_last_lan_ip, trust.peer_last_lan_port, std::chrono::seconds(5),
                std::nullopt, ct, stage);
            (void)stage;
        } catch (const ServiceEngineError& e) {
            if (e.kind() == ServiceEngineError::Kind::Timeout) {
                throw ServiceEngineError::cancelled();
            }
            throw;
        }
        const std::string local_addr = tcp->local_ipv4_string().value_or("0.0.0.0");

        const std::string dev_id_json = modem_internal::build_device_id_json_impl(
            "getAuthInfo", local_uuid, trust.local_udid, local_addr, trust.local_user_id,
            trust.peer_access_user_sk_id, derived_key, trust.local_account_id);
        std::vector<uint8_t> body(dev_id_json.begin(), dev_id_json.end());
        body.push_back(0);
        modem_internal::send_conn_frame_writer(
            *tcp, fenxiang::modem::MODULE_TRUST_ENGINE, auth_seq, 0, body, ct);

        const auto dev_id_reply =
            modem_internal::read_conn_frame_timed(*tcp, std::chrono::seconds(5), ct);
        if (!dev_id_reply.has_value() ||
            dev_id_reply->module != fenxiang::modem::MODULE_TRUST_ENGINE) {
            return;
        }
        if (!modem_internal::verify_normalized_data_true_impl(
                derived_key, modem_internal::decode_null_trimmed_utf8(dev_id_reply->payload))) {
            return;
        }

        const std::string unknown_mac = modem_share_helpers::unknown_mac_address();
        const std::string dev_info_json = modem_internal::build_device_info_json_impl(
            1, trust.local_device_name, trust.local_udid, local_uuid, local_network_id,
            local_addr, trust.local_account_id, trust.local_user_id, unknown_mac, unknown_mac,
            unknown_mac);
        std::vector<uint8_t> dev_info_bytes(dev_info_json.begin(), dev_info_json.end());
        dev_info_bytes.push_back(0);
        const std::vector<uint8_t> enc =
            fenxiang::modem::SoftBusModemCrypto::encrypt_with_key_index(
                derived_key, auth_seq, dev_info_bytes);
        modem_internal::send_conn_frame_writer(
            *tcp, fenxiang::modem::MODULE_AUTH_CONNECTION, auth_seq, 0, enc, ct);

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < deadline) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            const auto frame = modem_internal::read_conn_frame_timed(*tcp, rem, ct);
            if (!frame.has_value()) {
                break;
            }
            if (frame->module != fenxiang::modem::MODULE_AUTH_CONNECTION) {
                continue;
            }
            try {
                const auto [plain, _unused] =
                    fenxiang::modem::SoftBusModemCrypto::decrypt_with_key_index(
                        derived_key, frame->payload);
                (void)_unused;
                const std::string peer_json = modem_internal::decode_null_trimmed_utf8(plain);
                auto bt_mac = modem_internal::try_get_json_string(peer_json, "BT_MAC");
                if (!bt_mac.has_value()) {
                    bt_mac = modem_internal::try_get_json_string(peer_json, "BR_MAC_ADDR");
                }
                if (bt_mac.has_value() &&
                    fenxiang::modem::ModemTrustState::try_parse_mac48(bt_mac).has_value()) {
                    trust.peer_bt_mac = *bt_mac;
                }
                if (const auto p2p_mac =
                        modem_internal::try_get_json_string(peer_json, "P2P_MAC_ADDR")) {
                    if (fenxiang::modem::ModemTrustState::try_parse_mac48(p2p_mac).has_value()) {
                        trust.peer_p2p_mac = *p2p_mac;
                    }
                }
                if (const auto dev_name =
                        modem_internal::try_get_json_string(peer_json, "DEVICE_NAME")) {
                    if (!modem_internal::trim_copy(*dev_name).empty()) {
                        trust.peer_device_name = *dev_name;
                    }
                }
                if (const auto net_id =
                        modem_internal::try_get_json_string(peer_json, "NETWORK_ID")) {
                    if (!modem_internal::trim_copy(*net_id).empty()) {
                        trust.peer_network_id = *net_id;
                    }
                }
                break;
            } catch (...) {
            }
        }
    } catch (const fenxiang::modem::ModemError& err) {
        trace("modem_meta_capture_skipped:" + modem_internal::map_modem_error(err).type_name());
    } catch (const ServiceEngineError& err) {
        trace("modem_meta_capture_skipped:" + err.type_name());
    } catch (...) {
        trace("modem_meta_capture_skipped:Exception");
    }
}

std::optional<std::string> ModemShareEngine::Impl::try_discover_peer_lan_ip(
    const std::string& local_device_name, std::chrono::milliseconds timeout,
    const CancellationToken& ct) {
    const std::string random_hex = modem_internal::hex_lower(modem_internal::random_bytes(16));
    const std::string local_id = "modem-" + random_hex.substr(0, 12);
    const std::string trimmed = modem_internal::trim_copy(local_device_name);
    const std::string device_name = trimmed.empty() ? modem_internal::machine_name() : trimmed;

    std::shared_ptr<fenxiang::lan::LanCoapDiscoveryService> discovery;
    try {
        discovery =
            std::make_shared<fenxiang::lan::LanCoapDiscoveryService>(local_id, device_name, 5684);
    } catch (...) {
        return std::nullopt;
    }

    modem_share_helpers::WaitCell<std::string> cell;
    std::weak_ptr<fenxiang::lan::LanCoapDiscoveryService> weak_disc = discovery;
    discovery->set_peers_changed_handler([weak_disc, cell]() mutable {
        if (auto locked = weak_disc.lock()) {
            for (const auto& peer : locked->get_peers_snapshot()) {
                if (!modem_internal::trim_copy(peer.wlan_ip).empty()) {
                    (void)cell.try_set(peer.wlan_ip);
                    break;
                }
            }
        }
    });

    struct StopGuard {
        std::shared_ptr<fenxiang::lan::LanCoapDiscoveryService> svc;
        ~StopGuard() {
            if (svc) {
                svc->stop();
            }
        }
    } stop_guard{discovery};

    try {
        discovery->start();
        return cell.wait_with_timeout(timeout, ct);
    } catch (const ServiceEngineError& err) {
        if (err.is_cancelled()) {
            throw;
        }
        return std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

void ModemShareEngine::Impl::dispose() {
    if (disposed.exchange(true, std::memory_order_seq_cst)) {
        return;
    }
    dispose_bind_session();
    std::unique_ptr<modem_internal::ActiveModemSession> session;
    {
        std::lock_guard<std::mutex> lk(active_mutex);
        session = std::move(active_session);
    }
    route_manager.rollback();
    if (session) {
        tear_down_session(std::move(session), true);
    }
}

// ===========================================================================
// ModemShareEngine public wrappers
// ===========================================================================

ModemShareEngine::ModemShareEngine(const std::string& trust_file_path, TraceCallback trace)
    : impl_(std::make_shared<Impl>(trust_file_path, std::move(trace))) {}

ModemShareEngine::~ModemShareEngine() {
    if (impl_) {
        impl_->dispose();
    }
}

ModemShareEngine::ModemShareEngine(ModemShareEngine&&) noexcept = default;
ModemShareEngine& ModemShareEngine::operator=(ModemShareEngine&&) noexcept = default;

const std::string& ModemShareEngine::trust_file_path() const {
    if (!impl_) {
        throw ServiceEngineError::object_disposed(
            "Cannot access a disposed object: ModemShareEngine.");
    }
    return impl_->trust_store.file_path();
}

void ModemShareEngine::on_session_disconnected(SessionDisconnectedCallback handler) {
    if (!impl_) {
        return;
    }
    std::lock_guard<std::mutex> lk(impl_->handlers_mutex);
    impl_->disconnected_handlers.push_back(std::move(handler));
}

ModemStatusSnapshot ModemShareEngine::get_snapshot() const {
    if (!impl_) {
        return ModemStatusSnapshot{};
    }
    return impl_->get_snapshot();
}

ModemStatusSnapshot ModemShareEngine::start_pin_bind(
    const std::optional<std::string>& peer_ip, int32_t peer_port,
    const std::string& local_device_name, const CancellationToken& ct) {
    if (!impl_) {
        throw ServiceEngineError::object_disposed(
            "Cannot access a disposed object: ModemShareEngine.");
    }
    return impl_->start_pin_bind(peer_ip, peer_port, local_device_name, ct);
}

ModemStatusSnapshot ModemShareEngine::submit_pin(const std::string& pin_code,
                                                 const CancellationToken& ct) {
    if (!impl_) {
        throw ServiceEngineError::object_disposed(
            "Cannot access a disposed object: ModemShareEngine.");
    }
    return impl_->submit_pin(pin_code, ct);
}

ModemStatusSnapshot ModemShareEngine::cancel_pin_bind() {
    if (!impl_) {
        throw ServiceEngineError::object_disposed(
            "Cannot access a disposed object: ModemShareEngine.");
    }
    return impl_->cancel_pin_bind();
}

ModemStatusSnapshot ModemShareEngine::unbind() {
    if (!impl_) {
        throw ServiceEngineError::object_disposed(
            "Cannot access a disposed object: ModemShareEngine.");
    }
    return impl_->unbind();
}

ModemStatusSnapshot ModemShareEngine::connect(const std::string& local_device_name,
                                              bool apply_system_route,
                                              const CancellationToken& ct) {
    if (!impl_) {
        throw ServiceEngineError::object_disposed(
            "Cannot access a disposed object: ModemShareEngine.");
    }
    return impl_->connect(local_device_name, apply_system_route, ct);
}

ModemStatusSnapshot ModemShareEngine::disconnect(const std::optional<std::string>& reason) {
    if (!impl_) {
        return ModemStatusSnapshot{};
    }
    return impl_->disconnect(reason);
}

void ModemShareEngine::dispose() {
    if (impl_) {
        impl_->dispose();
    }
}

}  // namespace service
}  // namespace fenxiang
