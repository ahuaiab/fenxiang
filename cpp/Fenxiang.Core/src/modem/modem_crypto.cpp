#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include "fenxiang/modem/modem_crypto.h"

#include "fenxiang/modem/error.h"
#include "modem_internal.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace modem {

namespace {

// ---------------------------------------------------------------------------
// BCrypt status helpers
// ---------------------------------------------------------------------------

std::string status_hex(NTSTATUS status) {
    static const char* hex = "0123456789ABCDEF";
    std::string out = "0x";
    for (int i = 28; i >= 0; i -= 4) {
        out.push_back(hex[(static_cast<uint32_t>(status) >> i) & 0x0F]);
    }
    return out;
}

inline void nt_ok(NTSTATUS status, const char* what) {
    if (status != 0) {
        throw crypto_error(std::string(what) + " (" + status_hex(status) + ")");
    }
}

// ---------------------------------------------------------------------------
// Hashes, HMAC, random bytes
// ---------------------------------------------------------------------------

std::vector<uint8_t> sha256(const std::vector<uint8_t>& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    nt_ok(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0),
          "BCryptOpenAlgorithmProvider");
    try {
        nt_ok(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0), "BCryptCreateHash");
        try {
            if (!data.empty()) {
                nt_ok(BCryptHashData(hash, const_cast<PUCHAR>(data.data()),
                                     static_cast<ULONG>(data.size()), 0),
                      "BCryptHashData");
            }
            DWORD hash_len = 0;
            DWORD cb = 0;
            nt_ok(BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PBYTE>(&hash_len),
                                    sizeof(hash_len), &cb, 0),
                  "BCryptGetProperty(BCRYPT_HASH_LENGTH)");
            std::vector<uint8_t> out(hash_len);
            nt_ok(BCryptFinishHash(hash, out.data(), hash_len, 0), "BCryptFinishHash");
            BCryptDestroyHash(hash);
            BCryptCloseAlgorithmProvider(alg, 0);
            return out;
        } catch (...) {
            BCryptDestroyHash(hash);
            throw;
        }
    } catch (...) {
        BCryptCloseAlgorithmProvider(alg, 0);
        throw;
    }
}

std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key,
                                 const std::vector<uint8_t>& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    nt_ok(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                      BCRYPT_ALG_HANDLE_HMAC_FLAG),
          "BCryptOpenAlgorithmProvider(HMAC)");
    try {
        nt_ok(BCryptCreateHash(alg, &hash, nullptr, 0, const_cast<PUCHAR>(key.data()),
                               static_cast<ULONG>(key.size()), 0),
              "BCryptCreateHash(HMAC)");
        try {
            if (!data.empty()) {
                nt_ok(BCryptHashData(hash, const_cast<PUCHAR>(data.data()),
                                     static_cast<ULONG>(data.size()), 0),
                      "BCryptHashData");
            }
            DWORD hash_len = 0;
            DWORD cb = 0;
            nt_ok(BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PBYTE>(&hash_len),
                                    sizeof(hash_len), &cb, 0),
                  "BCryptGetProperty(BCRYPT_HASH_LENGTH)");
            std::vector<uint8_t> out(hash_len);
            nt_ok(BCryptFinishHash(hash, out.data(), hash_len, 0), "BCryptFinishHash");
            BCryptDestroyHash(hash);
            BCryptCloseAlgorithmProvider(alg, 0);
            return out;
        } catch (...) {
            BCryptDestroyHash(hash);
            throw;
        }
    } catch (...) {
        BCryptCloseAlgorithmProvider(alg, 0);
        throw;
    }
}

std::vector<uint8_t> random_bytes(size_t n) {
    std::vector<uint8_t> out(n);
    if (n > 0) {
        nt_ok(BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(n),
                              BCRYPT_USE_SYSTEM_PREFERRED_RNG),
              "BCryptGenRandom");
    }
    return out;
}

// ---------------------------------------------------------------------------
// AES-256 block cipher (single 16-byte ECB block encryption, no padding)
// ---------------------------------------------------------------------------

class Aes256Block {
public:
    explicit Aes256Block(const std::vector<uint8_t>& key) {
        nt_ok(BCryptOpenAlgorithmProvider(&alg_, BCRYPT_AES_ALGORITHM, nullptr, 0),
              "BCryptOpenAlgorithmProvider(AES)");
        try {
            wchar_t mode[] = BCRYPT_CHAIN_MODE_ECB;
            nt_ok(BCryptSetProperty(alg_, BCRYPT_CHAINING_MODE,
                                    reinterpret_cast<PUCHAR>(mode),
                                    static_cast<ULONG>(sizeof(mode)), 0),
                  "BCryptSetProperty(BCRYPT_CHAIN_MODE_ECB)");
            nt_ok(BCryptGenerateSymmetricKey(alg_, &key_, nullptr, 0,
                                             const_cast<PUCHAR>(key.data()),
                                             static_cast<ULONG>(key.size()), 0),
                  "BCryptGenerateSymmetricKey");
        } catch (...) {
            if (key_) BCryptDestroyKey(key_);
            BCryptCloseAlgorithmProvider(alg_, 0);
            throw;
        }
    }

    ~Aes256Block() {
        if (key_) BCryptDestroyKey(key_);
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
    }

    Aes256Block(const Aes256Block&) = delete;
    Aes256Block& operator=(const Aes256Block&) = delete;

    void encrypt_block(const uint8_t in[16], uint8_t out[16]) const {
        ULONG written = 0;
        nt_ok(BCryptEncrypt(key_, const_cast<PUCHAR>(in), 16, nullptr, nullptr, 0, out, 16,
                            &written, 0),
              "BCryptEncrypt(AES block)");
    }

private:
    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_KEY_HANDLE key_ = nullptr;
};

// ---------------------------------------------------------------------------
// GCM building blocks (GF(2^128), GHASH, CTR)
// ---------------------------------------------------------------------------

struct U128 {
    uint64_t lo = 0;
    uint64_t hi = 0;
};

int u128_bit(const U128& x, int bit) {
    if (bit >= 64) return static_cast<int>((x.hi >> (bit - 64)) & 1);
    return static_cast<int>((x.lo >> bit) & 1);
}

U128 u128_xor(const U128& a, const U128& b) {
    return U128{a.lo ^ b.lo, a.hi ^ b.hi};
}

// Mirrors the Rust `gf_mul`: multiplication in GF(2^128) with the GCM reduction
// polynomial x^128 + x^7 + x^2 + x + 1.
U128 gf_mul(const U128& x, const U128& y) {
    U128 z{0, 0};
    U128 v = y;
    for (int i = 0; i < 128; i++) {
        if (u128_bit(x, 127 - i)) z = u128_xor(z, v);
        const uint64_t lsb = v.lo & 1;
        v.lo = (v.lo >> 1) | (v.hi << 63);
        v.hi >>= 1;
        if (lsb) v.hi ^= 0xE100000000000000ULL;
    }
    return z;
}

U128 be_bytes_to_u128(const uint8_t b[16]) {
    U128 r{0, 0};
    for (int i = 0; i < 8; i++) r.hi = (r.hi << 8) | b[i];
    for (int i = 8; i < 16; i++) r.lo = (r.lo << 8) | b[i];
    return r;
}

std::array<uint8_t, 16> u128_to_be_bytes(const U128& v) {
    std::array<uint8_t, 16> out{};
    for (int i = 0; i < 8; i++) {
        out[static_cast<size_t>(i)] = static_cast<uint8_t>(v.hi >> (8 * (7 - i)));
    }
    for (int i = 0; i < 8; i++) {
        out[static_cast<size_t>(8 + i)] = static_cast<uint8_t>(v.lo >> (8 * (7 - i)));
    }
    return out;
}

// GHASH over the ciphertext only (AAD length is always zero for this module).
std::array<uint8_t, 16> ghash(const U128& h, const std::vector<uint8_t>& ciphertext) {
    U128 y{0, 0};
    for (size_t off = 0; off < ciphertext.size(); off += 16) {
        const size_t n =
            (ciphertext.size() - off >= 16) ? 16 : (ciphertext.size() - off);
        uint8_t block[16] = {0};
        for (size_t i = 0; i < n; i++) block[i] = ciphertext[off + i];
        y = u128_xor(y, be_bytes_to_u128(block));
        y = gf_mul(y, h);
    }
    uint8_t lb[16] = {0};
    const uint64_t bits = static_cast<uint64_t>(ciphertext.size()) * 8;
    for (int i = 0; i < 8; i++) {
        lb[8 + i] = static_cast<uint8_t>(bits >> (8 * (7 - i)));
    }
    y = u128_xor(y, be_bytes_to_u128(lb));
    y = gf_mul(y, h);
    return u128_to_be_bytes(y);
}

std::array<uint8_t, 16> make_j0(const std::vector<uint8_t>& nonce) {
    std::array<uint8_t, 16> j0{};
    for (size_t i = 0; i < 12 && i < nonce.size(); i++) j0[i] = nonce[i];
    j0[15] = 1;
    return j0;
}

void inc32(std::array<uint8_t, 16>& counter) {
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
    for (size_t off = 0; off < input.size(); off += 16) {
        inc32(counter);
        uint8_t block[16] = {0};
        cipher.encrypt_block(counter.data(), block);
        const size_t n = (input.size() - off >= 16) ? 16 : (input.size() - off);
        for (size_t i = 0; i < n; i++) out.push_back(static_cast<uint8_t>(input[off + i] ^ block[i]));
    }
    return out;
}

// Returns {ciphertext, tag}. Requires a 32-byte key and a 12-byte nonce.
std::pair<std::vector<uint8_t>, std::array<uint8_t, 16>> aes_gcm_encrypt(
    const std::vector<uint8_t>& key, const std::vector<uint8_t>& nonce,
    const std::vector<uint8_t>& plaintext) {
    if (key.size() != 32) {
        throw argument_error("Key must be 32 bytes.", "key");
    }
    Aes256Block cipher(key);
    uint8_t zero[16] = {0};
    uint8_t hb[16] = {0};
    cipher.encrypt_block(zero, hb);
    const U128 h = be_bytes_to_u128(hb);
    const std::array<uint8_t, 16> j0 = make_j0(nonce);
    std::vector<uint8_t> ciphertext = aes_ctr_xor(cipher, j0, plaintext);
    std::array<uint8_t, 16> tag = ghash(h, ciphertext);
    uint8_t s0[16] = {0};
    cipher.encrypt_block(j0.data(), s0);
    for (int i = 0; i < 16; i++) tag[static_cast<size_t>(i)] ^= s0[i];
    return {std::move(ciphertext), tag};
}

// Decrypts and authenticates. Throws ModemError (Cryptographic) on a tag
// mismatch or a non-16-byte tag.
std::vector<uint8_t> aes_gcm_decrypt(const std::vector<uint8_t>& key,
                                     const std::vector<uint8_t>& nonce,
                                     const std::vector<uint8_t>& ciphertext,
                                     const std::vector<uint8_t>& tag) {
    if (key.size() != 32) {
        throw argument_error("Key must be 32 bytes.", "key");
    }
    Aes256Block cipher(key);
    uint8_t zero[16] = {0};
    uint8_t hb[16] = {0};
    cipher.encrypt_block(zero, hb);
    const U128 h = be_bytes_to_u128(hb);
    const std::array<uint8_t, 16> j0 = make_j0(nonce);
    std::array<uint8_t, 16> expected = ghash(h, ciphertext);
    uint8_t s0[16] = {0};
    cipher.encrypt_block(j0.data(), s0);
    for (int i = 0; i < 16; i++) expected[static_cast<size_t>(i)] ^= s0[i];

    uint8_t mismatch = 0;
    for (int i = 0; i < 16; i++) {
        const uint8_t provided = (i < static_cast<int>(tag.size())) ? tag[static_cast<size_t>(i)] : 0;
        mismatch |= expected[static_cast<size_t>(i)] ^ provided;
    }
    if (mismatch != 0 || tag.size() != 16) {
        throw crypto_error("The computed authentication tag did not match the input "
                           "authentication tag.");
    }
    return aes_ctr_xor(cipher, j0, ciphertext);
}

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

std::string hex_lower(const std::vector<uint8_t>& bytes) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Big unsigned integer helpers (little-endian uint32 limbs, base 2^32)
// ---------------------------------------------------------------------------

using Big = std::vector<uint32_t>;

void big_normalize(Big& v) {
    while (!v.empty() && v.back() == 0) v.pop_back();
}

const Big& big_prime() {
    // p = 2^255 - 19 = 0x7FFF...FFED (little-endian limbs).
    static const Big p = [] {
        Big v(8, 0xFFFFFFFFu);
        v[0] = 0xFFFFFFEDu;
        v[7] = 0x7FFFFFFFu;
        return v;
    }();
    return p;
}

const Big& big_one() {
    static const Big v{1};
    return v;
}

Big big_from_u64(uint64_t value) {
    Big r;
    while (value != 0) {
        r.push_back(static_cast<uint32_t>(value & 0xFFFFFFFFu));
        value >>= 32;
    }
    return r;
}

Big big_from_le_bytes(const uint8_t* data, size_t n) {
    Big v((n + 3) / 4, 0);
    for (size_t i = 0; i < n; i++) {
        v[i / 4] |= static_cast<uint32_t>(data[i]) << (8 * (i % 4));
    }
    big_normalize(v);
    return v;
}

std::array<uint8_t, 32> big_to_le32(const Big& v) {
    std::array<uint8_t, 32> out{};
    const size_t lim = (v.size() < 8) ? v.size() : 8;
    for (size_t i = 0; i < lim; i++) {
        const uint32_t limb = v[i];
        for (size_t j = 0; j < 4; j++) {
            out[i * 4 + j] = static_cast<uint8_t>(limb >> (8 * j));
        }
    }
    return out;
}

int big_cmp(const Big& a, const Big& b) {
    if (a.size() != b.size()) return a.size() < b.size() ? -1 : 1;
    for (size_t i = a.size(); i-- > 0;) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

Big big_add(const Big& a, const Big& b) {
    const size_t n = std::max(a.size(), b.size());
    Big r(n + 1, 0);
    uint64_t carry = 0;
    for (size_t i = 0; i < n; i++) {
        const uint64_t s = carry + (i < a.size() ? a[i] : 0) + (i < b.size() ? b[i] : 0);
        r[i] = static_cast<uint32_t>(s);
        carry = s >> 32;
    }
    r[n] = static_cast<uint32_t>(carry);
    big_normalize(r);
    return r;
}

Big big_sub(const Big& a, const Big& b) {
    // Precondition: a >= b.
    Big r(a.size(), 0);
    int64_t borrow = 0;
    for (size_t i = 0; i < a.size(); i++) {
        const int64_t s = static_cast<int64_t>(a[i]) -
                          (i < b.size() ? static_cast<int64_t>(b[i]) : 0) - borrow;
        if (s < 0) {
            r[i] = static_cast<uint32_t>(s + (static_cast<int64_t>(1) << 32));
            borrow = 1;
        } else {
            r[i] = static_cast<uint32_t>(s);
            borrow = 0;
        }
    }
    big_normalize(r);
    return r;
}

Big big_mul(const Big& a, const Big& b) {
    if (a.empty() || b.empty()) return {};
    Big r(a.size() + b.size(), 0);
    for (size_t i = 0; i < a.size(); i++) {
        uint64_t carry = 0;
        for (size_t j = 0; j < b.size(); j++) {
            const uint64_t cur = static_cast<uint64_t>(r[i + j]) +
                                 static_cast<uint64_t>(a[i]) * static_cast<uint64_t>(b[j]) +
                                 carry;
            r[i + j] = static_cast<uint32_t>(cur);
            carry = cur >> 32;
        }
        for (size_t k = i + b.size(); carry != 0 && k < r.size(); k++) {
            const uint64_t cur = static_cast<uint64_t>(r[k]) + carry;
            r[k] = static_cast<uint32_t>(cur);
            carry = cur >> 32;
        }
    }
    big_normalize(r);
    return r;
}

int big_bit(const Big& a, size_t i) {
    const size_t limb = i / 32;
    if (limb >= a.size()) return 0;
    return static_cast<int>((a[limb] >> (i % 32)) & 1);
}

size_t big_bits(const Big& a) {
    if (a.empty()) return 0;
    uint32_t top = a.back();
    size_t bits = (a.size() - 1) * 32;
    while (top != 0) {
        bits++;
        top >>= 1;
    }
    return bits;
}

Big big_shr1(const Big& a) {
    if (a.empty()) return {};
    Big r(a.size(), 0);
    for (size_t i = 0; i < a.size(); i++) {
        r[i] = a[i] >> 1;
        if (i + 1 < a.size()) r[i] |= (a[i + 1] & 1) << 31;
    }
    big_normalize(r);
    return r;
}

// Reduces `a` modulo p via bit-by-bit shift-and-subtract long division. Since
// r stays below 2*p < 2^256, r never exceeds 8 limbs.
Big big_mod_p(const Big& a) {
    Big r;
    const size_t bits = big_bits(a);
    for (size_t i = bits; i-- > 0;) {
        r = big_add(r, r);
        if (big_bit(a, i)) r = big_add(r, big_one());
        if (big_cmp(r, big_prime()) >= 0) r = big_sub(r, big_prime());
    }
    return r;
}

Big big_add_mod(const Big& a, const Big& b) {
    return big_mod_p(big_add(a, b));
}

Big big_sub_mod(const Big& a, const Big& b) {
    return big_mod_p(big_sub(big_add(a, big_prime()), b));
}

Big big_mul_mod(const Big& a, const Big& b) {
    return big_mod_p(big_mul(a, b));
}

Big big_mod_pow(const Big& base, const Big& exp) {
    Big result = big_one();
    Big b = big_mod_p(base);
    const size_t bits = big_bits(exp);
    for (size_t i = 0; i < bits; i++) {
        if (big_bit(exp, i)) result = big_mul_mod(result, b);
        b = big_mul_mod(b, b);
    }
    return result;
}

// ---------------------------------------------------------------------------
// Byte/string helpers
// ---------------------------------------------------------------------------

std::vector<uint8_t> ascii_vec(const std::string& text) {
    return std::vector<uint8_t>(text.begin(), text.end());
}

// Mirrors the Rust `ascii_bytes`: decodes UTF-8 to UTF-16 code units, mapping
// every code unit >= 0x80 to '?'.
std::vector<uint8_t> ascii_bytes(const std::string& text) {
    std::vector<uint8_t> out;
    out.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        const uint8_t b = static_cast<uint8_t>(text[i]);
        if (b < 0x80) {
            out.push_back(b);
            i++;
            continue;
        }
        size_t len = 0;
        uint32_t cp = 0;
        if (b >= 0xC2 && b <= 0xDF) {
            len = 2;
            cp = b & 0x1F;
        } else if (b >= 0xE0 && b <= 0xEF) {
            len = 3;
            cp = b & 0x0F;
        } else if (b >= 0xF0 && b <= 0xF4) {
            len = 4;
            cp = b & 0x07;
        } else {
            out.push_back('?');
            i++;
            continue;
        }
        if (i + len > text.size()) {
            out.push_back('?');
            i++;
            continue;
        }
        bool ok = true;
        for (size_t k = 1; k < len; k++) {
            const uint8_t cb = static_cast<uint8_t>(text[i + k]);
            if ((cb & 0xC0) != 0x80) {
                ok = false;
                break;
            }
            cp = (cp << 6) | (cb & 0x3F);
        }
        if (!ok) {
            out.push_back('?');
            i++;
            continue;
        }
        // Encode the code point as UTF-16 code units, mapping each >= 0x80 to '?'.
        if (cp < 0x80) {
            out.push_back(static_cast<uint8_t>(cp));
        } else if (cp < 0x10000) {
            out.push_back('?');
        } else {
            out.push_back('?');
            out.push_back('?');
        }
        i += len;
    }
    return out;
}

std::vector<uint8_t> concat_bytes(const std::vector<std::vector<uint8_t>>& arrays) {
    size_t total = 0;
    for (const auto& a : arrays) total += a.size();
    std::vector<uint8_t> out;
    out.reserve(total);
    for (const auto& a : arrays) out.insert(out.end(), a.begin(), a.end());
    return out;
}

std::vector<uint8_t> append_nul(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> out(data.begin(), data.end());
    out.push_back(0);
    return out;
}

int32_t compare_unsigned(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    const size_t len = std::min(a.size(), b.size());
    for (size_t i = 0; i < len; i++) {
        const int32_t diff = static_cast<int32_t>(a[i]) - static_cast<int32_t>(b[i]);
        if (diff != 0) return diff;
    }
    if (a.size() < b.size()) return -1;
    if (a.size() > b.size()) return 1;
    return 0;
}

bool constant_time_equals(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

// ---------------------------------------------------------------------------
// Minimal raw-JSON helpers used to parse the HiChain envelope
// ---------------------------------------------------------------------------

bool json_ws(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

size_t skip_json_ws(const std::string& s, size_t pos) {
    while (pos < s.size() && json_ws(s[pos])) pos++;
    return pos;
}

// Scans one JSON value starting at `start` and returns one-past-the-end index.
size_t scan_json_value(const std::string& s, size_t start) {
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
        if (ch == ',' || ch == ']' || ch == '}' || json_ws(ch)) break;
        i++;
    }
    return i;
}

std::optional<std::string> raw_object_member(const std::string& s, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = 0;
    while ((pos = s.find(needle, pos)) != std::string::npos) {
        size_t p = pos;
        while (p > 0 && json_ws(s[p - 1])) p--;
        const char prev = (p > 0) ? s[p - 1] : 0;
        if (prev == '{' || prev == ',') {
            const size_t colon = skip_json_ws(s, pos + needle.size());
            if (colon < s.size() && s[colon] == ':') {
                const size_t vs = skip_json_ws(s, colon + 1);
                if (vs < s.size()) {
                    const size_t ve = scan_json_value(s, vs);
                    return s.substr(vs, ve - vs);
                }
            }
        }
        pos += needle.size();
    }
    return std::nullopt;
}

std::vector<std::string> raw_array_elements(const std::string& arr) {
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

std::optional<int64_t> parse_json_int(const std::string& raw) {
    const std::string t = detail::trim(raw);
    if (t.empty()) return std::nullopt;
    try {
        size_t pos = 0;
        const long long v = std::stoll(t, &pos);
        if (pos != t.size()) return std::nullopt;
        return static_cast<int64_t>(v);
    } catch (...) {
        return std::nullopt;
    }
}

std::string compact_json_preserve_order(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    bool in_string = false;
    bool escaped = false;
    for (const char ch : input) {
        if (in_string) {
            out.push_back(ch);
            if (escaped) {
                escaped = false;
            } else if (ch == '\\') {
                escaped = true;
            } else if (ch == '"') {
                in_string = false;
            }
        } else if (ch == '"') {
            in_string = true;
            out.push_back(ch);
        } else if (json_ws(ch)) {
            continue;
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

std::string trim_end_nul(const std::string& s) {
    size_t end = s.size();
    while (end > 0 && s[end - 1] == '\0') end--;
    return s.substr(0, end);
}

// ---------------------------------------------------------------------------
// RFC 1950 / RFC 1951 ZLib
// ---------------------------------------------------------------------------

uint32_t adler32(const uint8_t* data, size_t len) {
    const uint32_t mod = 65521;
    uint32_t a = 1;
    uint32_t b = 0;
    for (size_t i = 0; i < len; i++) {
        a = (a + data[i]) % mod;
        b = (b + a) % mod;
    }
    return (b << 16) | a;
}

struct BitReader {
    const uint8_t* data;
    size_t size;
    size_t bit_pos = 0;

    bool read_bit(int& out) {
        if (bit_pos >= size * 8) return false;
        const size_t byte = bit_pos / 8;
        const size_t off = bit_pos % 8;
        out = (data[byte] >> off) & 1;
        bit_pos++;
        return true;
    }

    bool read_bits(int n, uint32_t& out) {
        uint32_t v = 0;
        for (int i = 0; i < n; i++) {
            int bit = 0;
            if (!read_bit(bit)) return false;
            v |= static_cast<uint32_t>(bit) << i;
        }
        out = v;
        return true;
    }

    void align_to_byte() { bit_pos = (bit_pos + 7) & ~static_cast<size_t>(7); }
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
        const int len = lengths[symbol];
        if (len == 0) continue;
        const int c = next_code[len]++;
        const int shift = max_bits - len;
        const int start = c << shift;
        const int end = (c + 1) << shift;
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
        const size_t byte = (br.bit_pos + static_cast<size_t>(i)) >> 3;
        const int bit = static_cast<int>((br.bit_pos + static_cast<size_t>(i)) & 7);
        out |= ((br.data[byte] >> bit) & 1) << i;
    }
    return true;
}

bool decode_symbol(BitReader& br, const HuffTable& t, int& symbol) {
    int bits;
    if (!peek_bits(br, t.max_bits, bits)) return false;
    const int16_t s = t.sym[static_cast<size_t>(bits)];
    const uint8_t l = t.len[static_cast<size_t>(bits)];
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
            const int li = symbol - 257;
            if (li < 0 || li >= 29) return false;
            uint32_t extra;
            if (!br.read_bits(LENGTH_EXTRA[li], extra)) return false;
            const uint32_t length = static_cast<uint32_t>(LENGTH_BASE[li]) + extra;
            int dsym;
            if (!decode_symbol(br, dist, dsym)) return false;
            if (dsym < 0 || dsym >= 30) return false;
            if (!br.read_bits(DIST_EXTRA[dsym], extra)) return false;
            const uint32_t distance = static_cast<uint32_t>(DIST_BASE[dsym]) + extra;
            if (distance == 0 || distance > out.size()) return false;
            for (uint32_t k = 0; k < length; k++) {
                out.push_back(out[out.size() - distance]);
            }
        }
    }
}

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
            const uint8_t prev = lengths.back();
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

    std::vector<uint8_t> lit_len(lengths.begin(),
                                 lengths.begin() + static_cast<std::ptrdiff_t>(hlit));
    std::vector<uint8_t> dist_len(lengths.begin() + static_cast<std::ptrdiff_t>(hlit),
                                  lengths.end());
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
            const int li = symbol - 257;
            if (li < 0 || li >= 29) return false;
            uint32_t extra;
            if (!br.read_bits(LENGTH_EXTRA[li], extra)) return false;
            const uint32_t length = static_cast<uint32_t>(LENGTH_BASE[li]) + extra;
            int dsym;
            if (!decode_symbol(br, dist, dsym)) return false;
            if (dsym < 0 || dsym >= 30) return false;
            if (!br.read_bits(DIST_EXTRA[dsym], extra)) return false;
            const uint32_t distance = static_cast<uint32_t>(DIST_BASE[dsym]) + extra;
            if (distance == 0 || distance > out.size()) return false;
            for (uint32_t k = 0; k < length; k++) {
                out.push_back(out[out.size() - distance]);
            }
        }
    }
}

bool inflate_raw(BitReader& br, std::vector<uint8_t>& out) {
    bool final = false;
    while (!final) {
        int bfinal = 0;
        if (!br.read_bit(bfinal)) return false;
        final = bfinal != 0;
        uint32_t bt = 0;
        if (!br.read_bits(2, bt)) return false;
        if (bt == 0) {
            br.align_to_byte();
            const size_t off = br.bit_pos / 8;
            if (off + 4 > br.size) return false;
            const uint32_t len = static_cast<uint32_t>(br.data[off]) |
                                 (static_cast<uint32_t>(br.data[off + 1]) << 8);
            const uint32_t nlen = static_cast<uint32_t>(br.data[off + 2]) |
                                  (static_cast<uint32_t>(br.data[off + 3]) << 8);
            if ((len ^ 0xFFFFu) != nlen) return false;
            if (off + 4 + len > br.size) return false;
            out.insert(out.end(), br.data + off + 4, br.data + off + 4 + len);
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

std::vector<uint8_t> zlib_compress_stream(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> out;
    out.reserve(data.size() + 16);
    out.push_back(0x78);
    out.push_back(0x9C);

    if (data.empty()) {
        // Single empty stored block (BFINAL=1, BTYPE=00).
        out.push_back(0x01);
        out.push_back(0x00);
        out.push_back(0x00);  // LEN = 0
        out.push_back(0xFF);
        out.push_back(0xFF);  // NLEN = 0xFFFF
    } else {
        size_t pos = 0;
        while (pos < data.size()) {
            const size_t chunk = std::min<size_t>(data.size() - pos, 65535);
            const bool is_final = (pos + chunk == data.size());
            out.push_back(is_final ? 0x01 : 0x00);
            const uint16_t len = static_cast<uint16_t>(chunk);
            out.push_back(static_cast<uint8_t>(len & 0xFF));
            out.push_back(static_cast<uint8_t>(len >> 8));
            const uint16_t nlen = static_cast<uint16_t>(~len);
            out.push_back(static_cast<uint8_t>(nlen & 0xFF));
            out.push_back(static_cast<uint8_t>(nlen >> 8));
            out.insert(out.end(), data.begin() + static_cast<std::ptrdiff_t>(pos),
                       data.begin() + static_cast<std::ptrdiff_t>(pos + chunk));
            pos += chunk;
        }
    }

    const uint32_t a = adler32(data.data(), data.size());
    out.push_back(static_cast<uint8_t>(a >> 24));
    out.push_back(static_cast<uint8_t>(a >> 16));
    out.push_back(static_cast<uint8_t>(a >> 8));
    out.push_back(static_cast<uint8_t>(a));
    return out;
}

std::vector<uint8_t> zlib_decompress_stream(const std::vector<uint8_t>& src) {
    if (src.size() < 2) {
        throw invalid_data_error("ZLib stream is too short.");
    }
    const uint32_t cmf = src[0];
    const uint32_t flg = src[1];
    if ((cmf & 0x0F) != 8) {
        throw invalid_data_error("Unsupported ZLib compression method.");
    }
    if (((cmf << 8) | flg) % 31 != 0) {
        throw invalid_data_error("Invalid ZLib header checksum.");
    }
    if (flg & 0x20) {
        throw invalid_data_error("ZLib preset dictionary is not supported.");
    }

    BitReader br{src.data() + 2, src.size() - 2, 0};
    std::vector<uint8_t> out;
    if (!inflate_raw(br, out)) {
        throw invalid_data_error("ZLib deflate stream is invalid.");
    }

    const size_t consumed = (br.bit_pos + 7) / 8;
    if (2 + consumed + 4 > src.size()) {
        throw invalid_data_error("ZLib stream is missing the Adler-32 trailer.");
    }
    const uint32_t expected = (static_cast<uint32_t>(src[2 + consumed]) << 24) |
                              (static_cast<uint32_t>(src[2 + consumed + 1]) << 16) |
                              (static_cast<uint32_t>(src[2 + consumed + 2]) << 8) |
                              static_cast<uint32_t>(src[2 + consumed + 3]);
    const uint32_t actual = adler32(out.data(), out.size());
    if (expected != actual) {
        throw invalid_data_error("ZLib Adler-32 checksum mismatch.");
    }
    return out;
}

// ---------------------------------------------------------------------------
// Lossy UTF-8 conversion (mirrors String::from_utf8_lossy)
// ---------------------------------------------------------------------------

std::string utf8_lossy(const std::vector<uint8_t>& bytes) {
    std::string out;
    out.reserve(bytes.size());
    size_t i = 0;
    while (i < bytes.size()) {
        const uint8_t b = bytes[i];
        if (b < 0x80) {
            out.push_back(static_cast<char>(b));
            i++;
            continue;
        }
        size_t len = 0;
        uint32_t cp = 0;
        if (b >= 0xC2 && b <= 0xDF) {
            len = 2;
            cp = b & 0x1F;
        } else if (b >= 0xE0 && b <= 0xEF) {
            len = 3;
            cp = b & 0x0F;
        } else if (b >= 0xF0 && b <= 0xF4) {
            len = 4;
            cp = b & 0x07;
        } else {
            out += "\xEF\xBF\xBD";
            i++;
            continue;
        }
        if (i + len > bytes.size()) {
            out += "\xEF\xBF\xBD";
            i++;
            continue;
        }
        bool ok = true;
        for (size_t k = 1; k < len; k++) {
            const uint8_t cb = bytes[i + k];
            if ((cb & 0xC0) != 0x80) {
                ok = false;
                break;
            }
            cp = (cp << 6) | (cb & 0x3F);
        }
        if (ok) {
            if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) ||
                (len == 4 && cp < 0x10000) || (cp >= 0xD800 && cp <= 0xDFFF) ||
                cp > 0x10FFFF) {
                ok = false;
            }
        }
        if (!ok) {
            out += "\xEF\xBF\xBD";
            i++;
            continue;
        }
        out.append(reinterpret_cast<const char*>(&bytes[i]), len);
        i += len;
    }
    return out;
}

// ---------------------------------------------------------------------------
// HiChain / DM shared constants
// ---------------------------------------------------------------------------

const std::vector<uint8_t> kBaseInfoBytes = ascii_vec("hichain_speke_base_info");
const std::vector<uint8_t> kSharedSecretInfoBytes = ascii_vec("hichain_speke_shared_secret_info");
const std::vector<uint8_t> kSessionKeyInfoBytes = ascii_vec("hichain_speke_sessionkey_info");

}  // namespace

// ---------------------------------------------------------------------------
// Public free functions
// ---------------------------------------------------------------------------

std::vector<uint8_t> hkdf_sha256(const std::vector<uint8_t>& ikm, size_t output_length,
                                 const std::vector<uint8_t>& salt,
                                 const std::vector<uint8_t>& info) {
    const std::vector<uint8_t> prk = hmac_sha256(salt, ikm);
    std::vector<uint8_t> okm;
    std::vector<uint8_t> previous;
    uint8_t counter = 1;
    while (okm.size() < output_length) {
        std::vector<uint8_t> data;
        data.reserve(previous.size() + info.size() + 1);
        data.insert(data.end(), previous.begin(), previous.end());
        data.insert(data.end(), info.begin(), info.end());
        data.push_back(counter);
        previous = hmac_sha256(prk, data);
        okm.insert(okm.end(), previous.begin(), previous.end());
        counter++;
    }
    okm.resize(output_length);
    return okm;
}

std::vector<uint8_t> hash_to_point(const std::vector<uint8_t>& secret32) {
    if (secret32.size() != 32) {
        throw argument_error("Secret must be 32 bytes.", "secret32");
    }
    std::vector<uint8_t> copy = secret32;
    copy[31] &= 0x3F;

    const Big a_in = big_from_le_bytes(copy.data(), 32);
    const Big a_squared = big_mul_mod(a_in, a_in);
    const Big denom = big_add_mod(big_one(), big_mul_mod(big_from_u64(2), a_squared));
    const Big inv_denom = big_mod_pow(denom, big_sub(big_prime(), big_from_u64(2)));
    const Big minus_a = big_sub(big_prime(), big_from_u64(486662));
    const Big b = big_mul_mod(minus_a, inv_denom);
    const Big b2 = big_mul_mod(b, b);
    const Big b3 = big_mul_mod(b2, b);
    const Big curve_a_b2 = big_mul_mod(big_from_u64(486662), b2);
    const Big a_val = big_add_mod(big_add_mod(b3, curve_a_b2), b);
    const Big c = big_add_mod(big_sub_mod(big_prime(), b), minus_a);
    const Big half_pm1 = big_shr1(big_sub(big_prime(), big_one()));
    const Big res = big_mod_pow(a_val, half_pm1);
    const Big& chosen = (big_cmp(res, half_pm1) < 0) ? b : c;

    const std::array<uint8_t, 32> out = big_to_le32(chosen);
    return std::vector<uint8_t>(out.begin(), out.end());
}

std::vector<uint8_t> x25519_scalar_mult(const std::vector<uint8_t>& scalar32,
                                        const std::vector<uint8_t>& u_coord32,
                                        bool big_endian_input, bool clamp_scalar) {
    if (scalar32.size() != 32) {
        throw argument_error("Scalar must be 32 bytes.", "scalar32");
    }
    if (u_coord32.size() != 32) {
        throw argument_error("Coordinate must be 32 bytes.", "uCoord32");
    }

    std::vector<uint8_t> k_bytes = scalar32;
    std::vector<uint8_t> u_bytes = u_coord32;
    if (big_endian_input) {
        std::reverse(k_bytes.begin(), k_bytes.end());
        std::reverse(u_bytes.begin(), u_bytes.end());
    }
    if (clamp_scalar) {
        k_bytes[0] &= 248;
        k_bytes[31] &= 127;
        k_bytes[31] |= 64;
    }
    u_bytes[31] &= 127;

    const Big k = big_from_le_bytes(k_bytes.data(), 32);
    const Big u = big_mod_p(big_from_le_bytes(u_bytes.data(), 32));

    const Big x1 = u;
    Big x2 = big_one();
    Big z2;
    Big x3 = u;
    Big z3 = big_one();
    bool swap = false;

    for (int t = 254; t >= 0; t--) {
        const bool kt = big_bit(k, static_cast<size_t>(t)) != 0;
        swap ^= kt;
        if (swap) {
            std::swap(x2, x3);
            std::swap(z2, z3);
        }
        swap = kt;

        const Big a = big_add_mod(x2, z2);
        const Big aa = big_mul_mod(a, a);
        const Big b = big_sub_mod(x2, z2);
        const Big bb = big_mul_mod(b, b);
        const Big e = big_sub_mod(aa, bb);
        const Big c = big_add_mod(x3, z3);
        const Big d = big_sub_mod(x3, z3);
        const Big da = big_mul_mod(d, a);
        const Big cb = big_mul_mod(c, b);
        const Big da_plus_cb = big_add_mod(da, cb);
        x3 = big_mul_mod(da_plus_cb, da_plus_cb);
        const Big da_minus_cb = big_sub_mod(da, cb);
        z3 = big_mul_mod(x1, big_mul_mod(da_minus_cb, da_minus_cb));
        x2 = big_mul_mod(aa, bb);
        const Big a24e = big_mul_mod(big_from_u64(121665), e);
        z2 = big_mul_mod(e, big_add_mod(aa, a24e));
    }
    if (swap) {
        std::swap(x2, x3);
        std::swap(z2, z3);
    }

    const Big z2_inv = big_mod_pow(z2, big_sub(big_prime(), big_from_u64(2)));
    const Big result = big_mul_mod(x2, z2_inv);
    std::array<uint8_t, 32> fixed32 = big_to_le32(result);
    if (big_endian_input) {
        std::reverse(fixed32.begin(), fixed32.end());
    }
    return std::vector<uint8_t>(fixed32.begin(), fixed32.end());
}

std::pair<std::vector<uint8_t>, std::vector<uint8_t>> generate_ed25519_agreement_key_pair() {
    std::vector<uint8_t> x_priv = random_bytes(32);
    x_priv[0] &= 248;
    x_priv[31] &= 127;
    x_priv[31] |= 64;

    std::vector<uint8_t> base_u(32, 0);
    base_u[0] = 9;
    const std::vector<uint8_t> u_bytes = x25519_scalar_mult(x_priv, base_u, false, true);

    const Big u = big_mod_p(big_from_le_bytes(u_bytes.data(), 32));
    const Big numerator = big_sub_mod(u, big_one());
    const Big denominator_inv =
        big_mod_pow(big_add_mod(u, big_one()), big_sub(big_prime(), big_from_u64(2)));
    const Big y = big_mul_mod(numerator, denominator_inv);
    std::array<uint8_t, 32> y_bytes = big_to_le32(y);
    y_bytes[31] &= 0x7F;

    return {x_priv, std::vector<uint8_t>(y_bytes.begin(), y_bytes.end())};
}

std::vector<uint8_t> ed25519_agree_shared_secret(
    const std::vector<uint8_t>& self_private_key32,
    const std::vector<uint8_t>& peer_ed25519_public_key32) {
    if (self_private_key32.size() != 32) {
        throw argument_error("Private key must be 32 bytes.", "selfPrivateKey32");
    }
    if (peer_ed25519_public_key32.size() != 32) {
        throw argument_error("Public key must be 32 bytes.", "peerEd25519PublicKey32");
    }

    std::vector<uint8_t> peer_y = peer_ed25519_public_key32;
    peer_y[31] &= 0x7F;
    const Big y = big_mod_p(big_from_le_bytes(peer_y.data(), 32));
    const Big numerator = big_add_mod(big_one(), y);
    const Big denominator_inv =
        big_mod_pow(big_sub_mod(big_one(), y), big_sub(big_prime(), big_from_u64(2)));
    const Big u_peer = big_mul_mod(numerator, denominator_inv);
    const std::array<uint8_t, 32> u_peer_bytes = big_to_le32(u_peer);

    return x25519_scalar_mult(self_private_key32,
                              std::vector<uint8_t>(u_peer_bytes.begin(), u_peer_bytes.end()),
                              false, true);
}

// ---------------------------------------------------------------------------
// HiChainPinClient
// ---------------------------------------------------------------------------

HiChainPinClient::HiChainPinClient() = default;

std::vector<uint8_t> HiChainPinClient::session_key() const {
    return session_key_;
}

std::string HiChainPinClient::build_start_packet(int32_t logical_session_id) {
    request_id_str_ = std::to_string(logical_session_id);
    const std::vector<uint8_t> session_salt = random_bytes(32);
    const std::string auth_id_str = hex_lower(random_bytes(16));
    auth_id_self_.assign(auth_id_str.begin(), auth_id_str.end());

    using detail::JsonValue;
    const std::string cred_url = detail::json_object({
        {"credentialType", JsonValue::integer(0)},
        {"keyType", JsonValue::integer(0)},
        {"trustType", JsonValue::integer(0)},
    });

    const std::string handshake_compact = detail::json_object({
        {"vr", JsonValue::str("2.0.0")},
        {"salt", JsonValue::str(hex_lower(session_salt))},
        {"index", JsonValue::integer(1)},
        {"total", JsonValue::integer(1)},
        {"type", JsonValue::integer(0)},
        {"credUrl", JsonValue::str(cred_url)},
        {"ability",
         JsonValue::array({JsonValue::raw(detail::json_object({
             {"protocol", JsonValue::integer(1)},
             {"tdCmds", JsonValue::array({})},
         }))})},
        {"spCmds", JsonValue::array({})},
    });

    self_protected_msg_ = append_nul(ascii_vec(handshake_compact));

    const std::string auth_data_json = detail::json_object({
        {"event", JsonValue::integer(1)},
        {"authIdC", JsonValue::str(hex_lower(auth_id_self_))},
    });
    const std::string second_data_json = detail::json_object({
        {"protocol", JsonValue::integer(1)},
        {"authData", JsonValue::raw(auth_data_json)},
    });
    const std::string first_msg_json = detail::json_object({
        {"type", JsonValue::integer(1)},
        {"data", JsonValue::raw(handshake_compact)},
    });
    const std::string second_msg_json = detail::json_object({
        {"type", JsonValue::integer(3)},
        {"data", JsonValue::raw(second_data_json)},
    });

    return detail::json_object({
        {"requestId", JsonValue::str(request_id_str_)},
        {"appId", JsonValue::str("ohos.distributedhardware.devicemanager")},
        {"msg", JsonValue::array({JsonValue::raw(first_msg_json), JsonValue::raw(second_msg_json)})},
    });
}

std::string HiChainPinClient::process_server_start_and_build_finish(
    const std::string& server_hi_chain_json, const std::string& pin_code,
    const std::optional<std::vector<uint8_t>>& deterministic_esk32) {
    if (detail::trim(server_hi_chain_json).empty()) {
        throw argument_error("Value cannot be null or whitespace.", "serverHiChainJson");
    }
    if (detail::trim(pin_code).empty()) {
        throw argument_error("Value cannot be null or whitespace.", "pinCode");
    }

    const std::string trimmed = trim_end_nul(server_hi_chain_json);

    detail::JsonParser parser(trimmed);
    detail::JsonNode root;
    const detail::JsonNode* msg_node = nullptr;
    if (parser.parse(root) && root.type == detail::JsonNode::Type::Object) {
        msg_node = detail::find_member(root, "msg");
    }
    if (!msg_node || msg_node->type != detail::JsonNode::Type::Array) {
        throw invalid_data_error("HiChain start response missing 'msg' array.");
    }

    std::optional<std::string> peer_handshake_raw;
    std::optional<std::string> auth_data_raw;
    const auto msg_raw = raw_object_member(trimmed, "msg");
    if (msg_raw) {
        for (const std::string& item : raw_array_elements(*msg_raw)) {
            const auto type_raw = raw_object_member(item, "type");
            if (!type_raw) continue;
            const auto type_v = parse_json_int(*type_raw);
            if (!type_v) continue;
            const int64_t type = *type_v;
            const auto data_raw = raw_object_member(item, "data");
            if (type == 2 && data_raw) {
                peer_handshake_raw = compact_json_preserve_order(*data_raw);
            } else if (type == 3 && data_raw) {
                if (const auto ad = raw_object_member(*data_raw, "authData")) {
                    auth_data_raw = *ad;
                }
            } else if (type == 5) {
                throw invalid_operation_error("HiChain peer rejected the PIN handshake start.");
            }
        }
    }
    if (!peer_handshake_raw) {
        throw invalid_data_error("HiChain start response missing type=2 handshake payload.");
    }
    if (!auth_data_raw) {
        throw invalid_data_error("HiChain start response missing type=3 authData payload.");
    }

    detail::JsonParser ad_parser(*auth_data_raw);
    detail::JsonNode ad;
    if (!ad_parser.parse(ad) || ad.type != detail::JsonNode::Type::Object) {
        throw invalid_operation_error("authData must be a JSON object.");
    }
    const int32_t event = detail::node_int32(detail::find_member(ad, "event")).value_or(-1);
    if (event != 2) {
        throw invalid_operation_error("Expected EC-SPEKE event=2, got event=" +
                                      std::to_string(event) + ".");
    }
    const auto auth_id_s = detail::node_string(detail::find_member(ad, "authIdS"));
    if (!auth_id_s) throw invalid_data_error("Missing authIdS.");
    const auto salt_hex = detail::node_string(detail::find_member(ad, "salt"));
    if (!salt_hex) throw invalid_data_error("Missing salt.");
    const auto epk_s_hex = detail::node_string(detail::find_member(ad, "epkS"));
    if (!epk_s_hex) throw invalid_data_error("Missing epkS.");

    const std::vector<uint8_t> auth_id_peer = detail::decode_hex(*auth_id_s);
    const std::vector<uint8_t> salt16 = detail::decode_hex(*salt_hex);
    const std::vector<uint8_t> epk_peer = detail::decode_hex(*epk_s_hex);

    peer_protected_msg_ = append_nul(ascii_vec(*peer_handshake_raw));

    const std::vector<uint8_t> psk = ascii_bytes(pin_code);
    const std::vector<uint8_t> secret = hkdf_sha256(psk, 32, salt16, kBaseInfoBytes);
    const std::vector<uint8_t> base_point = hash_to_point(secret);

    std::vector<uint8_t> esk_self;
    if (deterministic_esk32) {
        if (deterministic_esk32->size() != 32) {
            throw argument_error("Deterministic ephemeral key must be 32 bytes.",
                                 "deterministicEsk32");
        }
        esk_self = *deterministic_esk32;
    } else {
        esk_self = random_bytes(32);
    }
    esk_self[31] &= 0xF8;
    esk_self[0] &= 0x7F;
    esk_self[0] |= 0x40;

    const std::vector<uint8_t> epk_self = x25519_scalar_mult(esk_self, base_point, false, true);
    const std::vector<uint8_t> p_point = x25519_scalar_mult(esk_self, epk_peer, false, true);

    const std::vector<uint8_t> sid_self = sha256(concat_bytes({auth_id_self_, epk_self}));
    const std::vector<uint8_t> sid_peer = sha256(concat_bytes({auth_id_peer, epk_peer}));
    const int32_t cmp = compare_unsigned(sid_self, sid_peer);
    const std::vector<uint8_t> sid = (cmp >= 0) ? concat_bytes({sid_self, sid_peer})
                                                : concat_bytes({sid_peer, sid_self});

    const std::vector<uint8_t> shared_secret =
        sha256(concat_bytes({sid, p_point, kSharedSecretInfoBytes}));
    const std::vector<uint8_t> kcf_data_c =
        sha256(concat_bytes({std::vector<uint8_t>{0x04}, epk_self, epk_peer, shared_secret,
                             base_point, self_protected_msg_, peer_protected_msg_}));
    expected_kcf_data_s_ =
        sha256(concat_bytes({std::vector<uint8_t>{0x03}, epk_self, epk_peer, shared_secret,
                             base_point, peer_protected_msg_, self_protected_msg_}));

    session_key_ = hkdf_sha256(shared_secret, 32, salt16, kSessionKeyInfoBytes);

    using detail::JsonValue;
    const std::string auth_data_json = detail::json_object({
        {"event", JsonValue::integer(3)},
        {"epkC", JsonValue::str(hex_lower(epk_self))},
        {"kcfDataC", JsonValue::str(hex_lower(kcf_data_c))},
    });
    const std::string data_json = detail::json_object({
        {"protocol", JsonValue::integer(1)},
        {"authData", JsonValue::raw(auth_data_json)},
    });
    const std::string item_json = detail::json_object({
        {"type", JsonValue::integer(3)},
        {"data", JsonValue::raw(data_json)},
    });

    return detail::json_object({
        {"requestId", JsonValue::str(request_id_str_)},
        {"appId", JsonValue::str("ohos.distributedhardware.devicemanager")},
        {"msg", JsonValue::array({JsonValue::raw(item_json)})},
    });
}

std::vector<uint8_t> HiChainPinClient::verify_server_finish(
    const std::string& server_finish_json, bool require_exact_kcf_match) const {
    if (detail::trim(server_finish_json).empty()) {
        throw argument_error("Value cannot be null or whitespace.", "serverFinishJson");
    }

    const std::string trimmed = trim_end_nul(server_finish_json);

    detail::JsonParser parser(trimmed);
    detail::JsonNode root;
    const detail::JsonNode* msg_node = nullptr;
    if (parser.parse(root) && root.type == detail::JsonNode::Type::Object) {
        msg_node = detail::find_member(root, "msg");
    }
    if (!msg_node || msg_node->type != detail::JsonNode::Type::Array) {
        throw invalid_data_error("HiChain finish response missing 'msg' array.");
    }

    std::optional<std::string> kcf_s_hex;
    const auto msg_raw = raw_object_member(trimmed, "msg");
    if (msg_raw) {
        for (const std::string& item : raw_array_elements(*msg_raw)) {
            const auto type_raw = raw_object_member(item, "type");
            if (!type_raw) continue;
            const auto type_v = parse_json_int(*type_raw);
            if (!type_v) continue;
            const int64_t type = *type_v;
            if (type == 5) {
                throw invalid_operation_error("HiChain peer rejected PIN verification.");
            }
            if (type == 3) {
                const auto data_raw = raw_object_member(item, "data");
                if (!data_raw) continue;
                detail::JsonParser dp(*data_raw);
                detail::JsonNode dnode;
                if (dp.parse(dnode) && dnode.type == detail::JsonNode::Type::Object) {
                    const detail::JsonNode* adn = detail::find_member(dnode, "authData");
                    if (adn && adn->type == detail::JsonNode::Type::Object) {
                        if (const auto k = detail::node_string(detail::find_member(*adn, "kcfDataS"))) {
                            kcf_s_hex = *k;
                        } else if (const auto e = detail::node_int64(detail::find_member(*adn, "errCode"))) {
                            throw invalid_operation_error("HiChain EC-SPEKE failed (errCode=" +
                                                          std::to_string(*e) + ").");
                        }
                    }
                }
            }
        }
    }

    if (!kcf_s_hex || detail::trim(*kcf_s_hex).empty()) {
        throw invalid_data_error("HiChain finish response missing kcfDataS.");
    }

    if (require_exact_kcf_match) {
        const std::vector<uint8_t> actual = detail::decode_hex(*kcf_s_hex);
        if (!constant_time_equals(actual, expected_kcf_data_s_)) {
            throw crypto_error("HiChain server KCF proof mismatch.");
        }
    }
    return session_key_;
}

std::vector<uint8_t> HiChainPinClient::concat(const std::vector<std::vector<uint8_t>>& arrays) {
    return concat_bytes(arrays);
}

std::string HiChainPinClient::to_lower_hex(const std::vector<uint8_t>& data) {
    return hex_lower(data);
}

int32_t HiChainPinClient::compare_unsigned_big_endian(const std::vector<uint8_t>& a,
                                                      const std::vector<uint8_t>& b) {
    return compare_unsigned(a, b);
}

// ---------------------------------------------------------------------------
// DmCryptoMgr
// ---------------------------------------------------------------------------

std::string DmCryptoMgr::encrypt_message(const std::vector<uint8_t>& key32,
                                         const std::string& plain_text) {
    if (key32.size() != 32) {
        throw argument_error("Key must be 32 bytes.", "key32");
    }
    const std::vector<uint8_t> plain(plain_text.begin(), plain_text.end());
    const std::vector<uint8_t> iv = random_bytes(IV_LENGTH);
    auto [ciphertext, tag] = aes_gcm_encrypt(key32, iv, plain);

    std::vector<uint8_t> out;
    out.reserve(iv.size() + ciphertext.size() + tag.size());
    out.insert(out.end(), iv.begin(), iv.end());
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    out.insert(out.end(), tag.begin(), tag.end());
    return hex_lower(out);
}

std::string DmCryptoMgr::decrypt_message(const std::vector<uint8_t>& key32,
                                         const std::string& hex_cipher) {
    if (detail::trim(hex_cipher).empty()) {
        throw argument_error("Value cannot be null or whitespace.", "hexCipher");
    }
    if (key32.size() != 32) {
        throw argument_error("Key must be 32 bytes.", "key32");
    }
    const std::vector<uint8_t> raw = detail::decode_hex(hex_cipher);
    if (raw.size() < IV_LENGTH + TAG_LENGTH) {
        throw invalid_data_error("Ciphertext too short: " + std::to_string(raw.size()));
    }
    const size_t cipher_len = raw.size() - IV_LENGTH - TAG_LENGTH;
    const std::vector<uint8_t> iv(raw.begin(), raw.begin() + IV_LENGTH);
    const std::vector<uint8_t> ct(raw.begin() + IV_LENGTH, raw.begin() + IV_LENGTH + cipher_len);
    const std::vector<uint8_t> tag(raw.begin() + IV_LENGTH + cipher_len, raw.end());
    const std::vector<uint8_t> plain = aes_gcm_decrypt(key32, iv, ct, tag);
    return utf8_lossy(plain);
}

std::vector<uint8_t> DmCryptoMgr::zlib_compress(const std::vector<uint8_t>& data) {
    return zlib_compress_stream(data);
}

std::vector<uint8_t> DmCryptoMgr::zlib_decompress(const std::vector<uint8_t>& data) {
    return zlib_decompress_stream(data);
}

// ---------------------------------------------------------------------------
// DmHash
// ---------------------------------------------------------------------------

std::string DmHash::get_udid_hash(const std::string& udid) {
    const std::vector<uint8_t> digest = sha256(ascii_vec(udid));
    std::vector<uint8_t> prefix(digest.begin(), digest.begin() + 8);
    return hex_lower(prefix);
}

std::string DmHash::get_account_id_hash16(const std::string& account_id) {
    const std::vector<uint8_t> digest = sha256(ascii_vec(account_id));
    std::vector<uint8_t> prefix(digest.begin(), digest.begin() + 16);
    return hex_lower(prefix);
}

std::string DmHash::get_token_id_hash(const std::string& token_id_text) {
    const std::vector<uint8_t> digest = sha256(ascii_vec(token_id_text));
    std::vector<uint8_t> prefix(digest.begin(), digest.begin() + 16);
    return hex_lower(prefix);
}

std::vector<uint8_t> DmHash::derive_normalized_lnn_key(
    const std::vector<uint8_t>& pin_session_key, const std::string& local_lnn_cred_id,
    const std::string& peer_lnn_cred_id) {
    if (local_lnn_cred_id.empty()) {
        throw argument_error("Value cannot be null or empty.", "localLnnCredId");
    }
    if (peer_lnn_cred_id.empty()) {
        throw argument_error("Value cannot be null or empty.", "peerLnnCredId");
    }
    const std::string cred = local_lnn_cred_id + peer_lnn_cred_id;
    std::vector<uint8_t> data(pin_session_key.begin(), pin_session_key.end());
    data.insert(data.end(), cred.begin(), cred.end());
    const std::vector<uint8_t> digest = sha256(data);
    const std::string lower_hex = hex_lower(digest);
    return std::vector<uint8_t>(lower_hex.begin(), lower_hex.begin() + 32);
}

// ---------------------------------------------------------------------------
// SoftBusModemCrypto
// ---------------------------------------------------------------------------

std::vector<uint8_t> SoftBusModemCrypto::encrypt_with_key_index(
    const std::vector<uint8_t>& session_key32, int32_t key_index,
    const std::vector<uint8_t>& plaintext) {
    if (session_key32.size() != 32) {
        throw argument_error("Session key must be 32 bytes.", "sessionKey32");
    }
    std::vector<uint8_t> iv = random_bytes(IV_LENGTH);
    iv[0] = static_cast<uint8_t>(key_index & 0xFF);
    iv[1] = static_cast<uint8_t>((key_index >> 8) & 0xFF);
    iv[2] = static_cast<uint8_t>((key_index >> 16) & 0xFF);
    iv[3] = static_cast<uint8_t>((key_index >> 24) & 0xFF);
    auto [ciphertext, tag] = aes_gcm_encrypt(session_key32, iv, plaintext);

    std::vector<uint8_t> out;
    out.reserve(KEY_INDEX_LENGTH + IV_LENGTH + ciphertext.size() + TAG_LENGTH);
    out.push_back(static_cast<uint8_t>(key_index & 0xFF));
    out.push_back(static_cast<uint8_t>((key_index >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((key_index >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((key_index >> 24) & 0xFF));
    out.insert(out.end(), iv.begin(), iv.end());
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}

std::pair<std::vector<uint8_t>, int32_t> SoftBusModemCrypto::decrypt_with_key_index(
    const std::vector<uint8_t>& session_key32, const std::vector<uint8_t>& encrypted) {
    if (session_key32.size() != 32) {
        throw argument_error("Session key must be 32 bytes.", "sessionKey32");
    }
    if (encrypted.size() < KEY_INDEX_LENGTH + IV_LENGTH + TAG_LENGTH) {
        throw invalid_data_error("Encrypted payload is too short.");
    }
    const int32_t key_index =
        static_cast<int32_t>(static_cast<uint32_t>(encrypted[0]) |
                             (static_cast<uint32_t>(encrypted[1]) << 8) |
                             (static_cast<uint32_t>(encrypted[2]) << 16) |
                             (static_cast<uint32_t>(encrypted[3]) << 24));
    const std::vector<uint8_t> iv(encrypted.begin() + KEY_INDEX_LENGTH,
                                  encrypted.begin() + KEY_INDEX_LENGTH + IV_LENGTH);
    const std::vector<uint8_t> ct(encrypted.begin() + KEY_INDEX_LENGTH + IV_LENGTH,
                                  encrypted.end() - TAG_LENGTH);
    const std::vector<uint8_t> tag(encrypted.end() - TAG_LENGTH, encrypted.end());
    std::vector<uint8_t> plaintext = aes_gcm_decrypt(session_key32, iv, ct, tag);
    return {std::move(plaintext), key_index};
}

std::vector<uint8_t> SoftBusModemCrypto::encrypt_raw_aes_gcm(
    const std::vector<uint8_t>& key32, const std::vector<uint8_t>& plaintext) {
    if (key32.size() != 32) {
        throw argument_error("Key must be 32 bytes.", "key32");
    }
    const std::vector<uint8_t> iv = random_bytes(IV_LENGTH);
    auto [ciphertext, tag] = aes_gcm_encrypt(key32, iv, plaintext);

    std::vector<uint8_t> out;
    out.reserve(IV_LENGTH + ciphertext.size() + TAG_LENGTH);
    out.insert(out.end(), iv.begin(), iv.end());
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}

std::vector<uint8_t> SoftBusModemCrypto::decrypt_raw_aes_gcm(
    const std::vector<uint8_t>& key32, const std::vector<uint8_t>& encrypted) {
    if (key32.size() != 32) {
        throw argument_error("Key must be 32 bytes.", "key32");
    }
    if (encrypted.size() < IV_LENGTH + TAG_LENGTH) {
        throw invalid_data_error("Encrypted payload is too short.");
    }
    const std::vector<uint8_t> iv(encrypted.begin(), encrypted.begin() + IV_LENGTH);
    const std::vector<uint8_t> ct(encrypted.begin() + IV_LENGTH, encrypted.end() - TAG_LENGTH);
    const std::vector<uint8_t> tag(encrypted.end() - TAG_LENGTH, encrypted.end());
    return aes_gcm_decrypt(key32, iv, ct, tag);
}

}  // namespace modem
}  // namespace fenxiang
