// Native HarmonyOS 5/6/7 & iPad StarRiver (5684) Cryptographic & Wire Primitives
// Protocol reference: SoulLinkIly/HiShare (PolyForm Noncommercial License 1.0.0)
// Required Notice: Copyright (c) 2026 LCH (https://github.com/SoulLinkIly/HiShare)
//
// C++20 port of `fenxiang_core::starriver::starriver_crypto`.

#include "fenxiang/starriver/starriver_crypto.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace starriver {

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
        throw cryptographic_error(std::string(what) + " (" + status_hex(status) + ")");
    }
}

// ---------------------------------------------------------------------------
// Hashes, HMAC, random bytes
// ---------------------------------------------------------------------------

std::vector<uint8_t> hash_bytes(LPCWSTR algorithm, const std::vector<uint8_t>& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    nt_ok(BCryptOpenAlgorithmProvider(&alg, algorithm, nullptr, 0),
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

std::vector<uint8_t> sha256_bytes(const std::vector<uint8_t>& data) {
    return hash_bytes(BCRYPT_SHA256_ALGORITHM, data);
}

std::vector<uint8_t> sha1_bytes(const std::vector<uint8_t>& data) {
    return hash_bytes(BCRYPT_SHA1_ALGORITHM, data);
}

std::vector<uint8_t> hmac_sha256_bytes(const std::vector<uint8_t>& key,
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
// Byte / hex helpers
// ---------------------------------------------------------------------------

std::vector<uint8_t> bytes_of(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

std::string hex_upper(const std::vector<uint8_t>& bytes) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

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

std::string fmt_hex32(uint32_t v) {
    static const char* hex = "0123456789ABCDEF";
    std::string out = "0x";
    for (int i = 28; i >= 0; i -= 4) {
        out.push_back(hex[(v >> i) & 0x0F]);
    }
    return out;
}

// Little / big endian load/store helpers.
uint16_t load16le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
uint32_t load32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t load64le(const uint8_t* p) {
    return static_cast<uint64_t>(load32le(p)) | (static_cast<uint64_t>(load32le(p + 4)) << 32);
}
uint16_t load16be(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}
uint32_t load32be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
uint64_t load64be(const uint8_t* p) {
    return (static_cast<uint64_t>(load32be(p)) << 32) | static_cast<uint64_t>(load32be(p + 4));
}

void store16le(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}
void store32le(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}
void store64le(uint8_t* p, uint64_t v) {
    store32le(p, static_cast<uint32_t>(v));
    store32le(p + 4, static_cast<uint32_t>(v >> 32));
}
void store16be(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}
void store32be(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}
void store64be(uint8_t* p, uint64_t v) {
    store32be(p, static_cast<uint32_t>(v >> 32));
    store32be(p + 4, static_cast<uint32_t>(v));
}

// ---------------------------------------------------------------------------
// AES block cipher (ECB, no padding)
// ---------------------------------------------------------------------------

class BlockCipher {
public:
    explicit BlockCipher(const std::vector<uint8_t>& key) {
        nt_ok(BCryptOpenAlgorithmProvider(&alg_, BCRYPT_AES_ALGORITHM, nullptr, 0),
              "BCryptOpenAlgorithmProvider(AES)");
        try {
            wchar_t mode[] = BCRYPT_CHAIN_MODE_ECB;
            nt_ok(BCryptSetProperty(alg_, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(mode),
                                    static_cast<ULONG>(sizeof(mode)), 0),
                  "BCryptSetProperty(BCRYPT_CHAIN_MODE_ECB)");
            nt_ok(BCryptGenerateSymmetricKey(alg_, &key_, nullptr, 0, const_cast<PUCHAR>(key.data()),
                                             static_cast<ULONG>(key.size()), 0),
                  "BCryptGenerateSymmetricKey");
        } catch (...) {
            if (key_) BCryptDestroyKey(key_);
            BCryptCloseAlgorithmProvider(alg_, 0);
            throw;
        }
    }

    ~BlockCipher() {
        if (key_) BCryptDestroyKey(key_);
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
    }

    BlockCipher(const BlockCipher&) = delete;
    BlockCipher& operator=(const BlockCipher&) = delete;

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

BlockCipher make_block_cipher(const std::vector<uint8_t>& key) {
    if (key.size() == 16 || key.size() == 32) {
        return BlockCipher(key);
    }
    throw argument_error(
        "The specified key is not a valid size for this algorithm. (Parameter 'key')");
}

// ---------------------------------------------------------------------------
// GCM building blocks (GF(2^128), GHASH, CTR)
// ---------------------------------------------------------------------------

struct U128 {
    uint64_t hi = 0;
    uint64_t lo = 0;
};

int u128_bit(const U128& x, int bit) {
    if (bit >= 64) return static_cast<int>((x.hi >> (bit - 64)) & 1);
    return static_cast<int>((x.lo >> bit) & 1);
}

U128 u128_xor(const U128& a, const U128& b) {
    return U128{a.hi ^ b.hi, a.lo ^ b.lo};
}

U128 gf_mul(const U128& x, const U128& y) {
    U128 z{};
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

U128 be_to_u128(const uint8_t b[16]) {
    U128 r{};
    for (int i = 0; i < 8; i++) r.hi = (r.hi << 8) | b[i];
    for (int i = 8; i < 16; i++) r.lo = (r.lo << 8) | b[i];
    return r;
}

void u128_to_be(const U128& v, uint8_t out[16]) {
    for (int i = 0; i < 8; i++) out[i] = static_cast<uint8_t>(v.hi >> (8 * (7 - i)));
    for (int i = 0; i < 8; i++) out[8 + i] = static_cast<uint8_t>(v.lo >> (8 * (7 - i)));
}

void ghash_block(const U128& h, U128& y, const uint8_t block[16]) {
    y = u128_xor(y, be_to_u128(block));
    y = gf_mul(y, h);
}

void ghash_data(const U128& h, U128& y, const uint8_t* data, size_t len) {
    size_t pos = 0;
    while (pos + 16 <= len) {
        ghash_block(h, y, data + pos);
        pos += 16;
    }
    if (pos < len) {
        uint8_t padded[16] = {0};
        std::memcpy(padded, data + pos, len - pos);
        ghash_block(h, y, padded);
    }
}

std::array<uint8_t, 16> gcm_j0(const U128& h, const std::vector<uint8_t>& nonce) {
    std::array<uint8_t, 16> j0{};
    if (nonce.size() == 12) {
        for (size_t i = 0; i < 12; i++) j0[i] = nonce[i];
        j0[15] = 1;
        return j0;
    }
    uint8_t nb[16] = {0};
    const size_t n = std::min<size_t>(16, nonce.size());
    for (size_t i = 0; i < n; i++) nb[i] = nonce[i];
    U128 y{};
    ghash_block(h, y, nb);
    uint8_t len_block[16] = {0};
    const uint64_t bits = static_cast<uint64_t>(nonce.size()) * 8;
    for (int i = 0; i < 8; i++) len_block[8 + i] = static_cast<uint8_t>(bits >> (8 * (7 - i)));
    ghash_block(h, y, len_block);
    u128_to_be(y, j0.data());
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

void gctr(const BlockCipher& cipher, const std::array<uint8_t, 16>& j0, const uint8_t* input,
          size_t len, uint8_t* output) {
    std::array<uint8_t, 16> ctr = j0;
    uint8_t keystream[16];
    size_t pos = 0;
    while (pos < len) {
        inc32(ctr);
        cipher.encrypt_block(ctr.data(), keystream);
        const size_t take = std::min<size_t>(16, len - pos);
        for (size_t i = 0; i < take; i++) output[pos + i] = input[pos + i] ^ keystream[i];
        pos += take;
    }
}

std::array<uint8_t, 16> gcm_compute_tag(const BlockCipher& cipher, const U128& h,
                                        const std::array<uint8_t, 16>& j0, const uint8_t* aad,
                                        size_t aad_len, const uint8_t* ct, size_t ct_len) {
    U128 y{};
    ghash_data(h, y, aad, aad_len);
    ghash_data(h, y, ct, ct_len);
    uint8_t len_block[16] = {0};
    const uint64_t aad_bits = static_cast<uint64_t>(aad_len) * 8;
    const uint64_t ct_bits = static_cast<uint64_t>(ct_len) * 8;
    for (int i = 0; i < 8; i++) len_block[i] = static_cast<uint8_t>(aad_bits >> (8 * (7 - i)));
    for (int i = 0; i < 8; i++) len_block[8 + i] = static_cast<uint8_t>(ct_bits >> (8 * (7 - i)));
    ghash_block(h, y, len_block);
    uint8_t ej0[16];
    cipher.encrypt_block(j0.data(), ej0);
    std::array<uint8_t, 16> tag;
    u128_to_be(y, tag.data());
    for (int i = 0; i < 16; i++) tag[static_cast<size_t>(i)] ^= ej0[i];
    return tag;
}

std::vector<uint8_t> gcm_seal(const std::vector<uint8_t>& key, const std::vector<uint8_t>& nonce,
                              const std::vector<uint8_t>& plain, const std::vector<uint8_t>& aad) {
    BlockCipher cipher = make_block_cipher(key);
    uint8_t zero[16] = {0};
    uint8_t hb[16] = {0};
    cipher.encrypt_block(zero, hb);
    const U128 h = be_to_u128(hb);
    const std::array<uint8_t, 16> j0 = gcm_j0(h, nonce);
    std::vector<uint8_t> out(plain.size() + 16);
    gctr(cipher, j0, plain.data(), plain.size(), out.data());
    const std::array<uint8_t, 16> tag =
        gcm_compute_tag(cipher, h, j0, aad.data(), aad.size(), out.data(), plain.size());
    for (int i = 0; i < 16; i++) out[plain.size() + static_cast<size_t>(i)] = tag[i];
    return out;
}

std::vector<uint8_t> gcm_open(const std::vector<uint8_t>& key, const std::vector<uint8_t>& nonce,
                              const std::vector<uint8_t>& sealed_data,
                              const std::vector<uint8_t>& aad, const char* truncated_msg,
                              const char* tag_msg) {
    if (sealed_data.size() < 16) {
        throw cryptographic_error(truncated_msg);
    }
    BlockCipher cipher = make_block_cipher(key);
    uint8_t zero[16] = {0};
    uint8_t hb[16] = {0};
    cipher.encrypt_block(zero, hb);
    const U128 h = be_to_u128(hb);
    const std::array<uint8_t, 16> j0 = gcm_j0(h, nonce);
    const size_t ct_len = sealed_data.size() - 16;
    const uint8_t* ct = sealed_data.data();
    const uint8_t* tag = sealed_data.data() + ct_len;
    const std::array<uint8_t, 16> expected =
        gcm_compute_tag(cipher, h, j0, aad.data(), aad.size(), ct, ct_len);
    uint8_t mismatch = 0;
    for (int i = 0; i < 16; i++) mismatch |= expected[static_cast<size_t>(i)] ^ tag[i];
    if (mismatch != 0) {
        throw cryptographic_error(tag_msg);
    }
    std::vector<uint8_t> pt(ct_len);
    gctr(cipher, j0, ct, ct_len, pt.data());
    return pt;
}

// ---------------------------------------------------------------------------
// RFC 8439 ChaCha20
// ---------------------------------------------------------------------------

uint32_t rotl32(uint32_t v, int s) {
    return (v << s) | (v >> (32 - s));
}

void quarter_round(uint32_t w[16], size_t a, size_t b, size_t c, size_t d) {
    w[a] += w[b];
    w[d] ^= w[a];
    w[d] = rotl32(w[d], 16);
    w[c] += w[d];
    w[b] ^= w[c];
    w[b] = rotl32(w[b], 12);
    w[a] += w[b];
    w[d] ^= w[a];
    w[d] = rotl32(w[d], 8);
    w[c] += w[d];
    w[b] ^= w[c];
    w[b] = rotl32(w[b], 7);
}

void chacha20_block(const uint8_t* key32, uint32_t counter, const uint8_t* nonce12,
                    uint8_t out64[64]) {
    uint32_t st[16];
    st[0] = 0x61707865;
    st[1] = 0x3320646e;
    st[2] = 0x79622d32;
    st[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) st[4 + i] = load32le(key32 + i * 4);
    st[12] = counter;
    st[13] = load32le(nonce12);
    st[14] = load32le(nonce12 + 4);
    st[15] = load32le(nonce12 + 8);

    uint32_t w[16];
    std::memcpy(w, st, sizeof(w));
    for (int r = 0; r < 10; r++) {
        quarter_round(w, 0, 4, 8, 12);
        quarter_round(w, 1, 5, 9, 13);
        quarter_round(w, 2, 6, 10, 14);
        quarter_round(w, 3, 7, 11, 15);
        quarter_round(w, 0, 5, 10, 15);
        quarter_round(w, 1, 6, 11, 12);
        quarter_round(w, 2, 7, 8, 13);
        quarter_round(w, 3, 4, 9, 14);
    }
    for (int i = 0; i < 16; i++) store32le(out64 + i * 4, w[i] + st[i]);
}

void chacha20_xor(const uint8_t* key32, uint32_t counter, const uint8_t* nonce12,
                  const uint8_t* input, size_t input_len, uint8_t* output) {
    uint8_t block[64];
    size_t pos = 0;
    uint32_t ctr = counter;
    while (pos < input_len) {
        chacha20_block(key32, ctr, nonce12, block);
        ctr++;
        const size_t take = std::min<size_t>(64, input_len - pos);
        for (size_t i = 0; i < take; i++) output[pos + i] = input[pos + i] ^ block[i];
        pos += take;
    }
}

// ---------------------------------------------------------------------------
// Poly1305 (big integer mod 2^130 - 5)
// ---------------------------------------------------------------------------

using Big = std::vector<uint32_t>;

void big_normalize(Big& v) {
    while (!v.empty() && v.back() == 0) v.pop_back();
}

const Big& big_one() {
    static const Big v{1};
    return v;
}

const Big& big_prime_p1305() {
    static const Big p = [] {
        Big v(5, 0xFFFFFFFFu);
        v[0] = 0xFFFFFFFBu;
        v[4] = 0x00000003u;
        return v;
    }();
    return p;
}

Big big_from_le(const uint8_t* data, size_t n) {
    Big v((n + 3) / 4, 0);
    for (size_t i = 0; i < n; i++) {
        v[i / 4] |= static_cast<uint32_t>(data[i]) << (8 * (i % 4));
    }
    big_normalize(v);
    return v;
}

std::vector<uint8_t> big_to_le(const Big& v) {
    std::vector<uint8_t> out;
    out.reserve(v.size() * 4);
    for (uint32_t limb : v) {
        out.push_back(static_cast<uint8_t>(limb & 0xFF));
        out.push_back(static_cast<uint8_t>((limb >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>((limb >> 16) & 0xFF));
        out.push_back(static_cast<uint8_t>((limb >> 24) & 0xFF));
    }
    while (!out.empty() && out.back() == 0) out.pop_back();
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

Big big_mod_p1305(const Big& a) {
    Big r;
    const size_t bits = big_bits(a);
    for (size_t i = bits; i-- > 0;) {
        r = big_add(r, r);
        if (big_bit(a, i)) r = big_add(r, big_one());
        if (big_cmp(r, big_prime_p1305()) >= 0) r = big_sub(r, big_prime_p1305());
    }
    return r;
}

std::array<uint8_t, 16> poly1305_tag(const std::vector<uint8_t>& key32,
                                     const std::vector<uint8_t>& aad,
                                     const std::vector<uint8_t>& ct) {
    std::vector<uint8_t> r_bytes(key32.begin(), key32.begin() + 16);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;
    const Big r = big_from_le(r_bytes.data(), 16);
    const Big s = big_from_le(key32.data() + 16, 16);
    Big acc;

    auto feed = [&](const std::vector<uint8_t>& data) {
        size_t pos = 0;
        while (pos < data.size()) {
            const size_t take = std::min<size_t>(16, data.size() - pos);
            uint8_t buf[17] = {0};
            for (size_t i = 0; i < take; i++) buf[i] = data[pos + i];
            buf[16] = 1;
            const Big val = big_from_le(buf, 17);
            acc = big_mod_p1305(big_mul(big_add(acc, val), r));
            pos += take;
        }
    };

    feed(aad);
    feed(ct);

    uint8_t lens[17] = {0};
    const uint64_t aad_len = aad.size();
    const uint64_t ct_len = ct.size();
    for (int i = 0; i < 8; i++) lens[i] = static_cast<uint8_t>(aad_len >> (8 * i));
    for (int i = 0; i < 8; i++) lens[8 + i] = static_cast<uint8_t>(ct_len >> (8 * i));
    lens[16] = 1;
    const Big lens_val = big_from_le(lens, 17);
    acc = big_mod_p1305(big_mul(big_add(acc, lens_val), r));

    const Big final_val = big_add(acc, s);
    const std::vector<uint8_t> raw = big_to_le(final_val);
    std::array<uint8_t, 16> tag{};
    const size_t take = std::min<size_t>(16, raw.size());
    for (size_t i = 0; i < take; i++) tag[i] = raw[i];
    return tag;
}

// ---------------------------------------------------------------------------
// Minimal DER (ASN.1) encoding / decoding
// ---------------------------------------------------------------------------

void der_append_length(std::vector<uint8_t>& out, size_t len) {
    if (len < 0x80) {
        out.push_back(static_cast<uint8_t>(len));
    } else {
        uint8_t buf[8];
        size_t k = 0;
        while (len > 0) {
            buf[k++] = static_cast<uint8_t>(len & 0xFF);
            len >>= 8;
        }
        out.push_back(static_cast<uint8_t>(0x80 | k));
        while (k > 0) out.push_back(buf[--k]);
    }
}

void der_append_tlv(std::vector<uint8_t>& out, uint8_t tag, const std::vector<uint8_t>& content) {
    out.push_back(tag);
    der_append_length(out, content.size());
    out.insert(out.end(), content.begin(), content.end());
}

std::vector<uint8_t> der_integer(const std::vector<uint8_t>& be) {
    std::vector<uint8_t> mag = be;
    while (mag.size() > 1 && mag[0] == 0x00) mag.erase(mag.begin());
    if (mag.empty()) mag = {0x00};
    if (mag[0] & 0x80) mag.insert(mag.begin(), 0x00);
    std::vector<uint8_t> out;
    der_append_tlv(out, 0x02, mag);
    return out;
}

std::vector<uint8_t> der_sequence(const std::vector<std::vector<uint8_t>>& children) {
    std::vector<uint8_t> content;
    for (const auto& c : children) content.insert(content.end(), c.begin(), c.end());
    std::vector<uint8_t> out;
    der_append_tlv(out, 0x30, content);
    return out;
}

struct DerReader {
    const std::vector<uint8_t>& data;
    size_t pos = 0;

    explicit DerReader(const std::vector<uint8_t>& d) : data(d) {}

    bool read_tlv(uint8_t& tag, std::vector<uint8_t>& content) {
        if (pos >= data.size()) return false;
        tag = data[pos++];
        if (pos >= data.size()) return false;
        const uint8_t lb = data[pos++];
        size_t len = 0;
        if (lb < 0x80) {
            len = lb;
        } else {
            const size_t n = lb & 0x7F;
            if (n == 0 || n > 8 || pos + n > data.size()) return false;
            for (size_t i = 0; i < n; i++) len = (len << 8) | data[pos++];
        }
        if (pos + len > data.size()) return false;
        content.assign(data.begin() + static_cast<std::ptrdiff_t>(pos),
                       data.begin() + static_cast<std::ptrdiff_t>(pos + len));
        pos += len;
        return true;
    }
};

std::vector<uint8_t> integer_magnitude(const std::vector<uint8_t>& content) {
    std::vector<uint8_t> mag = content;
    if (mag.size() > 1 && mag[0] == 0x00) mag.erase(mag.begin());
    return mag;
}

const std::vector<uint8_t>& rsa_oid() {
    static const std::vector<uint8_t> oid = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
    return oid;
}

bool is_rsa_algorithm(const std::vector<uint8_t>& alg_seq) {
    DerReader r(alg_seq);
    uint8_t tag;
    std::vector<uint8_t> oid;
    if (!r.read_tlv(tag, oid) || tag != 0x06) return false;
    return oid == rsa_oid();
}

size_t bit_length(const std::vector<uint8_t>& be) {
    if (be.empty()) return 0;
    size_t bits = (be.size() - 1) * 8;
    uint8_t top = be[0];
    while (top) {
        bits++;
        top >>= 1;
    }
    return bits;
}

bool parse_sequence_of_integers(const std::vector<uint8_t>& der,
                                std::vector<std::vector<uint8_t>>& ints) {
    DerReader outer(der);
    uint8_t tag;
    std::vector<uint8_t> content;
    if (!outer.read_tlv(tag, content) || tag != 0x30) return false;
    DerReader inner(content);
    while (inner.pos < inner.data.size()) {
        std::vector<uint8_t> val;
        if (!inner.read_tlv(tag, val) || tag != 0x02) return false;
        ints.push_back(integer_magnitude(val));
    }
    return !ints.empty();
}

std::vector<uint8_t> rsa_algorithm_identifier() {
    std::vector<uint8_t> oid_tlv;
    der_append_tlv(oid_tlv, 0x06, rsa_oid());
    std::vector<uint8_t> null_tlv;
    der_append_tlv(null_tlv, 0x05, {});
    return der_sequence({oid_tlv, null_tlv});
}

std::vector<uint8_t> build_rsa_public_key_der(const std::vector<uint8_t>& n,
                                              const std::vector<uint8_t>& e) {
    return der_sequence({der_integer(n), der_integer(e)});
}

std::vector<uint8_t> build_rsa_private_key_der(const std::vector<uint8_t>& n,
                                               const std::vector<uint8_t>& e,
                                               const std::vector<uint8_t>& d,
                                               const std::vector<uint8_t>& p,
                                               const std::vector<uint8_t>& q,
                                               const std::vector<uint8_t>& dp,
                                               const std::vector<uint8_t>& dq,
                                               const std::vector<uint8_t>& qinv) {
    return der_sequence({
        der_integer({0x00}),  // version (two-prime)
        der_integer(n),
        der_integer(e),
        der_integer(d),
        der_integer(p),
        der_integer(q),
        der_integer(dp),
        der_integer(dq),
        der_integer(qinv),
    });
}

std::vector<uint8_t> build_spki_der(const std::vector<uint8_t>& rsa_pub_der) {
    std::vector<uint8_t> bit_content;
    bit_content.push_back(0x00);  // unused bits
    bit_content.insert(bit_content.end(), rsa_pub_der.begin(), rsa_pub_der.end());
    std::vector<uint8_t> bit_tlv;
    der_append_tlv(bit_tlv, 0x03, bit_content);
    return der_sequence({rsa_algorithm_identifier(), bit_tlv});
}

std::vector<uint8_t> build_pkcs8_der(const std::vector<uint8_t>& rsa_priv_der) {
    std::vector<uint8_t> version = der_integer({0x00});
    std::vector<uint8_t> octet_tlv;
    der_append_tlv(octet_tlv, 0x04, rsa_priv_der);
    return der_sequence({version, rsa_algorithm_identifier(), octet_tlv});
}

// ---------------------------------------------------------------------------
// RSA key parsing / generation
// ---------------------------------------------------------------------------

struct RsaKey {
    std::vector<uint8_t> n, e, d, p, q, dp, dq, qinv;  // big-endian magnitudes
};

bool parse_pkcs1(const std::vector<uint8_t>& der, RsaKey& out) {
    std::vector<std::vector<uint8_t>> ints;
    if (!parse_sequence_of_integers(der, ints) || ints.size() != 9) return false;
    out.n = ints[1];
    out.e = ints[2];
    out.d = ints[3];
    out.p = ints[4];
    out.q = ints[5];
    out.dp = ints[6];
    out.dq = ints[7];
    out.qinv = ints[8];
    return true;
}

bool parse_pkcs8(const std::vector<uint8_t>& pkcs8, RsaKey& out) {
    DerReader r(pkcs8);
    uint8_t tag;
    std::vector<uint8_t> seq, ver, alg, oct;
    if (!r.read_tlv(tag, seq) || tag != 0x30) return false;
    DerReader c(seq);
    if (!c.read_tlv(tag, ver) || tag != 0x02) return false;
    if (!c.read_tlv(tag, alg) || tag != 0x30) return false;
    if (!is_rsa_algorithm(alg)) return false;
    if (!c.read_tlv(tag, oct) || tag != 0x04) return false;
    return parse_pkcs1(oct, out);
}

bool parse_spki(const std::vector<uint8_t>& spki, std::vector<uint8_t>& n,
                std::vector<uint8_t>& e) {
    DerReader r(spki);
    uint8_t tag;
    std::vector<uint8_t> seq, alg, bits;
    if (!r.read_tlv(tag, seq) || tag != 0x30) return false;
    DerReader c(seq);
    if (!c.read_tlv(tag, alg) || tag != 0x30) return false;
    if (!is_rsa_algorithm(alg)) return false;
    if (!c.read_tlv(tag, bits) || tag != 0x03) return false;
    if (bits.empty() || bits[0] != 0x00) return false;

    std::vector<uint8_t> rsa_pub(bits.begin() + 1, bits.end());
    DerReader p(rsa_pub);
    std::vector<uint8_t> pub_seq;
    if (!p.read_tlv(tag, pub_seq) || tag != 0x30) return false;
    DerReader q(pub_seq);
    std::vector<uint8_t> n_i, e_i;
    if (!q.read_tlv(tag, n_i) || tag != 0x02) return false;
    if (!q.read_tlv(tag, e_i) || tag != 0x02) return false;
    if (q.pos != q.data.size()) return false;

    n = integer_magnitude(n_i);
    e = integer_magnitude(e_i);
    return true;
}

uint32_t read_u32(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) | (static_cast<uint32_t>(b[off + 3]) << 24);
}

std::vector<uint8_t> be_trim(const uint8_t* p, size_t len) {
    size_t first = 0;
    while (first + 1 < len && p[first] == 0x00) first++;
    return std::vector<uint8_t>(p + first, p + len);
}

bool generate_rsa2048(RsaKey& out, std::string& error) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0) != 0) {
        error = "BCryptOpenAlgorithmProvider failed";
        return false;
    }
    NTSTATUS st = BCryptGenerateKeyPair(alg, &key, 2048, 0);
    if (st == 0) st = BCryptFinalizeKeyPair(key, 0);
    if (st != 0) {
        if (key) BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        error = "BCrypt RSA-2048 key generation failed";
        return false;
    }

    std::vector<uint8_t> priv;
    ULONG priv_len = 0;
    bool ok = false;
    if (BCryptExportKey(key, nullptr, BCRYPT_RSAFULLPRIVATE_BLOB, nullptr, 0, &priv_len, 0) == 0 &&
        priv_len > 0) {
        priv.resize(priv_len);
        ok = BCryptExportKey(key, nullptr, BCRYPT_RSAFULLPRIVATE_BLOB, priv.data(), priv_len,
                             &priv_len, 0) == 0;
    }
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) {
        error = "BCrypt key export failed";
        return false;
    }

    const size_t HDR = 24;
    if (priv.size() < HDR) {
        error = "unexpected RSA blob size";
        return false;
    }
    if (read_u32(priv, 0) != BCRYPT_RSAFULLPRIVATE_MAGIC) {
        error = "unexpected RSA private blob magic";
        return false;
    }
    if (read_u32(priv, 4) != 2048) {
        error = "unexpected RSA key size";
        return false;
    }
    const uint32_t cb_public_exp = read_u32(priv, 8);
    const uint32_t cb_modulus = read_u32(priv, 12);
    const uint32_t cb_prime1 = read_u32(priv, 16);
    const uint32_t cb_prime2 = read_u32(priv, 20);

    size_t off = HDR;
    auto take = [&](size_t n) -> std::vector<uint8_t> {
        if (n == 0 || off + n > priv.size()) return {};
        std::vector<uint8_t> v = be_trim(priv.data() + off, n);
        off += n;
        return v;
    };

    out.e = take(cb_public_exp);
    out.n = take(cb_modulus);
    out.p = take(cb_prime1);
    out.q = take(cb_prime2);
    out.dp = take(cb_prime1);
    out.dq = take(cb_prime2);
    out.qinv = take(cb_prime1);
    out.d = take(cb_modulus);

    if (out.e.empty() || out.n.empty() || out.d.empty() || out.p.empty() || out.q.empty() ||
        out.dp.empty() || out.dq.empty() || out.qinv.empty()) {
        error = "malformed RSA private blob";
        return false;
    }
    return true;
}

void write_u32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFF);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    b[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    b[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

int be_compare(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size()) return a.size() < b.size() ? -1 : 1;
    for (size_t i = 0; i < a.size(); i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

std::vector<uint8_t> raw_rsa_public(const std::vector<uint8_t>& n, const std::vector<uint8_t>& e,
                                    const std::vector<uint8_t>& em) {
    const size_t modulus_bytes = n.size();
    const size_t header = sizeof(BCRYPT_RSAKEY_BLOB);
    const size_t cb_exp = e.size();

    std::vector<uint8_t> blob(header + cb_exp + modulus_bytes, 0);
    write_u32(blob, 0, BCRYPT_RSAPUBLIC_MAGIC);
    write_u32(blob, 4, static_cast<uint32_t>(modulus_bytes * 8));
    write_u32(blob, 8, static_cast<uint32_t>(cb_exp));
    write_u32(blob, 12, static_cast<uint32_t>(modulus_bytes));
    write_u32(blob, 16, 0);
    write_u32(blob, 20, 0);
    std::copy(e.begin(), e.end(), blob.begin() + static_cast<std::ptrdiff_t>(header));
    std::copy(n.begin(), n.end(),
              blob.begin() + static_cast<std::ptrdiff_t>(header + cb_exp));

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    nt_ok(BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0),
          "BCryptOpenAlgorithmProvider(RSA)");
    try {
        nt_ok(BCryptImportKeyPair(alg, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key, blob.data(),
                                  static_cast<ULONG>(blob.size()), 0),
              "BCryptImportKeyPair(RSAPUBLIC)");
        try {
            std::vector<uint8_t> out(modulus_bytes);
            ULONG result = 0;
            nt_ok(BCryptEncrypt(key, const_cast<PUCHAR>(em.data()), static_cast<ULONG>(em.size()),
                                nullptr, nullptr, 0, out.data(), static_cast<ULONG>(out.size()),
                                &result, BCRYPT_PAD_NONE),
                  "BCryptEncrypt(RSA raw)");
            out.resize(result);
            BCryptDestroyKey(key);
            BCryptCloseAlgorithmProvider(alg, 0);
            return out;
        } catch (...) {
            BCryptDestroyKey(key);
            throw;
        }
    } catch (...) {
        BCryptCloseAlgorithmProvider(alg, 0);
        throw;
    }
}

std::vector<uint8_t> raw_rsa_private(const std::vector<uint8_t>& n, const std::vector<uint8_t>& e,
                                     const std::vector<uint8_t>& p, const std::vector<uint8_t>& q,
                                     const std::vector<uint8_t>& ciphertext) {
    const size_t modulus_bytes = n.size();
    const size_t header = sizeof(BCRYPT_RSAKEY_BLOB);
    const size_t cb_exp = e.size();

    std::vector<uint8_t> prime1 = p;
    std::vector<uint8_t> prime2 = q;
    if (be_compare(prime1, prime2) < 0) std::swap(prime1, prime2);

    const size_t cb_p1 = prime1.size();
    const size_t cb_p2 = prime2.size();

    std::vector<uint8_t> blob(header + cb_exp + modulus_bytes + cb_p1 + cb_p2, 0);
    write_u32(blob, 0, BCRYPT_RSAPRIVATE_MAGIC);
    write_u32(blob, 4, static_cast<uint32_t>(modulus_bytes * 8));
    write_u32(blob, 8, static_cast<uint32_t>(cb_exp));
    write_u32(blob, 12, static_cast<uint32_t>(modulus_bytes));
    write_u32(blob, 16, static_cast<uint32_t>(cb_p1));
    write_u32(blob, 20, static_cast<uint32_t>(cb_p2));

    size_t off = header;
    std::copy(e.begin(), e.end(), blob.begin() + static_cast<std::ptrdiff_t>(off));
    off += cb_exp;
    std::copy(n.begin(), n.end(), blob.begin() + static_cast<std::ptrdiff_t>(off));
    off += modulus_bytes;
    std::copy(prime1.begin(), prime1.end(), blob.begin() + static_cast<std::ptrdiff_t>(off));
    off += cb_p1;
    std::copy(prime2.begin(), prime2.end(), blob.begin() + static_cast<std::ptrdiff_t>(off));

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    nt_ok(BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0),
          "BCryptOpenAlgorithmProvider(RSA)");
    try {
        nt_ok(BCryptImportKeyPair(alg, nullptr, BCRYPT_RSAPRIVATE_BLOB, &key, blob.data(),
                                  static_cast<ULONG>(blob.size()), 0),
              "BCryptImportKeyPair(RSAPRIVATE)");
        try {
            std::vector<uint8_t> out(modulus_bytes);
            ULONG result = 0;
            nt_ok(BCryptDecrypt(key, const_cast<PUCHAR>(ciphertext.data()),
                                static_cast<ULONG>(ciphertext.size()), nullptr, nullptr, 0,
                                out.data(), static_cast<ULONG>(out.size()), &result,
                                BCRYPT_PAD_NONE),
                  "BCryptDecrypt(RSA raw)");
            out.resize(result);
            BCryptDestroyKey(key);
            BCryptCloseAlgorithmProvider(alg, 0);
            return out;
        } catch (...) {
            BCryptDestroyKey(key);
            throw;
        }
    } catch (...) {
        BCryptCloseAlgorithmProvider(alg, 0);
        throw;
    }
}

// ---------------------------------------------------------------------------
// OAEP (hash=SHA-256, MGF1=SHA-256 or MGF1=SHA-1)
// ---------------------------------------------------------------------------

std::vector<uint8_t> mgf1(const std::vector<uint8_t>& seed, size_t mask_len, bool sha1) {
    const size_t h_len = sha1 ? 20 : 32;
    std::vector<uint8_t> result(mask_len, 0);
    std::vector<uint8_t> input = seed;
    input.resize(seed.size() + 4);
    size_t written = 0;
    uint32_t counter = 0;
    while (written < mask_len) {
        input[seed.size()] = static_cast<uint8_t>(counter >> 24);
        input[seed.size() + 1] = static_cast<uint8_t>(counter >> 16);
        input[seed.size() + 2] = static_cast<uint8_t>(counter >> 8);
        input[seed.size() + 3] = static_cast<uint8_t>(counter);
        counter++;
        const std::vector<uint8_t> digest = sha1 ? sha1_bytes(input) : sha256_bytes(input);
        const size_t take = std::min(h_len, mask_len - written);
        for (size_t i = 0; i < take; i++) result[written + i] = digest[i];
        written += take;
    }
    return result;
}

std::vector<uint8_t> empty_sha256() {
    return sha256_bytes({});
}

std::vector<uint8_t> oaep_encode(const std::vector<uint8_t>& message, size_t modulus_bytes,
                                 bool mgf_sha1) {
    const size_t h_len = 32;
    if (message.size() > modulus_bytes - 2 * h_len - 2) {
        throw cryptographic_error("OAEP plaintext too long");
    }
    const size_t db_len = modulus_bytes - h_len - 1;
    std::vector<uint8_t> db(db_len, 0);
    const std::vector<uint8_t> lhash = empty_sha256();
    std::copy(lhash.begin(), lhash.end(), db.begin());
    const size_t ps_len = db_len - h_len - 1 - message.size();
    db[h_len + ps_len] = 0x01;
    std::copy(message.begin(), message.end(),
              db.begin() + static_cast<std::ptrdiff_t>(h_len + ps_len + 1));

    std::vector<uint8_t> seed = random_bytes(h_len);
    std::vector<uint8_t> db_mask = mgf1(seed, db_len, mgf_sha1);
    for (size_t i = 0; i < db_len; i++) db[i] ^= db_mask[i];
    std::vector<uint8_t> seed_mask = mgf1(db, h_len, mgf_sha1);
    for (size_t i = 0; i < h_len; i++) seed[i] ^= seed_mask[i];

    std::vector<uint8_t> em(modulus_bytes, 0);
    em[0] = 0;
    std::copy(seed.begin(), seed.end(), em.begin() + 1);
    std::copy(db.begin(), db.end(), em.begin() + static_cast<std::ptrdiff_t>(1 + h_len));
    return em;
}

std::vector<uint8_t> oaep_decode(const std::vector<uint8_t>& em, bool mgf_sha1) {
    const size_t h_len = 32;
    if (em.size() < 2 * h_len + 1 || em[0] != 0) {
        throw cryptographic_error("OAEP leading byte non-zero");
    }
    const size_t db_len = em.size() - h_len - 1;
    std::vector<uint8_t> masked_seed(em.begin() + 1,
                                     em.begin() + static_cast<std::ptrdiff_t>(1 + h_len));
    std::vector<uint8_t> masked_db(em.begin() + static_cast<std::ptrdiff_t>(1 + h_len), em.end());

    const std::vector<uint8_t> seed_mask = mgf1(masked_db, h_len, mgf_sha1);
    std::vector<uint8_t> seed(h_len);
    for (size_t i = 0; i < h_len; i++) seed[i] = masked_seed[i] ^ seed_mask[i];
    const std::vector<uint8_t> db_mask = mgf1(seed, db_len, mgf_sha1);
    std::vector<uint8_t> db(db_len);
    for (size_t i = 0; i < db_len; i++) db[i] = masked_db[i] ^ db_mask[i];

    const std::vector<uint8_t> lhash = empty_sha256();
    for (size_t i = 0; i < h_len; i++) {
        if (db[i] != lhash[i]) throw cryptographic_error("OAEP lHash mismatch");
    }

    size_t idx = h_len;
    while (idx < db_len && db[idx] == 0x00) idx++;
    if (idx >= db_len || db[idx] != 0x01) {
        throw cryptographic_error("OAEP delimiter missing");
    }
    return std::vector<uint8_t>(db.begin() + static_cast<std::ptrdiff_t>(idx + 1), db.end());
}

// ---------------------------------------------------------------------------
// PEM / base64 helpers
// ---------------------------------------------------------------------------

std::optional<std::vector<uint8_t>> base64_decode(const std::string& s) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    uint32_t acc = 0;
    int bits = 0;
    bool pad = false;
    for (char c : s) {
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        if (c == '=') {
            pad = true;
            continue;
        }
        if (pad) return std::nullopt;  // data after padding
        const int v = val(c);
        if (v < 0) return std::nullopt;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFF));
        }
    }
    return out;
}

std::string base64_encode(const std::vector<uint8_t>& data) {
    static const char* t =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    size_t i = 0;
    while (i + 3 <= data.size()) {
        const uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                           (static_cast<uint32_t>(data[i + 1]) << 8) | data[i + 2];
        out.push_back(t[(v >> 18) & 0x3F]);
        out.push_back(t[(v >> 12) & 0x3F]);
        out.push_back(t[(v >> 6) & 0x3F]);
        out.push_back(t[v & 0x3F]);
        i += 3;
    }
    const size_t rem = data.size() - i;
    if (rem == 1) {
        const uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(t[(v >> 18) & 0x3F]);
        out.push_back(t[(v >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        const uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                           (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(t[(v >> 18) & 0x3F]);
        out.push_back(t[(v >> 12) & 0x3F]);
        out.push_back(t[(v >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

std::string pem_encode(const std::string& label, const std::vector<uint8_t>& der) {
    const std::string b64 = base64_encode(der);
    std::string out = "-----BEGIN " + label + "-----\n";
    for (size_t i = 0; i < b64.size(); i += 64) {
        out.append(b64, i, std::min<size_t>(64, b64.size() - i));
        out.push_back('\n');
    }
    out += "-----END " + label + "-----\n";
    return out;
}

std::string trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && static_cast<unsigned char>(s[b]) <= ' ') b++;
    while (e > b && static_cast<unsigned char>(s[e - 1]) <= ' ') e--;
    return s.substr(b, e - b);
}

struct PemBlob {
    std::string label;
    std::vector<uint8_t> der;
};

std::optional<PemBlob> parse_pem(const std::string& text) {
    const size_t begin = text.find("-----BEGIN ");
    if (begin == std::string::npos) return std::nullopt;
    const size_t label_start = begin + 11;
    const size_t label_end = text.find("-----", label_start);
    if (label_end == std::string::npos) return std::nullopt;
    std::string label = trim(text.substr(label_start, label_end - label_start));

    size_t b64_start = text.find('\n', label_end);
    if (b64_start == std::string::npos) b64_start = label_end;
    else b64_start += 1;

    const size_t end = text.find("-----END", b64_start);
    if (end == std::string::npos) return std::nullopt;

    std::string b64 = text.substr(b64_start, end - b64_start);
    auto der = base64_decode(b64);
    if (!der) return std::nullopt;
    return PemBlob{std::move(label), std::move(*der)};
}

std::optional<RsaKey> try_parse_private_pem(const std::string& text) {
    auto pem = parse_pem(text);
    if (!pem) return std::nullopt;
    RsaKey key;
    if (parse_pkcs8(pem->der, key)) return key;
    if (parse_pkcs1(pem->der, key)) return key;
    return std::nullopt;
}

// ---------------------------------------------------------------------------
// File IO (UTF-8 paths at the API edge)
// ---------------------------------------------------------------------------

std::wstring wide_from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

bool file_exists(const std::string& path) {
    return ::GetFileAttributesW(wide_from_utf8(path).c_str()) != INVALID_FILE_ATTRIBUTES;
}

std::optional<std::string> read_text_file(const std::string& path) {
    std::wstring w = wide_from_utf8(path);
    HANDLE h = ::CreateFileW(w.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::nullopt;
    std::vector<uint8_t> data;
    uint8_t buf[4096];
    DWORD read = 0;
    while (::ReadFile(h, buf, sizeof(buf), &read, nullptr) && read > 0) {
        data.insert(data.end(), buf, buf + read);
    }
    ::CloseHandle(h);
    return std::string(data.begin(), data.end());
}

bool write_text_file(const std::string& path, const std::string& text) {
    std::wstring w = wide_from_utf8(path);
    HANDLE h = ::CreateFileW(w.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok =
        ::WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    ::CloseHandle(h);
    return ok && written == text.size();
}

bool remove_file(const std::string& path) {
    return ::DeleteFileW(wide_from_utf8(path).c_str()) != 0;
}

bool rename_file(const std::string& from, const std::string& to) {
    return ::MoveFileExW(wide_from_utf8(from).c_str(), wide_from_utf8(to).c_str(),
                         MOVEFILE_REPLACE_EXISTING) != 0;
}

void ensure_parent_dir(const std::string& path) {
    std::wstring w = wide_from_utf8(path);
    std::filesystem::path p(w);
    auto parent = p.parent_path();
    if (!parent.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(parent, ec);
    }
}

// ---------------------------------------------------------------------------
// StarRiver identity constants
// ---------------------------------------------------------------------------

const uint8_t META_PREFIX_MASK[20] = {0x3b, 0x34, 0x1e, 0x28, 0x35, 0x2a, 0x7a, 0x17,
                                      0x1f, 0x0e, 0x1b, 0x05, 0x14, 0x15, 0x1e, 0x1f,
                                      0x05, 0x13, 0x1e, 0x5a};

// ---------------------------------------------------------------------------
// Varint (non-throwing variant used by envelope_mode)
// ---------------------------------------------------------------------------

bool varint_decode_nothrow(const uint8_t* data, size_t len, size_t& off, uint64_t& out) {
    uint64_t acc = 0;
    int shift = 0;
    while (shift < 28) {
        if (off >= len) return false;
        const uint8_t b = data[off++];
        acc |= static_cast<uint64_t>(b & 0x7F) << shift;
        if (b & 0x80) {
            out = acc;
            return true;
        }
        shift += 7;
    }
    return false;
}

// ---------------------------------------------------------------------------
// DFile AEAD helpers
// ---------------------------------------------------------------------------

std::vector<uint8_t> dfile_aead_seal(DFileCipher cipher, const std::vector<uint8_t>& key32,
                                     const std::vector<uint8_t>& nonce12,
                                     const std::vector<uint8_t>& plain) {
    switch (cipher) {
        case DFileCipher::Clear:
            return plain;
        case DFileCipher::Aes128Gcm:
            return aes128_gcm_encrypt_aad(key32, nonce12, plain, dfile_aad());
        case DFileCipher::ChaCha20Poly1305:
            return chacha20_poly1305_encrypt(key32, nonce12, dfile_aad(), plain);
    }
    throw argument_error("Unknown DFileCipher");
}

std::vector<uint8_t> dfile_aead_open(DFileCipher cipher, const std::vector<uint8_t>& key32,
                                     const std::vector<uint8_t>& nonce12,
                                     const std::vector<uint8_t>& sealed_data) {
    switch (cipher) {
        case DFileCipher::Clear:
            return sealed_data;
        case DFileCipher::Aes128Gcm:
            return aes128_gcm_decrypt_aad(key32, nonce12, sealed_data, dfile_aad());
        case DFileCipher::ChaCha20Poly1305:
            return chacha20_poly1305_decrypt(key32, nonce12, dfile_aad(), sealed_data);
    }
    throw argument_error("Unknown DFileCipher");
}

}  // namespace

// =========================================================================
// StarRiverIdentity
// =========================================================================

StarRiverIdentity::StarRiverIdentity(std::vector<uint8_t> public_der,
                                     std::vector<uint8_t> private_pkcs8)
    : public_der_(std::move(public_der)), private_pkcs8_(std::move(private_pkcs8)) {
    const std::vector<uint8_t> fp =
        hmac_sha256_bytes(std::vector<uint8_t>(public_der_.begin(), public_der_.begin() + 16),
                          public_der_);
    identity_v2_ = hex_upper(std::vector<uint8_t>(fp.begin(), fp.begin() + 6));
    device_hash_hex_ = hex_upper(std::vector<uint8_t>(fp.begin(), fp.begin() + 8));
    device_hash_bytes_.assign(device_hash_hex_.begin(), device_hash_hex_.end());

    std::vector<uint8_t> node_msg;
    for (uint8_t m : META_PREFIX_MASK) node_msg.push_back(static_cast<uint8_t>(m ^ 0x5a));
    node_msg.insert(node_msg.end(), public_der_.begin(), public_der_.end());
    const std::vector<uint8_t> node_hash = hmac_sha256_bytes(
        std::vector<uint8_t>(public_der_.begin(), public_der_.begin() + 16), node_msg);
    node_id_ = hex_lower(node_hash);

    device_hash_sha256_hex_ = hex_lower(sha256_bytes(device_hash_bytes_));
}

StarRiverIdentity StarRiverIdentity::load_or_create(const std::string& pem_path) {
    std::optional<RsaKey> loaded;

    if (file_exists(pem_path)) {
        const auto text = read_text_file(pem_path);
        if (text) {
            const auto key = try_parse_private_pem(*text);
            if (key && bit_length(key->n) == 2048) {
                loaded = key;
            } else if (!key) {
                const std::string bad = pem_path + ".bad";
                remove_file(bad);
                rename_file(pem_path, bad);
            }
        }
    }

    if (loaded) {
        const std::vector<uint8_t> public_der =
            build_spki_der(build_rsa_public_key_der(loaded->n, loaded->e));
        const std::vector<uint8_t> private_pkcs8 =
            build_pkcs8_der(build_rsa_private_key_der(loaded->n, loaded->e, loaded->d, loaded->p,
                                                      loaded->q, loaded->dp, loaded->dq,
                                                      loaded->qinv));
        return StarRiverIdentity(public_der, private_pkcs8);
    }

    RsaKey fresh;
    std::string err;
    if (!generate_rsa2048(fresh, err)) {
        throw cryptographic_error(err);
    }
    const std::vector<uint8_t> private_pkcs8 =
        build_pkcs8_der(build_rsa_private_key_der(fresh.n, fresh.e, fresh.d, fresh.p, fresh.q,
                                                  fresh.dp, fresh.dq, fresh.qinv));

    ensure_parent_dir(pem_path);
    const std::string pem_text = pem_encode("PRIVATE KEY", private_pkcs8);
    const std::string tmp = pem_path + ".tmp";
    write_text_file(tmp, pem_text);
    remove_file(pem_path);
    rename_file(tmp, pem_path);

    const std::vector<uint8_t> public_der =
        build_spki_der(build_rsa_public_key_der(fresh.n, fresh.e));
    return StarRiverIdentity(public_der, private_pkcs8);
}

// =========================================================================
// Varint & TLV
// =========================================================================

std::vector<uint8_t> varint_encode(uint64_t value) {
    if (value > VARINT_MAX) {
        throw argument_out_of_range_error(
            "Specified argument was out of the range of valid values. (Parameter 'value')");
    }
    std::vector<uint8_t> out;
    uint64_t v = value;
    while (v >= 128) {
        out.push_back(static_cast<uint8_t>(v & 0x7F));
        v >>= 7;
    }
    out.push_back(static_cast<uint8_t>(v | 0x80));
    return out;
}

uint64_t varint_decode(const std::vector<uint8_t>& data, size_t& offset) {
    uint64_t acc = 0;
    int shift = 0;
    while (shift < 28) {
        if (offset >= data.size()) {
            throw invalid_data_error("Truncated varint");
        }
        const uint8_t b = data[offset++];
        acc |= static_cast<uint64_t>(b & 0x7F) << shift;
        if (b & 0x80) return acc;
        shift += 7;
    }
    throw invalid_data_error("Malformed varint");
}

std::vector<uint8_t> tlv_encode(uint64_t tag, const std::vector<uint8_t>& value) {
    const std::vector<uint8_t> t = varint_encode(tag);
    const std::vector<uint8_t> l = varint_encode(static_cast<uint64_t>(value.size()));
    std::vector<uint8_t> out;
    out.reserve(t.size() + l.size() + value.size());
    out.insert(out.end(), t.begin(), t.end());
    out.insert(out.end(), l.begin(), l.end());
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

std::vector<std::pair<uint64_t, std::vector<uint8_t>>> tlv_list(
    const std::vector<uint8_t>& data, size_t max_items) {
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> items;
    size_t off = 0;
    while (off < data.size()) {
        if (items.size() >= max_items) {
            throw invalid_data_error("Too many TLV entries");
        }
        const uint64_t tag = varint_decode(data, off);
        const uint64_t len_u = varint_decode(data, off);
        if (len_u > static_cast<uint64_t>(INT32_MAX)) {
            throw invalid_data_error("Truncated TLV value");
        }
        const size_t len = static_cast<size_t>(len_u);
        if (off + len > data.size()) {
            throw invalid_data_error("Truncated TLV value");
        }
        items.emplace_back(tag,
                           std::vector<uint8_t>(data.begin() + static_cast<std::ptrdiff_t>(off),
                                                data.begin() + static_cast<std::ptrdiff_t>(off + len)));
        off += len;
    }
    return items;
}

std::optional<std::vector<uint8_t>> tlv_get(const std::vector<uint8_t>& data, uint64_t tag) {
    for (const auto& item : tlv_list(data, 64)) {
        if (item.first == tag) return item.second;
    }
    return std::nullopt;
}

std::vector<uint8_t> require_tlv(const std::vector<uint8_t>& data, uint64_t expected_tag) {
    size_t off = 0;
    const uint64_t tag = varint_decode(data, off);
    const uint64_t len_u = varint_decode(data, off);
    if (len_u > static_cast<uint64_t>(INT32_MAX)) {
        throw invalid_data_error("Truncated TLV value");
    }
    const size_t len = static_cast<size_t>(len_u);
    if (tag != expected_tag || off + len != data.size()) {
        throw invalid_data_error("Expected TLV tag " + std::to_string(expected_tag) + ", got " +
                                 std::to_string(tag) + " (len=" + std::to_string(len) +
                                 ", rem=" + std::to_string(data.size() - off) + ")");
    }
    return std::vector<uint8_t>(data.begin() + static_cast<std::ptrdiff_t>(off), data.end());
}

// =========================================================================
// Frame
// =========================================================================

std::vector<uint8_t> frame_encode(uint32_t module, uint64_t sequence, uint32_t flags,
                                  const std::vector<uint8_t>& payload, bool lenient) {
    const size_t limit = lenient ? FRAME_MAX_ENVELOPE : FRAME_MAX_PAYLOAD;
    if (payload.size() > limit) {
        throw argument_out_of_range_error(
            "Specified argument was out of the range of valid values. (Parameter 'payload')");
    }
    std::vector<uint8_t> out(FRAME_HEADER_SIZE + payload.size());
    store32le(out.data(), FRAME_MAGIC_WORD);
    store32le(out.data() + 4, module);
    store64le(out.data() + 8, sequence);
    store32le(out.data() + 16, flags);
    store32le(out.data() + 20, static_cast<uint32_t>(payload.size()));
    std::copy(payload.begin(), payload.end(), out.begin() + FRAME_HEADER_SIZE);
    return out;
}

FrameHeader frame_decode(const std::vector<uint8_t>& data) {
    if (data.size() < FRAME_HEADER_SIZE) {
        throw invalid_data_error("Truncated frame header");
    }
    const uint32_t magic = load32le(data.data());
    if (magic != FRAME_MAGIC_WORD) {
        throw invalid_data_error("Bad frame magic " + fmt_hex32(magic));
    }
    const uint32_t module = load32le(data.data() + 4);
    const uint64_t sequence = load64le(data.data() + 8);
    const uint32_t flags = load32le(data.data() + 16);
    const uint32_t len = load32le(data.data() + 20);
    if (len > static_cast<uint32_t>(FRAME_MAX_PAYLOAD) && module != ENVELOPE_MODULE) {
        throw invalid_data_error("Oversized frame " + std::to_string(len) + " on module " +
                                 std::to_string(module));
    }
    if (len > static_cast<uint32_t>(FRAME_MAX_ENVELOPE)) {
        throw invalid_data_error("Frame " + std::to_string(len) + " exceeds envelope ceiling");
    }
    FrameHeader h;
    h.magic = magic;
    h.module = module;
    h.sequence = sequence;
    h.flags = flags;
    h.len = len;
    return h;
}

// =========================================================================
// AES-GCM
// =========================================================================

std::vector<uint8_t> aes256_gcm_encrypt12(const std::vector<uint8_t>& key32,
                                          const std::vector<uint8_t>& nonce12,
                                          const std::vector<uint8_t>& plain,
                                          const std::vector<uint8_t>& aad) {
    if (key32.size() != 32 || nonce12.size() != 12) {
        throw argument_error("Specified key or nonce is not valid for AES-256-GCM.");
    }
    return gcm_seal(key32, nonce12, plain, aad);
}

std::vector<uint8_t> aes256_gcm_decrypt12(const std::vector<uint8_t>& key32,
                                          const std::vector<uint8_t>& nonce12,
                                          const std::vector<uint8_t>& sealed_data,
                                          const std::vector<uint8_t>& aad) {
    if (key32.size() != 32 || nonce12.size() != 12) {
        throw argument_error("Specified key or nonce is not valid for AES-256-GCM.");
    }
    return gcm_open(key32, nonce12, sealed_data, aad, "Truncated GCM ciphertext",
                    "The computed authentication tag did not match the input authentication tag.");
}

std::vector<uint8_t> aes128_gcm_encrypt_aad(const std::vector<uint8_t>& key_at_least16,
                                            const std::vector<uint8_t>& nonce12,
                                            const std::vector<uint8_t>& plain,
                                            const std::vector<uint8_t>& aad) {
    if (key_at_least16.size() < 16 || nonce12.size() != 12) {
        throw argument_error("Specified key or nonce is not valid for AES-128-GCM.");
    }
    const std::vector<uint8_t> key16(key_at_least16.begin(), key_at_least16.begin() + 16);
    return gcm_seal(key16, nonce12, plain, aad);
}

std::vector<uint8_t> aes128_gcm_decrypt_aad(const std::vector<uint8_t>& key_at_least16,
                                            const std::vector<uint8_t>& nonce12,
                                            const std::vector<uint8_t>& sealed_data,
                                            const std::vector<uint8_t>& aad) {
    if (key_at_least16.size() < 16 || nonce12.size() != 12) {
        throw argument_error("Specified key or nonce is not valid for AES-128-GCM.");
    }
    const std::vector<uint8_t> key16(key_at_least16.begin(), key_at_least16.begin() + 16);
    return gcm_open(key16, nonce12, sealed_data, aad, "Truncated AES-128-GCM ciphertext",
                    "The computed authentication tag did not match the input authentication tag.");
}

std::vector<uint8_t> aes256_gcm_encrypt16(const std::vector<uint8_t>& key32,
                                          const std::vector<uint8_t>& nonce16,
                                          const std::vector<uint8_t>& plain) {
    if (key32.size() != 32 || nonce16.size() != 16) {
        throw argument_error("Invalid AES-256-GCM(16) key/nonce length");
    }
    return gcm_seal(key32, nonce16, plain, {});
}

std::vector<uint8_t> aes256_gcm_decrypt16(const std::vector<uint8_t>& key32,
                                          const std::vector<uint8_t>& nonce16,
                                          const std::vector<uint8_t>& sealed_data) {
    if (key32.size() != 32 || nonce16.size() != 16) {
        throw argument_error("Invalid AES-256-GCM(16) key/nonce length");
    }
    return gcm_open(key32, nonce16, sealed_data, {}, "Truncated AES-256-GCM(16) ciphertext",
                    "AES-256-GCM(16) authentication tag mismatch");
}

// =========================================================================
// ChaCha20-Poly1305
// =========================================================================

std::vector<uint8_t> chacha20_poly1305_encrypt(const std::vector<uint8_t>& key32,
                                               const std::vector<uint8_t>& nonce12,
                                               const std::vector<uint8_t>& aad,
                                               const std::vector<uint8_t>& plain) {
    if (key32.size() != 32 || nonce12.size() != 12) {
        throw argument_error("Invalid ChaCha20-Poly1305 key/nonce");
    }
    uint8_t poly_key_block[64];
    chacha20_block(key32.data(), 0, nonce12.data(), poly_key_block);
    std::vector<uint8_t> out(plain.size() + 16);
    chacha20_xor(key32.data(), 1, nonce12.data(), plain.data(), plain.size(), out.data());
    const std::vector<uint8_t> poly_key(poly_key_block, poly_key_block + 32);
    const std::vector<uint8_t> ct(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(plain.size()));
    const std::array<uint8_t, 16> tag = poly1305_tag(poly_key, aad, ct);
    for (int i = 0; i < 16; i++) out[plain.size() + static_cast<size_t>(i)] = tag[i];
    return out;
}

std::vector<uint8_t> chacha20_poly1305_decrypt(const std::vector<uint8_t>& key32,
                                               const std::vector<uint8_t>& nonce12,
                                               const std::vector<uint8_t>& aad,
                                               const std::vector<uint8_t>& sealed_data) {
    if (key32.size() != 32 || nonce12.size() != 12) {
        throw argument_error("Invalid ChaCha20-Poly1305 key/nonce");
    }
    if (sealed_data.size() < 16) {
        throw cryptographic_error("Truncated ChaCha20-Poly1305 ciphertext");
    }
    const size_t ct_len = sealed_data.size() - 16;
    const uint8_t* ct = sealed_data.data();
    const uint8_t* tag = sealed_data.data() + ct_len;

    uint8_t poly_key_block[64];
    chacha20_block(key32.data(), 0, nonce12.data(), poly_key_block);
    const std::vector<uint8_t> poly_key(poly_key_block, poly_key_block + 32);
    const std::vector<uint8_t> ct_vec(ct, ct + ct_len);
    const std::array<uint8_t, 16> expected = poly1305_tag(poly_key, aad, ct_vec);

    uint8_t mismatch = 0;
    for (int i = 0; i < 16; i++) mismatch |= expected[static_cast<size_t>(i)] ^ tag[i];
    if (mismatch != 0) {
        throw cryptographic_error("ChaCha20-Poly1305 tag mismatch");
    }

    std::vector<uint8_t> pt(ct_len);
    chacha20_xor(key32.data(), 1, nonce12.data(), ct, ct_len, pt.data());
    return pt;
}

// =========================================================================
// RSA-OAEP
// =========================================================================

std::vector<uint8_t> rsa_oaep_encrypt(const std::vector<uint8_t>& public_der,
                                      const std::vector<uint8_t>& plain, bool mgf_sha1) {
    std::vector<uint8_t> n, e;
    if (!parse_spki(public_der, n, e)) {
        throw cryptographic_error("public key import failed: invalid SPKI DER");
    }
    if (bit_length(n) != 2048) {
        throw cryptographic_error("RSA modulus must be 2048 bits");
    }
    const std::vector<uint8_t> expected_e = {0x01, 0x00, 0x01};
    if (e != expected_e) {
        throw cryptographic_error("RSA public exponent must be 65537");
    }
    const size_t k = n.size();
    if (plain.size() > k - 2 * 32 - 2) {
        throw cryptographic_error("OAEP plaintext too long");
    }
    const std::vector<uint8_t> em = oaep_encode(plain, k, mgf_sha1);
    return raw_rsa_public(n, e, em);
}

std::vector<uint8_t> rsa_oaep_decrypt(const std::vector<uint8_t>& private_pkcs8,
                                      const std::vector<uint8_t>& cipher, bool mgf_sha1) {
    RsaKey key;
    if (!parse_pkcs8(private_pkcs8, key)) {
        throw cryptographic_error("private key import failed: invalid PKCS#8 DER");
    }
    const size_t k = key.n.size();
    if (bit_length(key.n) != 2048) {
        throw cryptographic_error("RSA modulus must be 2048 bits");
    }
    if (cipher.size() != k || k < 2 * 32 + 2) {
        throw cryptographic_error("Invalid OAEP ciphertext length");
    }
    std::vector<uint8_t> em = raw_rsa_private(key.n, key.e, key.p, key.q, cipher);
    if (em.size() < k) {
        std::vector<uint8_t> padded(k, 0);
        std::copy(em.begin(), em.end(), padded.begin() + static_cast<std::ptrdiff_t>(k - em.size()));
        em = std::move(padded);
    } else if (em.size() > k) {
        throw cryptographic_error("Integer exceeds RSA modulus length");
    }
    return oaep_decode(em, mgf_sha1);
}

// =========================================================================
// Envelopes
// =========================================================================

std::vector<uint8_t> seal_handshake_envelope(const std::vector<uint8_t>& device_hash16,
                                             const std::vector<uint8_t>& payload,
                                             uint64_t sequence) {
    const std::vector<uint8_t> len_v = varint_encode(static_cast<uint64_t>(payload.size()));
    std::vector<uint8_t> env(16 + 4 + len_v.size() + payload.size());
    const size_t hash_n = std::min<size_t>(16, device_hash16.size());
    for (size_t i = 0; i < hash_n; i++) env[i] = device_hash16[i];
    env[16] = 0x81;
    env[17] = 0xE5;
    env[18] = 0x80;
    env[19] = 0x80;
    for (size_t i = 0; i < len_v.size(); i++) env[20 + i] = len_v[i];
    std::copy(payload.begin(), payload.end(), env.begin() + static_cast<std::ptrdiff_t>(20 + len_v.size()));
    return frame_encode(ENVELOPE_MODULE, sequence, 0, env, false);
}

std::vector<uint8_t> seal_rsa_envelope(const std::vector<uint8_t>& device_hash16,
                                       const std::vector<uint8_t>& rsa_ciphertext,
                                       uint64_t sequence) {
    const std::vector<uint8_t> meta_rand = random_bytes(8);
    const std::vector<uint8_t> meta = tlv_encode(1, meta_rand);
    const std::vector<uint8_t> meta_len_v = varint_encode(static_cast<uint64_t>(meta.size()));
    const std::vector<uint8_t> ct_len_v = varint_encode(static_cast<uint64_t>(rsa_ciphertext.size()));

    std::vector<uint8_t> env;
    env.reserve(16 + 3 + meta_len_v.size() + meta.size() + ct_len_v.size() + rsa_ciphertext.size());
    const size_t hash_n = std::min<size_t>(16, device_hash16.size());
    for (size_t i = 0; i < hash_n; i++) env.push_back(device_hash16[i]);
    env.push_back(0x81);
    env.push_back(0xE5);
    env.push_back(0x83);
    env.insert(env.end(), meta_len_v.begin(), meta_len_v.end());
    env.insert(env.end(), meta.begin(), meta.end());
    env.insert(env.end(), ct_len_v.begin(), ct_len_v.end());
    env.insert(env.end(), rsa_ciphertext.begin(), rsa_ciphertext.end());
    return frame_encode(ENVELOPE_MODULE, sequence, 0, env, false);
}

std::vector<uint8_t> encrypted_envelope(const std::vector<uint8_t>& device_hash16,
                                        const std::vector<uint8_t>& session_key32,
                                        const std::vector<uint8_t>& body) {
    const std::vector<uint8_t> nonce16 = random_bytes(16);
    const std::vector<uint8_t> meta = tlv_encode(1, nonce16);
    const std::vector<uint8_t> ct = aes256_gcm_encrypt16(session_key32, nonce16, body);
    const std::vector<uint8_t> meta_len_v = varint_encode(static_cast<uint64_t>(meta.size()));
    const std::vector<uint8_t> ct_len_v = varint_encode(static_cast<uint64_t>(ct.size()));

    std::vector<uint8_t> env;
    env.reserve(16 + 3 + meta_len_v.size() + meta.size() + ct_len_v.size() + ct.size());
    const size_t hash_n = std::min<size_t>(16, device_hash16.size());
    for (size_t i = 0; i < hash_n; i++) env.push_back(device_hash16[i]);
    env.push_back(0x81);
    env.push_back(0xE5);
    env.push_back(0x82);
    env.insert(env.end(), meta_len_v.begin(), meta_len_v.end());
    env.insert(env.end(), meta.begin(), meta.end());
    env.insert(env.end(), ct_len_v.begin(), ct_len_v.end());
    env.insert(env.end(), ct.begin(), ct.end());
    return env;
}

std::vector<uint8_t> seal_encrypted_frame(const std::vector<uint8_t>& device_hash16,
                                          const std::vector<uint8_t>& session_key32,
                                          const std::vector<uint8_t>& body, uint64_t sequence) {
    const std::vector<uint8_t> env = encrypted_envelope(device_hash16, session_key32, body);
    return frame_encode(ENVELOPE_MODULE, sequence, 0, env, true);
}

std::optional<uint8_t> envelope_mode(const std::vector<uint8_t>& wire_frame) {
    if (wire_frame.size() < FRAME_HEADER_SIZE + 19) return std::nullopt;
    if (load32le(wire_frame.data() + 4) != ENVELOPE_MODULE) return std::nullopt;
    const uint8_t* payload = wire_frame.data() + FRAME_HEADER_SIZE;
    const size_t payload_len = wire_frame.size() - FRAME_HEADER_SIZE;
    size_t off = 16;
    uint64_t magic = 0;
    uint64_t ver = 0;
    uint64_t mode = 0;
    if (!varint_decode_nothrow(payload, payload_len, off, magic)) return std::nullopt;
    if (!varint_decode_nothrow(payload, payload_len, off, ver)) return std::nullopt;
    if (!varint_decode_nothrow(payload, payload_len, off, mode)) return std::nullopt;
    if (magic != 1 || ver != 101) return std::nullopt;
    return static_cast<uint8_t>(mode);
}

Envelope open_envelope_with_meta(const std::vector<uint8_t>& wire_frame) {
    if (wire_frame.size() < FRAME_HEADER_SIZE + 16) {
        throw invalid_data_error("Truncated envelope");
    }
    const uint32_t module = load32le(wire_frame.data() + 4);
    if (module != ENVELOPE_MODULE) {
        throw invalid_data_error("Not module 9 (got " + std::to_string(module) + ")");
    }
    std::vector<uint8_t> payload(wire_frame.begin() + FRAME_HEADER_SIZE, wire_frame.end());
    size_t off = 16;
    const uint64_t magic = varint_decode(payload, off);
    const uint64_t ver = varint_decode(payload, off);
    const uint64_t mode = varint_decode(payload, off);
    const uint64_t meta_len_u = varint_decode(payload, off);
    if (meta_len_u > static_cast<uint64_t>(INT32_MAX)) {
        throw invalid_data_error("Truncated envelope meta");
    }
    const size_t meta_len = static_cast<size_t>(meta_len_u);
    if (magic != 1 || ver != 101) {
        throw invalid_data_error("Bad envelope magic/ver (" + std::to_string(magic) + "/" +
                                 std::to_string(ver) + ")");
    }
    if (off + meta_len > payload.size()) {
        throw invalid_data_error("Truncated envelope meta");
    }
    std::vector<uint8_t> meta(payload.begin() + static_cast<std::ptrdiff_t>(off),
                              payload.begin() + static_cast<std::ptrdiff_t>(off + meta_len));
    off += meta_len;
    const uint64_t body_len_u = varint_decode(payload, off);
    if (body_len_u > static_cast<uint64_t>(INT32_MAX)) {
        throw invalid_data_error("Envelope body length mismatch");
    }
    const size_t body_len = static_cast<size_t>(body_len_u);
    if (off + body_len != payload.size()) {
        throw invalid_data_error("Envelope body length mismatch");
    }
    Envelope env;
    env.mode = static_cast<uint8_t>(mode);
    env.meta = std::move(meta);
    env.body.assign(payload.begin() + static_cast<std::ptrdiff_t>(off), payload.end());
    return env;
}

std::vector<uint8_t> open_encrypted_channel_frame(const std::vector<uint8_t>& wire_frame,
                                                  const std::vector<uint8_t>& session_key32) {
    const Envelope env = open_envelope_with_meta(wire_frame);
    if (env.mode != 2) {
        throw invalid_data_error("Expected envelope mode 2, got " + std::to_string(env.mode));
    }
    const std::vector<uint8_t> nonce = require_tlv(env.meta, 1);
    if (nonce.size() == 16) {
        return aes256_gcm_decrypt16(session_key32, nonce, env.body);
    }
    if (nonce.size() == 12) {
        return aes256_gcm_decrypt12(session_key32, nonce, env.body, {});
    }
    throw invalid_data_error("Unexpected nonce length " + std::to_string(nonce.size()));
}

std::vector<uint8_t> seal_channel_frame(
    const std::vector<uint8_t>& session_key32,
    const std::tuple<uint32_t, uint32_t, uint64_t, uint32_t, uint32_t>& header,
    const std::vector<uint8_t>& plain, uint64_t sequence) {
    const std::vector<uint8_t> nonce = random_bytes(12);
    const std::vector<uint8_t> sealed_data = aes256_gcm_encrypt12(session_key32, nonce, plain, {});
    const size_t payload_len = 12 + sealed_data.size();
    std::vector<uint8_t> inner(FRAME_HEADER_SIZE + payload_len);
    store32le(inner.data(), std::get<0>(header));
    store32le(inner.data() + 4, std::get<1>(header));
    store64le(inner.data() + 8, std::get<2>(header));
    store32le(inner.data() + 16, std::get<3>(header));
    store32le(inner.data() + 20, static_cast<uint32_t>(payload_len));
    std::copy(nonce.begin(), nonce.end(), inner.begin() + 24);
    std::copy(sealed_data.begin(), sealed_data.end(), inner.begin() + 36);
    return frame_encode(CHANNEL_MODULE, sequence, 0, inner, false);
}

std::pair<ChannelHeader, std::vector<uint8_t>> parse_channel_frame(
    const std::vector<uint8_t>& wire_frame, const std::vector<uint8_t>& session_key32) {
    if (wire_frame.size() < 2 * FRAME_HEADER_SIZE + 28) {
        throw invalid_data_error("Truncated channel frame");
    }
    const uint32_t outer_mod = load32le(wire_frame.data() + 4);
    const uint32_t outer_len = load32le(wire_frame.data() + 20);
    if (outer_mod != CHANNEL_MODULE ||
        static_cast<size_t>(outer_len) != wire_frame.size() - FRAME_HEADER_SIZE) {
        throw invalid_data_error("Malformed channel frame outer header");
    }
    const uint8_t* inner = wire_frame.data() + FRAME_HEADER_SIZE;
    ChannelHeader hdr;
    hdr.f0 = load32le(inner);
    hdr.f1 = load32le(inner + 4);
    hdr.f2 = load64le(inner + 8);
    hdr.f3 = load32le(inner + 16);
    hdr.f4 = load32le(inner + 20);
    if (static_cast<size_t>(hdr.f4) != wire_frame.size() - 2 * FRAME_HEADER_SIZE) {
        throw invalid_data_error("Inner channel frame length mismatch");
    }
    const std::vector<uint8_t> nonce(inner + 24, inner + 36);
    const std::vector<uint8_t> sealed(inner + 36, wire_frame.data() + wire_frame.size());
    std::vector<uint8_t> plain = aes256_gcm_decrypt12(session_key32, nonce, sealed, {});
    return {hdr, std::move(plain)};
}

std::vector<uint8_t> bytes_frame(const std::vector<uint8_t>& byte_key32,
                                 const std::vector<uint8_t>& plain, uint32_t sequence) {
    std::vector<uint8_t> nonce(12);
    store32le(nonce.data(), sequence);
    const std::vector<uint8_t> rnd = random_bytes(8);
    for (size_t i = 0; i < 8; i++) nonce[4 + i] = rnd[i];
    const std::vector<uint8_t> sealed_data = aes256_gcm_encrypt12(byte_key32, nonce, plain, {});
    const size_t payload_len = 12 + sealed_data.size();
    std::vector<uint8_t> out(16 + payload_len);
    store32le(out.data(), FRAME_MAGIC_WORD);
    store32le(out.data() + 4, sequence);
    store32le(out.data() + 8, 0);
    store32le(out.data() + 12, static_cast<uint32_t>(payload_len));
    std::copy(nonce.begin(), nonce.end(), out.begin() + 16);
    std::copy(sealed_data.begin(), sealed_data.end(), out.begin() + 28);
    return out;
}

// =========================================================================
// DFile
// =========================================================================

const std::vector<uint8_t>& dfile_aad() {
    static const std::vector<uint8_t> aad(64, static_cast<uint8_t>('A'));
    return aad;
}

std::vector<uint8_t> assemble_dfile_packet(uint8_t kind, uint8_t flags, uint16_t session,
                                           uint16_t transaction,
                                           const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out(8 + payload.size());
    out[0] = kind;
    out[1] = flags;
    store16be(out.data() + 2, session);
    store16be(out.data() + 4, transaction);
    store16be(out.data() + 6, static_cast<uint16_t>(payload.size()));
    std::copy(payload.begin(), payload.end(), out.begin() + 8);
    return out;
}

DFilePacketHeader parse_dfile_header(const std::vector<uint8_t>& data) {
    if (data.size() < 8) {
        throw invalid_data_error("Truncated DFile header");
    }
    const uint8_t kind = data[0];
    if (kind < 1 || kind > 31) {
        throw invalid_data_error("Bad DFile kind " + std::to_string(kind));
    }
    DFilePacketHeader h;
    h.kind = kind;
    h.flags = data[1];
    h.session = load16be(data.data() + 2);
    h.trans = load16be(data.data() + 4);
    h.size = load16be(data.data() + 6);
    return h;
}

std::vector<uint8_t> build_receiver_settings(uint16_t data_frame_size, bool encrypt_headers) {
    std::vector<uint8_t> p(100, 0);
    store16be(p.data(), 1472);
    store16be(p.data() + 2, 2);
    store32be(p.data() + 4, 1);
    store32be(p.data() + 8, 0);
    store32be(p.data() + 12, 0);
    store32be(p.data() + 16, static_cast<uint32_t>(data_frame_size));
    store32be(p.data() + 20, encrypt_headers ? 0x100 : 0);
    p[91] = encrypt_headers ? 1 : 0;
    store32be(p.data() + 92, 0);
    store32be(p.data() + 96, OUR_CIPHER_CAPS);
    return assemble_dfile_packet(8, 0, 0, 0, p);
}

std::vector<uint8_t> build_sender_settings(StarRiverPeerKind peer_kind, uint16_t data_frame_size) {
    if (peer_kind == StarRiverPeerKind::Apple) {
        std::vector<uint8_t> p(103, 0);
        store16be(p.data(), 1472);
        store16be(p.data() + 2, 2);
        store32be(p.data() + 4, 1);
        store32be(p.data() + 8, 0);
        store32be(p.data() + 12, 0x40);
        store32be(p.data() + 16, static_cast<uint32_t>(data_frame_size));
        store32be(p.data() + 20, 0x36C);
        const char* unk = "unknown";
        for (int i = 0; i < 7; i++) p[24 + i] = static_cast<uint8_t>(unk[i]);
        p[89] = 1;
        p[90] = 0;
        store32le(p.data() + 91, 1);
        store32le(p.data() + 95, 10);
        store32le(p.data() + 99, OUR_CIPHER_CAPS);
        return assemble_dfile_packet(8, 0, 0, 0, p);
    }
    std::vector<uint8_t> p(100, 0);
    store16be(p.data(), 1472);
    store16be(p.data() + 2, 2);
    store32be(p.data() + 4, 1);
    store32be(p.data() + 8, 0);
    store32be(p.data() + 12, 0);
    store32be(p.data() + 16, static_cast<uint32_t>(data_frame_size));
    store32be(p.data() + 20, 0x144);
    p[91] = 1;
    store32be(p.data() + 92, 0);
    store32be(p.data() + 96, 1);
    return assemble_dfile_packet(8, 0, 0, 0, p);
}

std::vector<uint8_t> build_congest_frame() {
    const uint8_t payload[24] = {0x00, 0x00, 0x01, 0xb0, 0x00, 0x00, 0x01, 0xb0, 0xff, 0xff,
                                 0xff, 0xea, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                 0x00, 0x00, 0x00, 0x00};
    return assemble_dfile_packet(11, 0, 0, 0,
                                 std::vector<uint8_t>(payload, payload + sizeof(payload)));
}

std::optional<uint32_t> settings_cipher_caps(const std::vector<uint8_t>& payload) {
    if (payload.size() < 4) return std::nullopt;
    const uint8_t* t = payload.data() + payload.size() - 4;
    if (payload.size() >= 103) return load32le(t);
    return load32be(t);
}

std::pair<DFileCipher, StarRiverPeerKind> negotiate_cipher(
    std::optional<uint32_t> peer_caps, StarRiverPeerKind hint,
    const std::vector<uint8_t>& settings_payload) {
    StarRiverPeerKind pk = hint;
    bool encrypt_headers;
    if (settings_payload.size() >= 92) {
        encrypt_headers = (settings_payload.size() >= 103) ? (settings_payload[89] != 0)
                                                           : (settings_payload[91] != 0);
    } else {
        encrypt_headers = true;
    }

    if (peer_caps) {
        const uint32_t c = *peer_caps;
        const bool has_aes = (c & CIPHER_AES) != 0;
        const bool has_chacha = (c & CIPHER_CHACHA) != 0;
        if (has_chacha) {
            pk = has_aes ? StarRiverPeerKind::Harmony : StarRiverPeerKind::Apple;
        }
        if (!has_aes && has_chacha) return {DFileCipher::ChaCha20Poly1305, pk};
        if (has_aes) return {DFileCipher::Aes128Gcm, pk};
        if (has_chacha) return {DFileCipher::ChaCha20Poly1305, pk};
        if (settings_payload.size() < 103 && encrypt_headers && (c & 1) != 0) {
            return {DFileCipher::Aes128Gcm, pk};
        }
        return {DFileCipher::Clear, pk};
    }

    return {(pk == StarRiverPeerKind::Apple) ? DFileCipher::ChaCha20Poly1305
                                             : DFileCipher::Aes128Gcm,
            pk};
}

uint64_t dfile_timestamp(StarRiverPeerKind peer_kind) {
    if (peer_kind == StarRiverPeerKind::Apple) {
        static const auto start = std::chrono::steady_clock::now();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - start)
                            .count();
        return static_cast<uint64_t>(ms) * 1000;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count();
    return static_cast<uint64_t>(ms) * 1000;
}

std::vector<uint8_t> dfile_seal_control(DFileCipher cipher, StarRiverPeerKind peer_kind,
                                        const std::vector<uint8_t>& file_key32,
                                        const std::vector<uint8_t>& packet) {
    const DFilePacketHeader header = parse_dfile_header(packet);
    if (header.size != packet.size() - 8) {
        throw invalid_data_error("Bad DFile packet size");
    }
    if (cipher == DFileCipher::Clear) {
        return packet;
    }
    const std::vector<uint8_t> nonce = random_bytes(12);
    std::vector<uint8_t> plain(8 + packet.size());
    store64be(plain.data(), dfile_timestamp(peer_kind));
    std::copy(packet.begin(), packet.end(), plain.begin() + 8);
    const std::vector<uint8_t> sealed_data = dfile_aead_seal(cipher, file_key32, nonce, plain);

    std::vector<uint8_t> body;
    body.reserve(sealed_data.size() + 12);
    body.insert(body.end(), sealed_data.begin(), sealed_data.end());
    body.insert(body.end(), nonce.begin(), nonce.end());
    return assemble_dfile_packet(header.kind, header.flags, header.session, header.trans, body);
}

std::vector<uint8_t> dfile_open_control(DFileCipher cipher, const std::vector<uint8_t>& file_key32,
                                        uint8_t kind, uint8_t flags, uint16_t session,
                                        uint16_t trans, const std::vector<uint8_t>& payload) {
    if (cipher == DFileCipher::Clear) {
        return payload;
    }
    if (payload.size() < 44) {
        throw invalid_data_error("Truncated DFile control block");
    }
    const size_t split = payload.size() - 12;
    const std::vector<uint8_t> nonce(payload.begin() + static_cast<std::ptrdiff_t>(split),
                                     payload.end());
    const std::vector<uint8_t> sealed(payload.begin(),
                                      payload.begin() + static_cast<std::ptrdiff_t>(split));
    const std::vector<uint8_t> plain = dfile_aead_open(cipher, file_key32, nonce, sealed);
    if (plain.size() < 16) {
        throw invalid_data_error("Truncated decrypted DFile control");
    }
    const std::vector<uint8_t> inner_pkt(plain.begin() + 8, plain.end());
    const DFilePacketHeader inner = parse_dfile_header(inner_pkt);
    if (inner.kind != kind || inner.flags != flags || inner.session != session ||
        inner.trans != trans) {
        throw invalid_data_error("DFile control header mismatch");
    }
    return inner_pkt;
}

std::vector<uint8_t> dfile_build_data_block(DFileCipher cipher,
                                            const std::vector<uint8_t>& file_key32,
                                            const std::vector<uint8_t>& content, uint32_t sequence,
                                            uint8_t flags, uint16_t file_id, uint16_t trans) {
    const std::vector<uint8_t> nonce = random_bytes(12);
    std::vector<uint8_t> plain(8 + content.size());
    store16be(plain.data(), file_id);
    store32be(plain.data() + 2, sequence);
    store16be(plain.data() + 6, trans);
    std::copy(content.begin(), content.end(), plain.begin() + 8);
    const std::vector<uint8_t> sealed_data = dfile_aead_seal(cipher, file_key32, nonce, plain);

    std::vector<uint8_t> payload(6 + sealed_data.size() + 12);
    store16be(payload.data(), file_id);
    store32be(payload.data() + 2, sequence);
    std::copy(sealed_data.begin(), sealed_data.end(), payload.begin() + 6);
    std::copy(nonce.begin(), nonce.end(),
              payload.begin() + static_cast<std::ptrdiff_t>(6 + sealed_data.size()));
    return assemble_dfile_packet(4, flags, 0, trans, payload);
}

std::tuple<uint16_t, uint32_t, std::vector<uint8_t>> dfile_parse_chunk(
    DFileCipher cipher, const std::vector<uint8_t>& file_key32,
    const std::vector<uint8_t>& payload) {
    if (payload.size() < 6 + 16 + 12) {
        throw invalid_data_error("Truncated DFile chunk");
    }
    const uint16_t file_id = load16be(payload.data());
    const uint32_t seq = load32be(payload.data() + 2);
    const uint8_t* rest = payload.data() + 6;
    const size_t rest_len = payload.size() - 6;
    const size_t split = rest_len - 12;
    const std::vector<uint8_t> nonce(rest + split, rest + rest_len);
    const std::vector<uint8_t> sealed(rest, rest + split);
    const std::vector<uint8_t> plain = dfile_aead_open(cipher, file_key32, nonce, sealed);
    if (plain.size() < 8) {
        throw invalid_data_error("Truncated decrypted chunk");
    }
    return {file_id, seq, std::vector<uint8_t>(plain.begin() + 8, plain.end())};
}

std::tuple<uint16_t, uint32_t, size_t> dfile_parse_chunk_into(
    DFileCipher cipher, const std::vector<uint8_t>& file_key32,
    const std::vector<uint8_t>& payload, std::span<uint8_t> destination) {
    if (cipher == DFileCipher::Clear) {
        if (payload.size() < 6 + 8) {
            throw invalid_data_error("Truncated DFile chunk");
        }
    } else if (payload.size() < 6 + 16 + 12) {
        throw invalid_data_error("Truncated DFile chunk");
    }
    const uint16_t file_id = load16be(payload.data());
    const uint32_t seq = load32be(payload.data() + 2);
    const uint8_t* rest = payload.data() + 6;
    const size_t rest_len = payload.size() - 6;
    if (rest_len < 12) {
        throw invalid_data_error("Truncated DFile chunk nonce");
    }
    const size_t split = rest_len - 12;
    const uint8_t* nonce = rest + split;
    const uint8_t* sealed_data = rest;
    const size_t sealed_len = split;

    if (cipher == DFileCipher::Aes128Gcm) {
        if (sealed_len < 16) {
            throw invalid_data_error("Truncated decrypted chunk");
        }
        const size_t plain_len = sealed_len - 16;
        if (plain_len < 8) {
            throw invalid_data_error("Truncated decrypted chunk");
        }
        const std::vector<uint8_t> nonce_vec(nonce, nonce + 12);
        const std::vector<uint8_t> sealed_vec(sealed_data, sealed_data + sealed_len);
        const std::vector<uint8_t> plain =
            aes128_gcm_decrypt_aad(file_key32, nonce_vec, sealed_vec, dfile_aad());
        const size_t content_length = plain.size() - 8;
        if (destination.size() < content_length) {
            throw argument_error("Destination is too short. (Parameter 'destination')");
        }
        for (size_t i = 0; i < content_length; i++) destination[i] = plain[8 + i];
        return {file_id, seq, content_length};
    }

    const std::vector<uint8_t> nonce_vec(nonce, nonce + 12);
    const std::vector<uint8_t> sealed_vec(sealed_data, sealed_data + sealed_len);
    const std::vector<uint8_t> opened = dfile_aead_open(cipher, file_key32, nonce_vec, sealed_vec);
    if (opened.size() < 8) {
        throw invalid_data_error("Truncated decrypted chunk");
    }
    const size_t content_length = opened.size() - 8;
    if (destination.size() < content_length) {
        throw argument_error("Destination is too short. (Parameter 'destination')");
    }
    for (size_t i = 0; i < content_length; i++) destination[i] = opened[8 + i];
    return {file_id, seq, content_length};
}

size_t dfile_build_data_block_into(DFileCipher cipher, const std::vector<uint8_t>& file_key32,
                                   const std::vector<uint8_t>& content, uint32_t sequence,
                                   uint8_t flags, uint16_t file_id, uint16_t trans,
                                   std::span<uint8_t> destination) {
    if (cipher == DFileCipher::Aes128Gcm) {
        const size_t plain_len = 8 + content.size();
        const size_t sealed_len = plain_len + 16;
        const size_t payload_len = 6 + sealed_len + 12;
        const size_t total = 8 + payload_len;
        if (destination.size() < total) {
            throw argument_error("destination too small (Parameter 'destination')");
        }
        uint8_t* dest = destination.data();
        dest[0] = 4;
        dest[1] = flags;
        store16be(dest + 2, 0);
        store16be(dest + 4, trans);
        store16be(dest + 6, static_cast<uint16_t>(payload_len));
        store16be(dest + 8, file_id);
        store32be(dest + 10, sequence);

        const std::vector<uint8_t> nonce = random_bytes(12);
        std::vector<uint8_t> plain(plain_len);
        store16be(plain.data(), file_id);
        store32be(plain.data() + 2, sequence);
        store16be(plain.data() + 6, trans);
        std::copy(content.begin(), content.end(), plain.begin() + 8);

        const size_t SEALED_OFF = 14;
        const std::vector<uint8_t> sealed =
            aes128_gcm_encrypt_aad(file_key32, nonce, plain, dfile_aad());
        std::copy(sealed.begin(), sealed.end(), dest + SEALED_OFF);
        std::copy(nonce.begin(), nonce.end(), dest + SEALED_OFF + sealed.size());
        return total;
    }

    const std::vector<uint8_t> frame =
        dfile_build_data_block(cipher, file_key32, content, sequence, flags, file_id, trans);
    if (destination.size() < frame.size()) {
        throw argument_error("Destination is too short. (Parameter 'destination')");
    }
    std::copy(frame.begin(), frame.end(), destination.begin());
    return frame.size();
}

std::vector<std::vector<uint8_t>> dfile_build_manifest_packets(
    const std::vector<DFileManifestEntry>& entries, uint16_t trans) {
    const size_t FRAME_BUDGET = 1423;
    const uint16_t count = static_cast<uint16_t>(entries.size());
    std::vector<std::vector<uint8_t>> frames;
    std::vector<uint8_t> buf;
    buf.reserve(FRAME_BUDGET);
    auto reset_buf = [&]() {
        buf.clear();
        buf.push_back(static_cast<uint8_t>(count >> 8));
        buf.push_back(static_cast<uint8_t>(count & 0xFF));
    };
    reset_buf();
    size_t in_frame = 0;

    for (const auto& entry : entries) {
        const std::string& rel = entry.rel_path;
        if (rel.empty() || rel.size() > 255) {
            throw invalid_data_error("Invalid manifest filename length: " +
                                     std::to_string(rel.size()));
        }
        std::vector<uint8_t> unit(12 + rel.size());
        store16be(unit.data(), entry.id);
        store64be(unit.data() + 2, entry.size);
        store16be(unit.data() + 10, static_cast<uint16_t>(rel.size()));
        for (size_t i = 0; i < rel.size(); i++) unit[12 + i] = static_cast<uint8_t>(rel[i]);

        if (buf.size() + unit.size() > FRAME_BUDGET && in_frame > 0) {
            frames.push_back(assemble_dfile_packet(1, 0, 0, trans, buf));
            reset_buf();
            in_frame = 0;
        }
        buf.insert(buf.end(), unit.begin(), unit.end());
        in_frame++;
    }
    if (in_frame > 0) {
        frames.push_back(assemble_dfile_packet(1, 0, 0, trans, buf));
    }
    return frames;
}

// =========================================================================
// Self test
// =========================================================================

bool run_crypto_self_test() {
    // 1. Varint roundtrip
    const uint64_t vals[] = {0, 1, 127, 128, 255, 16383, 16384, VARINT_MAX};
    for (uint64_t v : vals) {
        const std::vector<uint8_t> enc = varint_encode(v);
        size_t off = 0;
        const uint64_t dec = varint_decode(enc, off);
        if (dec != v || off != enc.size()) return false;
    }

    // 2. AES-256-GCM 16-byte nonce roundtrip & tamper detection
    const std::vector<uint8_t> key32(32, 7);
    const std::vector<uint8_t> nonce16(16, 3);
    const std::vector<uint8_t> plain16 = bytes_of("hello-starriver-16");
    const std::vector<uint8_t> sealed16 = aes256_gcm_encrypt16(key32, nonce16, plain16);
    if (aes256_gcm_decrypt16(key32, nonce16, sealed16) != plain16) return false;
    std::vector<uint8_t> tampered = sealed16;
    tampered.back() ^= 0xFF;
    try {
        (void)aes256_gcm_decrypt16(key32, nonce16, tampered);
        return false;
    } catch (const StarRiverError&) {
    }

    // 3. ChaCha20-Poly1305 RFC 8439 roundtrip
    const std::vector<uint8_t> nonce12(12, 5);
    const std::vector<uint8_t> cc_plain = bytes_of("chacha-test-ok");
    const std::vector<uint8_t> cc_sealed =
        chacha20_poly1305_encrypt(key32, nonce12, dfile_aad(), cc_plain);
    if (chacha20_poly1305_decrypt(key32, nonce12, dfile_aad(), cc_sealed) != cc_plain) {
        return false;
    }

    // 4. RSA-2048 OAEP both MGF1-SHA256 & MGF1-SHA1
    RsaKey rsa;
    std::string err;
    if (!generate_rsa2048(rsa, err)) return false;
    const std::vector<uint8_t> public_der =
        build_spki_der(build_rsa_public_key_der(rsa.n, rsa.e));
    const std::vector<uint8_t> private_pkcs8 = build_pkcs8_der(
        build_rsa_private_key_der(rsa.n, rsa.e, rsa.d, rsa.p, rsa.q, rsa.dp, rsa.dq, rsa.qinv));
    const std::vector<uint8_t> msg = random_bytes(48);
    for (bool mgf_sha1 : {false, true}) {
        const std::vector<uint8_t> ct = rsa_oaep_encrypt(public_der, msg, mgf_sha1);
        const std::vector<uint8_t> pt = rsa_oaep_decrypt(private_pkcs8, ct, mgf_sha1);
        if (pt != msg) return false;
    }
    return true;
}

}  // namespace starriver
}  // namespace fenxiang
