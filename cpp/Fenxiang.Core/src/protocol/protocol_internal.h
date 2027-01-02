#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include "fenxiang/protocol/error.h"

#include <cstdint>
#include <string>
#include <vector>

namespace fenxiang {
namespace protocol {
namespace detail {

// ---------------------------------------------------------------------------
// BCrypt status helpers
// ---------------------------------------------------------------------------

inline std::string status_hex(NTSTATUS status) {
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
// Hex encoding
// ---------------------------------------------------------------------------

inline std::string hex_lower(const std::vector<uint8_t>& bytes) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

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
// Hashes and HMAC
// ---------------------------------------------------------------------------

inline std::vector<uint8_t> hash_bytes(LPCWSTR algorithm, const uint8_t* data, size_t len) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    nt_ok(BCryptOpenAlgorithmProvider(&alg, algorithm, nullptr, 0),
          "BCryptOpenAlgorithmProvider");
    try {
        nt_ok(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0), "BCryptCreateHash");
        try {
            if (len > 0) {
                nt_ok(BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0),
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

inline std::vector<uint8_t> sha256(const std::vector<uint8_t>& data) {
    return hash_bytes(BCRYPT_SHA256_ALGORITHM, data.data(), data.size());
}

inline std::vector<uint8_t> sha1(const std::vector<uint8_t>& data) {
    return hash_bytes(BCRYPT_SHA1_ALGORITHM, data.data(), data.size());
}

inline std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key,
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

// ---------------------------------------------------------------------------
// AES block encryption (single block, ECB, no padding)
// ---------------------------------------------------------------------------

inline std::vector<uint8_t> aes_block_encrypt(const std::vector<uint8_t>& key,
                                              const std::vector<uint8_t>& block) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE k = nullptr;
    nt_ok(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0),
          "BCryptOpenAlgorithmProvider(AES)");
    try {
        wchar_t chain_mode[] = BCRYPT_CHAIN_MODE_ECB;
        nt_ok(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                                reinterpret_cast<PUCHAR>(chain_mode),
                                static_cast<ULONG>(sizeof(chain_mode)), 0),
              "BCryptSetProperty(BCRYPT_CHAIN_MODE_ECB)");
        nt_ok(BCryptGenerateSymmetricKey(alg, &k, nullptr, 0, const_cast<PUCHAR>(key.data()),
                                         static_cast<ULONG>(key.size()), 0),
              "BCryptGenerateSymmetricKey");
        try {
            std::vector<uint8_t> out(16);
            ULONG result = 0;
            nt_ok(BCryptEncrypt(k, const_cast<PUCHAR>(block.data()),
                                static_cast<ULONG>(block.size()), nullptr, nullptr, 0,
                                out.data(), static_cast<ULONG>(out.size()), &result, 0),
                  "BCryptEncrypt(AES block)");
            out.resize(result);
            BCryptDestroyKey(k);
            BCryptCloseAlgorithmProvider(alg, 0);
            return out;
        } catch (...) {
            BCryptDestroyKey(k);
            throw;
        }
    } catch (...) {
        BCryptCloseAlgorithmProvider(alg, 0);
        throw;
    }
}

// ---------------------------------------------------------------------------
// Random bytes
// ---------------------------------------------------------------------------

inline std::vector<uint8_t> random_bytes(size_t n) {
    std::vector<uint8_t> out(n);
    if (n > 0) {
        nt_ok(BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(n),
                              BCRYPT_USE_SYSTEM_PREFERRED_RNG),
              "BCryptGenRandom");
    }
    return out;
}

}  // namespace detail
}  // namespace protocol
}  // namespace fenxiang
