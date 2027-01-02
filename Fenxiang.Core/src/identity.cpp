#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include "fenxiang/identity.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {

namespace {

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

std::string trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && static_cast<unsigned char>(s[b]) <= ' ') b++;
    while (e > b && static_cast<unsigned char>(s[e - 1]) <= ' ') e--;
    return s.substr(b, e - b);
}

// ---------------------------------------------------------------------------
// Minimal DER (ASN.1) encoding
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

// DER INTEGER from a non-negative big-endian magnitude.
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

// ---------------------------------------------------------------------------
// Minimal DER (ASN.1) decoding
// ---------------------------------------------------------------------------

struct DerReader {
    const std::vector<uint8_t>& data;
    size_t pos = 0;

    explicit DerReader(const std::vector<uint8_t>& d) : data(d) {}

    bool read_tlv(uint8_t& tag, std::vector<uint8_t>& content) {
        if (pos >= data.size()) return false;
        tag = data[pos++];
        if (pos >= data.size()) return false;
        uint8_t lb = data[pos++];
        size_t len = 0;
        if (lb < 0x80) {
            len = lb;
        } else {
            size_t n = lb & 0x7F;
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

// Decode a DER INTEGER as a non-negative big-endian magnitude.
std::vector<uint8_t> integer_magnitude(const std::vector<uint8_t>& content) {
    std::vector<uint8_t> mag = content;
    if (mag.size() > 1 && mag[0] == 0x00) mag.erase(mag.begin());
    return mag;
}

// Parse a SEQUENCE of INTEGERs (PKCS#1 RSAPublicKey / RSAPrivateKey).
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

// RSA algorithm identifier: SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }.
const std::vector<uint8_t>& rsa_oid() {
    static const std::vector<uint8_t> oid = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
    return oid;
}

std::vector<uint8_t> rsa_algorithm_identifier() {
    std::vector<uint8_t> oid_tlv;
    der_append_tlv(oid_tlv, 0x06, rsa_oid());
    std::vector<uint8_t> null_tlv;
    der_append_tlv(null_tlv, 0x05, {});
    return der_sequence({oid_tlv, null_tlv});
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
    size_t extra = 0;
    while (top) {
        extra++;
        top >>= 1;
    }
    return bits + extra;
}

bool constant_time_eq(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

// ---------------------------------------------------------------------------
// RSA key blob handling
// ---------------------------------------------------------------------------

struct RsaKeyParams {
    std::vector<uint8_t> n, e, d, p, q, dp, dq, qinv;  // big-endian magnitudes
};

// CNG RSA blob integer fields are big-endian; copy them as-is while stripping
// leading zero bytes (but always keeping at least one byte).
std::vector<uint8_t> be_trim(const uint8_t* p, size_t len) {
    size_t first = 0;
    while (first + 1 < len && p[first] == 0x00) first++;
    return std::vector<uint8_t>(p + first, p + len);
}

uint32_t read_u32(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) | (static_cast<uint32_t>(b[off + 3]) << 24);
}

// Generates an RSA-3072 key pair with BCrypt and decodes the exported
// BCRYPT_RSAFULLPRIVATE_BLOB into its component integers.
bool generate_rsa3072(RsaKeyParams& params, std::string& error) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0) != 0) {
        error = "BCryptOpenAlgorithmProvider failed";
        return false;
    }
    NTSTATUS st = BCryptGenerateKeyPair(alg, &key, 3072, 0);
    if (st == 0) st = BCryptFinalizeKeyPair(key, 0);
    if (st != 0) {
        if (key) BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        error = "BCrypt RSA-3072 key generation failed";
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

    // Header: Magic(4) BitLength(4) cbPublicExp(4) cbModulus(4) cbPrime1(4) cbPrime2(4).
    const size_t HDR = 24;
    if (priv.size() < HDR) {
        error = "unexpected RSA blob size";
        return false;
    }
    if (read_u32(priv, 0) != BCRYPT_RSAFULLPRIVATE_MAGIC) {
        error = "unexpected RSA private blob magic";
        return false;
    }
    if (read_u32(priv, 4) != 3072) {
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

    params.e = take(cb_public_exp);
    params.n = take(cb_modulus);
    params.p = take(cb_prime1);
    params.q = take(cb_prime2);
    params.dp = take(cb_prime1);
    params.dq = take(cb_prime2);
    params.qinv = take(cb_prime1);
    params.d = take(cb_modulus);

    if (params.e.empty() || params.n.empty() || params.d.empty() || params.p.empty() ||
        params.q.empty() || params.dp.empty() || params.dq.empty() || params.qinv.empty()) {
        error = "malformed RSA private blob";
        return false;
    }
    return true;
}

std::vector<uint8_t> build_rsa_public_key_der(const RsaKeyParams& p) {
    return der_sequence({der_integer(p.n), der_integer(p.e)});
}

std::vector<uint8_t> build_rsa_private_key_der(const RsaKeyParams& p) {
    return der_sequence({
        der_integer({0x00}),  // version (two-prime)
        der_integer(p.n),
        der_integer(p.e),
        der_integer(p.d),
        der_integer(p.p),
        der_integer(p.q),
        der_integer(p.dp),
        der_integer(p.dq),
        der_integer(p.qinv),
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

bool extract_pkcs8_private_key(const std::vector<uint8_t>& pkcs8, std::vector<uint8_t>& out) {
    DerReader r(pkcs8);
    uint8_t tag;
    std::vector<uint8_t> seq, ver, alg;
    if (!r.read_tlv(tag, seq) || tag != 0x30) return false;
    DerReader c(seq);
    if (!c.read_tlv(tag, ver) || tag != 0x02) return false;
    if (!c.read_tlv(tag, alg) || tag != 0x30) return false;
    if (!is_rsa_algorithm(alg)) return false;
    if (!c.read_tlv(tag, out) || tag != 0x04) return false;
    return true;
}

bool extract_spki_public_key(const std::vector<uint8_t>& spki, std::vector<uint8_t>& out) {
    DerReader r(spki);
    uint8_t tag;
    std::vector<uint8_t> seq, alg, bits;
    if (!r.read_tlv(tag, seq) || tag != 0x30) return false;
    DerReader c(seq);
    if (!c.read_tlv(tag, alg) || tag != 0x30) return false;
    if (!is_rsa_algorithm(alg)) return false;
    if (!c.read_tlv(tag, bits) || tag != 0x03) return false;
    if (bits.empty() || bits[0] != 0x00) return false;
    out.assign(bits.begin() + 1, bits.end());
    return true;
}

// Validates that the stored PKCS#8 private key is RSA-3072 and that its
// modulus/public-exponent match the stored SPKI public key.
bool validate_pair(const std::vector<uint8_t>& private_pkcs8,
                   const std::vector<uint8_t>& public_spki, std::string& error) {
    std::vector<uint8_t> rsa_priv;
    if (!extract_pkcs8_private_key(private_pkcs8, rsa_priv)) {
        error = "stored private key is not a valid RSA PKCS#8 key";
        return false;
    }
    std::vector<std::vector<uint8_t>> priv_ints;
    if (!parse_sequence_of_integers(rsa_priv, priv_ints) || priv_ints.size() != 9) {
        error = "stored private key is not a valid RSAPrivateKey";
        return false;
    }
    const std::vector<uint8_t>& n = priv_ints[1];
    const std::vector<uint8_t>& e = priv_ints[2];
    if (bit_length(n) != LocalIdentityStore::KEY_SIZE_BITS) {
        error = "stored RSA key is not 3072 bits";
        return false;
    }
    std::vector<uint8_t> rsa_pub;
    if (!extract_spki_public_key(public_spki, rsa_pub)) {
        error = "stored public key is not a valid RSA SPKI key";
        return false;
    }
    std::vector<std::vector<uint8_t>> pub_ints;
    if (!parse_sequence_of_integers(rsa_pub, pub_ints) || pub_ints.size() != 2) {
        error = "stored public key is not a valid RSAPublicKey";
        return false;
    }
    if (!constant_time_eq(n, pub_ints[0]) || !constant_time_eq(e, pub_ints[1])) {
        error = "stored private and public device keys do not match";
        return false;
    }
    return true;
}

std::string sha256_hex_lower(const std::vector<uint8_t>& data) {
    static const char* hex = "0123456789abcdef";
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::string out;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return out;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
        if (BCryptHashData(hash, const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()), 0) == 0) {
            DWORD hash_len = 0;
            DWORD cb = 0;
            if (BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PBYTE>(&hash_len),
                                  sizeof(hash_len), &cb, 0) == 0 && hash_len > 0) {
                std::vector<uint8_t> digest(hash_len);
                if (BCryptFinishHash(hash, digest.data(), hash_len, 0) == 0) {
                    out.reserve(hash_len * 2);
                    for (uint8_t b : digest) {
                        out.push_back(hex[b >> 4]);
                        out.push_back(hex[b & 0x0F]);
                    }
                }
            }
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return out;
}

// ---------------------------------------------------------------------------
// File IO (UTF-8 paths at the API edge)
// ---------------------------------------------------------------------------

std::optional<std::vector<uint8_t>> read_file(const std::string& path_utf8) {
    std::wstring w = wide_from_utf8(path_utf8);
    HANDLE h = ::CreateFileW(w.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::nullopt;
    std::vector<uint8_t> data;
    uint8_t buf[65536];
    DWORD read = 0;
    while (::ReadFile(h, buf, sizeof(buf), &read, nullptr) && read > 0) {
        data.insert(data.end(), buf, buf + read);
    }
    ::CloseHandle(h);
    return data;
}

bool write_file(const std::string& path_utf8, const std::vector<uint8_t>& data) {
    std::wstring w = wide_from_utf8(path_utf8);
    HANDLE h = ::CreateFileW(w.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = ::WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    ::CloseHandle(h);
    return ok && written == data.size();
}

bool ensure_dir(const std::string& path_utf8) {
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(wide_from_utf8(path_utf8)), ec);
    return !ec;
}

// Atomic write: write a temp file, then replace the destination.
bool write_atomic(const std::string& path_utf8, const std::vector<uint8_t>& data) {
    static std::atomic<uint64_t> counter{0};
    uint64_t uniq = static_cast<uint64_t>(::GetTickCount64()) ^
                    (static_cast<uint64_t>(::GetCurrentProcessId()) << 32) ^
                    (counter.fetch_add(1) << 8);
    std::string temp = path_utf8 + ".tmp-" + std::to_string(uniq);
    if (!write_file(temp, data)) {
        ::DeleteFileW(wide_from_utf8(temp).c_str());
        return false;
    }
    std::wstring tw = wide_from_utf8(temp);
    std::wstring pw = wide_from_utf8(path_utf8);
    if (!::MoveFileExW(tw.c_str(), pw.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        ::DeleteFileW(tw.c_str());
        return false;
    }
    return true;
}

}  // namespace

// ---------------------------------------------------------------------------
// LocalIdentityStore
// ---------------------------------------------------------------------------

std::string LocalIdentityStore::default_app_data_dir() {
    return join_path(get_env(L"LOCALAPPDATA").value_or(std::string()), "Fenxiang");
}

LocalIdentityStore::LocalIdentityStore(std::string app_data_dir,
                                       std::vector<uint8_t> private_pkcs8,
                                       std::vector<uint8_t> public_spki)
    : app_data_dir_(std::move(app_data_dir)),
      keys_dir_(join_path(app_data_dir_, "keys")),
      private_path_(join_path(keys_dir_, "device-private.pkcs8.der")),
      public_path_(join_path(keys_dir_, "device-public.spki.der")),
      private_pkcs8_(std::move(private_pkcs8)),
      public_spki_(std::move(public_spki)),
      public_key_sha256_hex_(sha256_hex_lower(public_spki_)) {}

LocalIdentityStore LocalIdentityStore::load_or_create(const std::optional<std::string>& app_data_dir) {
    std::string dir;
    if (app_data_dir && !trim(*app_data_dir).empty()) {
        dir = *app_data_dir;
    } else {
        dir = default_app_data_dir();
    }
    std::string keys_dir = join_path(dir, "keys");
    if (!ensure_dir(keys_dir)) {
        throw IdentityError(IdentityError::Kind::Io, "Failed to create keys directory.");
    }
    std::string private_path = join_path(keys_dir, "device-private.pkcs8.der");
    std::string public_path = join_path(keys_dir, "device-public.spki.der");

    bool has_private =
        ::GetFileAttributesW(wide_from_utf8(private_path).c_str()) != INVALID_FILE_ATTRIBUTES;
    bool has_public =
        ::GetFileAttributesW(wide_from_utf8(public_path).c_str()) != INVALID_FILE_ATTRIBUTES;

    if (has_private && has_public) {
        auto priv = read_file(private_path);
        auto pub = read_file(public_path);
        if (!priv || !pub) {
            throw IdentityError(IdentityError::Kind::Io, "Failed to read existing identity keys.");
        }
        std::string err;
        if (!validate_pair(*priv, *pub, err)) {
            throw IdentityError(IdentityError::Kind::Cryptographic, err);
        }
        return LocalIdentityStore(std::move(dir), std::move(*priv), std::move(*pub));
    }

    RsaKeyParams params;
    std::string err;
    if (!generate_rsa3072(params, err)) {
        throw IdentityError(IdentityError::Kind::Cryptographic, err);
    }
    std::vector<uint8_t> rsa_priv = build_rsa_private_key_der(params);
    std::vector<uint8_t> rsa_pub = build_rsa_public_key_der(params);
    std::vector<uint8_t> private_pkcs8 = build_pkcs8_der(rsa_priv);
    std::vector<uint8_t> public_spki = build_spki_der(rsa_pub);

    if (!validate_pair(private_pkcs8, public_spki, err)) {
        throw IdentityError(IdentityError::Kind::Cryptographic, err);
    }

    if (!write_atomic(private_path, private_pkcs8)) {
        throw IdentityError(IdentityError::Kind::Io, "Failed to write private key.");
    }
    if (!write_atomic(public_path, public_spki)) {
        throw IdentityError(IdentityError::Kind::Io, "Failed to write public key.");
    }
    return LocalIdentityStore(std::move(dir), std::move(private_pkcs8), std::move(public_spki));
}

std::string LocalIdentityStore::to_string() const {
    return "LocalIdentityStore(keysDir=" + keys_dir_ + ", publicKeySha256=" +
           public_key_sha256_hex_ + ")";
}

}  // namespace fenxiang
