#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include "fenxiang/protocol/rsa_codec.h"

#include "fenxiang/protocol/error.h"
#include "protocol_internal.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

namespace {

constexpr std::size_t ALLOWED_MODULUS_BITS[2] = {2048, 3072};
constexpr std::size_t ALLOWED_PLAINTEXT_LENGTHS[2] = {16, 48};
constexpr std::size_t HASH_LENGTH = 32;  // SHA-256

// ---------------------------------------------------------------------------
// Minimal DER (ASN.1) decoding
// ---------------------------------------------------------------------------

struct DerReader {
    const std::vector<uint8_t>& data;
    std::size_t pos = 0;

    explicit DerReader(const std::vector<uint8_t>& d) : data(d) {}

    bool read_tlv(uint8_t& tag, std::vector<uint8_t>& content) {
        if (pos >= data.size()) return false;
        tag = data[pos++];
        if (pos >= data.size()) return false;
        uint8_t lb = data[pos++];
        std::size_t len = 0;
        if (lb < 0x80) {
            len = lb;
        } else {
            std::size_t n = lb & 0x7F;
            if (n == 0 || n > 8 || pos + n > data.size()) return false;
            for (std::size_t i = 0; i < n; i++) len = (len << 8) | data[pos++];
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

std::size_t bit_length(const std::vector<uint8_t>& be) {
    if (be.empty()) return 0;
    std::size_t bits = (be.size() - 1) * 8;
    uint8_t top = be[0];
    std::size_t extra = 0;
    while (top) {
        extra++;
        top >>= 1;
    }
    return bits + extra;
}

// ---------------------------------------------------------------------------
// Minimal DER (ASN.1) encoding (canonical, matching identity.cpp)
// ---------------------------------------------------------------------------

void der_append_length(std::vector<uint8_t>& out, std::size_t len) {
    if (len < 0x80) {
        out.push_back(static_cast<uint8_t>(len));
    } else {
        uint8_t buf[8];
        std::size_t k = 0;
        while (len > 0) {
            buf[k++] = static_cast<uint8_t>(len & 0xFF);
            len >>= 8;
        }
        out.push_back(static_cast<uint8_t>(0x80 | k));
        while (k > 0) out.push_back(buf[--k]);
    }
}

void der_append_tlv(std::vector<uint8_t>& out, uint8_t tag,
                    const std::vector<uint8_t>& content) {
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

std::vector<uint8_t> build_spki_der(const std::vector<uint8_t>& rsa_pub_der) {
    std::vector<uint8_t> bit_content;
    bit_content.push_back(0x00);
    bit_content.insert(bit_content.end(), rsa_pub_der.begin(), rsa_pub_der.end());
    std::vector<uint8_t> bit_tlv;
    der_append_tlv(bit_tlv, 0x03, bit_content);
    return der_sequence({rsa_algorithm_identifier(), bit_tlv});
}

// ---------------------------------------------------------------------------
// Key parsing
// ---------------------------------------------------------------------------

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

struct RsaPrivateInts {
    std::vector<uint8_t> n, e, d, p, q;
};

bool parse_pkcs8(const std::vector<uint8_t>& pkcs8, RsaPrivateInts& out) {
    DerReader r(pkcs8);
    uint8_t tag;
    std::vector<uint8_t> seq, ver, alg, oct;
    if (!r.read_tlv(tag, seq) || tag != 0x30) return false;
    DerReader c(seq);
    if (!c.read_tlv(tag, ver) || tag != 0x02) return false;
    if (!c.read_tlv(tag, alg) || tag != 0x30) return false;
    if (!is_rsa_algorithm(alg)) return false;
    if (!c.read_tlv(tag, oct) || tag != 0x04) return false;

    DerReader p(oct);
    std::vector<uint8_t> priv_seq;
    if (!p.read_tlv(tag, priv_seq) || tag != 0x30) return false;
    DerReader q(priv_seq);
    std::vector<std::vector<uint8_t>> ints;
    while (q.pos < q.data.size()) {
        std::vector<uint8_t> val;
        if (!q.read_tlv(tag, val) || tag != 0x02) return false;
        ints.push_back(integer_magnitude(val));
    }
    if (ints.size() != 9) return false;

    out.n = ints[1];
    out.e = ints[2];
    out.d = ints[3];
    out.p = ints[4];
    out.q = ints[5];
    return true;
}

std::size_t validate_public_parts(const std::vector<uint8_t>& n,
                                  const std::vector<uint8_t>& e) {
    std::size_t bits = bit_length(n);
    if (bits != ALLOWED_MODULUS_BITS[0] && bits != ALLOWED_MODULUS_BITS[1]) {
        throw ccmp_error("RSA modulus must be 2048 or 3072 bits");
    }
    const std::vector<uint8_t> expected_e = {0x01, 0x00, 0x01};
    if (e != expected_e) {
        throw ccmp_error("RSA public exponent must be 65537");
    }
    return n.size();
}

std::size_t validate_private_parts(const RsaPrivateInts& key) {
    std::size_t bits = bit_length(key.n);
    if (bits != ALLOWED_MODULUS_BITS[0] && bits != ALLOWED_MODULUS_BITS[1]) {
        throw ccmp_error("RSA modulus must be 2048 or 3072 bits");
    }
    const std::vector<uint8_t> expected_e = {0x01, 0x00, 0x01};
    if (key.e != expected_e) {
        throw ccmp_error("RSA public exponent must be 65537");
    }
    if (key.d.empty()) {
        throw ccmp_error("Private PKCS#8 key is required");
    }
    return key.n.size();
}

// ---------------------------------------------------------------------------
// OAEP (SHA-256 label hash over empty label, MGF1-SHA-1)
// ---------------------------------------------------------------------------

std::vector<uint8_t> xor_bytes(const std::vector<uint8_t>& left,
                               const std::vector<uint8_t>& right) {
    std::vector<uint8_t> result(left.size());
    for (std::size_t i = 0; i < left.size(); i++) {
        result[i] = static_cast<uint8_t>(left[i] ^ right[i]);
    }
    return result;
}

std::vector<uint8_t> mgf1_sha1(const std::vector<uint8_t>& seed, std::size_t length) {
    std::vector<uint8_t> result(length, 0);
    std::size_t offset = 0;
    uint32_t counter = 0;
    while (offset < length) {
        std::vector<uint8_t> input = seed;
        input.push_back(static_cast<uint8_t>((counter >> 24) & 0xFF));
        input.push_back(static_cast<uint8_t>((counter >> 16) & 0xFF));
        input.push_back(static_cast<uint8_t>((counter >> 8) & 0xFF));
        input.push_back(static_cast<uint8_t>(counter & 0xFF));
        std::vector<uint8_t> digest = detail::sha1(input);
        std::size_t take = std::min(digest.size(), length - offset);
        std::copy(digest.begin(), digest.begin() + static_cast<std::ptrdiff_t>(take),
                  result.begin() + static_cast<std::ptrdiff_t>(offset));
        offset += take;
        counter++;
    }
    return result;
}

std::vector<uint8_t> empty_label_hash() {
    return detail::sha256({});
}

std::vector<uint8_t> oaep_encode(const std::vector<uint8_t>& message,
                                 std::size_t modulus_bytes) {
    std::size_t db_length = modulus_bytes - HASH_LENGTH - 1;
    if (message.size() > db_length - HASH_LENGTH - 1) {
        throw ccmp_error("RSA-OAEP plaintext is too long");
    }

    std::vector<uint8_t> label_hash = empty_label_hash();
    std::vector<uint8_t> db(db_length, 0);
    std::copy(label_hash.begin(), label_hash.end(), db.begin());
    std::size_t ps_length = db_length - HASH_LENGTH - message.size() - 1;
    db[HASH_LENGTH + ps_length] = 0x01;
    std::copy(message.begin(), message.end(),
              db.begin() + static_cast<std::ptrdiff_t>(HASH_LENGTH + ps_length + 1));

    std::vector<uint8_t> seed = detail::random_bytes(HASH_LENGTH);
    std::vector<uint8_t> db_mask = mgf1_sha1(seed, db_length);
    std::vector<uint8_t> masked_db = xor_bytes(db, db_mask);
    std::vector<uint8_t> seed_mask = mgf1_sha1(masked_db, HASH_LENGTH);
    std::vector<uint8_t> masked_seed = xor_bytes(seed, seed_mask);

    std::vector<uint8_t> em(modulus_bytes, 0);
    em[0] = 0;
    std::copy(masked_seed.begin(), masked_seed.end(), em.begin() + 1);
    std::copy(masked_db.begin(), masked_db.end(),
              em.begin() + static_cast<std::ptrdiff_t>(1 + HASH_LENGTH));
    return em;
}

std::vector<uint8_t> oaep_decode(const std::vector<uint8_t>& em,
                                 std::size_t expected_length) {
    if (em.size() < 2 * HASH_LENGTH + 1 || em[0] != 0) {
        throw ccmp_error("RSA-OAEP decryption failed");
    }

    std::vector<uint8_t> masked_seed(em.begin() + 1,
                                     em.begin() + static_cast<std::ptrdiff_t>(1 + HASH_LENGTH));
    std::vector<uint8_t> masked_db(
        em.begin() + static_cast<std::ptrdiff_t>(1 + HASH_LENGTH), em.end());

    std::vector<uint8_t> seed_mask = mgf1_sha1(masked_db, HASH_LENGTH);
    std::vector<uint8_t> seed = xor_bytes(masked_seed, seed_mask);
    std::vector<uint8_t> db_mask = mgf1_sha1(seed, masked_db.size());
    std::vector<uint8_t> db = xor_bytes(masked_db, db_mask);

    std::vector<uint8_t> label_hash = empty_label_hash();
    if (!std::equal(label_hash.begin(), label_hash.end(), db.begin())) {
        throw ccmp_error("RSA-OAEP label hash mismatch");
    }

    std::size_t index = HASH_LENGTH;
    while (index < db.size() && db[index] == 0) index++;
    if (index >= db.size() || db[index] != 0x01) {
        throw ccmp_error("RSA-OAEP padding is invalid");
    }

    std::vector<uint8_t> message(db.begin() + static_cast<std::ptrdiff_t>(index + 1), db.end());
    if (message.size() != expected_length) {
        throw ccmp_error("Decrypted RSA plaintext length did not match expectation");
    }
    return message;
}

// ---------------------------------------------------------------------------
// Raw RSA via CNG (BCRYPT_PAD_NONE)
// ---------------------------------------------------------------------------

void write_u32(std::vector<uint8_t>& b, std::size_t off, uint32_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFF);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    b[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    b[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

int be_compare(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size()) return a.size() < b.size() ? -1 : 1;
    for (std::size_t i = 0; i < a.size(); i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

std::vector<uint8_t> raw_rsa_public(const std::vector<uint8_t>& n,
                                    const std::vector<uint8_t>& e,
                                    const std::vector<uint8_t>& em) {
    const std::size_t modulus_bytes = n.size();
    const std::size_t header = sizeof(BCRYPT_RSAKEY_BLOB);
    const std::size_t cb_exp = e.size();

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
    detail::nt_ok(BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0),
                  "BCryptOpenAlgorithmProvider(RSA)");
    try {
        detail::nt_ok(BCryptImportKeyPair(alg, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key, blob.data(),
                                          static_cast<ULONG>(blob.size()), 0),
                      "BCryptImportKeyPair(RSAPUBLIC)");
        try {
            std::vector<uint8_t> out(modulus_bytes);
            ULONG result = 0;
            detail::nt_ok(BCryptEncrypt(key, const_cast<PUCHAR>(em.data()),
                                        static_cast<ULONG>(em.size()), nullptr, nullptr, 0,
                                        out.data(), static_cast<ULONG>(out.size()), &result,
                                        BCRYPT_PAD_NONE),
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

std::vector<uint8_t> raw_rsa_private(const std::vector<uint8_t>& n,
                                     const std::vector<uint8_t>& e,
                                     const std::vector<uint8_t>& p,
                                     const std::vector<uint8_t>& q,
                                     const std::vector<uint8_t>& ciphertext) {
    const std::size_t modulus_bytes = n.size();
    const std::size_t header = sizeof(BCRYPT_RSAKEY_BLOB);
    const std::size_t cb_exp = e.size();

    // Order the primes so Prime1 >= Prime2; CNG derives the CRT coefficients.
    std::vector<uint8_t> prime1 = p;
    std::vector<uint8_t> prime2 = q;
    if (be_compare(prime1, prime2) < 0) std::swap(prime1, prime2);

    const std::size_t cb_p1 = prime1.size();
    const std::size_t cb_p2 = prime2.size();

    std::vector<uint8_t> blob(header + cb_exp + modulus_bytes + cb_p1 + cb_p2, 0);
    write_u32(blob, 0, BCRYPT_RSAPRIVATE_MAGIC);
    write_u32(blob, 4, static_cast<uint32_t>(modulus_bytes * 8));
    write_u32(blob, 8, static_cast<uint32_t>(cb_exp));
    write_u32(blob, 12, static_cast<uint32_t>(modulus_bytes));
    write_u32(blob, 16, static_cast<uint32_t>(cb_p1));
    write_u32(blob, 20, static_cast<uint32_t>(cb_p2));

    std::size_t off = header;
    std::copy(e.begin(), e.end(), blob.begin() + static_cast<std::ptrdiff_t>(off));
    off += cb_exp;
    std::copy(n.begin(), n.end(), blob.begin() + static_cast<std::ptrdiff_t>(off));
    off += modulus_bytes;
    std::copy(prime1.begin(), prime1.end(), blob.begin() + static_cast<std::ptrdiff_t>(off));
    off += cb_p1;
    std::copy(prime2.begin(), prime2.end(), blob.begin() + static_cast<std::ptrdiff_t>(off));

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    detail::nt_ok(BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0),
                  "BCryptOpenAlgorithmProvider(RSA)");
    try {
        detail::nt_ok(BCryptImportKeyPair(alg, nullptr, BCRYPT_RSAPRIVATE_BLOB, &key, blob.data(),
                                          static_cast<ULONG>(blob.size()), 0),
                      "BCryptImportKeyPair(RSAPRIVATE)");
        try {
            std::vector<uint8_t> out(modulus_bytes);
            ULONG result = 0;
            detail::nt_ok(BCryptDecrypt(key, const_cast<PUCHAR>(ciphertext.data()),
                                        static_cast<ULONG>(ciphertext.size()), nullptr, nullptr,
                                        0, out.data(), static_cast<ULONG>(out.size()), &result,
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

}  // namespace

std::size_t validate_public_spki(const std::vector<uint8_t>& public_spki) {
    if (public_spki.empty() || public_spki.size() > 1024) {
        throw ccmp_error("Public SPKI DER length is outside bounds");
    }
    std::vector<uint8_t> n, e;
    if (!parse_spki(public_spki, n, e)) {
        throw crypto_error("public key import failed: invalid SPKI DER");
    }
    validate_public_parts(n, e);
    std::vector<uint8_t> canonical = build_spki_der(build_rsa_public_key_der(n, e));
    if (canonical != public_spki) {
        throw ccmp_error("Public SPKI is not canonical DER");
    }
    return n.size();
}

std::size_t validate_spki(const std::vector<uint8_t>& public_spki) {
    return validate_public_spki(public_spki);
}

std::vector<uint8_t> public_spki_from_private(const std::vector<uint8_t>& private_pkcs8) {
    if (private_pkcs8.empty() || private_pkcs8.size() > 16384) {
        throw ccmp_error("Private-key encoding length is outside bounds");
    }
    RsaPrivateInts key;
    if (!parse_pkcs8(private_pkcs8, key)) {
        throw crypto_error("private key import failed: invalid PKCS#8 DER");
    }
    validate_private_parts(key);
    return build_spki_der(build_rsa_public_key_der(key.n, key.e));
}

std::vector<uint8_t> rsa_encrypt(const std::vector<uint8_t>& public_spki,
                                 const std::vector<uint8_t>& plaintext) {
    if (plaintext.size() != ALLOWED_PLAINTEXT_LENGTHS[0] &&
        plaintext.size() != ALLOWED_PLAINTEXT_LENGTHS[1]) {
        throw ccmp_error("RSA plaintext must be exactly 16 or 48 bytes");
    }
    if (public_spki.empty() || public_spki.size() > 1024) {
        throw ccmp_error("Public SPKI DER length is outside bounds");
    }
    std::vector<uint8_t> n, e;
    if (!parse_spki(public_spki, n, e)) {
        throw crypto_error("public key import failed: invalid SPKI DER");
    }
    std::size_t modulus_bytes = validate_public_parts(n, e);
    std::vector<uint8_t> em = oaep_encode(plaintext, modulus_bytes);
    return raw_rsa_public(n, e, em);
}

std::vector<uint8_t> rsa_decrypt(const std::vector<uint8_t>& private_pkcs8,
                                 const std::vector<uint8_t>& ciphertext,
                                 std::size_t expected_plaintext_length) {
    if (expected_plaintext_length != ALLOWED_PLAINTEXT_LENGTHS[0] &&
        expected_plaintext_length != ALLOWED_PLAINTEXT_LENGTHS[1]) {
        throw ccmp_error("Expected plaintext length must be exactly 16 or 48 bytes");
    }
    if (private_pkcs8.empty() || private_pkcs8.size() > 16384) {
        throw ccmp_error("Private-key encoding length is outside bounds");
    }
    RsaPrivateInts key;
    if (!parse_pkcs8(private_pkcs8, key)) {
        throw crypto_error("private key import failed: invalid PKCS#8 DER");
    }
    std::size_t modulus_bytes = validate_private_parts(key);
    if (ciphertext.size() != modulus_bytes) {
        throw ccmp_error("Ciphertext length must equal the RSA modulus byte length");
    }
    std::vector<uint8_t> em = raw_rsa_private(key.n, key.e, key.p, key.q, ciphertext);
    return oaep_decode(em, expected_plaintext_length);
}

}  // namespace protocol
}  // namespace fenxiang
