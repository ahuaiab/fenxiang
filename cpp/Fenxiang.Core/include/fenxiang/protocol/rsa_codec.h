#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace fenxiang {
namespace protocol {

inline constexpr int RSA_PKCS1_OAEP_PADDING = 4;

// Validates a DER SubjectPublicKeyInfo RSA public key (2048/3072 bits,
// exponent 65537, canonical DER). Returns the modulus byte length.
std::size_t validate_public_spki(const std::vector<uint8_t>& public_spki);

// Alias used by handshake state machines.
std::size_t validate_spki(const std::vector<uint8_t>& public_spki);

// Derives the DER SubjectPublicKeyInfo from a PKCS#8 private key.
std::vector<uint8_t> public_spki_from_private(const std::vector<uint8_t>& private_pkcs8);

// Encrypts exactly 16 or 48 bytes with RSA-OAEP SHA-256 / MGF1-SHA-1.
std::vector<uint8_t> rsa_encrypt(const std::vector<uint8_t>& public_spki,
                                 const std::vector<uint8_t>& plaintext);

// Decrypts a modulus-sized ciphertext to exactly `expected_plaintext_length` bytes.
std::vector<uint8_t> rsa_decrypt(const std::vector<uint8_t>& private_pkcs8,
                                 const std::vector<uint8_t>& ciphertext,
                                 std::size_t expected_plaintext_length);

}  // namespace protocol
}  // namespace fenxiang
