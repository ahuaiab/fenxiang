#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace fenxiang {

class IdentityError : public std::runtime_error {
public:
    enum class Kind { Cryptographic, Io };

    IdentityError(Kind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind) {}

    Kind kind() const { return kind_; }

private:
    Kind kind_;
};

// Manages the persistent RSA-3072 device identity stored under
// `<appDataDir>\keys\`. The file layout and encoding are kept compatible with
// the Rust `fenxiang_core::identity::LocalIdentityStore`: a standard PKCS#8
// `device-private.pkcs8.der` (PrivateKeyInfo wrapping a PKCS#1 RSAPrivateKey)
// and a standard X.509 `device-public.spki.der` (SubjectPublicKeyInfo wrapping
// a PKCS#1 RSAPublicKey). The fingerprint is SHA-256 over the SPKI DER,
// hex-encoded in lowercase.
class LocalIdentityStore {
public:
    static constexpr std::size_t KEY_SIZE_BITS = 3072;

    // Default application data directory: `%LOCALAPPDATA%\Fenxiang`.
    static std::string default_app_data_dir();

    // Loads the persistent identity, generating and persisting a fresh
    // RSA-3072 pair on first run. Throws IdentityError on invalid input or an
    // IO/crypto failure.
    static LocalIdentityStore load_or_create(const std::optional<std::string>& app_data_dir);

    const std::string& app_data_dir() const { return app_data_dir_; }
    const std::string& keys_dir() const { return keys_dir_; }
    const std::string& private_path() const { return private_path_; }
    const std::string& public_path() const { return public_path_; }
    const std::vector<uint8_t>& private_pkcs8() const { return private_pkcs8_; }
    const std::vector<uint8_t>& public_spki() const { return public_spki_; }
    const std::string& public_key_sha256_hex() const { return public_key_sha256_hex_; }

    // Never leaks private key bytes.
    std::string to_string() const;

private:
    LocalIdentityStore(std::string app_data_dir, std::vector<uint8_t> private_pkcs8,
                       std::vector<uint8_t> public_spki);

    std::string app_data_dir_;
    std::string keys_dir_;
    std::string private_path_;
    std::string public_path_;
    std::vector<uint8_t> private_pkcs8_;
    std::vector<uint8_t> public_spki_;
    std::string public_key_sha256_hex_;
};

}  // namespace fenxiang
