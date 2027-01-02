#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace modem {

// HKDF-SHA256 (RFC 5869): extract-then-expand keyed by `salt`, producing
// `output_length` bytes of output keying material. Mirrors
// `fenxiang_core::modem::modem_crypto::hkdf_sha256`.
std::vector<uint8_t> hkdf_sha256(const std::vector<uint8_t>& ikm, size_t output_length,
                                 const std::vector<uint8_t>& salt,
                                 const std::vector<uint8_t>& info);

// Curve25519 Elligator2 HashToPoint (matching OpenHarmony
// `crypto_hash_to_point.c`). Returns a 32-byte little-endian u-coordinate.
// Throws ModemError (Argument) when `secret32` is not 32 bytes.
std::vector<uint8_t> hash_to_point(const std::vector<uint8_t>& secret32);

// RFC 7748 X25519 Montgomery ladder scalar multiplication. When
// `big_endian_input` is set, both `scalar32` and `u_coord32` are reversed before
// use. When `clamp_scalar` is set, `scalar32` is clamped per RFC 7748.
// Throws ModemError (Argument) on a non-32-byte input.
std::vector<uint8_t> x25519_scalar_mult(const std::vector<uint8_t>& scalar32,
                                        const std::vector<uint8_t>& u_coord32,
                                        bool big_endian_input, bool clamp_scalar);

// Generates a Curve25519 key pair: a clamped X25519 private scalar and an
// Ed25519 public y-coordinate (both little-endian 32 bytes).
std::pair<std::vector<uint8_t>, std::vector<uint8_t>>
generate_ed25519_agreement_key_pair();

// Computes the X25519 shared secret from a local clamped private scalar and a
// peer Ed25519 public key (little-endian y-coordinate). Throws ModemError
// (Argument) on a non-32-byte input.
std::vector<uint8_t> ed25519_agree_shared_secret(
    const std::vector<uint8_t>& self_private_key32,
    const std::vector<uint8_t>& peer_ed25519_public_key32);

// HiChain v2 PIN-based EC-SPEKE client state machine for one-time device binding.
class HiChainPinClient {
public:
    HiChainPinClient();

    // Derived 32-byte PIN authentication session key after
    // process_server_start_and_build_finish().
    std::vector<uint8_t> session_key() const;

    // Builds the HiChain v2 start packet sent inside DeviceManager MSG_TYPE 120.
    std::string build_start_packet(int32_t logical_session_id);

    // Processes the peer's MSG_TYPE 130 payload and builds MSG_TYPE 121.
    std::string process_server_start_and_build_finish(
        const std::string& server_hi_chain_json, const std::string& pin_code,
        const std::optional<std::vector<uint8_t>>& deterministic_esk32);

    // Verifies the peer's MSG_TYPE 131 payload and returns the derived 32-byte
    // session key.
    std::vector<uint8_t> verify_server_finish(const std::string& server_finish_json,
                                              bool require_exact_kcf_match) const;

    // Concatenates multiple byte vectors.
    static std::vector<uint8_t> concat(const std::vector<std::vector<uint8_t>>& arrays);

    // Formats bytes as lowercase hex.
    static std::string to_lower_hex(const std::vector<uint8_t>& data);

    // Exposed for parity with C#'s `CompareUnsignedBigEndian` helper.
    static int32_t compare_unsigned_big_endian(const std::vector<uint8_t>& a,
                                               const std::vector<uint8_t>& b);

private:
    std::vector<uint8_t> auth_id_self_;
    std::vector<uint8_t> self_protected_msg_;
    std::vector<uint8_t> peer_protected_msg_;
    std::vector<uint8_t> expected_kcf_data_s_;
    std::vector<uint8_t> session_key_;
    std::string request_id_str_;
};

// DeviceManager AES-256-GCM message cipher and ZLib helpers for bind data sync.
struct DmCryptoMgr {
    static constexpr size_t IV_LENGTH = 12;
    static constexpr size_t TAG_LENGTH = 16;

    static std::string encrypt_message(const std::vector<uint8_t>& key32,
                                       const std::string& plain_text);
    static std::string decrypt_message(const std::vector<uint8_t>& key32,
                                       const std::string& hex_cipher);
    static std::vector<uint8_t> zlib_compress(const std::vector<uint8_t>& data);
    static std::vector<uint8_t> zlib_decompress(const std::vector<uint8_t>& data);
};

// DeviceManager identity hashing and normalized LNN session key derivation.
struct DmHash {
    static std::string get_udid_hash(const std::string& udid);
    static std::string get_account_id_hash16(const std::string& account_id);
    static std::string get_token_id_hash(const std::string& token_id_text);

    static std::vector<uint8_t> derive_normalized_lnn_key(
        const std::vector<uint8_t>& pin_session_key, const std::string& local_lnn_cred_id,
        const std::string& peer_lnn_cred_id);
};

// SoftBus AES-256-GCM framing helpers (key-indexed and raw formats).
struct SoftBusModemCrypto {
    static constexpr size_t KEY_INDEX_LENGTH = 4;
    static constexpr size_t IV_LENGTH = 12;
    static constexpr size_t TAG_LENGTH = 16;

    static std::vector<uint8_t> encrypt_with_key_index(
        const std::vector<uint8_t>& session_key32, int32_t key_index,
        const std::vector<uint8_t>& plaintext);
    static std::pair<std::vector<uint8_t>, int32_t> decrypt_with_key_index(
        const std::vector<uint8_t>& session_key32, const std::vector<uint8_t>& encrypted);
    static std::vector<uint8_t> encrypt_raw_aes_gcm(const std::vector<uint8_t>& key32,
                                                    const std::vector<uint8_t>& plaintext);
    static std::vector<uint8_t> decrypt_raw_aes_gcm(const std::vector<uint8_t>& key32,
                                                    const std::vector<uint8_t>& encrypted);
};

}  // namespace modem
}  // namespace fenxiang
