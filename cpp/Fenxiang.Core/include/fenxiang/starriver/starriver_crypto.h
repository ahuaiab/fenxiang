#pragma once

#include "fenxiang/starriver/error.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace fenxiang {
namespace starriver {

// =========================================================================
// Wire constants (mirrors `starriver_crypto.rs`)
// =========================================================================

inline constexpr uint32_t FRAME_MAGIC_WORD = 0xBABEFACE;
inline constexpr size_t FRAME_HEADER_SIZE = 24;
inline constexpr size_t FRAME_MAX_PAYLOAD = 65536;
inline constexpr size_t FRAME_MAX_ENVELOPE = 16 * 1024 * 1024;
inline constexpr uint32_t ENVELOPE_MODULE = 9;
inline constexpr uint32_t CHANNEL_MODULE = 21;
inline constexpr uint64_t VARINT_MAX = (uint64_t{1} << 28) - 1;

inline constexpr uint32_t CIPHER_CLEAR = 0x1;
inline constexpr uint32_t CIPHER_CHACHA = 0x2;
inline constexpr uint32_t CIPHER_AES = 0x4;
inline constexpr uint32_t OUR_CIPHER_CAPS = CIPHER_CLEAR | CIPHER_CHACHA | CIPHER_AES;

inline constexpr size_t DFRAME_OVERHEAD = 50;
inline constexpr size_t DFILE_MAX_CONTENT = 65535 - DFRAME_OVERHEAD;  // 65485

// =========================================================================
// Enumerations
// =========================================================================

enum class DFileCipher : uint8_t {
    Clear = 0,
    Aes128Gcm = 1,
    ChaCha20Poly1305 = 2,
};

enum class StarRiverPeerKind : uint8_t {
    Harmony = 0,
    Apple = 1,
};

// =========================================================================
// Wire structures
// =========================================================================

struct FrameHeader {
    uint32_t magic = 0;
    uint32_t module = 0;
    uint64_t sequence = 0;
    uint32_t flags = 0;
    uint32_t len = 0;
};

struct Envelope {
    uint8_t mode = 0;
    std::vector<uint8_t> meta;
    std::vector<uint8_t> body;
};

struct ChannelHeader {
    uint32_t f0 = 0;
    uint32_t f1 = 0;
    uint64_t f2 = 0;
    uint32_t f3 = 0;
    uint32_t f4 = 0;
};

struct DFilePacketHeader {
    uint8_t kind = 0;
    uint8_t flags = 0;
    uint16_t session = 0;
    uint16_t trans = 0;
    size_t size = 0;
};

struct DFileManifestEntry {
    uint16_t id = 0;
    uint64_t size = 0;
    std::string rel_path;
};

// =========================================================================
// StarRiverIdentity
// =========================================================================

// Persistent RSA-2048 device identity for the StarRiver handshake. The private
// key is kept as PKCS#8 DER; the public key is exposed as SPKI DER. Mirrors the
// Rust `StarRiverIdentity`.
class StarRiverIdentity {
public:
    // Loads the identity from `pem_path` (PKCS#8 or PKCS#1 PEM, 2048-bit), or
    // generates and persists a fresh 2048-bit key when none is present.
    static StarRiverIdentity load_or_create(const std::string& pem_path);

    const std::vector<uint8_t>& public_der() const { return public_der_; }
    const std::vector<uint8_t>& private_pkcs8() const { return private_pkcs8_; }
    const std::string& identity_v2() const { return identity_v2_; }
    const std::string& device_hash_hex() const { return device_hash_hex_; }
    const std::vector<uint8_t>& device_hash_bytes() const { return device_hash_bytes_; }
    const std::string& node_id() const { return node_id_; }
    const std::string& device_hash_sha256_hex() const { return device_hash_sha256_hex_; }

private:
    StarRiverIdentity(std::vector<uint8_t> public_der, std::vector<uint8_t> private_pkcs8);

    std::vector<uint8_t> public_der_;
    std::vector<uint8_t> private_pkcs8_;
    std::string identity_v2_;
    std::string device_hash_hex_;
    std::vector<uint8_t> device_hash_bytes_;
    std::string node_id_;
    std::string device_hash_sha256_hex_;
};

// =========================================================================
// Varint & TLV (bit 7 = 0x80 marks the FINAL byte)
// =========================================================================

std::vector<uint8_t> varint_encode(uint64_t value);

// Decodes a varint starting at `offset`, advancing it past the consumed bytes.
uint64_t varint_decode(const std::vector<uint8_t>& data, size_t& offset);

std::vector<uint8_t> tlv_encode(uint64_t tag, const std::vector<uint8_t>& value);

std::vector<std::pair<uint64_t, std::vector<uint8_t>>> tlv_list(
    const std::vector<uint8_t>& data, size_t max_items);

std::optional<std::vector<uint8_t>> tlv_get(const std::vector<uint8_t>& data, uint64_t tag);

std::vector<uint8_t> require_tlv(const std::vector<uint8_t>& data, uint64_t expected_tag);

// =========================================================================
// 24-byte outer frame
// =========================================================================

std::vector<uint8_t> frame_encode(uint32_t module, uint64_t sequence, uint32_t flags,
                                  const std::vector<uint8_t>& payload, bool lenient);

FrameHeader frame_decode(const std::vector<uint8_t>& data);

// =========================================================================
// AES-GCM
// =========================================================================

std::vector<uint8_t> aes256_gcm_encrypt12(const std::vector<uint8_t>& key32,
                                          const std::vector<uint8_t>& nonce12,
                                          const std::vector<uint8_t>& plain,
                                          const std::vector<uint8_t>& aad);

std::vector<uint8_t> aes256_gcm_decrypt12(const std::vector<uint8_t>& key32,
                                          const std::vector<uint8_t>& nonce12,
                                          const std::vector<uint8_t>& sealed_data,
                                          const std::vector<uint8_t>& aad);

std::vector<uint8_t> aes128_gcm_encrypt_aad(const std::vector<uint8_t>& key_at_least16,
                                            const std::vector<uint8_t>& nonce12,
                                            const std::vector<uint8_t>& plain,
                                            const std::vector<uint8_t>& aad);

std::vector<uint8_t> aes128_gcm_decrypt_aad(const std::vector<uint8_t>& key_at_least16,
                                            const std::vector<uint8_t>& nonce12,
                                            const std::vector<uint8_t>& sealed_data,
                                            const std::vector<uint8_t>& aad);

std::vector<uint8_t> aes256_gcm_encrypt16(const std::vector<uint8_t>& key32,
                                          const std::vector<uint8_t>& nonce16,
                                          const std::vector<uint8_t>& plain);

std::vector<uint8_t> aes256_gcm_decrypt16(const std::vector<uint8_t>& key32,
                                          const std::vector<uint8_t>& nonce16,
                                          const std::vector<uint8_t>& sealed_data);

// =========================================================================
// RFC 8439 ChaCha20-Poly1305
// =========================================================================

std::vector<uint8_t> chacha20_poly1305_encrypt(const std::vector<uint8_t>& key32,
                                               const std::vector<uint8_t>& nonce12,
                                               const std::vector<uint8_t>& aad,
                                               const std::vector<uint8_t>& plain);

std::vector<uint8_t> chacha20_poly1305_decrypt(const std::vector<uint8_t>& key32,
                                               const std::vector<uint8_t>& nonce12,
                                               const std::vector<uint8_t>& aad,
                                               const std::vector<uint8_t>& sealed_data);

// =========================================================================
// RSA-OAEP (hash=SHA-256, MGF1=SHA-256 or MGF1=SHA-1)
// =========================================================================

std::vector<uint8_t> rsa_oaep_encrypt(const std::vector<uint8_t>& public_der,
                                      const std::vector<uint8_t>& plain, bool mgf_sha1);

std::vector<uint8_t> rsa_oaep_decrypt(const std::vector<uint8_t>& private_pkcs8,
                                      const std::vector<uint8_t>& cipher, bool mgf_sha1);

// =========================================================================
// Handshake & encrypted envelopes (module 9 & module 21)
// =========================================================================

std::vector<uint8_t> seal_handshake_envelope(const std::vector<uint8_t>& device_hash16,
                                             const std::vector<uint8_t>& payload,
                                             uint64_t sequence);

std::vector<uint8_t> seal_rsa_envelope(const std::vector<uint8_t>& device_hash16,
                                       const std::vector<uint8_t>& rsa_ciphertext,
                                       uint64_t sequence);

std::vector<uint8_t> encrypted_envelope(const std::vector<uint8_t>& device_hash16,
                                        const std::vector<uint8_t>& session_key32,
                                        const std::vector<uint8_t>& body);

std::vector<uint8_t> seal_encrypted_frame(const std::vector<uint8_t>& device_hash16,
                                          const std::vector<uint8_t>& session_key32,
                                          const std::vector<uint8_t>& body, uint64_t sequence);

std::optional<uint8_t> envelope_mode(const std::vector<uint8_t>& wire_frame);

Envelope open_envelope_with_meta(const std::vector<uint8_t>& wire_frame);

std::vector<uint8_t> open_encrypted_channel_frame(const std::vector<uint8_t>& wire_frame,
                                                  const std::vector<uint8_t>& session_key32);

std::vector<uint8_t> seal_channel_frame(const std::vector<uint8_t>& session_key32,
                                        const std::tuple<uint32_t, uint32_t, uint64_t, uint32_t,
                                                         uint32_t>& header,
                                        const std::vector<uint8_t>& plain, uint64_t sequence);

std::pair<ChannelHeader, std::vector<uint8_t>> parse_channel_frame(
    const std::vector<uint8_t>& wire_frame, const std::vector<uint8_t>& session_key32);

std::vector<uint8_t> bytes_frame(const std::vector<uint8_t>& byte_key32,
                                 const std::vector<uint8_t>& plain, uint32_t sequence);

// =========================================================================
// DFile wire & crypto helpers
// =========================================================================

const std::vector<uint8_t>& dfile_aad();

std::vector<uint8_t> assemble_dfile_packet(uint8_t kind, uint8_t flags, uint16_t session,
                                           uint16_t transaction,
                                           const std::vector<uint8_t>& payload);

DFilePacketHeader parse_dfile_header(const std::vector<uint8_t>& data);

std::vector<uint8_t> build_receiver_settings(uint16_t data_frame_size, bool encrypt_headers);

std::vector<uint8_t> build_sender_settings(StarRiverPeerKind peer_kind, uint16_t data_frame_size);

std::vector<uint8_t> build_congest_frame();

std::optional<uint32_t> settings_cipher_caps(const std::vector<uint8_t>& payload);

std::pair<DFileCipher, StarRiverPeerKind> negotiate_cipher(
    std::optional<uint32_t> peer_caps, StarRiverPeerKind hint,
    const std::vector<uint8_t>& settings_payload);

uint64_t dfile_timestamp(StarRiverPeerKind peer_kind);

std::vector<uint8_t> dfile_seal_control(DFileCipher cipher, StarRiverPeerKind peer_kind,
                                        const std::vector<uint8_t>& file_key32,
                                        const std::vector<uint8_t>& packet);

std::vector<uint8_t> dfile_open_control(DFileCipher cipher, const std::vector<uint8_t>& file_key32,
                                        uint8_t kind, uint8_t flags, uint16_t session,
                                        uint16_t trans, const std::vector<uint8_t>& payload);

std::vector<uint8_t> dfile_build_data_block(DFileCipher cipher,
                                            const std::vector<uint8_t>& file_key32,
                                            const std::vector<uint8_t>& content, uint32_t sequence,
                                            uint8_t flags, uint16_t file_id, uint16_t trans);

std::tuple<uint16_t, uint32_t, std::vector<uint8_t>> dfile_parse_chunk(
    DFileCipher cipher, const std::vector<uint8_t>& file_key32,
    const std::vector<uint8_t>& payload);

std::tuple<uint16_t, uint32_t, size_t> dfile_parse_chunk_into(
    DFileCipher cipher, const std::vector<uint8_t>& file_key32,
    const std::vector<uint8_t>& payload, std::span<uint8_t> destination);

size_t dfile_build_data_block_into(DFileCipher cipher, const std::vector<uint8_t>& file_key32,
                                   const std::vector<uint8_t>& content, uint32_t sequence,
                                   uint8_t flags, uint16_t file_id, uint16_t trans,
                                   std::span<uint8_t> destination);

std::vector<std::vector<uint8_t>> dfile_build_manifest_packets(
    const std::vector<DFileManifestEntry>& entries, uint16_t trans);

// =========================================================================
// Self test
// =========================================================================

bool run_crypto_self_test();

}  // namespace starriver
}  // namespace fenxiang
