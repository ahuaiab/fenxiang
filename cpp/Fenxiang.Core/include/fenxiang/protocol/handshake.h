#pragma once

#include "fenxiang/auth.h"
#include "fenxiang/protocol/ccmp.h"

#include <cstdint>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

namespace fenxiang {
namespace protocol {

// Validated mode-1 reply to the initiator 1/3/5 query; not authentication.
struct InitialResponse {
    int peer_version = 0;
    std::vector<uint8_t> peer_summary6;
    int peer_encryption = 0;
    std::vector<CcmpFrame> records;

    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }
};

// Validated mode-1 reply to the version-11 offer; not authentication.
struct VersionResponse {
    int version = 0;
    std::vector<CcmpFrame> records;

    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }
};

// Validated type-10 SPKI compared with any registered pin; not authentication.
struct PeerPublicKey {
    std::string sha256;
    std::vector<uint8_t> spki_der;
    std::size_t modulus_bytes = 0;
    bool expected_public_matches = false;

    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }
};

// Facts after type-14 validation; carries no context/challenge bytes.
struct NegotiatedKeys {
    std::string phase;
    std::size_t context_bytes = 0;
    bool challenge_matches = false;
    bool context_replayed = false;

    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }
};

// Strict offline receiver-side CCMP/RSA handshake state machine.
class ReceiveHandshake {
public:
    ReceiveHandshake(const std::vector<uint8_t>& private_pkcs8,
                     const std::vector<uint8_t>& public_spki, AuthKeyBundle keys,
                     const std::vector<uint8_t>& local_summary6, bool allow_unpinned_peer,
                     const std::optional<std::string>& expected_peer_public_sha256);

    const std::string& phase() const { return phase_; }
    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }
    const std::optional<std::string>& peer_public_sha256() const { return peer_public_sha256_; }
    const std::optional<std::vector<uint8_t>>& peer_summary6() const { return peer_summary6_; }
    const std::optional<std::vector<uint8_t>>& context32() const { return context32_; }
    const std::optional<bool>& expected_public_matching() const {
        return expected_public_matching_;
    }

    // Builds the one response allowed by the current phase.
    std::vector<uint8_t> respond(const std::vector<uint8_t>& packet,
                                 const std::vector<uint8_t>& sender8);

    // Decodes a control payload using the negotiated mode-1/2 context.
    std::vector<uint8_t> decode_payload(const std::vector<uint8_t>& packet) const;

private:
    std::vector<uint8_t> private_pkcs8_;
    std::vector<uint8_t> public_spki_;
    AuthKeyBundle keys_;
    std::vector<uint8_t> local_summary6_;
    std::optional<std::string> expected_peer_public_sha256_;
    std::size_t local_modulus_bytes_ = 0;

    std::string phase_;
    std::optional<std::vector<uint8_t>> peer_public_spki_;
    std::optional<std::size_t> peer_modulus_bytes_;
    std::optional<std::vector<uint8_t>> context32_;
    std::optional<std::string> peer_public_sha256_;
    std::optional<bool> expected_public_matching_;
    std::optional<std::vector<uint8_t>> peer_summary6_;

    void reset_exchange();
    [[noreturn]] void fail(const std::string& reason);
    static std::vector<CcmpFrame> plain_records(const CcmpControlFrame& packet,
                                                const std::string& name);
    static std::optional<std::vector<uint8_t>> parse_summary_text(
        const std::vector<uint8_t>& payload);
};

// Strict offline initiator-side CCMP/RSA handshake state machine.
class SendHandshake {
public:
    SendHandshake(const std::vector<uint8_t>& private_pkcs8,
                  const std::vector<uint8_t>& public_spki, AuthKeyBundle keys,
                  const std::vector<uint8_t>& local_summary6, bool allow_unpinned_peer,
                  const std::optional<std::string>& expected_peer_public_sha256);

    const std::string& phase() const { return phase_; }
    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }
    const std::optional<std::vector<uint8_t>>& context32() const { return context32_; }
    const std::optional<std::string>& peer_public_sha256() const { return peer_public_sha256_; }
    const std::optional<bool>& expected_public_matching() const {
        return expected_public_matching_;
    }
    bool challenge_matches() const { return challenge_matches_; }

    // Encodes the captured initial 1/3/5 query (plaintext header 0).
    std::vector<uint8_t> initial_query();

    // Encodes the type-11 version offer; default five-byte list.
    std::vector<uint8_t> version_offer(const std::optional<std::vector<uint8_t>>& offer);

    // Encodes the local SPKI message (plaintext header 0).
    std::vector<uint8_t> local_public_key_message();

    // Encrypts a fresh 16-byte challenge with the pinned peer SPKI.
    std::vector<uint8_t> challenge_message();

    // Consumes the mode-1 initial 2/4/6 reply.
    InitialResponse consume_initial_response(const std::vector<uint8_t>& packet);

    // Consumes the mode-1 type-12 version reply.
    VersionResponse consume_version_response(const std::vector<uint8_t>& packet);

    // Consumes the peer type-10 SPKI and validates any supplied pin.
    PeerPublicKey consume_peer_public(const std::vector<uint8_t>& packet);

    // Validates type-14: RSA decrypt, context32/challenge, replay check.
    NegotiatedKeys consume_challenge_response(const std::vector<uint8_t>& packet);

private:
    std::vector<uint8_t> private_pkcs8_;
    std::vector<uint8_t> public_spki_;
    AuthKeyBundle keys_;
    std::vector<uint8_t> local_summary6_;
    std::optional<std::string> expected_peer_public_sha256_;
    std::size_t local_modulus_bytes_ = 0;
    std::unordered_set<std::string> spent_context_sha256_;

    std::string phase_;
    std::optional<std::vector<uint8_t>> peer_public_spki_;
    std::optional<std::size_t> peer_modulus_bytes_;
    std::optional<std::string> peer_public_sha256_;
    std::optional<bool> expected_public_matching_;
    std::optional<std::vector<uint8_t>> challenge16_;
    std::optional<std::vector<uint8_t>> context32_;
    bool challenge_matches_ = false;

    void reset_exchange();
    void require_phase(const std::string& allowed, const std::string& action) const;
    [[noreturn]] void fail(const std::string& reason);
    static std::vector<uint8_t> wrap_plain(const std::vector<CcmpFrame>& items);
    std::vector<CcmpFrame> mode_one_records(const std::vector<uint8_t>& packet,
                                            const std::string& name) const;
    static std::vector<uint8_t> parse_summary_text(const std::vector<uint8_t>& payload,
                                                   const std::string& name);
};

}  // namespace protocol
}  // namespace fenxiang
