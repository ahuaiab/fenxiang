#include "fenxiang/protocol/handshake.h"

#include "fenxiang/protocol/control_crypto.h"
#include "fenxiang/protocol/error.h"
#include "fenxiang/protocol/rsa_codec.h"
#include "protocol_internal.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

namespace {

const std::vector<uint8_t> LEGACY_VERSION_OFFER = {1, 2, 3, 4, 5};
const std::vector<uint8_t> VERSION_OFFER_V4 = {4};

const std::vector<std::vector<int>> ALLOWED_INITIAL_KINDS = {
    {1, 3, 5},
    {1, 3, 5, 16},
    {1, 3, 5, 18},
    {1, 3, 5, 16, 18},
};

std::string sha256_lower(const std::vector<uint8_t>& data) {
    return detail::hex_lower(detail::sha256(data));
}

bool fixed_time_equals_bytes(const std::vector<uint8_t>& left,
                             const std::vector<uint8_t>& right) {
    if (left.size() != right.size()) return false;
    uint8_t diff = 0;
    for (std::size_t i = 0; i < left.size(); i++) diff = static_cast<uint8_t>(diff | (left[i] ^ right[i]));
    return diff == 0;
}

bool fixed_time_equals_str(const std::string& left, const std::string& right) {
    if (left.size() != right.size()) return false;
    uint8_t diff = 0;
    for (std::size_t i = 0; i < left.size(); i++) {
        diff = static_cast<uint8_t>(diff | (static_cast<uint8_t>(left[i]) ^
                                            static_cast<uint8_t>(right[i])));
    }
    return diff == 0;
}

bool is_hex_digit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool is_upper_hex_bytes(const std::vector<uint8_t>& bytes) {
    for (uint8_t b : bytes) {
        if (!((b >= '0' && b <= '9') || (b >= 'A' && b <= 'F'))) return false;
    }
    return true;
}

int hex_nibble(uint8_t b) {
    if (b >= '0' && b <= '9') return b - '0';
    if (b >= 'A' && b <= 'F') return b - 'A' + 10;
    return -1;
}

std::optional<std::vector<uint8_t>> decode_upper_hex_12(const std::vector<uint8_t>& bytes) {
    if (bytes.size() != 12 || !is_upper_hex_bytes(bytes)) return std::nullopt;
    std::vector<uint8_t> out(6);
    for (std::size_t i = 0; i < 12; i += 2) {
        int high = hex_nibble(bytes[i]);
        int low = hex_nibble(bytes[i + 1]);
        if (high < 0 || low < 0) return std::nullopt;
        out[i / 2] = static_cast<uint8_t>((high << 4) | low);
    }
    return out;
}

std::optional<std::string> validate_constructor_common(
    const std::vector<uint8_t>& private_pkcs8, const std::vector<uint8_t>& public_spki,
    const std::vector<uint8_t>& local_summary6, bool allow_unpinned_peer,
    const std::optional<std::string>& expected_peer_public_sha256) {
    if (local_summary6.size() != 6) {
        throw argument_error("Local summary must contain six bytes", "localSummary6");
    }

    std::optional<std::string> expected;
    if (expected_peer_public_sha256) {
        const std::string& pin = *expected_peer_public_sha256;
        if (pin.size() != 64 ||
            !std::all_of(pin.begin(), pin.end(), [](char c) { return is_hex_digit(c); })) {
            throw argument_error("Expected peer public key must be a SHA256 hex digest",
                                 "expectedPeerPublicSha256");
        }
        std::string lowered = pin;
        for (char& c : lowered) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        expected = std::move(lowered);
    } else if (!allow_unpinned_peer) {
        throw argument_error("A registered peer SPKI SHA256 pin is required",
                             "expectedPeerPublicSha256");
    }

    std::vector<uint8_t> derived_public = public_spki_from_private(private_pkcs8);
    if (derived_public != public_spki) {
        throw argument_error("Published public key does not match the supplied private key",
                             "publicSpki");
    }
    return expected;
}

}  // namespace

ReceiveHandshake::ReceiveHandshake(
    const std::vector<uint8_t>& private_pkcs8, const std::vector<uint8_t>& public_spki,
    AuthKeyBundle keys, const std::vector<uint8_t>& local_summary6, bool allow_unpinned_peer,
    const std::optional<std::string>& expected_peer_public_sha256)
    : private_pkcs8_(private_pkcs8),
      public_spki_(public_spki),
      keys_(std::move(keys)),
      local_summary6_(local_summary6) {
    expected_peer_public_sha256_ = validate_constructor_common(
        private_pkcs8_, public_spki_, local_summary6_, allow_unpinned_peer,
        expected_peer_public_sha256);
    local_modulus_bytes_ = validate_public_spki(public_spki_);
    reset_exchange();
}

void ReceiveHandshake::reset_exchange() {
    phase_ = "initial";
    peer_public_spki_.reset();
    peer_modulus_bytes_.reset();
    context32_.reset();
    peer_public_sha256_.reset();
    expected_public_matching_.reset();
    peer_summary6_.reset();
}

void ReceiveHandshake::fail(const std::string& reason) {
    phase_ = "failed";
    context32_.reset();
    peer_public_spki_.reset();
    peer_modulus_bytes_.reset();
    peer_public_sha256_.reset();
    throw unsupported_error(reason);
}

std::vector<CcmpFrame> ReceiveHandshake::plain_records(const CcmpControlFrame& packet,
                                                       const std::string& name) {
    if (packet.header != 0 || packet.metadata.kind != 0 || !packet.metadata.body.empty()) {
        throw unsupported_error(name + " must use the captured plaintext envelope");
    }
    try {
        return decode_records(packet.payload);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed " + name + " TLV records: " + std::string(e.what()));
    }
}

std::optional<std::vector<uint8_t>> ReceiveHandshake::parse_summary_text(
    const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> trimmed = payload;
    if (trimmed.size() == 13 && trimmed.back() == 0x00) trimmed.pop_back();
    return decode_upper_hex_12(trimmed);
}

std::vector<uint8_t> ReceiveHandshake::respond(const std::vector<uint8_t>& packet,
                                               const std::vector<uint8_t>& sender8) {
    if (sender8.size() != 8) {
        throw argument_error("Mode-1 sender must contain eight bytes", "sender8");
    }

    CcmpControlFrame request = decode_control_frame(packet);

    if (phase_ != "initial" && request.header == 0 && request.metadata.kind == 0 &&
        request.metadata.body.empty()) {
        std::vector<CcmpFrame> incoming = decode_records(request.payload);
        std::unordered_set<int> kinds;
        for (const auto& r : incoming) kinds.insert(r.kind);
        if (kinds.count(1) != 0 && kinds.count(3) != 0 && kinds.count(5) != 0) {
            reset_exchange();
        }
    }

    if (phase_ == "initial") {
        std::vector<CcmpFrame> incoming = plain_records(request, "Initial query");
        std::vector<int> kinds;
        for (const auto& r : incoming) kinds.push_back(r.kind);
        bool allowed = false;
        for (const auto& allowed_seq : ALLOWED_INITIAL_KINDS) {
            if (allowed_seq == kinds) {
                allowed = true;
                break;
            }
        }
        if (!allowed) {
            throw unsupported_error("Initial query record order is unsupported");
        }

        for (const auto& r : incoming) {
            if (r.kind == 3) peer_summary6_ = parse_summary_text(r.body);
        }

        std::vector<uint8_t> response =
            build_initial_response(request, local_summary6_, keys_, sender8);
        phase_ = "version";
        return response;
    }

    if (phase_ == "version") {
        std::vector<CcmpFrame> incoming = plain_records(request, "Version offer");
        if (incoming.size() != 1 || incoming[0].kind != 11 ||
            incoming[0].body != LEGACY_VERSION_OFFER) {
            throw unsupported_error("Only the captured version offer is implemented");
        }
        std::vector<uint8_t> response =
            build_supported_version_response(request, keys_, sender8);
        phase_ = "peer_public";
        return response;
    }

    if (phase_ == "peer_public") {
        std::vector<CcmpFrame> incoming = plain_records(request, "Peer public key");
        if (incoming.size() != 1 || incoming[0].kind != 9) {
            throw unsupported_error("Expected one peer type-9 SPKI");
        }

        std::vector<uint8_t> peer_public = incoming[0].body;
        std::size_t peer_modulus_bytes = validate_public_spki(peer_public);
        std::string public_hash = sha256_lower(peer_public);
        peer_public_sha256_ = public_hash;
        if (expected_peer_public_sha256_) {
            expected_public_matching_ =
                fixed_time_equals_str(public_hash, *expected_peer_public_sha256_);
        } else {
            expected_public_matching_.reset();
        }
        if (expected_public_matching_ && !*expected_public_matching_) {
            fail("Peer public key does not match expected SHA256");
        }

        std::vector<uint8_t> response_plain = encode_frame(CcmpFrame(10, public_spki_));
        std::vector<uint8_t> response = encode_mode_one_control(response_plain, keys_, sender8, 0);
        peer_public_spki_ = std::move(peer_public);
        peer_modulus_bytes_ = peer_modulus_bytes;
        phase_ = "peer_cipher";
        return response;
    }

    if (phase_ == "peer_cipher") {
        std::vector<CcmpFrame> incoming = plain_records(request, "Peer encrypted challenge");
        if (incoming.size() != 1 || incoming[0].kind != 13) {
            throw unsupported_error("Expected one peer type-13 ciphertext");
        }

        const std::vector<uint8_t>& ciphertext = incoming[0].body;
        if (ciphertext.size() != local_modulus_bytes_) {
            throw unsupported_error(
                "Peer type-13 ciphertext length must equal the local RSA modulus size");
        }

        std::vector<uint8_t> challenge16 = rsa_decrypt(private_pkcs8_, ciphertext, 16);
        std::vector<uint8_t> context32 = detail::random_bytes(32);
        if (!peer_public_spki_) throw crypto_error("Peer public key state is missing");
        if (!peer_modulus_bytes_) throw crypto_error("Peer public key state is missing");

        std::vector<uint8_t> plain48(48, 0);
        std::copy(context32.begin(), context32.end(), plain48.begin());
        std::copy(challenge16.begin(), challenge16.end(), plain48.begin() + 32);
        std::vector<uint8_t> encrypted48 = rsa_encrypt(*peer_public_spki_, plain48);
        if (encrypted48.size() != *peer_modulus_bytes_) {
            throw crypto_error("Peer RSA ciphertext length did not match its modulus");
        }

        std::vector<uint8_t> response_plain = encode_frame(CcmpFrame(14, encrypted48));
        std::vector<uint8_t> response = encode_mode_one_control(response_plain, keys_, sender8, 0);
        context32_ = std::move(context32);
        phase_ = "keys_negotiated";
        return response;
    }

    throw unsupported_error("No further handshake messages are implemented");
}

std::vector<uint8_t> ReceiveHandshake::decode_payload(const std::vector<uint8_t>& packet) const {
    CcmpControlFrame frame = decode_control_frame(packet);
    return decrypt_control_payload(frame, keys_, context32_);
}

SendHandshake::SendHandshake(const std::vector<uint8_t>& private_pkcs8,
                             const std::vector<uint8_t>& public_spki, AuthKeyBundle keys,
                             const std::vector<uint8_t>& local_summary6, bool allow_unpinned_peer,
                             const std::optional<std::string>& expected_peer_public_sha256)
    : private_pkcs8_(private_pkcs8),
      public_spki_(public_spki),
      keys_(std::move(keys)),
      local_summary6_(local_summary6) {
    expected_peer_public_sha256_ = validate_constructor_common(
        private_pkcs8_, public_spki_, local_summary6_, allow_unpinned_peer,
        expected_peer_public_sha256);
    local_modulus_bytes_ = validate_public_spki(public_spki_);
    reset_exchange();
}

void SendHandshake::reset_exchange() {
    phase_ = "initial";
    peer_public_spki_.reset();
    peer_modulus_bytes_.reset();
    peer_public_sha256_.reset();
    expected_public_matching_.reset();
    challenge16_.reset();
    context32_.reset();
    challenge_matches_ = false;
}

void SendHandshake::require_phase(const std::string& allowed, const std::string& action) const {
    if (phase_ == "failed") {
        throw unsupported_error("Handshake session already failed; construct a new exchange");
    }
    if (phase_ != allowed) {
        throw unsupported_error(action + " is not allowed in handshake phase " + phase_);
    }
}

void SendHandshake::fail(const std::string& reason) {
    phase_ = "failed";
    context32_.reset();
    challenge16_.reset();
    peer_public_spki_.reset();
    peer_modulus_bytes_.reset();
    challenge_matches_ = false;
    throw unsupported_error(reason);
}

std::vector<uint8_t> SendHandshake::wrap_plain(const std::vector<CcmpFrame>& items) {
    std::vector<uint8_t> body = join_frames(items);
    return encode_control_frame(CcmpControlFrame(0, CcmpFrame(0, {}), std::move(body)));
}

std::vector<CcmpFrame> SendHandshake::mode_one_records(const std::vector<uint8_t>& packet,
                                                       const std::string& name) const {
    CcmpControlFrame frame = decode_control_frame(packet);
    if (frame.header != 0) {
        throw unsupported_error(name + " must use the captured header-0 envelope");
    }
    if (frame.metadata.kind != 1) {
        throw unsupported_error(name + " must use the captured mode-1 encryption metadata");
    }

    std::vector<uint8_t> plain;
    try {
        plain = decrypt_control_payload(frame, keys_, std::nullopt);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed " + name + " mode-1 payload: " + std::string(e.what()));
    }

    try {
        return decode_records(plain);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed " + name + " TLV records: " + std::string(e.what()));
    }
}

std::vector<uint8_t> SendHandshake::parse_summary_text(const std::vector<uint8_t>& payload,
                                                       const std::string& name) {
    if (payload.size() != 12) {
        throw unsupported_error(name + " must contain twelve uppercase hex digits");
    }
    for (uint8_t b : payload) {
        if (b > 0x7f) throw unsupported_error(name + " must be uppercase hexadecimal");
    }
    if (!is_upper_hex_bytes(payload)) {
        throw unsupported_error(name + " must be uppercase hexadecimal");
    }
    auto decoded = decode_upper_hex_12(payload);
    if (!decoded) throw unsupported_error(name + " must be uppercase hexadecimal");
    return *decoded;
}

std::vector<uint8_t> SendHandshake::initial_query() {
    if (phase_ == "failed") {
        throw unsupported_error("Handshake session already failed; construct a new exchange");
    }
    reset_exchange();

    std::string summary_hex = detail::hex_upper(local_summary6_);
    std::vector<uint8_t> summary(summary_hex.begin(), summary_hex.end());
    summary.push_back(0);
    std::vector<CcmpFrame> items;
    items.emplace_back(1, std::vector<uint8_t>{0x05});
    items.emplace_back(3, std::move(summary));
    items.emplace_back(5, std::vector<uint8_t>{0x02});
    return wrap_plain(items);
}

std::vector<uint8_t> SendHandshake::version_offer(const std::optional<std::vector<uint8_t>>& offer) {
    require_phase("version", "Version offer");
    std::vector<uint8_t> actual = offer ? *offer : LEGACY_VERSION_OFFER;
    if (actual != LEGACY_VERSION_OFFER && actual != VERSION_OFFER_V4) {
        throw argument_error("Unsupported version offer payload", "offer");
    }

    std::vector<uint8_t> wire = wrap_plain({CcmpFrame(11, std::move(actual))});
    phase_ = "version_sent";
    return wire;
}

std::vector<uint8_t> SendHandshake::local_public_key_message() {
    require_phase("peer_public", "Local SPKI message");
    std::vector<uint8_t> wire = wrap_plain({CcmpFrame(9, public_spki_)});
    phase_ = "peer_public_sent";
    return wire;
}

std::vector<uint8_t> SendHandshake::challenge_message() {
    require_phase("peer_cipher", "Challenge message");
    if (!peer_public_spki_) throw unsupported_error("Peer public key is missing");
    if (!peer_modulus_bytes_) throw unsupported_error("Peer public key is missing");

    std::vector<uint8_t> challenge = detail::random_bytes(16);
    std::vector<uint8_t> ciphertext = rsa_encrypt(*peer_public_spki_, challenge);
    if (ciphertext.size() != *peer_modulus_bytes_) {
        throw crypto_error("Peer RSA ciphertext length did not match its modulus");
    }

    std::vector<uint8_t> wire = wrap_plain({CcmpFrame(13, ciphertext)});
    challenge16_ = std::move(challenge);
    challenge_matches_ = false;
    phase_ = "challenge_sent";
    return wire;
}

InitialResponse SendHandshake::consume_initial_response(const std::vector<uint8_t>& packet) {
    require_phase("initial", "Initial response");
    std::vector<CcmpFrame> incoming = mode_one_records(packet, "Initial response");
    if (incoming.size() != 3 || incoming[0].kind != 2 || incoming[1].kind != 4 ||
        incoming[2].kind != 6) {
        throw unsupported_error("Initial response must contain records 2/4/6 in request order");
    }

    const CcmpFrame& version = incoming[0];
    const CcmpFrame& summary = incoming[1];
    const CcmpFrame& encryption = incoming[2];

    auto eq = [](const std::vector<uint8_t>& a, std::initializer_list<uint8_t> b) {
        return a == std::vector<uint8_t>(b);
    };

    if (eq(version.body, {0x04}) && eq(encryption.body, {0x00})) {
        std::vector<uint8_t> peer_summary = parse_summary_text(summary.body, "Initial response type-4");
        phase_ = "version";
        InitialResponse r;
        r.peer_version = 4;
        r.peer_summary6 = std::move(peer_summary);
        r.peer_encryption = 0;
        r.records = std::move(incoming);
        return r;
    }

    if (eq(version.body, {0x05}) && eq(encryption.body, {0x02}) && summary.body.size() == 13 &&
        summary.body[12] == 0x00) {
        std::vector<uint8_t> prefix12(summary.body.begin(), summary.body.begin() + 12);
        std::vector<uint8_t> peer_summary = parse_summary_text(prefix12, "Initial response type-4");
        phase_ = "version";
        InitialResponse r;
        r.peer_version = 5;
        r.peer_summary6 = std::move(peer_summary);
        r.peer_encryption = 2;
        r.records = std::move(incoming);
        return r;
    }

    throw unsupported_error(
        "Only the captured initial type-2 value 04/00 or Mate 80 05/02 is supported");
}

VersionResponse SendHandshake::consume_version_response(const std::vector<uint8_t>& packet) {
    require_phase("version_sent", "Version response");
    std::vector<CcmpFrame> incoming = mode_one_records(packet, "Version response");

    int version;
    if (incoming.size() == 1 && incoming[0].kind == 12) {
        const std::vector<uint8_t>& body = incoming[0].body;
        if (body == std::vector<uint8_t>{0x04}) {
            version = 4;
        } else if (body == std::vector<uint8_t>{0x05}) {
            version = 5;
        } else if (body == LEGACY_VERSION_OFFER) {
            version = 5;
        } else {
            throw unsupported_error(
                "Only the captured type-12 version value 04/05 or the Mate 80 five-byte version "
                "offer is supported");
        }
    } else {
        throw unsupported_error(
            "Only the captured type-12 version value 04/05 or the Mate 80 five-byte version "
            "offer is supported");
    }

    phase_ = "peer_public";
    VersionResponse r;
    r.version = version;
    r.records = std::move(incoming);
    return r;
}

PeerPublicKey SendHandshake::consume_peer_public(const std::vector<uint8_t>& packet) {
    require_phase("peer_public_sent", "Peer public key");
    std::vector<CcmpFrame> incoming = mode_one_records(packet, "Peer public key");
    if (incoming.size() != 1 || incoming[0].kind != 10) {
        throw unsupported_error("Expected exactly one type-10 peer SPKI");
    }

    std::vector<uint8_t> peer_public = incoming[0].body;
    std::size_t modulus_bytes = validate_public_spki(peer_public);
    std::string digest = sha256_lower(peer_public);
    peer_public_sha256_ = digest;

    bool matches;
    if (!expected_peer_public_sha256_) {
        matches = false;
        expected_public_matching_ = false;
    } else {
        matches = fixed_time_equals_str(digest, *expected_peer_public_sha256_);
        expected_public_matching_ = matches;
        if (!matches) {
            fail("Peer public key does not match the registered SHA256 pin");
        }
    }

    peer_public_spki_ = peer_public;
    peer_modulus_bytes_ = modulus_bytes;
    phase_ = "peer_cipher";

    PeerPublicKey r;
    r.sha256 = std::move(digest);
    r.spki_der = std::move(peer_public);
    r.modulus_bytes = modulus_bytes;
    r.expected_public_matches = matches;
    return r;
}

NegotiatedKeys SendHandshake::consume_challenge_response(const std::vector<uint8_t>& packet) {
    require_phase("challenge_sent", "Challenge response");
    std::vector<CcmpFrame> incoming = mode_one_records(packet, "Challenge response");
    if (incoming.size() != 1 || incoming[0].kind != 14) {
        throw unsupported_error("Expected exactly one type-14 peer ciphertext");
    }

    const std::vector<uint8_t>& ciphertext = incoming[0].body;
    if (ciphertext.size() != local_modulus_bytes_) {
        fail("Peer type-14 ciphertext length must equal the local RSA modulus size");
    }
    if (!challenge16_) {
        fail("Issued challenge is missing");
    }

    std::vector<uint8_t> plaintext48;
    try {
        plaintext48 = rsa_decrypt(private_pkcs8_, ciphertext, 48);
    } catch (const ProtocolError& e) {
        fail("Peer type-14 decryption failed: " + std::string(e.what()));
    }
    if (plaintext48.size() != 48) {
        fail("Peer type-14 plaintext must contain 48 bytes");
    }

    std::vector<uint8_t> context32(plaintext48.begin(), plaintext48.begin() + 32);
    std::vector<uint8_t> returned_challenge(plaintext48.begin() + 32, plaintext48.end());
    if (!fixed_time_equals_bytes(returned_challenge, *challenge16_)) {
        fail("Peer type-14 challenge does not match the issued challenge");
    }

    std::string digest = sha256_lower(context32);
    if (spent_context_sha256_.count(digest) != 0) {
        fail("Peer reused a context from an earlier exchange");
    }
    spent_context_sha256_.insert(digest);

    context32_ = std::move(context32);
    challenge16_.reset();
    challenge_matches_ = true;
    phase_ = "keys_negotiated";

    NegotiatedKeys r;
    r.phase = "keys_negotiated";
    r.context_bytes = 32;
    r.challenge_matches = true;
    r.context_replayed = false;
    return r;
}

}  // namespace protocol
}  // namespace fenxiang
