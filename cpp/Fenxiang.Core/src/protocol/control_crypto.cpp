#include "fenxiang/protocol/control_crypto.h"

#include "fenxiang/protocol/error.h"
#include "protocol_internal.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

namespace {

// Mirrors `fenxiang_core::auth::AuthKeyLoader::derive_stream`: HMAC-SHA256
// over (seed1/seed2 mix, rotated, XOR auth3) keyed by the sender key, split
// into a 16-byte stream key and a 16-byte IV.
std::pair<std::vector<uint8_t>, std::vector<uint8_t>> derive_stream(
    const AuthKeyBundle& keys, const std::vector<uint8_t>& sender_key) {
    if (sender_key.size() != 8 && sender_key.size() != 16) {
        throw argument_plain_error("Sender key must contain 8 or 16 bytes");
    }

    std::vector<uint8_t> mixed(AuthKeyLoader::KEY_LENGTH);
    for (std::size_t i = 0; i < AuthKeyLoader::KEY_LENGTH; i++) {
        mixed[i] = keys.seed1[(i + 3) % 16] ^ keys.seed2[i];
    }

    std::vector<uint8_t> rotated(AuthKeyLoader::KEY_LENGTH);
    for (std::size_t i = 0; i < 5; i++) rotated[i] = mixed[11 + i];
    for (std::size_t i = 0; i < 11; i++) rotated[5 + i] = mixed[i];

    std::vector<uint8_t> root(AuthKeyLoader::KEY_LENGTH);
    for (std::size_t i = 0; i < AuthKeyLoader::KEY_LENGTH; i++) {
        root[i] = rotated[i] ^ keys.auth3[i];
    }

    std::vector<uint8_t> digest = detail::hmac_sha256(root, sender_key);
    return {std::vector<uint8_t>(digest.begin(), digest.begin() + 16),
            std::vector<uint8_t>(digest.begin() + 16, digest.end())};
}

std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key,
                                 const std::vector<uint8_t>& data) {
    return detail::hmac_sha256(key, data);
}

}  // namespace

std::vector<uint8_t> aes_cfb128(const std::vector<uint8_t>& data,
                                const std::vector<uint8_t>& key,
                                const std::vector<uint8_t>& iv, bool decrypt) {
    if (key.size() != 16 && key.size() != 32) {
        throw argument_error("AES-CFB128 requires a 16- or 32-byte key", "key");
    }
    if (iv.size() != 16) {
        throw argument_error("AES-CFB128 requires a 16-byte IV", "iv");
    }
    if (data.size() >= 1024) {
        throw argument_error("Control payload exceeds the local 1023-byte limit", "data");
    }

    std::vector<uint8_t> feedback = iv;
    std::vector<uint8_t> result(data.size());
    std::size_t offset = 0;
    while (offset < data.size()) {
        std::size_t count = std::min<std::size_t>(16, data.size() - offset);
        std::vector<uint8_t> block(feedback.begin(), feedback.begin() + 16);
        std::vector<uint8_t> mask = detail::aes_block_encrypt(key, block);
        for (std::size_t i = 0; i < count; i++) {
            result[offset + i] = static_cast<uint8_t>(data[offset + i] ^ mask[i]);
        }

        feedback.assign(16, 0);
        const std::vector<uint8_t>& ciphertext = decrypt ? data : result;
        for (std::size_t i = 0; i < count; i++) {
            feedback[i] = ciphertext[offset + i];
        }
        offset += 16;
    }
    return result;
}

std::vector<CcmpFrame> decode_records(const std::vector<uint8_t>& payload) {
    FrameDecoder decoder(1023, 64);
    std::vector<CcmpFrame> result = decoder.feed(payload);
    decoder.finish();
    return result;
}

std::vector<uint8_t> decrypt_control_payload(
    const CcmpControlFrame& packet, const AuthKeyBundle& keys,
    const std::optional<std::vector<uint8_t>>& context32) {
    if (packet.metadata.kind == 0 && packet.metadata.body.empty()) {
        return packet.payload;
    }

    if (packet.metadata.kind == 2) {
        if (!context32 || context32->size() != 32) {
            throw unsupported_error("Mode 2 requires a negotiated 32-byte context");
        }

        std::vector<CcmpFrame> metadata;
        try {
            metadata = decode_records(packet.metadata.body);
        } catch (const ProtocolError& e) {
            throw unsupported_error("Malformed mode-2 sender metadata: " + std::string(e.what()));
        }

        if (metadata.size() != 1 || metadata[0].kind != 1 || metadata[0].body.size() != 16) {
            throw unsupported_error("Mode 2 requires one inner type-1 16-byte seed");
        }

        const std::vector<uint8_t>& seed16 = metadata[0].body;
        std::vector<uint8_t> key = hmac_sha256(
            std::vector<uint8_t>(seed16.begin(), seed16.begin() + 8), *context32);
        return aes_cfb128(packet.payload, key, seed16, true);
    }

    if (packet.metadata.kind != 1) {
        throw unsupported_error("Only plaintext and verified AES modes 1 and 2 are supported");
    }

    std::vector<CcmpFrame> records;
    try {
        records = decode_records(packet.metadata.body);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed mode-1 sender metadata: " + std::string(e.what()));
    }

    if (records.size() != 1 || records[0].kind != 1 || records[0].body.size() != 8) {
        throw unsupported_error("Unsupported mode-1 sender metadata");
    }

    auto [mode_key, mode_iv] = derive_stream(keys, records[0].body);
    return aes_cfb128(packet.payload, mode_key, mode_iv, true);
}

std::vector<uint8_t> encode_mode_one_control(const std::vector<uint8_t>& plain,
                                             const AuthKeyBundle& keys,
                                             const std::vector<uint8_t>& sender8,
                                             int header_value) {
    if (sender8.size() != 8) {
        throw argument_error("Mode-1 sender must contain eight bytes", "sender8");
    }

    auto [key, iv] = derive_stream(keys, sender8);
    std::vector<uint8_t> encrypted = aes_cfb128(plain, key, iv, false);
    CcmpFrame metadata(1, encode_frame(CcmpFrame(1, sender8)));
    return encode_control_frame(
        CcmpControlFrame(header_value, std::move(metadata), std::move(encrypted)));
}

std::vector<uint8_t> encode_mode_two_control(const std::vector<uint8_t>& plain,
                                             const std::vector<uint8_t>& context32,
                                             const std::vector<uint8_t>& seed16,
                                             int header_value) {
    if (context32.size() != 32 || seed16.size() != 16) {
        throw argument_plain_error("Mode 2 requires a 32-byte context and a 16-byte seed");
    }
    if (plain.empty()) {
        throw argument_error("Native Mode2 encrypt helper rejects empty plaintext", "plain");
    }

    std::vector<uint8_t> key = hmac_sha256(
        std::vector<uint8_t>(seed16.begin(), seed16.begin() + 8), context32);
    std::vector<uint8_t> ciphertext = aes_cfb128(plain, key, seed16, false);
    CcmpFrame metadata(2, encode_frame(CcmpFrame(1, seed16)));
    return encode_control_frame(
        CcmpControlFrame(header_value, std::move(metadata), std::move(ciphertext)));
}

std::vector<uint8_t> build_initial_response(const CcmpControlFrame& request,
                                            const std::vector<uint8_t>& local_summary6,
                                            const AuthKeyBundle& keys,
                                            const std::vector<uint8_t>& sender8) {
    if (request.header != 0 || request.metadata.kind != 0 || !request.metadata.body.empty()) {
        throw unsupported_error("Initial request must use verified plaintext metadata");
    }
    if (local_summary6.size() != 6) {
        throw argument_error("Summary must contain six bytes", "localSummary6");
    }
    if (sender8.size() != 8) {
        throw argument_error("Sender must contain eight bytes", "sender8");
    }

    std::vector<CcmpFrame> incoming = decode_records(request.payload);
    std::vector<int> required;
    for (const auto& r : incoming) {
        if (r.kind == 1 || r.kind == 3 || r.kind == 5) required.push_back(r.kind);
    }
    std::sort(required.begin(), required.end());
    if (required != std::vector<int>{1, 3, 5}) {
        throw unsupported_error("Initial query is missing required 1/3/5 records");
    }

    std::vector<CcmpFrame> reply;
    for (const auto& item : incoming) {
        if ((item.kind == 1 || item.kind == 5) && item.body.size() != 1) {
            throw unsupported_error("Unexpected scalar query length");
        }
        if (item.kind == 1) {
            reply.emplace_back(2, std::vector<uint8_t>{0x04});
        } else if (item.kind == 3) {
            if (item.body.empty() || item.body.size() > 64) {
                throw unsupported_error("Unexpected peer-summary query length");
            }
            std::string summary_hex = detail::hex_upper(local_summary6);
            reply.emplace_back(4, std::vector<uint8_t>(summary_hex.begin(), summary_hex.end()));
        } else if (item.kind == 5) {
            reply.emplace_back(6, std::vector<uint8_t>{0x00});
        }
    }

    std::vector<uint8_t> plain = join_frames(reply);
    return encode_mode_one_control(plain, keys, sender8, 0);
}

std::vector<uint8_t> build_supported_version_response(const CcmpControlFrame& request,
                                                      const AuthKeyBundle& keys,
                                                      const std::vector<uint8_t>& sender8) {
    if (request.header != 0 || request.metadata.kind != 0 || !request.metadata.body.empty()) {
        throw unsupported_error("Version offer must use the captured plaintext envelope");
    }

    std::vector<CcmpFrame> records = decode_records(request.payload);
    bool has_v4 = false;
    for (const auto& r : records) {
        if (r.kind == 11 &&
            std::find(r.body.begin(), r.body.end(), 0x04) != r.body.end()) {
            has_v4 = true;
            break;
        }
    }
    if (!has_v4) {
        throw unsupported_error("Version offer must include supported protocol version 4");
    }

    std::vector<uint8_t> plain = encode_frame(CcmpFrame(12, std::vector<uint8_t>{0x04}));
    return encode_mode_one_control(plain, keys, sender8, 0);
}

std::vector<uint8_t> join_frames(const std::vector<CcmpFrame>& frames) {
    std::vector<uint8_t> out;
    for (const auto& frame : frames) {
        std::vector<uint8_t> encoded = encode_frame(frame);
        out.insert(out.end(), encoded.begin(), encoded.end());
    }
    return out;
}

CcmpFrame decode_frame_compat(const std::vector<uint8_t>& data) {
    return decode_frame(data);
}

CcmpControlFrame decode_control_frame_compat(const std::vector<uint8_t>& data) {
    return decode_control_frame(data);
}

std::vector<uint8_t> version_offer() {
    return {1, 2, 3, 4, 5};
}

}  // namespace protocol
}  // namespace fenxiang
