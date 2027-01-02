#pragma once

#include "fenxiang/auth.h"
#include "fenxiang/protocol/ccmp.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace fenxiang {
namespace protocol {

// AES-CFB128 with 128-bit full-block feedback, matching `control.aes_cfb128`.
std::vector<uint8_t> aes_cfb128(const std::vector<uint8_t>& data,
                                const std::vector<uint8_t>& key,
                                const std::vector<uint8_t>& iv,
                                bool decrypt);

// Decodes the inner TLV records of a control payload.
std::vector<CcmpFrame> decode_records(const std::vector<uint8_t>& payload);

// Decodes plaintext, mode-1, or negotiated mode-2 control payload.
// Pass nullptr (or a 32-byte vector) for `context32`.
std::vector<uint8_t> decrypt_control_payload(
    const CcmpControlFrame& packet, const AuthKeyBundle& keys,
    const std::optional<std::vector<uint8_t>>& context32);

// Encodes mode-1: Auth3 plus an 8-byte sender key.
std::vector<uint8_t> encode_mode_one_control(const std::vector<uint8_t>& plain,
                                             const AuthKeyBundle& keys,
                                             const std::vector<uint8_t>& sender8,
                                             int header_value);

// Encodes mode-2: 32-byte context plus a fresh 16-byte seed.
std::vector<uint8_t> encode_mode_two_control(const std::vector<uint8_t>& plain,
                                             const std::vector<uint8_t>& context32,
                                             const std::vector<uint8_t>& seed16,
                                             int header_value);

// Builds the captured initial 1/3/5 query reply.
std::vector<uint8_t> build_initial_response(const CcmpControlFrame& request,
                                            const std::vector<uint8_t>& local_summary6,
                                            const AuthKeyBundle& keys,
                                            const std::vector<uint8_t>& sender8);

// Builds the captured type-12 version reply, selecting version 4.
std::vector<uint8_t> build_supported_version_response(const CcmpControlFrame& request,
                                                      const AuthKeyBundle& keys,
                                                      const std::vector<uint8_t>& sender8);

// Concatenates complete encoded frames.
std::vector<uint8_t> join_frames(const std::vector<CcmpFrame>& frames);

// API parity aliases.
CcmpFrame decode_frame_compat(const std::vector<uint8_t>& data);
CcmpControlFrame decode_control_frame_compat(const std::vector<uint8_t>& data);

std::vector<uint8_t> version_offer();

}  // namespace protocol
}  // namespace fenxiang
