#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace lan {

// Frame magic, stored little-endian as `CE FA BE BA`.
inline constexpr uint32_t MAGIC = 0xBABEFACE;

// Size of the fixed frame header in bytes.
inline constexpr size_t HEADER_SIZE = 24;

// Maximum accepted payload size (4 MiB).
inline constexpr size_t MAX_PAYLOAD_BYTES = 4 * 1024 * 1024;

inline constexpr int32_t MODULE_TRUST_ENGINE = 1;
inline constexpr int32_t MODULE_AUTH_SDK = 3;
inline constexpr int32_t MODULE_AUTH_CONNECTION = 5;
inline constexpr int32_t MODULE_DEVICE_INFO = 6;
inline constexpr int32_t MODULE_CLOSE_ACK = 7;

// A decoded OpenHarmony SoftBus length-prefixed frame.
struct SoftBusFrame {
    int32_t module = 0;
    int64_t seq = 0;
    int32_t flag = 0;
    std::vector<uint8_t> payload;
};

// Encodes a frame as a 24-byte little-endian header followed by the raw
// payload bytes. Throws LanError (ArgumentOutOfRange) when the payload exceeds
// the 4 MiB limit.
std::vector<uint8_t> encode(int32_t module, int64_t seq, int32_t flag,
                            const std::vector<uint8_t>& payload);

// Encodes a UTF-8 JSON frame. NStackX-style callers terminate JSON with a NUL
// byte, matching observed device traffic.
std::vector<uint8_t> encode_json(int32_t module, int64_t seq, int32_t flag,
                                 const std::string& json, bool append_nul);

// Tries to decode one frame from `buffer`.
//
// Returns `std::nullopt` when fewer than a complete header/frame are available;
// otherwise the decoded frame together with the number of bytes consumed.
// Throws LanError (InvalidData) for a bad magic or an oversized data length.
std::optional<std::pair<SoftBusFrame, size_t>> try_decode(const std::vector<uint8_t>& buffer);

}  // namespace lan
}  // namespace fenxiang
