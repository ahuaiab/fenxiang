#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

inline constexpr int MAX_EA = 0x0fffffff;
inline constexpr std::size_t MAX_INPUT = 1024 * 1024;
inline constexpr std::size_t MAX_CONTROL_PAYLOAD = 65536;
inline constexpr std::size_t MAX_CONTROL_METADATA = 4096;

// One plain EA/TLV frame: kind plus raw payload bytes.
struct CcmpFrame {
    int kind = 0;
    std::vector<uint8_t> body;

    CcmpFrame() = default;
    CcmpFrame(int kind_, std::vector<uint8_t> body_) : kind(kind_), body(std::move(body_)) {}
};

// One 0x7f control envelope: header value, metadata frame, payload.
struct CcmpControlFrame {
    int header = 0;
    CcmpFrame metadata;
    std::vector<uint8_t> payload;

    CcmpControlFrame() = default;
    CcmpControlFrame(int header_, CcmpFrame metadata_, std::vector<uint8_t> payload_)
        : header(header_), metadata(std::move(metadata_)), payload(std::move(payload_)) {}
};

// Encodes one integer as an EA sequence.
std::vector<uint8_t> encode_ea(int value);

// Decodes one EA integer at `offset`. Returns std::nullopt when more input is
// required and throws Ccmp when no terminator appears within four bytes.
std::optional<std::pair<int, std::size_t>> decode_ea(const std::vector<uint8_t>& data,
                                                     std::size_t offset);

// Encodes/decodes one complete plain EA/TLV frame.
std::vector<uint8_t> encode_frame(const CcmpFrame& frame);
CcmpFrame decode_frame(const std::vector<uint8_t>& data);

// Reflected CRC-16/IBM: polynomial 0xa001, initial zero, no final XOR.
uint16_t crc16_ibm(const std::vector<uint8_t>& data);

// Encodes/decodes one complete 0x7f control envelope including its CRC.
std::vector<uint8_t> encode_control_frame(const CcmpControlFrame& frame);
CcmpControlFrame decode_control_frame(const std::vector<uint8_t>& data);

// Strict incremental decoder for fragmented control envelopes.
class ControlFrameDecoder {
public:
    ControlFrameDecoder(std::size_t max_payload, std::size_t max_frames);
    std::vector<CcmpControlFrame> feed(const std::vector<uint8_t>& chunk);
    void finish();

private:
    std::size_t max_payload_;
    std::size_t max_frames_;
    std::vector<uint8_t> buffer_;
    std::size_t count_ = 0;
    bool failed_ = false;
};

// Strict incremental decoder for plain EA/TLV frames.
class FrameDecoder {
public:
    FrameDecoder(std::size_t max_payload, std::size_t max_frames);
    std::vector<CcmpFrame> feed(const std::vector<uint8_t>& chunk);
    void finish();

private:
    std::size_t max_payload_;
    std::size_t max_frames_;
    std::vector<uint8_t> buffer_;
};

}  // namespace protocol
}  // namespace fenxiang
