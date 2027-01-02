#include "fenxiang/protocol/ccmp.h"

#include "fenxiang/protocol/error.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

std::vector<uint8_t> encode_ea(int value) {
    if (value < 0 || value > MAX_EA) {
        throw ccmp_error("EA value must fit in 28 bits");
    }

    std::vector<uint8_t> result;
    while (true) {
        int group = value & 0x7F;
        value >>= 7;
        result.push_back(static_cast<uint8_t>(group | (value == 0 ? 0x80 : 0)));
        if (value == 0) return result;
    }
}

std::optional<std::pair<int, std::size_t>> decode_ea(const std::vector<uint8_t>& data,
                                                     std::size_t offset) {
    int value = 0;
    for (int index = 0; index < 4; index++) {
        if (offset + static_cast<std::size_t>(index) >= data.size()) return std::nullopt;
        uint8_t b = data[offset + static_cast<std::size_t>(index)];
        value |= (b & 0x7F) << (7 * index);
        if ((b & 0x80) != 0) {
            return std::make_pair(value, offset + static_cast<std::size_t>(index) + 1);
        }
    }
    throw ccmp_error("EA integer has no terminator within four bytes");
}

std::vector<uint8_t> encode_frame(const CcmpFrame& frame) {
    if (frame.body.size() > MAX_INPUT) {
        throw ccmp_error("CCMP payload exceeds local limit");
    }

    std::vector<uint8_t> kind = encode_ea(frame.kind);
    std::vector<uint8_t> body_len = encode_ea(static_cast<int>(frame.body.size()));
    std::vector<uint8_t> result;
    result.reserve(kind.size() + body_len.size() + frame.body.size());
    result.insert(result.end(), kind.begin(), kind.end());
    result.insert(result.end(), body_len.begin(), body_len.end());
    result.insert(result.end(), frame.body.begin(), frame.body.end());
    return result;
}

CcmpFrame decode_frame(const std::vector<uint8_t>& data) {
    auto kind_opt = decode_ea(data, 0);
    if (!kind_opt) throw incomplete_error("Truncated CCMP frame kind");
    int kind = kind_opt->first;
    std::size_t cursor = kind_opt->second;

    auto length_opt = decode_ea(data, cursor);
    if (!length_opt) throw incomplete_error("Truncated CCMP frame length");
    int length = length_opt->first;
    cursor = length_opt->second;

    std::size_t payload = static_cast<std::size_t>(length);
    if (payload > MAX_INPUT) {
        throw ccmp_error("Declared CCMP payload exceeds local limit");
    }
    if (cursor + payload > data.size()) {
        throw incomplete_error("Truncated CCMP frame payload");
    }
    if (cursor + payload != data.size()) {
        throw ccmp_error("Trailing bytes after CCMP payload");
    }
    return CcmpFrame(kind, std::vector<uint8_t>(data.begin() + static_cast<std::ptrdiff_t>(cursor),
                                                data.begin() +
                                                    static_cast<std::ptrdiff_t>(cursor + payload)));
}

uint16_t crc16_ibm(const std::vector<uint8_t>& data) {
    uint32_t value = 0;
    for (uint8_t b : data) {
        value ^= b;
        for (int i = 0; i < 8; i++) {
            value = (value >> 1) ^ ((value & 1) != 0 ? 0xa001u : 0u);
        }
    }
    return static_cast<uint16_t>(value);
}

std::vector<uint8_t> encode_control_frame(const CcmpControlFrame& frame) {
    if (frame.payload.size() > MAX_CONTROL_PAYLOAD) {
        throw ccmp_error("Control payload exceeds local limit");
    }
    if (frame.metadata.body.size() > MAX_CONTROL_METADATA) {
        throw ccmp_error("Control metadata exceeds local limit");
    }

    std::vector<uint8_t> header = encode_ea(frame.header);
    std::vector<uint8_t> metadata = encode_frame(frame.metadata);
    std::vector<uint8_t> payload_length = encode_ea(static_cast<int>(frame.payload.size()));

    std::vector<uint8_t> prefix;
    prefix.reserve(1 + header.size() + metadata.size() + payload_length.size() +
                   frame.payload.size());
    prefix.push_back(0x7F);
    prefix.insert(prefix.end(), header.begin(), header.end());
    prefix.insert(prefix.end(), metadata.begin(), metadata.end());
    prefix.insert(prefix.end(), payload_length.begin(), payload_length.end());
    prefix.insert(prefix.end(), frame.payload.begin(), frame.payload.end());

    uint16_t crc = crc16_ibm(prefix);
    prefix.push_back(static_cast<uint8_t>(crc & 0xFF));
    prefix.push_back(static_cast<uint8_t>(crc >> 8));
    return prefix;
}

CcmpControlFrame decode_control_frame(const std::vector<uint8_t>& data) {
    if (data.size() < 7) {
        throw incomplete_error("Truncated control envelope");
    }
    if (data.size() > MAX_CONTROL_PAYLOAD + MAX_CONTROL_METADATA + 20) {
        throw ccmp_error("Control frame exceeds local limit");
    }
    if (data[0] != 0x7F) {
        throw ccmp_error("Invalid control magic");
    }

    std::vector<uint8_t> prefix(data.begin(), data.end() - 2);
    std::size_t cursor = 1;

    auto header_opt = decode_ea(prefix, cursor);
    if (!header_opt) throw incomplete_error("Truncated control header");
    int header = header_opt->first;
    cursor = header_opt->second;

    auto mode_opt = decode_ea(prefix, cursor);
    if (!mode_opt) throw incomplete_error("Truncated control metadata kind");
    int mode = mode_opt->first;
    cursor = mode_opt->second;

    auto metadata_size_opt = decode_ea(prefix, cursor);
    if (!metadata_size_opt) throw incomplete_error("Truncated control metadata length");
    std::size_t metadata_size = static_cast<std::size_t>(metadata_size_opt->first);
    cursor = metadata_size_opt->second;

    if (metadata_size > MAX_CONTROL_METADATA) {
        throw ccmp_error("Control metadata exceeds local limit");
    }

    std::size_t end_metadata = cursor + metadata_size;
    if (end_metadata > prefix.size()) {
        throw incomplete_error("Truncated control metadata");
    }
    std::vector<uint8_t> metadata_bytes(prefix.begin() + static_cast<std::ptrdiff_t>(cursor),
                                        prefix.begin() + static_cast<std::ptrdiff_t>(end_metadata));
    cursor = end_metadata;

    auto payload_size_opt = decode_ea(prefix, cursor);
    if (!payload_size_opt) throw incomplete_error("Truncated control payload length");
    std::size_t payload_size = static_cast<std::size_t>(payload_size_opt->first);
    cursor = payload_size_opt->second;

    if (payload_size > MAX_CONTROL_PAYLOAD) {
        throw ccmp_error("Control payload exceeds local limit");
    }

    std::size_t end_payload = cursor + payload_size;
    if (end_payload > prefix.size()) {
        throw incomplete_error("Truncated control payload");
    }
    if (end_payload != prefix.size()) {
        throw ccmp_error("Trailing bytes after control payload");
    }

    uint16_t expected_crc = static_cast<uint16_t>(data[data.size() - 2]) |
                            static_cast<uint16_t>(data[data.size() - 1] << 8);
    if (crc16_ibm(prefix) != expected_crc) {
        throw ccmp_error("Control CRC mismatch");
    }

    return CcmpControlFrame(header, CcmpFrame(mode, std::move(metadata_bytes)),
                            std::vector<uint8_t>(
                                prefix.begin() + static_cast<std::ptrdiff_t>(cursor),
                                prefix.begin() + static_cast<std::ptrdiff_t>(end_payload)));
}

ControlFrameDecoder::ControlFrameDecoder(std::size_t max_payload, std::size_t max_frames)
    : max_payload_(max_payload), max_frames_(max_frames) {
    if (max_payload > 65536) {
        throw ccmp_error("Invalid local control payload limit");
    }
    if (max_frames < 1 || max_frames > 65536) {
        throw ccmp_error("Invalid local control frame count limit");
    }
}

std::vector<CcmpControlFrame> ControlFrameDecoder::feed(const std::vector<uint8_t>& chunk) {
    if (failed_) {
        throw ccmp_error("Control stream previously failed");
    }

    try {
        if (chunk.size() + buffer_.size() > MAX_INPUT) {
            throw ccmp_error("Control input batch exceeds local limit");
        }
        buffer_.insert(buffer_.end(), chunk.begin(), chunk.end());

        std::vector<CcmpControlFrame> frames;
        std::size_t cursor = 0;
        while (cursor < buffer_.size()) {
            std::size_t start = cursor;
            if (buffer_[start] != 0x7F) {
                throw ccmp_error("Invalid control magic");
            }

            auto header = decode_ea(buffer_, start + 1);
            if (!header) break;
            auto mode = decode_ea(buffer_, header->second);
            if (!mode) break;
            auto metadata_size = decode_ea(buffer_, mode->second);
            if (!metadata_size) break;

            if (static_cast<std::size_t>(metadata_size->first) > MAX_CONTROL_METADATA) {
                throw ccmp_error("Control metadata exceeds local limit");
            }
            std::size_t metadata_end =
                metadata_size->second + static_cast<std::size_t>(metadata_size->first);
            if (metadata_end > buffer_.size()) break;

            auto payload_size = decode_ea(buffer_, metadata_end);
            if (!payload_size) break;

            if (static_cast<std::size_t>(payload_size->first) > max_payload_) {
                throw ccmp_error("Control payload exceeds local limit");
            }
            std::size_t end =
                payload_size->second + static_cast<std::size_t>(payload_size->first) + 2;
            if (end > buffer_.size()) break;

            if (count_ + frames.size() >= max_frames_) {
                throw ccmp_error("Control frame count exceeds local limit");
            }

            std::vector<uint8_t> slice(buffer_.begin() + static_cast<std::ptrdiff_t>(start),
                                       buffer_.begin() + static_cast<std::ptrdiff_t>(end));
            frames.push_back(decode_control_frame(slice));
            cursor = end;
        }

        if (cursor > 0) {
            buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(cursor));
        }
        count_ += frames.size();
        return frames;
    } catch (...) {
        failed_ = true;
        buffer_.clear();
        throw;
    }
}

void ControlFrameDecoder::finish() {
    if (failed_) {
        throw ccmp_error("Control stream previously failed");
    }
    if (!buffer_.empty()) {
        failed_ = true;
        buffer_.clear();
        throw incomplete_error("Control stream ended inside an envelope");
    }
}

FrameDecoder::FrameDecoder(std::size_t max_payload, std::size_t max_frames)
    : max_payload_(max_payload), max_frames_(max_frames) {
    if (max_payload > MAX_INPUT) {
        throw ccmp_error("Invalid local payload limit");
    }
    if (max_frames < 1 || max_frames > 65536) {
        throw ccmp_error("Invalid local frame count limit");
    }
}

std::vector<CcmpFrame> FrameDecoder::feed(const std::vector<uint8_t>& chunk) {
    if (chunk.size() + buffer_.size() > MAX_INPUT + 8) {
        throw ccmp_error("CCMP input batch exceeds local limit");
    }
    buffer_.insert(buffer_.end(), chunk.begin(), chunk.end());

    std::vector<CcmpFrame> frames;
    std::size_t cursor = 0;
    while (cursor < buffer_.size()) {
        auto kind = decode_ea(buffer_, cursor);
        if (!kind) break;
        auto length = decode_ea(buffer_, kind->second);
        if (!length) break;

        int len = length->first;
        if (len < 0 || static_cast<std::size_t>(len) > max_payload_) {
            throw ccmp_error("Declared CCMP payload exceeds local limit");
        }
        std::size_t end = length->second + static_cast<std::size_t>(len);
        if (end > buffer_.size()) break;

        if (frames.size() >= max_frames_) {
            throw ccmp_error("CCMP frame count exceeds local limit");
        }

        frames.emplace_back(kind->first,
                            std::vector<uint8_t>(
                                buffer_.begin() + static_cast<std::ptrdiff_t>(length->second),
                                buffer_.begin() + static_cast<std::ptrdiff_t>(end)));
        cursor = end;
    }

    if (cursor > 0) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(cursor));
    }
    return frames;
}

void FrameDecoder::finish() {
    if (!buffer_.empty()) {
        throw incomplete_error("CCMP stream ended inside a header or payload");
    }
}

}  // namespace protocol
}  // namespace fenxiang
