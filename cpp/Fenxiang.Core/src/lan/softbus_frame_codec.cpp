#include "fenxiang/lan/softbus_frame_codec.h"

#include "fenxiang/lan/error.h"
#include "lan_internal.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace lan {

namespace {

std::string hex32(uint32_t value) {
    static const char* hex = "0123456789ABCDEF";
    std::string out = "0x";
    for (int i = 28; i >= 0; i -= 4) {
        out.push_back(hex[(value >> i) & 0x0F]);
    }
    return out;
}

}  // namespace

std::vector<uint8_t> encode(int32_t module, int64_t seq, int32_t flag,
                            const std::vector<uint8_t>& payload) {
    if (payload.size() > MAX_PAYLOAD_BYTES) {
        throw argument_out_of_range_error("The SoftBus payload exceeds the 4 MiB limit.",
                                          "payload", std::to_string(payload.size()));
    }

    std::vector<uint8_t> frame(HEADER_SIZE + payload.size(), 0);
    detail::write_u32_le(frame, 0, MAGIC);
    detail::write_i32_le(frame, 4, module);
    detail::write_i64_le(frame, 8, seq);
    detail::write_i32_le(frame, 16, flag);
    detail::write_u32_le(frame, 20, static_cast<uint32_t>(payload.size()));
    std::copy(payload.begin(), payload.end(), frame.begin() + static_cast<std::ptrdiff_t>(HEADER_SIZE));
    return frame;
}

std::vector<uint8_t> encode_json(int32_t module, int64_t seq, int32_t flag,
                                 const std::string& json, bool append_nul) {
    std::vector<uint8_t> payload(json.begin(), json.end());
    if (append_nul) {
        payload.push_back(0);
    }
    return encode(module, seq, flag, payload);
}

std::optional<std::pair<SoftBusFrame, size_t>> try_decode(const std::vector<uint8_t>& buffer) {
    if (buffer.size() < HEADER_SIZE) {
        return std::nullopt;
    }

    uint32_t magic = detail::read_u32_le(buffer, 0);
    if (magic != MAGIC) {
        throw invalid_data_error("Invalid SoftBus frame magic " + hex32(magic) + ".");
    }

    uint32_t data_length = detail::read_u32_le(buffer, 20);
    if (data_length > static_cast<uint32_t>(MAX_PAYLOAD_BYTES)) {
        throw invalid_data_error("SoftBus payload length " + std::to_string(data_length) +
                                 " exceeds the 4 MiB limit.");
    }

    size_t total_length = HEADER_SIZE + static_cast<size_t>(data_length);
    if (buffer.size() < total_length) {
        return std::nullopt;
    }

    SoftBusFrame frame;
    frame.module = detail::read_i32_le(buffer, 4);
    frame.seq = detail::read_i64_le(buffer, 8);
    frame.flag = detail::read_i32_le(buffer, 16);
    frame.payload.assign(buffer.begin() + static_cast<std::ptrdiff_t>(HEADER_SIZE),
                         buffer.begin() + static_cast<std::ptrdiff_t>(total_length));
    return std::make_pair(std::move(frame), total_length);
}

}  // namespace lan
}  // namespace fenxiang
