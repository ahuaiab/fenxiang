#include "fenxiang/protocol/dfile.h"

#include "fenxiang/protocol/error.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

namespace {

void put_u16(std::vector<uint8_t>& buffer, std::size_t offset, uint16_t value) {
    buffer[offset] = static_cast<uint8_t>((value >> 8) & 0xFF);
    buffer[offset + 1] = static_cast<uint8_t>(value & 0xFF);
}

void put_u32(std::vector<uint8_t>& buffer, std::size_t offset, uint32_t value) {
    buffer[offset] = static_cast<uint8_t>((value >> 24) & 0xFF);
    buffer[offset + 1] = static_cast<uint8_t>((value >> 16) & 0xFF);
    buffer[offset + 2] = static_cast<uint8_t>((value >> 8) & 0xFF);
    buffer[offset + 3] = static_cast<uint8_t>(value & 0xFF);
}

void put_u64(std::vector<uint8_t>& buffer, std::size_t offset, uint64_t value) {
    for (int index = 7; index >= 0; index--) {
        buffer[offset + static_cast<std::size_t>(7 - index)] =
            static_cast<uint8_t>((value >> (index * 8)) & 0xFF);
    }
}

uint16_t get_u16(const std::vector<uint8_t>& buffer, std::size_t offset) {
    return static_cast<uint16_t>((buffer[offset] << 8) | buffer[offset + 1]);
}

uint32_t get_u32(const std::vector<uint8_t>& buffer, std::size_t offset) {
    return (static_cast<uint32_t>(buffer[offset]) << 24) |
           (static_cast<uint32_t>(buffer[offset + 1]) << 16) |
           (static_cast<uint32_t>(buffer[offset + 2]) << 8) |
           static_cast<uint32_t>(buffer[offset + 3]);
}

uint64_t get_u64(const std::vector<uint8_t>& buffer, std::size_t offset) {
    uint64_t value = 0;
    for (int index = 0; index < 8; index++) {
        value = (value << 8) | buffer[offset + static_cast<std::size_t>(index)];
    }
    return value;
}

std::vector<uint8_t> build_setting(int mtu, int conn_type) {
    if (mtu < MIN_MTU || mtu > MAX_MTU) {
        throw dfile_setting_error("DFile setting MTU must be in 64..14720");
    }
    (void)transport_name_for_conn_type(conn_type);

    std::vector<uint8_t> frame(SETTING_FRAME_SIZE, 0);
    frame[0] = KIND_SETTING;
    put_u16(frame, 6, static_cast<uint16_t>(SETTING_DECLARED));
    put_u16(frame, 8, static_cast<uint16_t>(mtu));
    put_u16(frame, 10, static_cast<uint16_t>(conn_type));
    put_u32(frame, 12, SETTING_VERSION);
    put_u32(frame, 28, 4);
    return frame;
}

std::vector<uint8_t> encode_header_page(std::size_t node_count,
                                        const std::vector<uint8_t>& records, uint16_t trans_id) {
    std::vector<uint8_t> payload(2 + records.size());
    put_u16(payload, 0, static_cast<uint16_t>(node_count));
    std::copy(records.begin(), records.end(), payload.begin() + 2);
    return encode_frame(KIND_HEADER, 0, SESSION_ID, trans_id, payload);
}

bool is_valid_utf8(const std::vector<uint8_t>& bytes) {
    std::size_t index = 0;
    while (index < bytes.size()) {
        uint8_t c = bytes[index];
        if (c < 0x80) {
            index += 1;
            continue;
        }

        int length;
        uint32_t code_point;
        uint32_t min_value;
        if ((c & 0xE0) == 0xC0) {
            length = 2;
            code_point = c & 0x1F;
            min_value = 0x80;
        } else if ((c & 0xF0) == 0xE0) {
            length = 3;
            code_point = c & 0x0F;
            min_value = 0x800;
        } else if ((c & 0xF8) == 0xF0) {
            length = 4;
            code_point = c & 0x07;
            min_value = 0x10000;
        } else {
            return false;
        }

        if (index + static_cast<std::size_t>(length) > bytes.size()) {
            return false;
        }
        for (int k = 1; k < length; k++) {
            uint8_t b = bytes[index + static_cast<std::size_t>(k)];
            if ((b & 0xC0) != 0x80) {
                return false;
            }
            code_point = (code_point << 6) | (b & 0x3F);
        }
        if (code_point < min_value || code_point > 0x10FFFF ||
            (code_point >= 0xD800 && code_point <= 0xDFFF)) {
            return false;
        }
        index += static_cast<std::size_t>(length);
    }
    return true;
}

bool is_reserved_device_name(const std::string& name) {
    std::size_t dot = name.find('.');
    std::string stem = (dot == std::string::npos) ? name : name.substr(0, dot);
    while (!stem.empty() && stem.back() == ' ') {
        stem.pop_back();
    }
    if (stem.empty()) {
        return false;
    }

    std::string upper = stem;
    for (char& c : upper) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL") {
        return true;
    }

    if (stem.size() == 4) {
        bool com_or_lpt = (upper.compare(0, 3, "COM") == 0) ||
                          (upper.compare(0, 3, "LPT") == 0);
        if (com_or_lpt && stem[3] >= '1' && stem[3] <= '9') {
            return true;
        }
    }
    return false;
}

}  // namespace

std::string transport_name_for_conn_type(int conn_type) {
    switch (conn_type) {
        case CONN_TYPE_UDP:
            return "udp";
        case CONN_TYPE_TCP:
            return "tcp";
        default:
            throw dfile_setting_error("Unsupported DFile conn_type " + std::to_string(conn_type) +
                                      "; refusing a silent transport fallback");
    }
}

std::vector<uint8_t> build_setting_request(int mtu, int conn_type) {
    return build_setting(mtu, conn_type);
}

std::vector<uint8_t> build_setting_reply(int mtu, int conn_type) {
    return build_setting(mtu, conn_type);
}

DfileSettingReply parse_setting_reply(const std::vector<uint8_t>& reply,
                                      bool allow_extended_setting) {
    if (allow_extended_setting) {
        constexpr std::size_t MIN_SETTING_FRAME_SIZE = 16;
        if (reply.size() < MIN_SETTING_FRAME_SIZE ||
            reply.size() > MAX_EXTENDED_SETTING_FRAME_SIZE) {
            throw dfile_setting_error("DFile setting reply length " + std::to_string(reply.size()) +
                                      " is outside the extended 16-256-byte envelope");
        }
    } else if (reply.size() != SETTING_FRAME_SIZE) {
        throw dfile_setting_error("DFile setting reply must be the mirrored 108-byte frame");
    }

    if (reply[0] != 0x08 || reply[1] != 0 || reply[2] != 0 || reply[3] != 0 ||
        reply[4] != 0 || reply[5] != 0) {
        throw dfile_setting_error("DFile setting reply header is not the mirrored 08 00 header");
    }

    std::size_t declared = get_u16(reply, 6);
    if (allow_extended_setting) {
        if (declared != reply.size() - FRAME_HEADER_SIZE) {
            throw dfile_setting_error(
                "DFile setting reply declared length does not match the extended frame");
        }
    } else if (declared != SETTING_DECLARED || declared != reply.size() - FRAME_HEADER_SIZE) {
        throw dfile_setting_error("DFile setting reply declared length is not the mirrored 100");
    }

    int mtu = get_u16(reply, 8);
    int conn_type = get_u16(reply, 10);
    uint32_t version = get_u32(reply, 12);

    if (mtu < MIN_MTU || mtu > MAX_MTU) {
        throw dfile_setting_error("DFile setting MTU " + std::to_string(mtu) +
                                  " is outside 64..14720");
    }
    if (version < 1 || version > 4) {
        throw dfile_setting_error("Unsupported DFile setting version: " + std::to_string(version));
    }

    DfileSettingReply result;
    result.mtu = mtu;
    result.conn_type = conn_type;
    result.transport = transport_name_for_conn_type(conn_type);
    result.version = static_cast<int>(version);
    return result;
}

std::vector<uint8_t> encode_frame(uint8_t kind, uint8_t flag, uint32_t session_id,
                                  uint16_t trans_id, const std::vector<uint8_t>& payload) {
    if (session_id > 0xFFFF) {
        throw out_of_range_error("sessionId", "DFile session ID must fit 16 bits");
    }
    if (payload.size() > 0xFFFF) {
        throw out_of_range_error("payload", "DFile payload length must fit 16 bits");
    }

    std::vector<uint8_t> frame(FRAME_HEADER_SIZE + payload.size());
    frame[0] = kind;
    frame[1] = flag;
    put_u16(frame, 2, static_cast<uint16_t>(session_id));
    put_u16(frame, 4, trans_id);
    put_u16(frame, 6, static_cast<uint16_t>(payload.size()));
    std::copy(payload.begin(), payload.end(), frame.begin() + static_cast<std::ptrdiff_t>(FRAME_HEADER_SIZE));
    return frame;
}

DfileFrame decode_frame(const std::vector<uint8_t>& datagram,
                        const std::optional<uint16_t>& expected_trans_id,
                        uint32_t expected_session_id) {
    if (datagram.size() < FRAME_HEADER_SIZE) {
        throw dfile_protocol_error("DFile frame is truncated");
    }

    DfileFrame frame;
    frame.kind = datagram[0];
    frame.flag = datagram[1];
    frame.session_id = get_u16(datagram, 2);
    frame.trans_id = get_u16(datagram, 4);
    std::size_t length = get_u16(datagram, 6);

    if (datagram.size() != FRAME_HEADER_SIZE + length) {
        throw dfile_protocol_error("DFile frame length field disagrees with its datagram");
    }
    if (frame.session_id != expected_session_id) {
        throw dfile_protocol_error("DFile peer returned a different session");
    }
    if (expected_trans_id.has_value() && frame.trans_id != *expected_trans_id) {
        throw dfile_protocol_error("DFile peer returned a different transaction");
    }

    frame.payload.assign(datagram.begin() + static_cast<std::ptrdiff_t>(FRAME_HEADER_SIZE),
                         datagram.end());
    return frame;
}

std::vector<std::vector<uint8_t>> build_header_pages(
    const std::vector<DfileHeaderFile>& files, uint16_t trans_id, int mtu) {
    int payload_capacity = mtu - static_cast<int>(FRAME_HEADER_SIZE);
    int page_capacity = payload_capacity - 2;
    if (page_capacity <= 0) {
        throw dfile_protocol_error("DFile MTU is too small for a header page");
    }
    std::size_t page_capacity_bytes = static_cast<std::size_t>(page_capacity);

    std::vector<std::vector<uint8_t>> pages;
    std::vector<uint8_t> current;
    for (const DfileHeaderFile& file : files) {
        std::vector<uint8_t> record(FILE_INFO_SIZE + file.name.size());
        put_u16(record, 0, static_cast<uint16_t>(file.file_id));
        put_u64(record, 2, static_cast<uint64_t>(file.size));
        put_u16(record, 10, static_cast<uint16_t>(file.name.size()));
        std::copy(file.name.begin(), file.name.end(),
                  record.begin() + static_cast<std::ptrdiff_t>(FILE_INFO_SIZE));

        if (record.size() > page_capacity_bytes) {
            throw dfile_protocol_error("File name cannot fit in the negotiated DFile MTU: " +
                                       std::to_string(file.file_id));
        }
        if (!current.empty() && current.size() + record.size() > page_capacity_bytes) {
            pages.push_back(encode_header_page(files.size(), current, trans_id));
            current.clear();
        }
        current.insert(current.end(), record.begin(), record.end());
    }
    if (!current.empty()) {
        pages.push_back(encode_header_page(files.size(), current, trans_id));
    }
    return pages;
}

DfileHeaderPage parse_header_page(const std::vector<uint8_t>& payload) {
    if (payload.size() < 2) {
        throw dfile_protocol_error("DFile file header is truncated");
    }

    DfileHeaderPage page;
    page.node_count = static_cast<int32_t>(get_u16(payload, 0));
    if (page.node_count < 1 || page.node_count > static_cast<int32_t>(MAX_FILE_COUNT)) {
        throw dfile_protocol_error("DFile file header node count is out of range");
    }

    std::vector<int32_t> used;
    std::size_t offset = 2;
    while (offset < payload.size()) {
        if (payload.size() - offset < FILE_INFO_SIZE) {
            throw dfile_protocol_error("DFile file metadata is truncated");
        }

        int32_t file_id = static_cast<int32_t>(get_u16(payload, offset));
        int64_t size = static_cast<int64_t>(get_u64(payload, offset + 2));
        std::size_t name_length = get_u16(payload, offset + 10);
        offset += FILE_INFO_SIZE;

        bool duplicate = std::find(used.begin(), used.end(), file_id) != used.end();
        if (file_id == 0 || file_id > page.node_count || duplicate || name_length == 0 ||
            name_length > MAX_NAME_BYTES || name_length > payload.size() - offset) {
            throw dfile_protocol_error("DFile file metadata has invalid dimensions");
        }
        if (size < 0 || size > MAX_FILE_SIZE) {
            throw dfile_protocol_error("DFile file size is out of range");
        }

        std::vector<uint8_t> name_bytes(
            payload.begin() + static_cast<std::ptrdiff_t>(offset),
            payload.begin() + static_cast<std::ptrdiff_t>(offset + name_length));
        if (!is_valid_utf8(name_bytes)) {
            throw dfile_protocol_error("DFile file name is not valid UTF-8");
        }
        offset += name_length;
        used.push_back(file_id);

        DfileHeaderFileInfo info;
        info.file_id = file_id;
        info.size = size;
        info.name.assign(name_bytes.begin(), name_bytes.end());
        page.files.push_back(std::move(info));
    }

    if (page.files.empty()) {
        throw dfile_protocol_error("DFile file header has no file records");
    }
    return page;
}

std::optional<std::string> try_sanitize_file_name(const std::string& raw) {
    if (raw.empty()) {
        return std::nullopt;
    }

    std::string normalized = raw;
    for (char& c : normalized) {
        if (c == '\\') {
            c = '/';
        }
    }

    std::size_t slash = normalized.rfind('/');
    std::string name =
        (slash == std::string::npos) ? normalized : normalized.substr(slash + 1);

    while (!name.empty() && (name.back() == ' ' || name.back() == '.')) {
        name.pop_back();
    }
    if (name.empty() || name == "." || name == "..") {
        return std::nullopt;
    }

    for (unsigned char c : name) {
        if (c < 32 || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' ||
            c == '>' || c == '|') {
            return std::nullopt;
        }
    }

    if (is_reserved_device_name(name)) {
        return std::nullopt;
    }
    return name;
}

}  // namespace protocol
}  // namespace fenxiang
