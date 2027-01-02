#include "fenxiang/protocol/dtcp.h"

#include "fenxiang/protocol/error.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

namespace {

constexpr std::size_t SESSION_BYTES = 4;
constexpr std::size_t MAX_SESSION_BYTES = 16;

std::vector<uint8_t> as_bytes(std::string_view text) {
    return std::vector<uint8_t>(text.begin(), text.end());
}

std::string to_hex(std::size_t value) {
    char buffer[24];
    std::snprintf(buffer, sizeof(buffer), "%zx", value);
    return std::string(buffer);
}

void write_u16(std::vector<uint8_t>& buffer, std::size_t value) {
    buffer.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
    buffer.push_back(static_cast<uint8_t>(value & 0xFF));
}

void write_u32(std::vector<uint8_t>& buffer, uint32_t value) {
    buffer.push_back(static_cast<uint8_t>((value >> 24) & 0xFF));
    buffer.push_back(static_cast<uint8_t>((value >> 16) & 0xFF));
    buffer.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
    buffer.push_back(static_cast<uint8_t>(value & 0xFF));
}

void write_u64(std::vector<uint8_t>& buffer, uint64_t value) {
    for (int index = 7; index >= 0; index--) {
        buffer.push_back(static_cast<uint8_t>((value >> (index * 8)) & 0xFF));
    }
}

void write_string(std::vector<uint8_t>& buffer, const std::vector<uint8_t>& value) {
    write_u16(buffer, value.size());
    buffer.insert(buffer.end(), value.begin(), value.end());
}

void check_string(const std::vector<uint8_t>& value, const std::string& name) {
    if (value.empty() || value.size() > MAX_STRING) {
        throw argument_error(name + " must contain 1..65535 bytes", name);
    }
}

// Strict big-endian cursor reader; any short read is a codec "truncated" error.
struct PreviewReader {
    const std::vector<uint8_t>& data;
    std::size_t pos = 0;

    explicit PreviewReader(const std::vector<uint8_t>& d) : data(d) {}

    uint16_t u16() {
        if (pos + 2 > data.size()) throw dtcp_codec_error("truncated DTCP preview payload");
        uint16_t value = (static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1];
        pos += 2;
        return value;
    }

    uint32_t u32() {
        if (pos + 4 > data.size()) throw dtcp_codec_error("truncated DTCP preview payload");
        uint32_t value = (static_cast<uint32_t>(data[pos]) << 24) |
                         (static_cast<uint32_t>(data[pos + 1]) << 16) |
                         (static_cast<uint32_t>(data[pos + 2]) << 8) |
                         static_cast<uint32_t>(data[pos + 3]);
        pos += 4;
        return value;
    }

    uint64_t u64() {
        if (pos + 8 > data.size()) throw dtcp_codec_error("truncated DTCP preview payload");
        uint64_t value = 0;
        for (int index = 0; index < 8; index++) {
            value = (value << 8) | data[pos + static_cast<std::size_t>(index)];
        }
        pos += 8;
        return value;
    }

    std::vector<uint8_t> bytes(std::size_t size) {
        if (pos + size > data.size()) throw dtcp_codec_error("truncated DTCP preview payload");
        std::vector<uint8_t> result(
            data.begin() + static_cast<std::ptrdiff_t>(pos),
            data.begin() + static_cast<std::ptrdiff_t>(pos + size));
        pos += size;
        return result;
    }

    std::vector<uint8_t> string() { return bytes(u16()); }
};

bool is_signed_session(const std::vector<uint8_t>& session) {
    std::size_t cursor = 0;
    bool negative = false;
    if (session[0] == static_cast<uint8_t>('-')) {
        negative = true;
        cursor = 1;
        if (session.size() == 1) {
            return false;
        }
    }

    std::size_t digits = session.size() - cursor;
    if (digits < 1 || digits > 11) {
        return false;
    }

    int64_t magnitude = 0;
    for (std::size_t index = cursor; index < session.size(); index++) {
        uint8_t b = session[index];
        if (b < static_cast<uint8_t>('0') || b > static_cast<uint8_t>('9')) {
            return false;
        }
        magnitude = (magnitude * 10) + (b - static_cast<uint8_t>('0'));
    }

    int64_t value = negative ? -magnitude : magnitude;
    constexpr int64_t MIN_I32 = -2147483648LL;
    constexpr int64_t MAX_I32 = 2147483647LL;
    return value >= MIN_I32 && value <= MAX_I32;
}

}  // namespace

std::vector<uint8_t> build_preview(const std::vector<uint8_t>& device_name,
                                   const std::vector<PreviewFile>& files,
                                   const std::optional<std::vector<uint8_t>>& extra) {
    return build_preview_with(device_name, files, extra, PREFIX_U32_CAPTURED,
                              RECORD_VALUE_U32_CAPTURED);
}

std::vector<uint8_t> build_preview_with(
    const std::vector<uint8_t>& device_name, const std::vector<PreviewFile>& files,
    const std::optional<std::vector<uint8_t>>& extra, uint32_t prefix_u32,
    uint32_t record_value_u32) {
    check_string(device_name, "DTCP preview device name");
    if (files.empty()) {
        throw argument_error("DTCP preview requires at least one file", "files");
    }
    if (files.size() > MAX_FILES) {
        throw argument_error("DTCP preview supports at most 500 files", "files");
    }

    int64_t total_size = 0;
    for (std::size_t index = 0; index < files.size(); index++) {
        const PreviewFile& item = files[index];
        if (item.file_id != static_cast<int32_t>(index) + 1) {
            throw argument_error(
                "DTCP preview file order must match the DFile file_id order 1..N", "files");
        }
        check_string(item.name, "DTCP preview file name");
        check_string(item.source_path, "DTCP preview source path");
        if (item.size < 0 || item.size > MAX_DFILE_FILE_SIZE) {
            throw argument_error("DTCP preview file size is outside the DFile range", "files");
        }
        total_size += item.size;
        if (total_size > MAX_DFILE_FILE_SIZE) {
            throw argument_error("DTCP preview total size is outside the DFile range", "files");
        }
    }

    std::vector<uint8_t> extra_value;
    if (!extra.has_value()) {
        if (files.size() != 1) {
            throw argument_error(
                "Multi-file DTCP preview extra field semantics are unverified; pass extra explicitly",
                "extra");
        }
        extra_value = files[0].name;
    } else {
        check_string(*extra, "DTCP preview extra value");
        extra_value = *extra;
    }

    std::vector<uint8_t> buffer;
    buffer.reserve(256);
    write_u64(buffer, static_cast<uint64_t>(total_size));
    write_u32(buffer, prefix_u32);
    write_u32(buffer, 2);
    write_string(buffer, device_name);
    write_string(buffer, as_bytes("FileInfo"));
    write_string(buffer, as_bytes("{content:content}"));
    write_string(buffer, as_bytes("source"));
    write_string(buffer, extra_value);
    write_u64(buffer, static_cast<uint64_t>(total_size));
    write_u32(buffer, record_value_u32);
    write_u32(buffer, static_cast<uint32_t>(files.size()));
    for (const PreviewFile& item : files) {
        write_string(buffer, item.name);
        write_string(buffer, item.source_path);
        write_string(buffer, item.name);
        write_u64(buffer, static_cast<uint64_t>(item.size));
        write_string(buffer, as_bytes("general.file"));
    }

    try {
        (void)parse_preview(buffer);
    } catch (const ProtocolError& error) {
        if (error.kind() == ProtocolError::Kind::DtcpCodec) {
            throw dtcp_protocol_error("Built DTCP preview is not a complete captured preview");
        }
        throw;
    }
    return buffer;
}

DtcpPreview parse_preview(const std::vector<uint8_t>& payload) {
    if (payload.size() > MAX_PREVIEW) {
        throw dtcp_codec_error("DTCP preview exceeds the local size limit");
    }

    PreviewReader reader(payload);
    DtcpPreview preview;
    preview.prefix_u64 = reader.u64();
    preview.prefix_u32 = reader.u32();
    preview.kind = static_cast<int32_t>(reader.u32());

    for (int index = 0; index < 4; index++) {
        preview.record_fields.push_back(reader.string());
    }

    if (preview.kind == 1 || preview.kind == 2) {
        preview.extra = reader.string();
        preview.record_value_u64 = reader.u64();
        preview.record_value_u32 = reader.u32();
        if (preview.kind == 1) {
            std::size_t blob_size = reader.u32();
            if (blob_size > MAX_BLOB) {
                throw dtcp_codec_error("DTCP preview blob exceeds the local size limit");
            }
            preview.blob = reader.bytes(blob_size);
        }
    } else if (preview.kind == 3) {
        preview.extra = reader.string();
    }

    std::size_t count = reader.u32();
    if (count > MAX_FILES) {
        throw dtcp_codec_error("DTCP preview entry count exceeds 500");
    }

    preview.entries.reserve(count);
    for (std::size_t index = 0; index < count; index++) {
        DtcpPreviewEntry entry;
        for (int field = 0; field < 3; field++) {
            entry.fields.push_back(reader.string());
        }
        entry.value_u64 = static_cast<int64_t>(reader.u64());
        entry.tail = reader.string();
        preview.entries.push_back(std::move(entry));
    }

    if (reader.pos != payload.size()) {
        throw dtcp_codec_error("trailing bytes in DTCP preview at offset 0x" + to_hex(reader.pos));
    }
    return preview;
}

bool is_valid_session(const std::vector<uint8_t>& session) {
    if (session.empty()) {
        return false;
    }
    if (session.size() == SESSION_BYTES) {
        bool all_digits = true;
        for (uint8_t b : session) {
            if (b < static_cast<uint8_t>('0') || b > static_cast<uint8_t>('9')) {
                all_digits = false;
                break;
            }
        }
        if (all_digits) {
            return true;
        }
    }
    return is_signed_session(session);
}

std::vector<uint8_t> encode_data_frame(const std::vector<uint8_t>& session,
                                       const std::vector<uint8_t>& preview) {
    if (!is_valid_session(session) || session.size() > MAX_SESSION_BYTES) {
        throw argument_error("DTCP data frame session token is invalid", "session");
    }
    if (preview.empty()) {
        throw argument_error("DTCP preview must not be empty", "preview");
    }

    std::vector<uint8_t> wire;
    wire.reserve(2 + session.size() + preview.size());
    write_u16(wire, session.size());
    wire.insert(wire.end(), session.begin(), session.end());
    wire.insert(wire.end(), preview.begin(), preview.end());
    return wire;
}

}  // namespace protocol
}  // namespace fenxiang
