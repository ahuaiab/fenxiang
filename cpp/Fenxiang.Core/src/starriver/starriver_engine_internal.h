#pragma once

#include "fenxiang/starriver/error.h"
#include "fenxiang/starriver/starriver_crypto.h"
#include "fenxiang/starriver/starriver_engine.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace fenxiang {
namespace starriver {
namespace detail {

inline constexpr uint32_t CHANNEL_BYTES = 0xFFFF0004u;
inline constexpr uint32_t PEER_META_FRAME = 0xFFFF0002u;
inline constexpr uint32_t PEER_META_ACK_FRAME = 0xFFFF0008u;
inline constexpr int32_t DEVICE_TYPE_PC = 12;

struct OutgoingItem {
    uint16_t id = 0;
    std::string name;
    std::string rel_path;
    std::string full_path;
    int64_t size = 0;
};

// UTF-8 / UTF-16 path helpers (avoid ACP std::filesystem::path(std::string) bugs)
std::wstring utf8_to_wide(const std::string& s);
std::string wide_to_utf8(const std::wstring& w);
std::filesystem::path fs_path_from_utf8(const std::string& s);
std::string utf8_from_fs_path(const std::filesystem::path& p);

std::string default_computer_name();

// Random, byte, string & encoding helpers
std::vector<uint8_t> random_bytes(size_t n);
uint64_t random_u64();
std::string random_hex(size_t nbytes);
std::vector<uint8_t> concat_bytes(const std::vector<std::vector<uint8_t>>& parts);
std::vector<uint8_t> ascii_bytes(const std::string& s);
std::string ascii_string(const uint8_t* data, size_t len);
std::string ascii_string(const std::vector<uint8_t>& bytes);
std::string utf8_lossy(const uint8_t* data, size_t len);
std::string utf8_lossy(const std::vector<uint8_t>& bytes);
const char* cs_bool(bool v);

std::string base64_encode(const std::vector<uint8_t>& data);
std::vector<uint8_t> base64_decode(const std::string& s);

const char* dfile_cipher_name(DFileCipher cipher);
const char* peer_kind_name(StarRiverPeerKind kind);

uint16_t load16be(const uint8_t* p);
uint32_t load32le(const uint8_t* p);
uint64_t load64be(const uint8_t* p);
void store16be(uint8_t* p, uint16_t v);

// JSON helpers
std::string json_serialize_string(const std::string& value);
std::string trim_trailing_nul(const uint8_t* data, size_t len);

// Protocol builders & parsers
int32_t parse_secure_version(const std::vector<uint8_t>& cap_resp);
std::vector<uint8_t> build_offer_tlv(const std::vector<std::string>& names, int64_t total_bytes,
                                     const std::string& display_name, bool is_apple,
                                     int32_t top_dirs);
std::vector<uint8_t> build_tag4_offer(const std::string& local_ip);
std::vector<uint8_t> build_tag5_reply(const std::string& local_ip);
std::vector<uint8_t> build_tag10_addr(const std::string& local_ip);
std::string build_meta_info_json(const std::string& display_name, const std::string& node_hex,
                                 bool apple);
std::vector<uint8_t> build_byte_handshake(const std::vector<uint8_t>& session_key,
                                          const std::string& identity, const std::string& node_id,
                                          const std::vector<uint8_t>& byte_key,
                                          StarRiverPeerKind kind);
std::vector<uint8_t> build_file_channel_request(const std::string& local_ip,
                                                const std::string& identity,
                                                const std::string& node_id,
                                                const std::vector<uint8_t>& file_key,
                                                StarRiverPeerKind kind);
std::vector<uint8_t> build_preview_payload(const std::vector<OutgoingItem>& files);
std::string format_local_datetime(int64_t millis);

void merge_manifest(std::vector<std::tuple<uint16_t, int64_t, std::string>>& expected,
                    std::vector<std::pair<uint16_t, std::string>>& empty,
                    const std::vector<uint8_t>& data);
std::vector<uint16_t> parse_ids(const std::vector<uint8_t>& inner);

// Filesystem & clipboard utilities
std::pair<std::vector<OutgoingItem>, int32_t> collect_outgoing_files(
    const std::vector<std::string>& paths);
bool is_clipboard_file_name(const std::string& name);
std::string decode_clipboard_bytes(const std::vector<uint8_t>& raw);
std::string resolve_safe_destination(const std::string& dest_root, const std::string& rel_name);
std::string ensure_unique_path(const std::string& path);

}  // namespace detail
}  // namespace starriver
}  // namespace fenxiang
