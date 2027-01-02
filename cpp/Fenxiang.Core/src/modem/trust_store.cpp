#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include "fenxiang/modem/trust_store.h"

#include "modem_internal.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

namespace fenxiang {
namespace modem {

namespace {

// ---------------------------------------------------------------------------
// UTF-8 / UTF-16 helpers
// ---------------------------------------------------------------------------

std::wstring wide_from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string utf8_from_wide(const std::wstring& w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                  nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr,
                          nullptr);
    return out;
}

// ---------------------------------------------------------------------------
// File IO
// ---------------------------------------------------------------------------

std::optional<std::vector<uint8_t>> read_file(const std::string& path_utf8) {
    std::wstring w = wide_from_utf8(path_utf8);
    HANDLE h = ::CreateFileW(w.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::nullopt;
    std::vector<uint8_t> data;
    uint8_t buf[65536];
    DWORD read = 0;
    while (::ReadFile(h, buf, sizeof(buf), &read, nullptr) && read > 0) {
        data.insert(data.end(), buf, buf + read);
    }
    ::CloseHandle(h);
    return data;
}

bool write_file(const std::string& path_utf8, const std::vector<uint8_t>& data) {
    std::wstring w = wide_from_utf8(path_utf8);
    HANDLE h = ::CreateFileW(w.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = ::WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    ::CloseHandle(h);
    return ok && written == data.size();
}

bool ensure_dir(const std::string& path_utf8) {
    if (path_utf8.empty()) return false;
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(wide_from_utf8(path_utf8)), ec);
    return !ec;
}

bool file_exists(const std::string& path_utf8) {
    return ::GetFileAttributesW(wide_from_utf8(path_utf8).c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool delete_file(const std::string& path_utf8) {
    return ::DeleteFileW(wide_from_utf8(path_utf8).c_str()) != FALSE;
}

// ---------------------------------------------------------------------------
// Random bytes (crypto RNG with a deterministic fallback)
// ---------------------------------------------------------------------------

std::vector<uint8_t> random_bytes(size_t n) {
    std::vector<uint8_t> buf(n);
    if (::BCryptGenRandom(nullptr, buf.data(), static_cast<ULONG>(buf.size()),
                          BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        static std::atomic<uint64_t> counter{0};
        uint64_t s = static_cast<uint64_t>(::GetTickCount64()) ^
                     (static_cast<uint64_t>(::GetCurrentProcessId()) << 32) ^
                     (counter.fetch_add(1) << 8);
        for (size_t i = 0; i < n; i++) {
            s = s * 6364136223846793005ULL + 1442695040888963407ULL;
            buf[i] = static_cast<uint8_t>(s >> 56);
        }
    }
    return buf;
}

std::string hex_encode_lower(const std::vector<uint8_t>& bytes) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Path handling
// ---------------------------------------------------------------------------

std::string parent_dir(const std::string& path) {
    size_t pos = path.find_last_of("\\/");
    if (pos == std::string::npos) return "";
    return path.substr(0, pos);
}

// Mirrors the Rust `get_full_path`: absolutize against the CWD, then normalize
// `.` and `..` lexically.
std::string get_full_path(const std::string& input) {
    std::filesystem::path p(wide_from_utf8(input));
    std::error_code ec;
    std::filesystem::path absolute;
    if (p.is_absolute()) {
        absolute = p;
    } else {
        std::filesystem::path cwd = std::filesystem::current_path(ec);
        absolute = ec ? p : (cwd / p);
    }
    absolute = absolute.lexically_normal();
    return utf8_from_wide(absolute.wstring());
}

// ---------------------------------------------------------------------------
// UTC timestamp formatting (matches the Rust `format_utc_o`)
// ---------------------------------------------------------------------------

void civil_from_days(int64_t days_since_epoch, int64_t& year, uint32_t& month, uint32_t& day) {
    int64_t z = days_since_epoch + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    uint64_t doe = static_cast<uint64_t>(z - era * 146097);
    uint64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = static_cast<int64_t>(yoe) + era * 400;
    uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    uint64_t mp = (5 * doy + 2) / 153;
    uint64_t d = doy - (153 * mp + 2) / 5 + 1;
    uint64_t m = mp < 10 ? mp + 3 : mp - 9;
    y = m <= 2 ? y + 1 : y;
    year = y;
    month = static_cast<uint32_t>(m);
    day = static_cast<uint32_t>(d);
}

std::string format_utc_now() {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto dur = now.time_since_epoch();
    int64_t total_seconds = duration_cast<seconds>(dur).count();
    int64_t nanos = duration_cast<nanoseconds>(dur - seconds(total_seconds)).count();
    if (nanos < 0) {
        nanos += 1000000000;
        total_seconds -= 1;
    }

    int64_t days = total_seconds / 86400;
    int64_t seconds_of_day = total_seconds % 86400;
    if (seconds_of_day < 0) {
        seconds_of_day += 86400;
        days -= 1;
    }
    int64_t hour = seconds_of_day / 3600;
    int64_t minute = (seconds_of_day % 3600) / 60;
    int64_t second = seconds_of_day % 60;

    int64_t year = 0;
    uint32_t month = 0;
    uint32_t day = 0;
    civil_from_days(days, year, month, day);

    int64_t fraction7 = nanos / 100;

    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04lld-%02u-%02uT%02lld:%02lld:%02lld.%07lld+00:00",
                  static_cast<long long>(year), month, day, static_cast<long long>(hour),
                  static_cast<long long>(minute), static_cast<long long>(second),
                  static_cast<long long>(fraction7));
    return std::string(buf);
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

bool is_valid_hex_key32(const std::string& hex) {
    if (detail::trim(hex).empty() || hex.size() != 64) return false;
    try {
        return detail::decode_hex(hex).size() == 32;
    } catch (const ModemError&) {
        return false;
    }
}

std::optional<uint64_t> parse_mac48_text(const std::string& mac_text) {
    std::string t = detail::trim(mac_text);
    if (t.empty()) return std::nullopt;
    std::string hex;
    for (char c : t) {
        if (c == ':' || c == '-') continue;
        hex.push_back(c);
    }
    if (hex.size() != 12) return std::nullopt;
    for (char c : hex) {
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return std::nullopt;
    }
    try {
        uint64_t value = std::stoull(hex, nullptr, 16);
        if (value == 0) return std::nullopt;
        return value;
    } catch (...) {
        return std::nullopt;
    }
}

// ---------------------------------------------------------------------------
// JSON serialization / deserialization
// ---------------------------------------------------------------------------

std::string serialize_state(const ModemTrustState& s) {
    using detail::JsonValue;
    return detail::json_object({
        {"updatedAtUtc", JsonValue::str(s.updated_at_utc)},
        {"localUdid", JsonValue::str(s.local_udid)},
        {"localDeviceName", JsonValue::str(s.local_device_name)},
        {"localAccountId", JsonValue::str(s.local_account_id)},
        {"localTokenId", JsonValue::integer(s.local_token_id)},
        {"localUserId", JsonValue::integer(s.local_user_id)},
        {"localLnnCredId", JsonValue::str(s.local_lnn_cred_id)},
        {"localTxCredId", JsonValue::str(s.local_tx_cred_id)},
        {"peerDeviceName", JsonValue::str(s.peer_device_name)},
        {"peerUdid", JsonValue::str(s.peer_udid)},
        {"peerNetworkId", JsonValue::str(s.peer_network_id)},
        {"peerLastLanIp", JsonValue::str(s.peer_last_lan_ip)},
        {"peerLastLanPort", JsonValue::integer(s.peer_last_lan_port)},
        {"peerBtMac", JsonValue::str(s.peer_bt_mac)},
        {"peerP2pMac", JsonValue::str(s.peer_p2p_mac)},
        {"peerLnnCredId", JsonValue::str(s.peer_lnn_cred_id)},
        {"peerTxCredId", JsonValue::str(s.peer_tx_cred_id)},
        {"peerAccessUserSkId", JsonValue::integer(s.peer_access_user_sk_id)},
        {"peerAccessAppSkId", JsonValue::integer(s.peer_access_app_sk_id)},
        {"pinSessionKeyHex", JsonValue::str(s.pin_session_key_hex)},
        {"lnnPskHex", JsonValue::str(s.lnn_psk_hex)},
        {"txPskHex", JsonValue::str(s.tx_psk_hex)},
    });
}

std::optional<ModemTrustState> deserialize_state(const std::string& json) {
    detail::JsonParser parser(json);
    detail::JsonNode root;
    if (!parser.parse(root) || root.type != detail::JsonNode::Type::Object) {
        return std::nullopt;
    }

    ModemTrustState state;
    auto member = [&](const char* key) -> const detail::JsonNode* {
        return detail::find_member_ci(root, key);
    };
    if (auto v = detail::node_string(member("updatedAtUtc"))) state.updated_at_utc = *v;
    if (auto v = detail::node_string(member("localUdid"))) state.local_udid = *v;
    if (auto v = detail::node_string(member("localDeviceName"))) state.local_device_name = *v;
    if (auto v = detail::node_string(member("localAccountId"))) state.local_account_id = *v;
    if (auto v = detail::node_int64(member("localTokenId"))) state.local_token_id = *v;
    if (auto v = detail::node_int32(member("localUserId"))) state.local_user_id = *v;
    if (auto v = detail::node_string(member("localLnnCredId"))) state.local_lnn_cred_id = *v;
    if (auto v = detail::node_string(member("localTxCredId"))) state.local_tx_cred_id = *v;
    if (auto v = detail::node_string(member("peerDeviceName"))) state.peer_device_name = *v;
    if (auto v = detail::node_string(member("peerUdid"))) state.peer_udid = *v;
    if (auto v = detail::node_string(member("peerNetworkId"))) state.peer_network_id = *v;
    if (auto v = detail::node_string(member("peerLastLanIp"))) state.peer_last_lan_ip = *v;
    if (auto v = detail::node_int32(member("peerLastLanPort"))) state.peer_last_lan_port = *v;
    if (auto v = detail::node_string(member("peerBtMac"))) state.peer_bt_mac = *v;
    if (auto v = detail::node_string(member("peerP2pMac"))) state.peer_p2p_mac = *v;
    if (auto v = detail::node_string(member("peerLnnCredId"))) state.peer_lnn_cred_id = *v;
    if (auto v = detail::node_string(member("peerTxCredId"))) state.peer_tx_cred_id = *v;
    if (auto v = detail::node_int32(member("peerAccessUserSkId"))) state.peer_access_user_sk_id = *v;
    if (auto v = detail::node_int32(member("peerAccessAppSkId"))) state.peer_access_app_sk_id = *v;
    if (auto v = detail::node_string(member("pinSessionKeyHex"))) state.pin_session_key_hex = *v;
    if (auto v = detail::node_string(member("lnnPskHex"))) state.lnn_psk_hex = *v;
    if (auto v = detail::node_string(member("txPskHex"))) state.tx_psk_hex = *v;
    return state;
}

void write_atomic(const std::string& path, const std::string& text) {
    std::string temp = path + ".tmp-" + hex_encode_lower(random_bytes(16));
    std::vector<uint8_t> data(text.begin(), text.end());
    if (!write_file(temp, data)) {
        delete_file(temp);
        throw io_error("Failed to write the trust state temporary file.");
    }
    std::wstring tw = wide_from_utf8(temp);
    std::wstring pw = wide_from_utf8(path);
    if (!::MoveFileExW(tw.c_str(), pw.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        delete_file(temp);
        throw io_error("Failed to replace the trust state file.");
    }
    delete_file(temp);  // Best-effort cleanup; already renamed away on success.
}

}  // namespace

bool ModemTrustState::is_complete_for_br_connect() const {
    return !detail::trim(local_udid).empty() && !detail::trim(local_lnn_cred_id).empty() &&
           !detail::trim(peer_lnn_cred_id).empty() && peer_access_user_sk_id > 0 &&
           is_valid_hex_key32(pin_session_key_hex) && parse_mac48_text(peer_bt_mac).has_value();
}

bool ModemTrustState::is_complete_for_lan_connect() const {
    return !detail::trim(local_udid).empty() && !detail::trim(local_lnn_cred_id).empty() &&
           !detail::trim(peer_lnn_cred_id).empty() && peer_access_user_sk_id > 0 &&
           is_valid_hex_key32(pin_session_key_hex) && !detail::trim(peer_last_lan_ip).empty() &&
           peer_last_lan_port > 0 && peer_last_lan_port <= 65535;
}

std::optional<uint64_t> ModemTrustState::try_parse_mac48(
    const std::optional<std::string>& mac_text) {
    if (!mac_text) return std::nullopt;
    return parse_mac48_text(*mac_text);
}

std::string ModemTrustState::to_string() const {
    std::string out = "ModemTrustState { Peer = " + peer_device_name;
    out += ", HasBt = ";
    out += (parse_mac48_text(peer_bt_mac).has_value() ? "True" : "False");
    out += ", HasLan = ";
    out += (detail::trim(peer_last_lan_ip).empty() ? "False" : "True");
    out += ", ReadyForBr = ";
    out += (is_complete_for_br_connect() ? "True" : "False");
    out += ", secrets = redacted }";
    return out;
}

ModemTrustStore::ModemTrustStore(std::string file_path) {
    if (detail::trim(file_path).empty()) {
        throw argument_error("Value cannot be null or whitespace.", "filePath");
    }
    file_path_ = get_full_path(file_path);
}

bool ModemTrustStore::exists() const {
    return file_exists(file_path_);
}

std::optional<ModemTrustState> ModemTrustStore::load() const {
    if (!exists()) return std::nullopt;
    auto bytes = read_file(file_path_);
    if (!bytes) return std::nullopt;
    std::string text(bytes->begin(), bytes->end());
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        text.erase(0, 3);
    }
    if (detail::trim(text).empty()) return std::nullopt;
    return deserialize_state(text);
}

void ModemTrustStore::save(ModemTrustState& state) const {
    std::string dir = parent_dir(file_path_);
    if (!dir.empty() && !ensure_dir(dir)) {
        throw io_error("Failed to create the trust state directory.");
    }
    state.updated_at_utc = format_utc_now();
    write_atomic(file_path_, serialize_state(state));
}

void ModemTrustStore::remove() const {
    if (exists() && !delete_file(file_path_)) {
        throw io_error("Failed to delete the trust state file.");
    }
}

std::string ModemTrustStore::generate_local_udid() {
    std::vector<uint8_t> bytes = random_bytes(30);
    static const char* hex = "0123456789ABCDEF";
    std::string out = "FE00";
    out.reserve(64);
    for (uint8_t b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

}  // namespace modem
}  // namespace fenxiang
