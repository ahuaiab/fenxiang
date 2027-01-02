#pragma once

#include <cstddef>
#include <optional>
#include <stdexcept>
#include <string>

namespace fenxiang {

inline constexpr const char* OPEN_PEER_POLICY = "open";
inline constexpr std::size_t MAX_DEVICE_NAME_UTF8_BYTES = 24;

inline constexpr const char* DIRECTORY_NAME = "Fenxiang";
inline constexpr const char* CONFIG_FILE_NAME = "config.json";
inline constexpr const char* AUTH_DIRECTORY_NAME = "auth";
inline constexpr const char* AUTH_KEY_FILE_NAME = "share.key";
inline constexpr const char* KEYS_DIRECTORY_NAME = "keys";
inline constexpr const char* IPC_FILE_NAME = "ipc.json";
inline constexpr const char* SERVICE_LOG_FILE_NAME = "service.log";
inline constexpr const char* MODEM_TRUST_FILE_NAME = "modem_trust.json";

// User-facing configuration for Fenxiang. Field names and defaults are
// kept byte-for-byte compatible with the Rust `fenxiang_core::config::AppConfig`
// (camelCase JSON keys under %LOCALAPPDATA%\Fenxiang\config.json).
struct AppConfig {
    std::string save_directory;
    std::string device_name;
    bool auto_start = false;
    std::optional<std::string> auth3_key_path;
    std::string peer_policy;
    bool auto_accept_inbound = true;
    bool single_broadcast_prefer_lan = false;
    bool shell_context_menu = true;
    bool close_to_tray = true;
    std::optional<std::string> skipped_update_version;
    std::optional<std::string> update_mirror_prefix;

    static AppConfig defaults();
    static std::string default_save_directory();
    static std::string default_device_name();
    static std::string sanitize_device_name(const std::string& raw,
                                            std::size_t max_utf8_bytes = MAX_DEVICE_NAME_UTF8_BYTES);
};

class SharedDataError : public std::runtime_error {
public:
    enum class Kind { InvalidArgument, Io };

    explicit SharedDataError(Kind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind) {}

    Kind kind() const { return kind_; }

private:
    Kind kind_;
};

// Resolves the shared (machine-wide) data layout and the user data layout.
class SharedDataPaths {
public:
    static std::string default_program_data_dir();
    static std::string default_user_data_dir();

    static std::string config_path(const std::string& program_data_dir);
    static std::string auth_directory(const std::string& program_data_dir);
    static std::string auth_key_path(const std::string& program_data_dir);
    static std::string keys_directory(const std::string& program_data_dir);
    static std::string ipc_path(const std::string& program_data_dir);
    static std::string service_log_path(const std::string& program_data_dir);
    static std::string modem_trust_path(const std::string& program_data_dir);

    // Creates the shared root plus the `auth` and `keys` sub-directories and
    // returns the normalized root path.
    static std::string ensure_created(const std::string& program_data_dir);

private:
    static std::string normalize_directory(const std::string& path);
};

// Persists `AppConfig` to `<appDataDir>\config.json` with atomic writes.
class AppConfigStore {
public:
    explicit AppConfigStore(const std::string& app_data_dir = std::string());

    // Returns fresh defaults when the file is absent, empty, malformed or
    // otherwise unreadable.
    AppConfig load() const;

    // Normalizes the supplied config in place and persists it atomically.
    bool save(AppConfig& config) const;

    static std::string default_app_data_dir();

    std::string app_data_dir;
    std::string config_path;
};

}  // namespace fenxiang
