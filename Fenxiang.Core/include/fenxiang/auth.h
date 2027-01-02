#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace fenxiang {

// Error type for the Auth3 key loader and extractor, kept aligned with the
// Rust `fenxiang_core::auth::AuthError` variants.
class AuthError : public std::runtime_error {
public:
    enum class Kind { Format, Argument, ArchiverNotFound, Io };

    AuthError(Kind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind) {}

    Kind kind() const { return kind_; }

private:
    Kind kind_;
};

// Immutable bundle of the four externally supplied key material blocks.
// Every block must contain exactly KEY_LENGTH bytes and must not be all zero.
struct AuthKeyBundle {
    static constexpr std::size_t KEY_LENGTH = 16;

    std::vector<uint8_t> auth3;
    std::vector<uint8_t> seed1;
    std::vector<uint8_t> seed2;
    std::vector<uint8_t> base_key;

    // Validates and builds a bundle. Throws AuthError::Argument on a bad block.
    static AuthKeyBundle create(std::vector<uint8_t> auth3, std::vector<uint8_t> seed1,
                                std::vector<uint8_t> seed2, std::vector<uint8_t> base_key);
};

// Loads, saves and validates the Auth3 offline-transfer key stored under
// `<appDataDir>\auth\share.key` (the layout mirrored from the Rust
// `fenxiang_core::auth::AuthKeyLoader`).
class AuthKeyLoader {
public:
    static constexpr std::size_t KEY_LENGTH = 16;

    // Parses a `[Nearby]` INI key file into an AuthKeyBundle. Throws
    // AuthError::Format for missing/invalid values.
    static AuthKeyBundle load_key_bundle(const std::string& path);

    // Serializes the bundle to the compatible `[Nearby]` INI format and
    // atomically writes it to `<appDataDir>\auth\share.key`. Returns the
    // written path.
    static std::string save_key_bundle(const AuthKeyBundle& bundle,
                                       const std::optional<std::string>& app_data_dir);

    // Validates `source_path` and copies it to `<appDataDir>\auth\share.key`
    // atomically. Returns the destination path.
    static std::string import_key_file(const std::string& source_path,
                                       const std::optional<std::string>& app_data_dir);

    // Default application data directory: `%LOCALAPPDATA%\Fenxiang`.
    static std::string default_app_data_dir();

    static bool exists(const std::string& path);
    static bool has_key(const std::optional<std::string>& app_data_dir);

    // Decodes a 16-byte Auth3 block from a single hex string, base64 or the
    // compatible outer-hex-of-inner-hex encoding used by the key file.
    static std::optional<std::vector<uint8_t>> parse_auth3_hex(const std::string& value);
    static std::optional<std::vector<uint8_t>> parse_auth3_base64(const std::string& value);
    static std::optional<std::vector<uint8_t>> parse_auth3_compatible(const std::string& value);
};

// User-facing outcome of a key extraction, so the UI can report success and
// failure without unwinding exceptions.
struct KeyExtractionOutcome {
    bool success = false;
    std::string key_path;
    std::string message;
};

// Scans the Huawei PC Manager installer (EXE / ZIP / directory) for the Auth3
// derivation material, mirrors the Rust `fenxiang_core::auth::LocalKeyExtractor`.
class LocalKeyExtractor {
public:
    struct Derivation {
        std::vector<uint8_t> seed1;
        std::vector<uint8_t> seed2;
        std::vector<uint8_t> base_key;
    };

    // Parses a PE32+ image and recovers (seed1, seed2, base_key).
    static Derivation extract_derivation_from_pe64(const std::vector<uint8_t>& pe_bytes);

    // Extracts from an explicit `.key` file plus a `Nearby.dll`.
    static AuthKeyBundle extract_from_files(const std::string& key_file_path,
                                            const std::string& nearby_dll_path);

    // Scans a directory tree for `Nearby.dll` and a parseable `.key` file.
    static AuthKeyBundle extract_from_directory(const std::string& directory_path);

    static std::string write_key_bundle_file(const AuthKeyBundle& bundle,
                                             const std::optional<std::string>& app_data_dir);

    static std::string import_from_directory(const std::string& directory_path,
                                             const std::optional<std::string>& app_data_dir);

    // Extracts from a ZIP or an EXE/7z archive (the latter via an installed
    // archiver) and writes `<appDataDir>\auth\share.key`. Returns the path.
    static std::string import_from_archive_or_installer(
        const std::string& archive_path, const std::optional<std::string>& app_data_dir);

    // High-level entry point for the settings UI: detects directory vs file,
    // extracts the key and reports a user-facing outcome.
    static KeyExtractionOutcome extract_to_share_key(
        const std::string& source_path, const std::optional<std::string>& app_data_dir);
};

}  // namespace fenxiang
