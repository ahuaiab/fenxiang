#pragma once

#include <compare>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace fenxiang {

enum class PublishVariant { Fdd, Standalone };

// A three-component semantic version, compared lexicographically by
// (major, minor, build), matching the Rust `fenxiang_core::update::Version`.
struct Version {
    int32_t major = 0;
    int32_t minor = 0;
    int32_t build = 0;

    static Version make(int32_t major, int32_t minor, int32_t build);
    static Version normalize(const Version& v);
    std::string to_string() const;

    auto operator<=>(const Version&) const = default;
    bool operator==(const Version&) const = default;
};

struct ReleaseUpdateInfo {
    Version version;
    std::string tag_name;
    std::string release_name;
    std::string release_notes;
    std::string html_url;
    std::string asset_name;
    std::string asset_download_url;
    std::optional<std::string> checksums_download_url;
    int64_t asset_size_bytes = 0;
};

struct UpdateCheckResult {
    bool has_update = false;
    Version current_version;
    std::optional<ReleaseUpdateInfo> latest;
    std::optional<std::string> error_message;
};

enum class UpdateTransportErrorKind { Timeout, Network, Status, Other };

struct UpdateTransportError {
    UpdateTransportErrorKind kind = UpdateTransportErrorKind::Other;
    std::string message;
    uint16_t status = 0;
};

struct HttpResponseData {
    std::vector<uint8_t> bytes;
    std::optional<uint64_t> content_length;
};

using HttpResult = std::variant<HttpResponseData, UpdateTransportError>;

// Injectable HTTP GET. `user_agent` and `accept` are optional request headers.
using HttpGetFn = std::function<HttpResult(const std::string& url,
                                           const std::optional<std::string>& user_agent,
                                           const std::optional<std::string>& accept)>;

using DownloadProgressFn = std::function<void(uint64_t downloaded_bytes, uint64_t total_bytes)>;

class ReleaseUpdateClient {
public:
    static constexpr const char* DEFAULT_LATEST_RELEASE_API_URL =
        "https://api.github.com/repos/ahuaiab/fenxiang/releases/latest";

    // Parses `v0.5.0`, `0.5.0-beta.1`, `1.2.3+abc` and friends. Returns
    // nullopt for anything that is not a well-formed semver core.
    static std::optional<Version> try_parse_semver(const std::optional<std::string>& raw);

    // Only allows HTTPS downloads from the approved GitHub release hosts.
    static bool is_trusted_download_url(const std::optional<std::string>& url);

    // Normalizes a GitHub mirror prefix (e.g. `https://gh-proxy.com/`).
    // Returns nullopt for empty or invalid values.
    static std::optional<std::string> normalize_mirror_prefix(
        const std::optional<std::string>& raw);

    // Prepends a valid mirror prefix to `url`, or returns `url` unchanged.
    static std::string apply_mirror_prefix(const std::string& url,
                                           const std::optional<std::string>& mirror_prefix);

    // Parses `SHA256SUMS.txt` and returns the lowercase 64-char hex digest for `asset_name`.
    static std::optional<std::string> parse_sha256_for_asset(const std::string& checksums_text,
                                                             const std::string& asset_name);

    // Streams `file_path` and returns its lowercase SHA-256 hex digest.
    static std::optional<std::string> compute_file_sha256_hex(const std::string& file_path);

    // Parses a GitHub "latest release" JSON document, honouring the preferred
    // publish variant. Returns nullopt for draft/prerelease releases or when
    // no trusted, downloadable asset is found.
    static std::optional<ReleaseUpdateInfo> parse_latest_release_json(
        const std::string& json, PublishVariant preferred_variant);

    static UpdateCheckResult check_latest(const HttpGetFn& client, Version current_version,
                                          PublishVariant preferred_variant,
                                          const std::optional<std::string>& api_url);

    static UpdateCheckResult check_latest(const HttpGetFn& client, Version current_version,
                                          PublishVariant preferred_variant,
                                          const std::optional<std::string>& api_url,
                                          const std::optional<std::string>& mirror_prefix);

    // Default HTTPS GET over WinHTTP. Sets `User-Agent`, optional `Accept`,
    // and bounded timeouts.
    static HttpResult winhttp_get(const std::string& url,
                                  const std::optional<std::string>& user_agent,
                                  const std::optional<std::string>& accept);

    // Streams a remote file to `dest_path` over WinHTTP.
    static std::optional<UpdateTransportError> winhttp_download_file(
        const std::string& url, const std::string& dest_path,
        const std::optional<std::string>& user_agent, const DownloadProgressFn& on_progress = {});
};

}  // namespace fenxiang
