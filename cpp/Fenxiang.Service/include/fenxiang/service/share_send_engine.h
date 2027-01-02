#pragma once

#include "fenxiang/config.h"
#include "fenxiang/protocol/dtcp.h"
#include "fenxiang/radio/ble_scanner.h"
#include "fenxiang/service/service_common.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace service {

// Redacted result of one PC -> phone send run.
struct SendResult {
    bool ok = false;
    std::string target_summary_hex;
    std::size_t file_count = 0;
    int64_t total_bytes = 0;
    bool dfile_percent100 = false;
    std::string stage;
    std::optional<std::string> error_code;

    static SendResult success(std::string target_summary_hex, std::size_t file_count,
                              int64_t total_bytes);
    static SendResult failure(std::string target_summary_hex, std::size_t file_count,
                              int64_t total_bytes, bool dfile_percent100,
                              const std::string& stage, const std::string& error_code);

    bool operator==(const SendResult& other) const noexcept = default;
};

// Validated files ready for a send run.
struct PreparedFiles {
    std::vector<fenxiang::protocol::PreviewFile> preview_files;
    std::vector<std::string> resolved_paths;
    int64_t total_bytes = 0;
};

// Classifies an engine failure into the stable, privacy-safe error code.
std::string classify_error(const ServiceEngineError& err);

// End-to-end PC -> phone share sender.
class ShareSendEngine {
public:
    using StatusCallback = std::function<void(const std::string&)>;

    explicit ShareSendEngine(const std::optional<std::string>& data_directory = std::nullopt);
    ~ShareSendEngine();

    ShareSendEngine(const ShareSendEngine&) = delete;
    ShareSendEngine& operator=(const ShareSendEngine&) = delete;
    ShareSendEngine(ShareSendEngine&&) noexcept;
    ShareSendEngine& operator=(ShareSendEngine&&) noexcept;

    const std::optional<std::string>& data_directory() const noexcept;

    // Starts the active-wake advertisement, waits 0.4 s and returns every
    // deduplicated device seen in the scan window.
    std::vector<fenxiang::radio::DiscoveredShareDevice> discover(
        const fenxiang::AppConfig& config, std::chrono::milliseconds scan_timeout,
        const CancellationToken& ct = CancellationToken::none()) const;

    // Sends one file batch to the selected phone.
    SendResult send_files(const fenxiang::AppConfig& config,
                          const std::vector<std::string>& file_paths,
                          const fenxiang::radio::DiscoveredShareDevice* explicit_target = nullptr,
                          const StatusCallback& on_status = {},
                          const CancellationToken& ct = CancellationToken::none()) const;

    // Validates and resolves the files for one send batch.
    static PreparedFiles prepare_files(const std::vector<std::string>& file_paths);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace service
}  // namespace fenxiang
