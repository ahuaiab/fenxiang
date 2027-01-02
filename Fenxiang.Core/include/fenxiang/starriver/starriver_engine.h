#pragma once

// Native HarmonyOS 5/6/7 & iPad StarRiver (TCP 5684 + DFile) Bidirectional Transfer Engine
// Protocol reference: SoulLinkIly/HiShare (PolyForm Noncommercial License 1.0.0)
// Required Notice: Copyright (c) 2026 LCH (https://github.com/SoulLinkIly/HiShare)

#include "fenxiang/starriver/error.h"
#include "fenxiang/starriver/starriver_crypto.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace starriver {

inline constexpr const char* PKG_NAME = "ohos.InterConnection.iShare";
inline constexpr const char* AUTH_BUS_NAME = "IShareEcologyAuthSession";

struct StarRiverIncomingOffer {
    std::string session_id;
    std::string peer_ip;
    std::string peer_name;
    int32_t file_count = 0;
    int32_t folder_count = 0;
    int64_t total_bytes = 0;
    bool peer_apple = false;
};

struct StarRiverTransferProgress {
    std::string direction;
    std::string peer_name;
    std::string peer_ip;
    std::string current_file;
    int64_t bytes_transferred = 0;
    int64_t total_bytes = 0;
    double speed_mbps = 0.0;
    bool completed = false;
    bool success = false;
    std::string status_message;
};

struct StarRiverReceiveResult {
    std::vector<std::string> saved_files;
    int64_t total_bytes = 0;
    std::optional<std::string> clipboard_text;
    int64_t elapsed_ms = 0;
    int64_t transfer_ms = 0;
    std::string cipher;
};

struct StarRiverSendResult {
    std::vector<std::string> sent_files;
    int64_t total_bytes = 0;
    int64_t elapsed_ms = 0;
};

class CancellationToken {
public:
    CancellationToken() : flag_(std::make_shared<std::atomic<bool>>(false)) {}

    void cancel() const { flag_->store(true, std::memory_order_seq_cst); }
    bool is_cancelled() const { return flag_->load(std::memory_order_seq_cst); }

private:
    std::shared_ptr<std::atomic<bool>> flag_;
};

class StarRiverEngine {
public:
    StarRiverEngine(
        StarRiverIdentity identity,
        const std::string& display_name,
        std::function<std::string()> get_receive_dir,
        std::function<std::optional<std::string>(const std::string&)> resolve_peer_name,
        std::function<void(const std::string&)> on_clipboard_received);

    ~StarRiverEngine() = default;
    StarRiverEngine(const StarRiverEngine&) = default;
    StarRiverEngine& operator=(const StarRiverEngine&) = default;
    StarRiverEngine(StarRiverEngine&&) noexcept = default;
    StarRiverEngine& operator=(StarRiverEngine&&) noexcept = default;

    void on_incoming_offer(std::function<bool(StarRiverIncomingOffer)> handler);
    void on_progress_changed(std::function<void(StarRiverTransferProgress)> handler);
    void on_receive_completed(
        std::function<void(std::string, std::string, StarRiverReceiveResult)> handler);
    void on_receive_failed(std::function<void(std::string, std::string)> handler);
    void on_log_message(std::function<void(std::string)> handler);

    int32_t listen_port() const;
    int32_t start_server(int32_t preferred_port, const std::string& bind_ip = "0.0.0.0");
    void stop_server();

    StarRiverSendResult send_files(const std::string& peer_ip, int32_t peer_port,
                                   const std::string& peer_name,
                                   const std::vector<std::string>& paths,
                                   const CancellationToken& ct);

    std::future<StarRiverSendResult> send_files_async(const std::string& peer_ip,
                                                      int32_t peer_port,
                                                      const std::string& peer_name,
                                                      const std::vector<std::string>& paths,
                                                      const CancellationToken& ct);

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

std::string format_bytes(int64_t bytes);

}  // namespace starriver
}  // namespace fenxiang
