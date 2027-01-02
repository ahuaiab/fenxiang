#pragma once

#include "fenxiang/auth.h"
#include "fenxiang/config.h"
#include "fenxiang/ipc.h"
#include "fenxiang/update.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace app {

inline constexpr const char* APP_VERSION_STRING = "0.6.0";

struct TrafficStats {
    int64_t rx_bytes = 0;
    int64_t tx_bytes = 0;
    std::string rx_display;
    std::string tx_display;
};

struct StatusResponse {
    bool ok = true;
    std::string version = APP_VERSION_STRING;
    std::string device_name;
    bool service_running = false;
    bool service_connected = false;
    std::string service_state = "stopped";
    std::string service_status_text = "后台引擎未运行";
    bool has_key = false;
    std::string save_directory;
    bool auto_start = false;
    bool shell_context_menu = true;
    bool single_broadcast_prefer_lan = false;
    bool close_to_tray = true;
    fenxiang::ModemStatusSnapshot modem;
    TrafficStats traffic;
    int64_t received_sequence = 0;
    int64_t send_event_sequence = 0;
    std::string source = "local";
};

struct ClearLogsResult {
    bool ok = false;
    bool service_log = false;
    bool startup_log = false;
    std::string message;
};

struct ModemActionResult {
    bool ok = false;
    fenxiang::ModemStatusSnapshot modem;
    std::string message;
    std::optional<std::string> error;
};

// Manages the embedded single-process `BackgroundRunner` thread when the
// Windows Service (`FenxiangService`) is not running.
class InProcessEngineController {
public:
    explicit InProcessEngineController(std::string data_dir);
    ~InProcessEngineController();

    InProcessEngineController(const InProcessEngineController&) = delete;
    InProcessEngineController& operator=(const InProcessEngineController&) = delete;

    const std::string& data_dir() const noexcept;
    bool is_running() const noexcept;

    bool start();
    void stop() noexcept;
    bool restart();

    std::optional<fenxiang::ServiceIpcResponse> send_request(
        const fenxiang::ServiceIpcRequest& req);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Unified business backend consumed by `MainWindow` and `TrayHost`.
class AppBackend {
public:
    AppBackend();
    explicit AppBackend(std::string data_dir);
    ~AppBackend();

    AppBackend(const AppBackend&) = delete;
    AppBackend& operator=(const AppBackend&) = delete;

    const std::string& data_dir() const noexcept;

    bool start_engine();
    void stop_engine() noexcept;
    bool restart_engine();
    bool is_engine_running() const noexcept;

    fenxiang::AppConfig load_config() const;
    bool save_config(fenxiang::AppConfig& config, std::string* warning_out = nullptr);
    void ensure_shell_context_menu() noexcept;

    StatusResponse get_status();
    fenxiang::KeyExtractionOutcome extract_installer(const std::string& installer_path);
    ClearLogsResult clear_logs();
    bool enqueue_send(const std::vector<std::string>& paths);

    ModemActionResult modem_connect();
    ModemActionResult modem_disconnect();
    ModemActionResult modem_bind_start(const std::optional<std::string>& target_ip = std::nullopt,
                                       std::optional<int32_t> target_port = std::nullopt);
    ModemActionResult modem_bind_pin(const std::string& pin);
    ModemActionResult modem_bind_cancel();
    ModemActionResult modem_unbind();

    fenxiang::UpdateCheckResult check_update() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace app
}  // namespace fenxiang
