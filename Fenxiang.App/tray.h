#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fenxiang {
namespace app {

enum class ModemMenuAction {
    Disconnect,
    Connect,
    Bind,
};

struct TrayMenuStatus {
    std::string engine_status = "后台引擎：未运行";
    bool engine_running = false;
    std::string version;
    std::string modem_state = "idle";
    bool modem_bound = false;
    std::string modem_summary = "通信共享：未绑定";
    bool auto_start = false;
    bool has_key = false;
    std::string update_label;
};

struct TrayMenuItemInfo {
    std::string id;
    std::string label;
    std::string sub_label;
    bool is_separator = false;
    bool is_header = false;
    bool accent_icon = false;
    bool checked = false;
    bool enabled = true;
};

// Pure menu-label decision for the tray modem entry.
ModemMenuAction modem_menu_action(std::string_view state, bool bound) noexcept;
const char* modem_menu_label(std::string_view state, bool bound) noexcept;
std::vector<TrayMenuItemInfo> build_tray_menu_items(const TrayMenuStatus& status);
std::vector<TrayMenuItemInfo> build_tray_menu_items(std::string_view modem_state, bool modem_bound);

// Attempts to activate an already-running Fenxiang instance (and optionally
// deliver shell-send file paths to it). Returns true if an existing instance
// was found and signalled.
bool try_activate_existing_instance(const std::optional<std::vector<std::string>>& shell_send_paths =
                                        std::nullopt);

// Named single-instance mutex (`Local\Fenxiang_SingleInstance`).
class SingleInstanceGuard {
public:
    SingleInstanceGuard() = default;
    ~SingleInstanceGuard();

    SingleInstanceGuard(const SingleInstanceGuard&) = delete;
    SingleInstanceGuard& operator=(const SingleInstanceGuard&) = delete;
    SingleInstanceGuard(SingleInstanceGuard&& other) noexcept;
    SingleInstanceGuard& operator=(SingleInstanceGuard&& other) noexcept;

    // Returns std::nullopt if another instance already holds the mutex.
    static std::optional<SingleInstanceGuard> try_acquire();

    void release() noexcept;

private:
    explicit SingleInstanceGuard(void* handle) noexcept : handle_(handle) {}
    void* handle_ = nullptr;
};

struct TrayCallbacks {
    std::function<TrayMenuStatus()> query_status;
    std::function<void()> on_modem_action;
    std::function<void()> on_modem_unbind;
    std::function<void()> on_toggle_auto_start;
    std::function<void()> on_pick_save_dir;
    std::function<void()> on_import_key;
    std::function<void()> on_check_update;
    std::function<void()> on_config_mirror;
    std::function<void()> on_open_logs;
    std::function<void()> on_clear_logs;
    std::function<void()> on_submit_feedback;
    std::function<void()> on_open_config;
    std::function<void()> on_exit;
};

// Native Win32 `Shell_NotifyIconW` tray icon host with a hidden message window
// on a dedicated thread.
class TrayHost {
public:
    explicit TrayHost(TrayCallbacks callbacks);
    ~TrayHost();

    TrayHost(const TrayHost&) = delete;
    TrayHost& operator=(const TrayHost&) = delete;

    void start();
    void stop() noexcept;
    void set_tooltip(const std::string& tip);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace app
}  // namespace fenxiang
