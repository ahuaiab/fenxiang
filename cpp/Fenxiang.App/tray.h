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

// Pure menu-label decision for the tray modem entry.
ModemMenuAction modem_menu_action(std::string_view state, bool bound) noexcept;
const char* modem_menu_label(std::string_view state, bool bound) noexcept;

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
    std::function<void()> on_open_settings;
    std::function<void()> on_send_files;
    std::function<void()> on_modem_action;
    std::function<void()> on_exit;
    std::function<std::pair<std::string, bool>()> query_modem_state;
};

// Native Win32 `Shell_NotifyIconW` tray icon host with a hidden message window
// on a dedicated thread so it integrates cleanly with a WinUI 3 main loop.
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
