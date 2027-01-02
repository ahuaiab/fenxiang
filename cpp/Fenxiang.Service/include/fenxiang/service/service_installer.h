#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace fenxiang {
namespace service {

// Coarse service state exposed by `ServiceInstaller::query_state`.
enum class ServiceState : int32_t {
    NotInstalled = 0,
    Stopped = 1,
    Running = 2,
    StartPending = 3,
    StopPending = 4,
};

// Maps an SCM `dwCurrentState` value to the coarse service state.
ServiceState map_service_state(uint32_t current_state) noexcept;

class InstallerError : public std::runtime_error {
public:
    enum class Kind {
        PlatformNotSupported,
        FileNotFound,
        InvalidArgument,
        Timeout,
        Win32,
        Io,
    };

    InstallerError(Kind kind, const std::string& message,
                   std::optional<uint32_t> win32_code = std::nullopt);

    Kind kind() const noexcept { return kind_; }
    std::optional<uint32_t> win32_code() const noexcept { return win32_code_; }

private:
    Kind kind_;
    std::optional<uint32_t> win32_code_;
};

// Manages the native Windows Service registration (`FenxiangService`) and its
// inbound firewall rules via `advapi32` SCM APIs and `netsh`.
class ServiceInstaller {
public:
    static constexpr const char* SERVICE_NAME = "FenxiangService";
    static constexpr const char* DISPLAY_NAME = "Fenxiang Background Service";
    static constexpr const char* ACCOUNT_NAME = "LocalSystem";
    static constexpr const char* SERVICE_ARGUMENT = "--service";

    static void install_and_start(const std::string& exe_path, bool restart_if_running);
    static void stop_and_uninstall();
    static bool ensure_firewall_rules(const std::optional<std::string>& executable_path);
    static ServiceState query_state();
    static std::optional<std::string> query_binary_path();
    static void stop_if_running();

    // Pure helpers (safe for unit testing without touching SCM or firewall).
    static std::optional<std::string> parse_executable_path_from_binary_path(
        const std::optional<std::string>& binary_path_name);
    static std::string build_service_binary_path(const std::string& executable_path);
    static std::vector<std::string> build_firewall_add_commands(
        const std::string& executable_path);
};

}  // namespace service
}  // namespace fenxiang
