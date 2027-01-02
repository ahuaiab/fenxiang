#pragma once

#include "fenxiang/service/service_common.h"
#include "fenxiang/service/service_installer.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

namespace fenxiang {
namespace service {

class ServiceHostError : public std::runtime_error {
public:
    enum class Kind { InvalidState, Win32 };

    ServiceHostError(Kind kind, const std::string& message,
                     std::optional<uint32_t> win32_code = std::nullopt);

    Kind kind() const noexcept { return kind_; }
    std::optional<uint32_t> win32_code() const noexcept { return win32_code_; }

private:
    Kind kind_;
    std::optional<uint32_t> win32_code_;
};

// Win32 SERVICE_STATUS field mirror isolated from `<windows.h>`.
struct ServiceStatusSnapshot {
    uint32_t service_type = 0;
    uint32_t current_state = 0;
    uint32_t controls_accepted = 0;
    uint32_t win32_exit_code = 0;
    uint32_t service_specific_exit_code = 0;
    uint32_t checkpoint = 0;
    uint32_t wait_hint = 0;
};

// Win32 status transition helper shared by SCM callbacks and unit tests.
ServiceStatusSnapshot service_status_snapshot(uint32_t service_type, uint32_t current_state,
                                              uint32_t controls_accepted,
                                              uint32_t win32_exit_code,
                                              uint32_t service_specific_exit_code,
                                              uint32_t checkpoint, uint32_t wait_hint) noexcept;

// Native Windows Service host built on `StartServiceCtrlDispatcherW`,
// `RegisterServiceCtrlHandlerExW` and `SetServiceStatus`.
class WindowsServiceHost {
public:
    static constexpr const char* SERVICE_NAME = ServiceInstaller::SERVICE_NAME;

    using MainLoopFn = std::function<void(CancellationToken)>;

    explicit WindowsServiceHost(MainLoopFn main_loop);
    ~WindowsServiceHost();

    WindowsServiceHost(const WindowsServiceHost&) = delete;
    WindowsServiceHost& operator=(const WindowsServiceHost&) = delete;
    WindowsServiceHost(WindowsServiceHost&&) noexcept;
    WindowsServiceHost& operator=(WindowsServiceHost&&) noexcept;

    // Blocks on `StartServiceCtrlDispatcherW` until the SCM stops the service.
    void run();

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

// One-shot convenience wrapper around `WindowsServiceHost::run`.
void run_service(WindowsServiceHost::MainLoopFn main_loop);

}  // namespace service
}  // namespace fenxiang
