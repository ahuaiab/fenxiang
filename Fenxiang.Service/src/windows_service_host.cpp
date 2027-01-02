#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "fenxiang/service/windows_service_host.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace service {

namespace {

constexpr DWORD kErrorCallNotImplemented = 120;
constexpr DWORD kErrorServiceSpecificError = 1066;
constexpr uint32_t START_PENDING_WAIT_HINT_MS = 5000;
constexpr uint32_t STOP_PENDING_WAIT_HINT_MS = 10000;

std::wstring wide_from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

struct ControlState {
    SERVICE_STATUS_HANDLE status_handle = nullptr;
    std::optional<CancellationToken> cancellation;
    uint32_t current_state = SERVICE_STOPPED;
    uint32_t checkpoint = 0;
    uint32_t win32_exit_code = 0;
    uint32_t service_specific_exit_code = 0;
    bool stop_requested = false;
};

}  // namespace

struct WindowsServiceHost::Impl {
    MainLoopFn main_loop;
    std::mutex control_mutex;
    ControlState control;

    explicit Impl(MainLoopFn fn) : main_loop(std::move(fn)) {}

    static std::mutex& active_host_mutex() {
        static std::mutex m;
        return m;
    }

    static std::shared_ptr<Impl>& active_host_slot() {
        static std::shared_ptr<Impl> slot;
        return slot;
    }

    static std::shared_ptr<Impl> get_active_host() {
        std::lock_guard<std::mutex> lk(active_host_mutex());
        return active_host_slot();
    }

    struct ActiveHostGuard {
        ~ActiveHostGuard() {
            std::lock_guard<std::mutex> lk(active_host_mutex());
            active_host_slot().reset();
        }
    };

    static void report_status(SERVICE_STATUS_HANDLE handle, const ControlState& control_state,
                              uint32_t state, uint32_t controls_accepted, uint32_t checkpoint,
                              uint32_t wait_hint) {
        if (handle == nullptr) {
            return;
        }
        ServiceStatusSnapshot snap = service_status_snapshot(
            SERVICE_WIN32_OWN_PROCESS, state, controls_accepted, control_state.win32_exit_code,
            control_state.service_specific_exit_code, checkpoint, wait_hint);
        SERVICE_STATUS status{};
        status.dwServiceType = snap.service_type;
        status.dwCurrentState = snap.current_state;
        status.dwControlsAccepted = snap.controls_accepted;
        status.dwWin32ExitCode = snap.win32_exit_code;
        status.dwServiceSpecificExitCode = snap.service_specific_exit_code;
        status.dwCheckPoint = snap.checkpoint;
        status.dwWaitHint = snap.wait_hint;
        (void)::SetServiceStatus(handle, &status);
    }

    static DWORD WINAPI handle_control(DWORD control_code, DWORD /*event_type*/,
                                       LPVOID /*event_data*/, LPVOID /*context*/) {
        std::shared_ptr<Impl> state = get_active_host();
        if (!state) {
            return NO_ERROR;
        }

        switch (control_code) {
            case SERVICE_CONTROL_STOP:
            case SERVICE_CONTROL_SHUTDOWN: {
                std::optional<CancellationToken> token;
                {
                    std::lock_guard<std::mutex> lk(state->control_mutex);
                    if (state->control.stop_requested ||
                        state->control.current_state == SERVICE_STOPPED) {
                        return NO_ERROR;
                    }
                    state->control.stop_requested = true;
                    state->control.current_state = SERVICE_STOP_PENDING;
                    state->control.checkpoint =
                        (state->control.checkpoint > 1 ? state->control.checkpoint : 1) + 1;
                    if (state->control.status_handle != nullptr) {
                        report_status(state->control.status_handle, state->control,
                                      SERVICE_STOP_PENDING, 0, state->control.checkpoint,
                                      STOP_PENDING_WAIT_HINT_MS);
                    }
                    token = state->control.cancellation;
                }
                if (token.has_value()) {
                    token->cancel();
                }
                return NO_ERROR;
            }
            case SERVICE_CONTROL_INTERROGATE: {
                std::lock_guard<std::mutex> lk(state->control_mutex);
                uint32_t accepted = (state->control.current_state == SERVICE_RUNNING)
                                        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
                                        : 0;
                if (state->control.status_handle != nullptr) {
                    report_status(state->control.status_handle, state->control,
                                  state->control.current_state, accepted,
                                  state->control.checkpoint, 0);
                }
                return NO_ERROR;
            }
            default:
                return kErrorCallNotImplemented;
        }
    }

    static VOID WINAPI service_main_callback(DWORD /*argc*/, LPWSTR* /*argv*/) {
        std::shared_ptr<Impl> state = get_active_host();
        if (!state) {
            return;
        }

        CancellationToken cancellation;
        {
            std::lock_guard<std::mutex> lk(state->control_mutex);
            state->control.cancellation = cancellation;
        }

        std::wstring service_name = wide_from_utf8(ServiceInstaller::SERVICE_NAME);
        SERVICE_STATUS_HANDLE status_handle =
            ::RegisterServiceCtrlHandlerExW(service_name.c_str(), handle_control, nullptr);
        if (status_handle == nullptr) {
            return;
        }

        {
            std::lock_guard<std::mutex> lk(state->control_mutex);
            state->control.status_handle = status_handle;
            state->control.current_state = SERVICE_START_PENDING;
            state->control.checkpoint = 1;
            report_status(status_handle, state->control, SERVICE_START_PENDING, 0, 1,
                          START_PENDING_WAIT_HINT_MS);
        }

        bool run_loop = false;
        {
            std::lock_guard<std::mutex> lk(state->control_mutex);
            if (!state->control.stop_requested) {
                state->control.current_state = SERVICE_RUNNING;
                state->control.checkpoint = 0;
                report_status(status_handle, state->control, SERVICE_RUNNING,
                              SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, 0, 0);
                run_loop = true;
            }
        }

        if (run_loop) {
            bool ok = false;
            try {
                if (state->main_loop) {
                    state->main_loop(cancellation);
                }
                ok = true;
            } catch (...) {
                ok = false;
            }
            if (!ok) {
                std::lock_guard<std::mutex> lk(state->control_mutex);
                state->control.win32_exit_code = kErrorServiceSpecificError;
                state->control.service_specific_exit_code = 1;
            }
        }

        {
            std::lock_guard<std::mutex> lk(state->control_mutex);
            if (state->control.status_handle != nullptr) {
                SERVICE_STATUS_HANDLE h = state->control.status_handle;
                state->control.status_handle = nullptr;
                state->control.current_state = SERVICE_STOPPED;
                state->control.checkpoint = 0;
                report_status(h, state->control, SERVICE_STOPPED, 0, 0, 0);
            }
            state->control.cancellation.reset();
        }
    }
};

ServiceHostError::ServiceHostError(Kind kind, const std::string& message,
                                   std::optional<uint32_t> win32_code)
    : std::runtime_error(message), kind_(kind), win32_code_(win32_code) {}

ServiceStatusSnapshot service_status_snapshot(uint32_t service_type, uint32_t current_state,
                                              uint32_t controls_accepted,
                                              uint32_t win32_exit_code,
                                              uint32_t service_specific_exit_code,
                                              uint32_t checkpoint, uint32_t wait_hint) noexcept {
    ServiceStatusSnapshot snap;
    snap.service_type = service_type;
    snap.current_state = current_state;
    snap.controls_accepted = controls_accepted;
    snap.win32_exit_code = win32_exit_code;
    snap.service_specific_exit_code = service_specific_exit_code;
    snap.checkpoint = checkpoint;
    snap.wait_hint = wait_hint;
    return snap;
}

WindowsServiceHost::WindowsServiceHost(MainLoopFn main_loop)
    : impl_(std::make_shared<Impl>(std::move(main_loop))) {}

WindowsServiceHost::~WindowsServiceHost() = default;
WindowsServiceHost::WindowsServiceHost(WindowsServiceHost&&) noexcept = default;
WindowsServiceHost& WindowsServiceHost::operator=(WindowsServiceHost&&) noexcept = default;

void WindowsServiceHost::run() {
    {
        std::lock_guard<std::mutex> lk(Impl::active_host_mutex());
        if (Impl::active_host_slot() != nullptr) {
            throw ServiceHostError(ServiceHostError::Kind::InvalidState,
                                   "A WindowsServiceHost is already dispatching in this process.");
        }
        Impl::active_host_slot() = impl_;
    }
    Impl::ActiveHostGuard guard;

    std::wstring service_name = wide_from_utf8(SERVICE_NAME);
    SERVICE_TABLE_ENTRYW table[] = {
        {service_name.data(), Impl::service_main_callback},
        {nullptr, nullptr},
    };

    if (!::StartServiceCtrlDispatcherW(table)) {
        DWORD code = ::GetLastError();
        throw ServiceHostError(
            ServiceHostError::Kind::Win32,
            "StartServiceCtrlDispatcherW failed; the process was not started by the Windows "
            "Service Control Manager. (win32 error " +
                std::to_string(code) + ")",
            static_cast<uint32_t>(code));
    }
}

void run_service(WindowsServiceHost::MainLoopFn main_loop) {
    WindowsServiceHost host(std::move(main_loop));
    host.run();
}

}  // namespace service
}  // namespace fenxiang
