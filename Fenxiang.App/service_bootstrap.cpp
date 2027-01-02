#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>

#include "service_bootstrap.h"

#include "fenxiang/service/service_common.h"
#include "fenxiang/service/service_installer.h"

#include <chrono>
#include <filesystem>
#include <string_view>
#include <system_error>
#include <thread>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace fenxiang {
namespace app {

namespace {

constexpr wchar_t kDeclinedMarkerName[] = L"service_install_declined.flag";
constexpr DWORD kInstallerWaitTimeoutMs = 120000;
constexpr int kRunningPollAttempts = 50;
constexpr DWORD kRunningPollIntervalMs = 200;

std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string wide_to_utf8(std::wstring_view w) {
    if (w.empty()) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                        nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr,
                          nullptr);
    return s;
}

std::wstring current_exe_path() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        const DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return {};
        if (len < buf.size()) {
            buf.resize(len);
            return buf;
        }
        buf.resize(buf.size() * 2);
    }
}

std::filesystem::path marker_path(const std::string& data_dir) {
    return std::filesystem::path(utf8_to_wide(data_dir)) / kDeclinedMarkerName;
}

bool marker_exists(const std::filesystem::path& path) {
    std::error_code ec;
    return std::filesystem::exists(path, ec);
}

void write_marker(const std::filesystem::path& path, const char* reason) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    HANDLE h = ::CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    const std::string text = reason ? std::string(reason) : std::string("skipped");
    DWORD written = 0;
    (void)::WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    ::CloseHandle(h);
}

void clear_marker(const std::filesystem::path& path) {
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

bool is_process_elevated() {
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const bool ok =
        ::GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) != 0;
    ::CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

struct AttemptResult {
    enum class Kind {
        Ok,
        Declined,
        Failed,
    };
    Kind kind = Kind::Failed;
    std::string detail;
};

struct CoInitScope {
    HRESULT hr = E_FAIL;
    CoInitScope() { hr = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE); }
    ~CoInitScope() {
        if (SUCCEEDED(hr)) ::CoUninitialize();
    }
    CoInitScope(const CoInitScope&) = delete;
    CoInitScope& operator=(const CoInitScope&) = delete;
};

AttemptResult run_installer_direct(const std::string& exe_utf8) {
    try {
        fenxiang::service::ServiceInstaller::install_and_start(exe_utf8, true);
        return {AttemptResult::Kind::Ok, {}};
    } catch (const std::exception& ex) {
        return {AttemptResult::Kind::Failed, ex.what()};
    }
}

AttemptResult run_helper_via_uac(const std::wstring& exe, const wchar_t* parameters) {
    std::wstring working_dir;
    const auto slash = exe.find_last_of(L'\\');
    if (slash != std::wstring::npos) working_dir = exe.substr(0, slash);

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"runas";
    sei.lpFile = exe.c_str();
    sei.lpParameters = parameters;
    sei.lpDirectory = working_dir.empty() ? nullptr : working_dir.c_str();
    sei.nShow = SW_HIDE;

    if (!::ShellExecuteExW(&sei) || sei.hProcess == nullptr) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_CANCELLED) {
            return {AttemptResult::Kind::Declined, "administrator permission declined"};
        }
        return {AttemptResult::Kind::Failed,
                "ShellExecuteEx(runas) failed, Win32 error " + std::to_string(err)};
    }

    const DWORD wait = ::WaitForSingleObject(sei.hProcess, kInstallerWaitTimeoutMs);
    DWORD exit_code = 1;
    bool got_exit_code = false;
    if (wait == WAIT_OBJECT_0) {
        got_exit_code = ::GetExitCodeProcess(sei.hProcess, &exit_code) != 0;
    }
    ::CloseHandle(sei.hProcess);

    if (wait == WAIT_TIMEOUT) {
        return {AttemptResult::Kind::Failed, "elevated helper timed out"};
    }
    if (!got_exit_code || exit_code != 0) {
        return {AttemptResult::Kind::Failed,
                "elevated helper exited with code " + std::to_string(exit_code)};
    }
    return {AttemptResult::Kind::Ok, {}};
}

bool wait_for_service_running() {
    for (int i = 0; i < kRunningPollAttempts; ++i) {
        try {
            const auto state = fenxiang::service::ServiceInstaller::query_state();
            if (state == fenxiang::service::ServiceState::Running) return true;
            if (state == fenxiang::service::ServiceState::NotInstalled) return false;
        } catch (...) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(kRunningPollIntervalMs));
    }
    return false;
}

}  // namespace

ServiceBootstrapOutcome ensure_background_service(const std::string& data_dir, bool force) {
    using fenxiang::service::ServiceInstaller;
    using fenxiang::service::ServiceState;

    CoInitScope com;

    ServiceState state = ServiceState::NotInstalled;
    try {
        state = ServiceInstaller::query_state();
    } catch (const std::exception& ex) {
        return {ServiceBootstrapResult::Failed, ex.what()};
    }
    if (state == ServiceState::Running && !force) {
        return {ServiceBootstrapResult::AlreadyRunning, {}};
    }

    const auto marker = marker_path(data_dir);
    if (!force && marker_exists(marker)) {
        return {ServiceBootstrapResult::Declined, "previous attempt skipped"};
    }

    const std::wstring exe = current_exe_path();
    if (exe.empty()) {
        return {ServiceBootstrapResult::Failed, "unable to resolve executable path"};
    }

    fenxiang::service::startup_log_write("service_bootstrap_attempt");
    AttemptResult attempt;
    if (is_process_elevated()) {
        attempt = run_installer_direct(wide_to_utf8(exe));
    } else {
        attempt = run_helper_via_uac(exe, L"--install-service");
    }

    if (attempt.kind == AttemptResult::Kind::Declined) {
        write_marker(marker, "declined");
        fenxiang::service::startup_log_write("service_bootstrap_declined");
        return {ServiceBootstrapResult::Declined, attempt.detail};
    }
    if (attempt.kind == AttemptResult::Kind::Failed) {
        write_marker(marker, "failed");
        fenxiang::service::startup_log_write("service_bootstrap_failed");
        return {ServiceBootstrapResult::Failed, attempt.detail};
    }
    if (!wait_for_service_running()) {
        write_marker(marker, "not-running");
        fenxiang::service::startup_log_write("service_bootstrap_not_running");
        return {ServiceBootstrapResult::Failed, "service did not reach Running state"};
    }

    clear_marker(marker);
    fenxiang::service::startup_log_write("service_bootstrap_installed");
    return {ServiceBootstrapResult::Installed, {}};
}

ServiceUninstallOutcome uninstall_background_service(const std::string& data_dir) {
    using fenxiang::service::ServiceInstaller;
    using fenxiang::service::ServiceState;

    CoInitScope com;

    ServiceState state = ServiceState::NotInstalled;
    try {
        state = ServiceInstaller::query_state();
    } catch (const std::exception& ex) {
        return {false, false, ex.what()};
    }

    if (state != ServiceState::NotInstalled) {
        const std::wstring exe = current_exe_path();
        if (exe.empty()) {
            return {false, false, "unable to resolve executable path"};
        }

        fenxiang::service::startup_log_write("service_uninstall_attempt");
        AttemptResult attempt;
        if (is_process_elevated()) {
            try {
                ServiceInstaller::stop_and_uninstall();
                attempt.kind = AttemptResult::Kind::Ok;
            } catch (const std::exception& ex) {
                attempt = {AttemptResult::Kind::Failed, ex.what()};
            }
        } else {
            attempt = run_helper_via_uac(exe, L"--uninstall-service");
        }

        if (attempt.kind == AttemptResult::Kind::Declined) {
            fenxiang::service::startup_log_write("service_uninstall_declined");
            return {false, true, attempt.detail};
        }
        if (attempt.kind == AttemptResult::Kind::Failed) {
            fenxiang::service::startup_log_write("service_uninstall_failed");
            return {false, false, attempt.detail};
        }

        // The helper exit code alone is not proof: verify the SCM entry is gone.
        try {
            state = ServiceInstaller::query_state();
        } catch (...) {
            state = ServiceState::NotInstalled;
        }
        if (state != ServiceState::NotInstalled) {
            fenxiang::service::startup_log_write("service_uninstall_incomplete");
            return {false, false, "service registration still present after uninstall"};
        }
    }

    // The user asked for the service to be gone: do not prompt for admin rights
    // on the next launch. Re-installing from the settings window uses force=true
    // and ignores this marker.
    write_marker(marker_path(data_dir), "uninstalled");
    fenxiang::service::startup_log_write("service_uninstalled");
    return {true, false, {}};
}

std::string service_bootstrap_banner(const ServiceBootstrapOutcome& outcome) {
    switch (outcome.result) {
    case ServiceBootstrapResult::Declined:
        return "后台服务未就绪：蓝牙发现、通信共享和防火墙规则不可用；"
               "点击「安装服务」并允许管理员权限可恢复全部功能。";
    case ServiceBootstrapResult::Failed: {
        std::string detail = outcome.detail;
        if (detail.size() > 80) detail.resize(80);
        return "后台服务安装失败（" + detail + "），功能受限；可点击「安装服务」重试。";
    }
    default:
        return {};
    }
}

}  // namespace app
}  // namespace fenxiang
