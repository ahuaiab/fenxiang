#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winerror.h>
#include <winsvc.h>

#include "fenxiang/service/service_installer.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace fenxiang {
namespace service {

namespace {

namespace fs = std::filesystem;

constexpr const char* FIREWALL_RULE_NAME = "Fenxiang";
constexpr const char* LAN_FIREWALL_RULE_NAME = "Fenxiang LAN 5684";
constexpr auto STOP_TIMEOUT = std::chrono::seconds(10);
constexpr DWORD kErrorServiceCannotAcceptControl = 1061;

std::wstring wide_from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string utf8_from_wide(const std::wstring& w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                  nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr,
                          nullptr);
    return out;
}

std::string trim_copy(const std::string& s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) b++;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) e--;
    return s.substr(b, e - b);
}

bool eq_ignore_ascii_case(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); i++) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

struct ScHandle {
    SC_HANDLE handle = nullptr;

    ScHandle() = default;
    explicit ScHandle(SC_HANDLE h) : handle(h) {}
    ~ScHandle() {
        if (handle != nullptr) {
            ::CloseServiceHandle(handle);
        }
    }

    ScHandle(const ScHandle&) = delete;
    ScHandle& operator=(const ScHandle&) = delete;
    ScHandle(ScHandle&& other) noexcept : handle(other.handle) { other.handle = nullptr; }
    ScHandle& operator=(ScHandle&& other) noexcept {
        if (this != &other) {
            if (handle != nullptr) ::CloseServiceHandle(handle);
            handle = other.handle;
            other.handle = nullptr;
        }
        return *this;
    }

    bool valid() const noexcept { return handle != nullptr; }
};

InstallerError win_error(DWORD code, const std::string& message) {
    return InstallerError(InstallerError::Kind::Win32,
                          message + " (win32 error " + std::to_string(code) + ")",
                          static_cast<uint32_t>(code));
}

ScHandle open_scm(DWORD access) {
    SC_HANDLE h = ::OpenSCManagerW(nullptr, nullptr, access);
    if (h == nullptr) {
        throw win_error(
            ::GetLastError(),
            "OpenSCManagerW failed; administrator rights are required for service installation.");
    }
    return ScHandle(h);
}

SC_HANDLE open_service_raw(SC_HANDLE scm, const char* service_name, DWORD access, DWORD& out_err) {
    std::wstring name_w = wide_from_utf8(service_name);
    SC_HANDLE h = ::OpenServiceW(scm, name_w.c_str(), access);
    if (h == nullptr) {
        out_err = ::GetLastError();
    } else {
        out_err = 0;
    }
    return h;
}

std::string normalize_executable_path(const std::string& exe_path) {
    if (trim_copy(exe_path).empty()) {
        throw InstallerError(InstallerError::Kind::InvalidArgument,
                             "The service executable path is not valid.");
    }
    std::error_code ec;
    fs::path full = fs::absolute(fs::path(wide_from_utf8(exe_path)), ec);
    if (ec) {
        throw InstallerError(InstallerError::Kind::InvalidArgument,
                             "The service executable path is not valid.");
    }
    std::string full_utf8 = utf8_from_wide(full.lexically_normal().wstring());
    if (!fs::is_regular_file(full, ec) || ec) {
        throw InstallerError(InstallerError::Kind::FileNotFound, full_utf8);
    }
    return full_utf8;
}

SERVICE_STATUS_PROCESS query_status_handle(SC_HANDLE service) {
    SERVICE_STATUS_PROCESS status{};
    DWORD bytes_needed = 0;
    if (!::QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                                reinterpret_cast<LPBYTE>(&status), sizeof(status),
                                &bytes_needed)) {
        throw win_error(::GetLastError(),
                        std::string("QueryServiceStatusEx failed for service '") +
                            ServiceInstaller::SERVICE_NAME + "'.");
    }
    return status;
}

std::optional<std::string> query_binary_path_handle(SC_HANDLE service) {
    DWORD needed = 0;
    (void)::QueryServiceConfigW(service, nullptr, 0, &needed);
    if (needed == 0) {
        return std::nullopt;
    }
    std::vector<uint64_t> buffer((static_cast<std::size_t>(needed) + 7) / 8 + 1, 0);
    auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
    if (!::QueryServiceConfigW(service, cfg, needed, &needed)) {
        throw win_error(::GetLastError(),
                        std::string("QueryServiceConfigW failed for service '") +
                            ServiceInstaller::SERVICE_NAME + "'.");
    }
    if (cfg->lpBinaryPathName == nullptr) {
        return std::nullopt;
    }
    return ServiceInstaller::parse_executable_path_from_binary_path(
        utf8_from_wide(cfg->lpBinaryPathName));
}

void stop_and_wait(SC_HANDLE service, std::chrono::seconds timeout) {
    SERVICE_STATUS_PROCESS status = query_status_handle(service);
    if (status.dwCurrentState == SERVICE_STOPPED) {
        return;
    }

    auto started = std::chrono::steady_clock::now();
    bool control_sent = false;
    while (std::chrono::steady_clock::now() - started < timeout) {
        status = query_status_handle(service);
        if (status.dwCurrentState == SERVICE_STOPPED) {
            return;
        }
        if (!control_sent && status.dwCurrentState != SERVICE_STOP_PENDING) {
            SERVICE_STATUS control_status{};
            if (::ControlService(service, SERVICE_CONTROL_STOP, &control_status)) {
                control_sent = true;
            } else {
                DWORD code = ::GetLastError();
                if (code == ERROR_SERVICE_NOT_ACTIVE) {
                    return;
                }
                if (code != kErrorServiceCannotAcceptControl) {
                    throw win_error(code,
                                    std::string("Unable to stop service '") +
                                        ServiceInstaller::SERVICE_NAME + "'.");
                }
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    throw InstallerError(InstallerError::Kind::Timeout,
                         std::string("Service '") + ServiceInstaller::SERVICE_NAME +
                             "' did not stop within " + std::to_string(timeout.count()) +
                             " seconds.");
}

bool run_netsh(const std::string& arguments) {
    wchar_t sys_dir[MAX_PATH + 1]{};
    UINT len = ::GetSystemDirectoryW(sys_dir, MAX_PATH + 1);
    std::wstring netsh_path = (len > 0 && len <= MAX_PATH)
                                  ? (std::wstring(sys_dir, len) + L"\\netsh.exe")
                                  : L"C:\\Windows\\System32\\netsh.exe";

    std::wstring cmdline = L"\"" + netsh_path + L"\" " + wide_from_utf8(arguments);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!::CreateProcessW(netsh_path.c_str(), cmdline.data(), nullptr, nullptr, FALSE,
                          CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return false;
    }

    DWORD wait_rc = ::WaitForSingleObject(pi.hProcess, 5000);
    bool ok = false;
    if (wait_rc == WAIT_OBJECT_0) {
        DWORD exit_code = 1;
        if (::GetExitCodeProcess(pi.hProcess, &exit_code)) {
            ok = (exit_code == 0);
        }
    } else {
        (void)::TerminateProcess(pi.hProcess, 1);
    }
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    return ok;
}

void remove_firewall_rules() {
    (void)run_netsh(std::string("advfirewall firewall delete rule name=\"") +
                    FIREWALL_RULE_NAME + "\"");
    (void)run_netsh(std::string("advfirewall firewall delete rule name=\"") +
                    LAN_FIREWALL_RULE_NAME + "\"");
}

}  // namespace

ServiceState map_service_state(uint32_t current_state) noexcept {
    switch (current_state) {
        case 1:
            return ServiceState::Stopped;
        case 2:
            return ServiceState::StartPending;
        case 3:
            return ServiceState::StopPending;
        case 4:
            return ServiceState::Running;
        case 5:
            return ServiceState::StartPending;
        case 6:
            return ServiceState::StopPending;
        case 7:
            return ServiceState::Stopped;
        default:
            return ServiceState::Stopped;
    }
}

InstallerError::InstallerError(Kind kind, const std::string& message,
                               std::optional<uint32_t> win32_code)
    : std::runtime_error(message), kind_(kind), win32_code_(win32_code) {}

void ServiceInstaller::install_and_start(const std::string& exe_path, bool restart_if_running) {
    std::string executable_path = normalize_executable_path(exe_path);
    std::string binary_path = build_service_binary_path(executable_path);

    ScHandle scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);

    DWORD open_err = 0;
    SC_HANDLE existing_raw = open_service_raw(
        scm.handle, SERVICE_NAME,
        SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS |
            SERVICE_QUERY_CONFIG,
        open_err);

    ScHandle service;
    bool was_existing = false;
    if (existing_raw != nullptr) {
        service = ScHandle(existing_raw);
        was_existing = true;
    } else if (open_err == ERROR_SERVICE_DOES_NOT_EXIST) {
        std::wstring svc_w = wide_from_utf8(SERVICE_NAME);
        std::wstring disp_w = wide_from_utf8(DISPLAY_NAME);
        std::wstring bin_w = wide_from_utf8(binary_path);
        std::wstring acct_w = wide_from_utf8(ACCOUNT_NAME);
        SC_HANDLE created = ::CreateServiceW(
            scm.handle, svc_w.c_str(), disp_w.c_str(),
            SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS,
            SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, bin_w.c_str(),
            nullptr, nullptr, nullptr, acct_w.c_str(), nullptr);
        if (created == nullptr) {
            throw win_error(::GetLastError(),
                            std::string("Unable to create service '") + SERVICE_NAME + "'.");
        }
        service = ScHandle(created);
    } else {
        throw win_error(open_err,
                        std::string("Unable to open service '") + SERVICE_NAME + "'.");
    }

    if (was_existing) {
        std::optional<std::string> existing_path = query_binary_path_handle(service.handle);
        bool path_changed = existing_path.has_value() && !trim_copy(*existing_path).empty() &&
                            !eq_ignore_ascii_case(*existing_path, executable_path);
        if (restart_if_running || path_changed) {
            stop_and_wait(service.handle, STOP_TIMEOUT);
        }

        std::wstring disp_w = wide_from_utf8(DISPLAY_NAME);
        std::wstring bin_w = wide_from_utf8(binary_path);
        std::wstring acct_w = wide_from_utf8(ACCOUNT_NAME);
        if (!::ChangeServiceConfigW(service.handle, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                    SERVICE_ERROR_NORMAL, bin_w.c_str(), nullptr, nullptr, nullptr,
                                    acct_w.c_str(), nullptr, disp_w.c_str())) {
            throw win_error(::GetLastError(),
                            std::string("Unable to update service '") + SERVICE_NAME + "'.");
        }
    }

    (void)ensure_firewall_rules(executable_path);

    if (!::StartServiceW(service.handle, 0, nullptr)) {
        DWORD code = ::GetLastError();
        if (code != ERROR_SERVICE_ALREADY_RUNNING) {
            throw win_error(code, std::string("Unable to start service '") + SERVICE_NAME + "'.");
        }
    }
}

void ServiceInstaller::stop_and_uninstall() {
    ScHandle scm = open_scm(SC_MANAGER_CONNECT);
    DWORD open_err = 0;
    // DeleteService requires DELETE access on the handle, so ask for it when
    // opening; otherwise the stop succeeds but DeleteService fails with
    // ERROR_ACCESS_DENIED and the registration is left behind.
    SC_HANDLE raw = open_service_raw(scm.handle, SERVICE_NAME,
                                     SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE, open_err);
    if (raw == nullptr) {
        if (open_err == ERROR_SERVICE_DOES_NOT_EXIST) {
            return;
        }
        throw win_error(open_err, std::string("Unable to open service '") + SERVICE_NAME +
                                      "' for removal.");
    }
    ScHandle service(raw);
    stop_and_wait(service.handle, STOP_TIMEOUT);

    if (!::DeleteService(service.handle)) {
        DWORD code = ::GetLastError();
        if (code != ERROR_SERVICE_MARKED_FOR_DELETE && code != ERROR_SERVICE_DOES_NOT_EXIST) {
            throw win_error(code,
                            std::string("Unable to delete service '") + SERVICE_NAME + "'.");
        }
    }
    remove_firewall_rules();
}

bool ServiceInstaller::ensure_firewall_rules(const std::optional<std::string>& executable_path) {
    if (!executable_path.has_value()) {
        return false;
    }
    const std::string& path = *executable_path;
    std::error_code ec;
    if (trim_copy(path).empty() || !fs::is_regular_file(fs::path(wide_from_utf8(path)), ec) || ec) {
        return false;
    }

    remove_firewall_rules();
    bool ok = true;
    for (const std::string& cmd : build_firewall_add_commands(path)) {
        if (!run_netsh(cmd)) {
            ok = false;
        }
    }
    return ok;
}

ServiceState ServiceInstaller::query_state() {
    ScHandle scm = open_scm(SC_MANAGER_CONNECT);
    DWORD open_err = 0;
    SC_HANDLE raw = open_service_raw(scm.handle, SERVICE_NAME, SERVICE_QUERY_STATUS, open_err);
    if (raw == nullptr) {
        if (open_err == ERROR_SERVICE_DOES_NOT_EXIST) {
            return ServiceState::NotInstalled;
        }
        throw win_error(open_err,
                        std::string("Unable to query service '") + SERVICE_NAME + "'.");
    }
    ScHandle service(raw);
    SERVICE_STATUS_PROCESS status = query_status_handle(service.handle);
    return map_service_state(status.dwCurrentState);
}

std::optional<std::string> ServiceInstaller::query_binary_path() {
    try {
        ScHandle scm = open_scm(SC_MANAGER_CONNECT);
        DWORD open_err = 0;
        SC_HANDLE raw =
            open_service_raw(scm.handle, SERVICE_NAME, SERVICE_QUERY_CONFIG, open_err);
        if (raw == nullptr) {
            return std::nullopt;
        }
        ScHandle service(raw);
        return query_binary_path_handle(service.handle);
    } catch (...) {
        return std::nullopt;
    }
}

void ServiceInstaller::stop_if_running() {
    ScHandle scm = open_scm(SC_MANAGER_CONNECT);
    DWORD open_err = 0;
    SC_HANDLE raw =
        open_service_raw(scm.handle, SERVICE_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS, open_err);
    if (raw == nullptr) {
        if (open_err == ERROR_SERVICE_DOES_NOT_EXIST) {
            return;
        }
        throw win_error(open_err,
                        std::string("Unable to open service '") + SERVICE_NAME + "' to stop.");
    }
    ScHandle service(raw);
    stop_and_wait(service.handle, STOP_TIMEOUT);
}

std::optional<std::string> ServiceInstaller::parse_executable_path_from_binary_path(
    const std::optional<std::string>& binary_path_name) {
    if (!binary_path_name.has_value()) {
        return std::nullopt;
    }
    const std::string& raw = *binary_path_name;
    if (trim_copy(raw).empty()) {
        return std::nullopt;
    }

    std::size_t start = 0;
    while (start < raw.size() && std::isspace(static_cast<unsigned char>(raw[start]))) {
        start++;
    }
    std::string trimmed = raw.substr(start);
    std::string candidate;
    if (!trimmed.empty() && trimmed[0] == '"') {
        std::size_t end_quote = trimmed.find('"', 1);
        candidate = (end_quote == std::string::npos) ? trimmed.substr(1)
                                                     : trimmed.substr(1, end_quote - 1);
    } else {
        std::size_t space = trimmed.find_first_of(" \t");
        candidate = (space == std::string::npos) ? trimmed : trimmed.substr(0, space);
    }

    if (candidate.empty() || candidate == "\"\"") {
        return std::nullopt;
    }

    std::error_code ec;
    fs::path full = fs::absolute(fs::path(wide_from_utf8(candidate)), ec);
    if (!ec) {
        return utf8_from_wide(full.lexically_normal().wstring());
    }
    return candidate;
}

std::string ServiceInstaller::build_service_binary_path(const std::string& executable_path) {
    return "\"" + executable_path + "\" " + SERVICE_ARGUMENT;
}

std::vector<std::string> ServiceInstaller::build_firewall_add_commands(
    const std::string& executable_path) {
    return {
        std::string("advfirewall firewall add rule name=\"") + FIREWALL_RULE_NAME +
            "\" dir=in action=allow program=\"" + executable_path +
            "\" enable=yes profile=any protocol=TCP",
        std::string("advfirewall firewall add rule name=\"") + FIREWALL_RULE_NAME +
            "\" dir=in action=allow program=\"" + executable_path +
            "\" enable=yes profile=any protocol=UDP",
        std::string("advfirewall firewall add rule name=\"") + LAN_FIREWALL_RULE_NAME +
            "\" dir=in action=allow enable=yes profile=any protocol=UDP localport=5684",
        std::string("advfirewall firewall add rule name=\"") + LAN_FIREWALL_RULE_NAME +
            "\" dir=in action=allow enable=yes profile=any protocol=TCP localport=5684",
    };
}

}  // namespace service
}  // namespace fenxiang
