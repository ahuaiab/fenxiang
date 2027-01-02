#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wtsapi32.h>
#include <userenv.h>
#include <tlhelp32.h>
#include <oleauto.h>
#include <taskschd.h>

#include "fenxiang/service/user_session_notifier.h"

#include "fenxiang/service/service_common.h"

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace fenxiang {
namespace service {

namespace {

namespace fs = std::filesystem;

constexpr DWORD kInvalidSessionId = 0xFFFFFFFFU;
constexpr const wchar_t* NOTIFY_TASK_NAME = L"Fenxiang_Notify";

std::mutex& task_scheduler_gate() {
    static std::mutex m;
    return m;
}

std::mutex& in_process_handler_mutex() {
    static std::mutex m;
    return m;
}

InProcessNotifyCallback& in_process_handler_slot() {
    static InProcessNotifyCallback handler;
    return handler;
}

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

std::string current_exe_utf8() {
    std::vector<wchar_t> buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return {};
        if (len < buf.size() - 1) {
            return utf8_from_wide(std::wstring(buf.data(), len));
        }
        buf.resize(buf.size() * 2, L'\0');
    }
}

struct WtsMemory {
    void* ptr = nullptr;
    explicit WtsMemory(void* p) : ptr(p) {}
    ~WtsMemory() {
        if (ptr != nullptr) {
            ::WTSFreeMemory(ptr);
        }
    }
    WtsMemory(const WtsMemory&) = delete;
    WtsMemory& operator=(const WtsMemory&) = delete;
};

struct EnvironmentBlock {
    void* ptr = nullptr;
    explicit EnvironmentBlock(void* p) : ptr(p) {}
    ~EnvironmentBlock() {
        if (ptr != nullptr) {
            (void)::DestroyEnvironmentBlock(ptr);
        }
    }
    EnvironmentBlock(const EnvironmentBlock&) = delete;
    EnvironmentBlock& operator=(const EnvironmentBlock&) = delete;
};

struct ComGuard {
    bool initialized = false;
    bool ok = false;

    ComGuard() {
        HRESULT hr = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(hr)) {
            initialized = true;
            ok = true;
        } else if (hr == RPC_E_CHANGED_MODE) {
            initialized = false;
            ok = true;
        }
    }

    ~ComGuard() {
        if (initialized) {
            ::CoUninitialize();
        }
    }

    ComGuard(const ComGuard&) = delete;
    ComGuard& operator=(const ComGuard&) = delete;
};

template <typename T>
struct ComPtr {
    T* ptr = nullptr;
    ComPtr() = default;
    ~ComPtr() { reset(); }
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;

    void reset() noexcept {
        if (ptr != nullptr) {
            ptr->Release();
            ptr = nullptr;
        }
    }

    T** put() noexcept {
        reset();
        return &ptr;
    }

    T* operator->() const noexcept { return ptr; }
    explicit operator bool() const noexcept { return ptr != nullptr; }
};

struct BStr {
    BSTR raw = nullptr;
    explicit BStr(const std::wstring& s) : raw(::SysAllocString(s.c_str())) {}
    explicit BStr(const wchar_t* s) : raw(::SysAllocString(s)) {}
    ~BStr() {
        if (raw != nullptr) ::SysFreeString(raw);
    }
    BStr(const BStr&) = delete;
    BStr& operator=(const BStr&) = delete;
};

struct VariantGuard {
    VARIANT value{};
    VariantGuard() { ::VariantInit(&value); }
    ~VariantGuard() { (void)::VariantClear(&value); }
    VariantGuard(const VariantGuard&) = delete;
    VariantGuard& operator=(const VariantGuard&) = delete;
};

std::optional<std::string> query_session_string(DWORD session_id, WTS_INFO_CLASS info_class) {
    LPWSTR buffer = nullptr;
    DWORD bytes_returned = 0;
    if (!::WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, info_class, &buffer,
                                       &bytes_returned) ||
        buffer == nullptr) {
        return std::nullopt;
    }
    WtsMemory mem(buffer);
    std::size_t char_count = bytes_returned / sizeof(wchar_t);
    if (char_count == 0) {
        return std::string();
    }
    std::wstring text(buffer, char_count);
    while (!text.empty() && text.back() == L'\0') {
        text.pop_back();
    }
    return utf8_from_wide(text);
}

std::optional<std::string> try_get_interactive_user_name(DWORD session_id) {
    std::optional<std::string> user_name = query_session_string(session_id, WTSUserName);
    if (!user_name.has_value() || user_name->empty()) {
        return std::nullopt;
    }
    std::string domain_name = query_session_string(session_id, WTSDomainName).value_or(std::string());
    return UserSessionNotifier::format_interactive_user(*user_name, domain_name);
}

const char* launch_task_scheduler_com(const std::string& exe_path, const std::string& notify_args,
                                      const std::optional<std::string>& work_dir,
                                      const std::string& interactive_user) {
    ComGuard com;
    if (!com.ok) return "ComInitializeFailed";

    ComPtr<ITaskService> service;
    if (FAILED(::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                  IID_ITaskService, reinterpret_cast<void**>(service.put()))) ||
        !service) {
        return "ServiceActivationFailed";
    }

    VariantGuard empty;
    if (FAILED(service->Connect(empty.value, empty.value, empty.value, empty.value))) {
        return "ServiceConnectFailed";
    }

    ComPtr<ITaskFolder> root_folder;
    BStr root_bstr(L"\\");
    if (FAILED(service->GetFolder(root_bstr.raw, root_folder.put())) || !root_folder) {
        return "RootFolderUnavailable";
    }

    ComPtr<ITaskDefinition> task_definition;
    if (FAILED(service->NewTask(0, task_definition.put())) || !task_definition) {
        return "TaskDefinitionUnavailable";
    }

    ComPtr<IRegistrationInfo> reg_info;
    if (FAILED(task_definition->get_RegistrationInfo(reg_info.put())) || !reg_info) {
        return "TaskDefinitionUnavailable";
    }
    {
        BStr desc(L"Fenxiang notification launcher");
        if (FAILED(reg_info->put_Description(desc.raw))) {
            return "TaskDefinitionUnavailable";
        }
    }

    ComPtr<IPrincipal> principal;
    if (FAILED(task_definition->get_Principal(principal.put())) || !principal) {
        return "TaskDefinitionUnavailable";
    }
    {
        BStr user_bstr(wide_from_utf8(interactive_user));
        if (FAILED(principal->put_UserId(user_bstr.raw)) ||
            FAILED(principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN)) ||
            FAILED(principal->put_RunLevel(TASK_RUNLEVEL_LUA))) {
            return "TaskDefinitionUnavailable";
        }
    }

    ComPtr<ITaskSettings> settings;
    if (FAILED(task_definition->get_Settings(settings.put())) || !settings) {
        return "TaskDefinitionUnavailable";
    }
    {
        BStr limit(L"PT1M");
        if (FAILED(settings->put_Enabled(VARIANT_TRUE)) ||
            FAILED(settings->put_Hidden(VARIANT_TRUE)) ||
            FAILED(settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE)) ||
            FAILED(settings->put_StopIfGoingOnBatteries(VARIANT_FALSE)) ||
            FAILED(settings->put_MultipleInstances(TASK_INSTANCES_PARALLEL)) ||
            FAILED(settings->put_ExecutionTimeLimit(limit.raw))) {
            return "TaskDefinitionUnavailable";
        }
    }

    ComPtr<IActionCollection> actions;
    if (FAILED(task_definition->get_Actions(actions.put())) || !actions) {
        return "TaskDefinitionUnavailable";
    }
    ComPtr<IAction> action;
    if (FAILED(actions->Create(TASK_ACTION_EXEC, action.put())) || !action) {
        return "TaskActionUnavailable";
    }
    ComPtr<IExecAction> exec_action;
    if (FAILED(action->QueryInterface(IID_IExecAction,
                                      reinterpret_cast<void**>(exec_action.put()))) ||
        !exec_action) {
        return "TaskActionUnavailable";
    }
    {
        BStr path_bstr(wide_from_utf8(exe_path));
        BStr args_bstr(wide_from_utf8(notify_args));
        if (FAILED(exec_action->put_Path(path_bstr.raw)) ||
            FAILED(exec_action->put_Arguments(args_bstr.raw))) {
            return "TaskActionUnavailable";
        }
        if (work_dir.has_value() && !work_dir->empty()) {
            BStr dir_bstr(wide_from_utf8(*work_dir));
            if (FAILED(exec_action->put_WorkingDirectory(dir_bstr.raw))) {
                return "TaskActionUnavailable";
            }
        }
    }

    BStr task_name(NOTIFY_TASK_NAME);
    ComPtr<IRegisteredTask> registered;
    if (FAILED(root_folder->RegisterTaskDefinition(
            task_name.raw, task_definition.ptr, TASK_CREATE_OR_UPDATE, empty.value, empty.value,
            TASK_LOGON_INTERACTIVE_TOKEN, empty.value, registered.put())) ||
        !registered) {
        return "RegistrationFailed";
    }

    ComPtr<IRunningTask> running;
    if (FAILED(registered->Run(empty.value, running.put()))) {
        return "RunFailed";
    }
    return nullptr;
}

bool try_launch_via_task_scheduler(const std::string& exe_path, const std::string& notify_args,
                                   const std::optional<std::string>& work_dir) {
    if (exe_path.empty()) {
        startup_log_write("notify_sched_err:NoExecutablePath");
        return false;
    }

    DWORD session_id = ::WTSGetActiveConsoleSessionId();
    std::optional<std::string> interactive_user =
        (session_id == kInvalidSessionId) ? std::nullopt : try_get_interactive_user_name(session_id);
    if (!interactive_user.has_value()) {
        startup_log_write("notify_sched_err:NoInteractiveUser");
        return false;
    }

    std::lock_guard<std::mutex> gate(task_scheduler_gate());
    const char* err_tag =
        launch_task_scheduler_com(exe_path, notify_args, work_dir, *interactive_user);
    if (err_tag == nullptr) {
        startup_log_write("notify_sched_ok");
        return true;
    }
    startup_log_write(std::string("notify_sched_err:") + err_tag);
    return false;
}

std::optional<OwnedHandle> duplicate_process_token(DWORD process_id, DWORD session_id) {
    DWORD process_session = 0;
    if (!::ProcessIdToSessionId(process_id, &process_session) || process_session != session_id) {
        return std::nullopt;
    }

    auto process =
        OwnedHandle::from_raw(::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, process_id));
    if (!process.has_value()) {
        return std::nullopt;
    }

    HANDLE token_raw = nullptr;
    if (!::OpenProcessToken(process->raw(), TOKEN_DUPLICATE | TOKEN_QUERY, &token_raw)) {
        return std::nullopt;
    }
    auto process_token = OwnedHandle::from_raw(token_raw);
    if (!process_token.has_value()) {
        return std::nullopt;
    }

    HANDLE duplicated = nullptr;
    if (!::DuplicateTokenEx(process_token->raw(), MAXIMUM_ALLOWED, nullptr,
                             SecurityImpersonation, TokenPrimary, &duplicated)) {
        return std::nullopt;
    }
    return OwnedHandle::from_raw(duplicated);
}

std::optional<OwnedHandle> try_get_shell_token(DWORD session_id) {
    auto snapshot = OwnedHandle::from_raw(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot.has_value()) {
        return std::nullopt;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!::Process32FirstW(snapshot->raw(), &entry)) {
        return std::nullopt;
    }

    for (;;) {
        std::string name = utf8_from_wide(std::wstring(entry.szExeFile));
        if (eq_ignore_ascii_case(name, "explorer.exe") || eq_ignore_ascii_case(name, "explorer")) {
            if (auto token = duplicate_process_token(entry.th32ProcessID, session_id)) {
                return token;
            }
        }
        if (!::Process32NextW(snapshot->raw(), &entry)) {
            break;
        }
    }
    return std::nullopt;
}

std::optional<OwnedHandle> resolve_interactive_token(const OwnedHandle& user_token) {
    int32_t elevation_type = 0;
    DWORD returned = 0;
    BOOL elevation_ok = ::GetTokenInformation(user_token.raw(), TokenElevationType,
                                              &elevation_type, sizeof(elevation_type), &returned);

    std::optional<OwnedHandle> linked_token;
    if (elevation_ok && elevation_type == TokenElevationTypeFull) {
        HANDLE linked_raw = nullptr;
        if (::GetTokenInformation(user_token.raw(), TokenLinkedToken, &linked_raw,
                                  sizeof(linked_raw), &returned)) {
            linked_token = OwnedHandle::from_raw(linked_raw);
        }
    }

    HANDLE source = linked_token.has_value() ? linked_token->raw() : user_token.raw();
    HANDLE primary_token = nullptr;
    if (!::DuplicateTokenEx(source, MAXIMUM_ALLOWED, nullptr, SecurityIdentification, TokenPrimary,
                             &primary_token)) {
        return std::nullopt;
    }
    return OwnedHandle::from_raw(primary_token);
}

}  // namespace

// ---------------------------------------------------------------------------
// OwnedHandle
// ---------------------------------------------------------------------------

OwnedHandle::~OwnedHandle() {
    reset();
}

OwnedHandle::OwnedHandle(OwnedHandle&& other) noexcept : handle_(other.handle_) {
    other.handle_ = nullptr;
}

OwnedHandle& OwnedHandle::operator=(OwnedHandle&& other) noexcept {
    if (this != &other) {
        reset();
        handle_ = other.handle_;
        other.handle_ = nullptr;
    }
    return *this;
}

std::optional<OwnedHandle> OwnedHandle::from_raw(void* handle) noexcept {
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }
    return OwnedHandle(handle);
}

void OwnedHandle::reset() noexcept {
    if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
        (void)::CloseHandle(handle_);
    }
    handle_ = nullptr;
}

// ---------------------------------------------------------------------------
// UserSessionNotifier
// ---------------------------------------------------------------------------

void UserSessionNotifier::set_in_process_handler(InProcessNotifyCallback handler) {
    std::lock_guard<std::mutex> lk(in_process_handler_mutex());
    in_process_handler_slot() = std::move(handler);
}

void UserSessionNotifier::try_notify(const std::string& title, const std::string& body,
                                     const std::optional<std::string>& open_directory,
                                     bool persistent) {
    try {
        std::thread([title, body, open_directory, persistent]() {
            try_notify_core(title, body, open_directory, persistent);
        }).detach();
    } catch (...) {
        startup_log_write("notify_ex:spawn");
    }
}

void UserSessionNotifier::try_notify_core(const std::string& title, const std::string& body,
                                          const std::optional<std::string>& open_directory,
                                          bool persistent) noexcept {
    try {
        InProcessNotifyCallback handler;
        {
            std::lock_guard<std::mutex> lk(in_process_handler_mutex());
            handler = in_process_handler_slot();
        }
        if (handler) {
            (void)handler(title, body, open_directory, persistent);
            return;
        }

        std::string exe_path = current_exe_utf8();
        std::optional<std::string> work_dir;
        if (!exe_path.empty()) {
            fs::path p(wide_from_utf8(exe_path));
            if (p.has_parent_path()) {
                work_dir = utf8_from_wide(p.parent_path().wstring());
            }
        }

        std::string notify_args = build_notify_args(title, body, open_directory, persistent);
        if (try_launch_via_task_scheduler(exe_path, notify_args, work_dir)) {
            return;
        }

        DWORD session_id = ::WTSGetActiveConsoleSessionId();
        if (session_id == kInvalidSessionId) {
            startup_log_write("notify_no_session");
            return;
        }

        std::optional<OwnedHandle> user_token = try_get_shell_token(session_id);
        if (!user_token.has_value()) {
            HANDLE raw = nullptr;
            if (!::WTSQueryUserToken(session_id, &raw)) {
                startup_log_write("notify_token_err:" + std::to_string(::GetLastError()));
                return;
            }
            user_token = OwnedHandle::from_raw(raw);
            if (!user_token.has_value()) {
                startup_log_write("notify_token_err:0");
                return;
            }
        }

        std::optional<OwnedHandle> launch_token = resolve_interactive_token(*user_token);
        HANDLE launch_token_raw =
            launch_token.has_value() ? launch_token->raw() : user_token->raw();

        void* env_ptr = nullptr;
        if (!::CreateEnvironmentBlock(&env_ptr, launch_token_raw, FALSE)) {
            startup_log_write("notify_env_err:" + std::to_string(::GetLastError()));
            return;
        }
        if (env_ptr == nullptr) {
            startup_log_write("notify_env_err:0");
            return;
        }
        EnvironmentBlock env(env_ptr);

        std::wstring command_line =
            wide_from_utf8("\"" + exe_path + "\" " + notify_args);
        std::wstring desktop = L"winsta0\\default";
        std::wstring work_dir_wide =
            work_dir.has_value() ? wide_from_utf8(*work_dir) : std::wstring();

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.lpDesktop = desktop.data();
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWNOACTIVATE;

        PROCESS_INFORMATION pi{};
        LPCWSTR current_dir =
            work_dir.has_value() ? work_dir_wide.c_str() : nullptr;

        if (!::CreateProcessAsUserW(
                launch_token_raw, nullptr, command_line.data(), nullptr, nullptr, FALSE,
                CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, env.ptr, current_dir, &si, &pi)) {
            startup_log_write("notify_spawn_err:" + std::to_string(::GetLastError()));
            return;
        }

        (void)OwnedHandle::from_raw(pi.hProcess);
        (void)OwnedHandle::from_raw(pi.hThread);
        startup_log_write("notify_spawn_ok");
    } catch (...) {
        startup_log_write("notify_ex:panic");
    }
}

std::string UserSessionNotifier::escape_argument(const std::string& value) {
    std::string escaped;
    escaped.reserve(value.size() + 4);
    for (char c : value) {
        if (c == '"') {
            escaped += "\\\"";
        } else {
            escaped.push_back(c);
        }
    }
    if (!escaped.empty() && escaped.back() == '\\') {
        escaped.push_back('\\');
    }
    return escaped;
}

std::string UserSessionNotifier::build_notify_args(
    const std::string& title, const std::string& body,
    const std::optional<std::string>& open_directory, bool persistent) {
    std::string args = "--notify --title \"" + escape_argument(title) + "\" --body \"" +
                       escape_argument(body) + "\"";
    if (open_directory.has_value() && !open_directory->empty()) {
        args += " --open \"" + escape_argument(*open_directory) + "\"";
    }
    if (persistent) {
        args += " --persistent";
    }
    return args;
}

std::string UserSessionNotifier::format_interactive_user(const std::string& user_name,
                                                         const std::string& domain_name) {
    if (domain_name.empty()) {
        return user_name;
    }
    return domain_name + "\\" + user_name;
}

}  // namespace service
}  // namespace fenxiang
