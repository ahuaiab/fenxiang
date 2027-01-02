#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <oleauto.h>
#include <taskschd.h>

#include "fenxiang/service/task_autostart.h"

#include "fenxiang/service/service_common.h"
#include "fenxiang/startup.h"

#include <cctype>
#include <cstdio>
#include <filesystem>
#include <string>

namespace fenxiang {
namespace service {

namespace {

namespace fs = std::filesystem;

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

std::string format_hr(HRESULT hr) {
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "0x%08X", static_cast<unsigned int>(hr));
    return std::string(buf);
}

struct ComGuard {
    bool should_uninitialize = false;

    ComGuard() {
        HRESULT hr = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(hr)) {
            should_uninitialize = true;
        } else if (hr == RPC_E_CHANGED_MODE) {
            should_uninitialize = false;
        } else {
            throw ServiceEngineError::internal("CoInitializeEx failed: " + format_hr(hr));
        }
    }

    ~ComGuard() {
        if (should_uninitialize) {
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
    ComPtr(ComPtr&& other) noexcept : ptr(other.ptr) { other.ptr = nullptr; }
    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            reset();
            ptr = other.ptr;
            other.ptr = nullptr;
        }
        return *this;
    }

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
        if (raw != nullptr) {
            ::SysFreeString(raw);
        }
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

void connect_root_folder(ComPtr<ITaskService>& service, ComPtr<ITaskFolder>& root) {
    HRESULT hr = ::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_ITaskService, reinterpret_cast<void**>(service.put()));
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("CoCreateInstance TaskScheduler failed: " +
                                           format_hr(hr));
    }

    VariantGuard empty;
    hr = service->Connect(empty.value, empty.value, empty.value, empty.value);
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("ITaskService::Connect failed: " + format_hr(hr));
    }

    BStr root_path(L"\\");
    hr = service->GetFolder(root_path.raw, root.put());
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("ITaskService::GetFolder failed: " + format_hr(hr));
    }
}

bool win_task_is_enabled(const wchar_t* task_name) {
    try {
        ComGuard com;
        ComPtr<ITaskService> service;
        ComPtr<ITaskFolder> root;
        connect_root_folder(service, root);

        ComPtr<IRegisteredTask> task;
        BStr name(task_name);
        if (FAILED(root->GetTask(name.raw, task.put())) || !task) {
            return false;
        }
        VARIANT_BOOL enabled = VARIANT_FALSE;
        if (FAILED(task->get_Enabled(&enabled))) {
            return false;
        }
        return enabled == VARIANT_TRUE;
    } catch (...) {
        return false;
    }
}

void win_task_enable(const wchar_t* task_name, const std::string& exe_path) {
    ComGuard com;
    ComPtr<ITaskService> service;
    ComPtr<ITaskFolder> root;
    connect_root_folder(service, root);

    ComPtr<ITaskDefinition> def;
    HRESULT hr = service->NewTask(0, def.put());
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("NewTask failed: " + format_hr(hr));
    }

    ComPtr<IRegistrationInfo> reg;
    hr = def->get_RegistrationInfo(reg.put());
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("RegistrationInfo failed: " + format_hr(hr));
    }
    {
        BStr desc(L"Fenxiang background file transfer and tray");
        (void)reg->put_Description(desc.raw);
    }

    ComPtr<IPrincipal> principal;
    hr = def->get_Principal(principal.put());
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("Principal failed: " + format_hr(hr));
    }
    hr = principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN);
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("SetLogonType failed: " + format_hr(hr));
    }
    hr = principal->put_RunLevel(TASK_RUNLEVEL_HIGHEST);
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("SetRunLevel failed: " + format_hr(hr));
    }

    ComPtr<ITaskSettings> settings;
    hr = def->get_Settings(settings.put());
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("Settings failed: " + format_hr(hr));
    }
    if (FAILED(hr = settings->put_Enabled(VARIANT_TRUE))) {
        throw ServiceEngineError::internal("SetEnabled failed: " + format_hr(hr));
    }
    if (FAILED(hr = settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE))) {
        throw ServiceEngineError::internal("SetDisallowStartIfOnBatteries failed: " +
                                           format_hr(hr));
    }
    if (FAILED(hr = settings->put_StopIfGoingOnBatteries(VARIANT_FALSE))) {
        throw ServiceEngineError::internal("SetStopIfGoingOnBatteries failed: " + format_hr(hr));
    }
    {
        BStr limit(L"PT0S");
        if (FAILED(hr = settings->put_ExecutionTimeLimit(limit.raw))) {
            throw ServiceEngineError::internal("SetExecutionTimeLimit failed: " + format_hr(hr));
        }
    }
    if (FAILED(hr = settings->put_MultipleInstances(TASK_INSTANCES_IGNORE_NEW))) {
        throw ServiceEngineError::internal("SetMultipleInstances failed: " + format_hr(hr));
    }
    if (FAILED(hr = settings->put_StartWhenAvailable(VARIANT_TRUE))) {
        throw ServiceEngineError::internal("SetStartWhenAvailable failed: " + format_hr(hr));
    }

    ComPtr<ITriggerCollection> triggers;
    hr = def->get_Triggers(triggers.put());
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("Triggers failed: " + format_hr(hr));
    }
    ComPtr<ITrigger> trigger;
    hr = triggers->Create(TASK_TRIGGER_LOGON, trigger.put());
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("Triggers::Create failed: " + format_hr(hr));
    }
    (void)trigger->put_Enabled(VARIANT_TRUE);

    ComPtr<IActionCollection> actions;
    hr = def->get_Actions(actions.put());
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("Actions failed: " + format_hr(hr));
    }
    ComPtr<IAction> action;
    hr = actions->Create(TASK_ACTION_EXEC, action.put());
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("Actions::Create failed: " + format_hr(hr));
    }
    ComPtr<IExecAction> exec;
    hr = action->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(exec.put()));
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("IExecAction cast failed: " + format_hr(hr));
    }
    std::wstring exe_w = wide_from_utf8(exe_path);
    BStr exe_bstr(exe_w);
    if (FAILED(hr = exec->put_Path(exe_bstr.raw))) {
        throw ServiceEngineError::internal("SetPath failed: " + format_hr(hr));
    }
    fs::path p(exe_w);
    if (p.has_parent_path()) {
        std::wstring dir_w = p.parent_path().wstring();
        if (!dir_w.empty()) {
            BStr dir_bstr(dir_w);
            (void)exec->put_WorkingDirectory(dir_bstr.raw);
        }
    }

    BStr name_bstr(task_name);
    VariantGuard empty;
    ComPtr<IRegisteredTask> registered;
    hr = root->RegisterTaskDefinition(name_bstr.raw, def.ptr, TASK_CREATE_OR_UPDATE, empty.value,
                                      empty.value, TASK_LOGON_INTERACTIVE_TOKEN, empty.value,
                                      registered.put());
    if (FAILED(hr)) {
        throw ServiceEngineError::internal("RegisterTaskDefinition failed: " + format_hr(hr));
    }
}

void win_task_delete(const wchar_t* task_name) {
    ComGuard com;
    ComPtr<ITaskService> service;
    ComPtr<ITaskFolder> root;
    connect_root_folder(service, root);

    BStr name_bstr(task_name);
    HRESULT hr = root->DeleteTask(name_bstr.raw, 0);
    if (SUCCEEDED(hr)) {
        return;
    }
    unsigned int code = static_cast<unsigned int>(hr);
    if (code == 0x80070002U || code == 0x80070003U) {
        return;
    }
    throw ServiceEngineError::internal("DeleteTask failed: " + format_hr(hr));
}

}  // namespace

std::string TaskSchedulerAutoStart::validate_executable_path(
    const std::string& executable_path) {
    std::size_t start = 0;
    std::size_t end = executable_path.size();
    while (start < end && std::isspace(static_cast<unsigned char>(executable_path[start]))) {
        start++;
    }
    while (end > start && std::isspace(static_cast<unsigned char>(executable_path[end - 1]))) {
        end--;
    }
    std::string trimmed = executable_path.substr(start, end - start);
    if (trimmed.empty()) {
        throw ServiceEngineError::argument("executablePath must not be blank");
    }

    std::error_code ec;
    fs::path abs = fs::absolute(fs::path(wide_from_utf8(trimmed)), ec);
    if (ec) {
        throw ServiceEngineError::argument("invalid executable path: " + ec.message());
    }
    return utf8_from_wide(abs.lexically_normal().wstring());
}

bool TaskSchedulerAutoStart::is_enabled() {
    return win_task_is_enabled(L"Fenxiang");
}

void TaskSchedulerAutoStart::enable(const std::string& executable_path) {
    std::string exe = validate_executable_path(executable_path);
    win_task_enable(L"Fenxiang", exe);
    try {
        fenxiang::AutoStartManager().disable();
    } catch (...) {
        // Best-effort cleanup of legacy HKCU\...\Run\Fenxiang entry.
    }
}

void TaskSchedulerAutoStart::disable() {
    win_task_delete(L"Fenxiang");
    try {
        fenxiang::AutoStartManager().disable();
    } catch (...) {
        // Best-effort cleanup of legacy HKCU\...\Run\Fenxiang entry.
    }
}

void TaskSchedulerAutoStart::apply(bool enabled, const std::string& executable_path) {
    if (enabled) {
        enable(executable_path);
    } else {
        disable();
    }
}

void TaskSchedulerAutoStart::delete_legacy_notify_task() {
    try {
        win_task_delete(L"Fenxiang_Notify");
    } catch (...) {
        // Best-effort cleanup.
    }
}

}  // namespace service
}  // namespace fenxiang
