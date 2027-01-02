#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>

#include "tray.h"

#include "shell_send_pipe.h"

#include <atomic>
#include <filesystem>
#include <mutex>
#include <thread>

namespace fenxiang {
namespace app {

namespace {

constexpr UINT TRAY_ICON_ID = 1;
constexpr UINT WM_TRAY_ICON = WM_APP + 1;
constexpr UINT MENU_ID_OPEN = 1001;
constexpr UINT MENU_ID_SEND = 1002;
constexpr UINT MENU_ID_MODEM = 1003;
constexpr UINT MENU_ID_EXIT = 1004;
constexpr wchar_t TRAY_CLASS_NAME[] = L"FenxiangTrayWindowClass";
constexpr wchar_t TRAY_WINDOW_TITLE[] = L"Fenxiang";
constexpr wchar_t ACTIVATE_MESSAGE_NAME[] = L"FenxiangActivateSettings";
constexpr wchar_t SINGLE_INSTANCE_MUTEX[] = L"Local\\Fenxiang_SingleInstance";

std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

HICON load_app_icon(bool& owned) {
    owned = false;
    HINSTANCE inst = ::GetModuleHandleW(nullptr);
    HICON res_icon = static_cast<HICON>(
        ::LoadImageW(inst, MAKEINTRESOURCEW(1), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    if (res_icon) {
        owned = true;
        return res_icon;
    }

    wchar_t exe_buf[MAX_PATH] = {};
    DWORD len = ::GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::filesystem::path ico =
            std::filesystem::path(std::wstring(exe_buf, len)).parent_path() / L"Assets" /
            L"app.ico";
        HICON file_icon = static_cast<HICON>(
            ::LoadImageW(nullptr, ico.c_str(), IMAGE_ICON, 16, 16, LR_LOADFROMFILE));
        if (file_icon) {
            owned = true;
            return file_icon;
        }
    }
    return ::LoadIconW(nullptr, IDI_APPLICATION);
}

}  // namespace

ModemMenuAction modem_menu_action(std::string_view state, bool bound) noexcept {
    if (state == "connected" || state == "connecting") {
        return ModemMenuAction::Disconnect;
    }
    if (bound) {
        return ModemMenuAction::Connect;
    }
    return ModemMenuAction::Bind;
}

const char* modem_menu_label(std::string_view state, bool bound) noexcept {
    switch (modem_menu_action(state, bound)) {
        case ModemMenuAction::Disconnect: return "断开通信共享";
        case ModemMenuAction::Connect: return "开启通信共享";
        case ModemMenuAction::Bind: return "通信共享（未绑定）";
    }
    return "通信共享（未绑定）";
}

bool try_activate_existing_instance(const std::optional<std::vector<std::string>>& shell_send_paths) {
    if (shell_send_paths.has_value() && !shell_send_paths->empty()) {
        if (ShellSendPipe::try_deliver(*shell_send_paths, 1000)) {
            return true;
        }
    }
    HWND existing = ::FindWindowW(TRAY_CLASS_NAME, TRAY_WINDOW_TITLE);
    if (!existing) return false;
    UINT msg = ::RegisterWindowMessageW(ACTIVATE_MESSAGE_NAME);
    if (msg != 0) {
        ::PostMessageW(existing, msg, 0, 0);
    }
    return true;
}

// ---------------------------------------------------------------------------
// SingleInstanceGuard
// ---------------------------------------------------------------------------

SingleInstanceGuard::~SingleInstanceGuard() {
    release();
}

SingleInstanceGuard::SingleInstanceGuard(SingleInstanceGuard&& other) noexcept
    : handle_(other.handle_) {
    other.handle_ = nullptr;
}

SingleInstanceGuard& SingleInstanceGuard::operator=(SingleInstanceGuard&& other) noexcept {
    if (this != &other) {
        release();
        handle_ = other.handle_;
        other.handle_ = nullptr;
    }
    return *this;
}

std::optional<SingleInstanceGuard> SingleInstanceGuard::try_acquire() {
    HANDLE h = ::CreateMutexW(nullptr, FALSE, SINGLE_INSTANCE_MUTEX);
    if (!h) return std::nullopt;
    if (::GetLastError() == ERROR_ALREADY_EXISTS) {
        ::CloseHandle(h);
        return std::nullopt;
    }
    return SingleInstanceGuard(h);
}

void SingleInstanceGuard::release() noexcept {
    if (handle_) {
        ::CloseHandle(static_cast<HANDLE>(handle_));
        handle_ = nullptr;
    }
}

// ---------------------------------------------------------------------------
// TrayHost
// ---------------------------------------------------------------------------

struct TrayHost::Impl {
    TrayCallbacks callbacks;
    std::atomic<bool> started{false};
    std::atomic<bool> stopping{false};
    std::thread thread;

    mutable std::mutex hwnd_mutex;
    HWND hwnd = nullptr;
    NOTIFYICONDATAW nid{};
    bool icon_added = false;
    HICON icon = nullptr;
    bool icon_owned = false;
    UINT wm_activate = 0;
    UINT wm_taskbar_created = 0;
    std::wstring tooltip = L"Fenxiang";

    static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA,
                                reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return ::DefWindowProcW(hwnd, msg, wp, lp);
        }
        auto* self = reinterpret_cast<Impl*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (!self) return ::DefWindowProcW(hwnd, msg, wp, lp);

        if (self->wm_activate != 0 && msg == self->wm_activate) {
            if (self->callbacks.on_open_settings) self->callbacks.on_open_settings();
            return 0;
        }
        if (self->wm_taskbar_created != 0 && msg == self->wm_taskbar_created) {
            self->add_or_update_icon();
            return 0;
        }

        switch (msg) {
            case WM_TRAY_ICON:
                if (lp == WM_LBUTTONDBLCLK) {
                    if (self->callbacks.on_open_settings) self->callbacks.on_open_settings();
                    return 0;
                }
                if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                    self->show_context_menu(hwnd);
                    return 0;
                }
                return 0;
            case WM_CLOSE:
                ::DestroyWindow(hwnd);
                return 0;
            case WM_DESTROY:
                self->remove_icon();
                ::PostQuitMessage(0);
                return 0;
            default:
                return ::DefWindowProcW(hwnd, msg, wp, lp);
        }
    }

    void add_or_update_icon() {
        if (!hwnd) return;
        nid.cbSize = sizeof(nid);
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = icon;
        std::wstring tip;
        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            tip = tooltip;
        }
        std::size_t n = std::min<std::size_t>(tip.size(), std::size(nid.szTip) - 1);
        std::copy_n(tip.data(), n, nid.szTip);
        nid.szTip[n] = L'\0';

        if (!icon_added) {
            icon_added = (::Shell_NotifyIconW(NIM_ADD, &nid) != FALSE);
        } else {
            ::Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    void remove_icon() {
        if (icon_added) {
            ::Shell_NotifyIconW(NIM_DELETE, &nid);
            icon_added = false;
        }
    }

    void show_context_menu(HWND wnd) {
        HMENU menu = ::CreatePopupMenu();
        if (!menu) return;

        std::string modem_state = "idle";
        bool modem_bound = false;
        if (callbacks.query_modem_state) {
            auto st = callbacks.query_modem_state();
            modem_state = std::move(st.first);
            modem_bound = st.second;
        }
        const std::wstring modem_text = utf8_to_wide(modem_menu_label(modem_state, modem_bound));

        ::AppendMenuW(menu, MF_STRING, MENU_ID_OPEN, L"打开设置");
        ::AppendMenuW(menu, MF_STRING, MENU_ID_SEND, L"发送文件...");
        ::AppendMenuW(menu, MF_STRING, MENU_ID_MODEM, modem_text.c_str());
        ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        ::AppendMenuW(menu, MF_STRING, MENU_ID_EXIT, L"退出");

        POINT pt{};
        ::GetCursorPos(&pt);
        ::SetForegroundWindow(wnd);
        UINT cmd = static_cast<UINT>(
            ::TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0,
                             wnd, nullptr));
        ::PostMessageW(wnd, WM_NULL, 0, 0);
        ::DestroyMenu(menu);

        switch (cmd) {
            case MENU_ID_OPEN:
                if (callbacks.on_open_settings) callbacks.on_open_settings();
                break;
            case MENU_ID_SEND:
                if (callbacks.on_send_files) callbacks.on_send_files();
                break;
            case MENU_ID_MODEM:
                if (callbacks.on_modem_action) callbacks.on_modem_action();
                break;
            case MENU_ID_EXIT:
                if (callbacks.on_exit) callbacks.on_exit();
                break;
            default: break;
        }
    }

    void run_loop() {
        HINSTANCE inst = ::GetModuleHandleW(nullptr);
        WNDCLASSW wc{};
        wc.lpfnWndProc = &Impl::wnd_proc;
        wc.hInstance = inst;
        wc.lpszClassName = TRAY_CLASS_NAME;
        ::RegisterClassW(&wc);

        wm_activate = ::RegisterWindowMessageW(ACTIVATE_MESSAGE_NAME);
        wm_taskbar_created = ::RegisterWindowMessageW(L"TaskbarCreated");

        HWND wnd = ::CreateWindowExW(0, TRAY_CLASS_NAME, TRAY_WINDOW_TITLE, 0, 0, 0, 0, 0, nullptr,
                                     nullptr, inst, this);
        if (!wnd) return;

        if (wm_activate != 0) {
            ::ChangeWindowMessageFilterEx(wnd, wm_activate, MSGFLT_ALLOW, nullptr);
        }

        icon = load_app_icon(icon_owned);
        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            hwnd = wnd;
        }
        add_or_update_icon();

        MSG msg{};
        while (::GetMessageW(&msg, nullptr, 0, 0) > 0) {
            ::TranslateMessage(&msg);
            ::DispatchMessageW(&msg);
        }

        remove_icon();
        if (icon_owned && icon) {
            ::DestroyIcon(icon);
            icon = nullptr;
            icon_owned = false;
        }
        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            hwnd = nullptr;
        }
    }

    void stop() noexcept {
        if (stopping.exchange(true)) return;
        HWND wnd = nullptr;
        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            wnd = hwnd;
        }
        if (wnd) {
            ::PostMessageW(wnd, WM_CLOSE, 0, 0);
        }
        if (thread.joinable()) {
            thread.join();
        }
    }

    ~Impl() { stop(); }
};

TrayHost::TrayHost(TrayCallbacks callbacks) : impl_(std::make_unique<Impl>()) {
    impl_->callbacks = std::move(callbacks);
}

TrayHost::~TrayHost() = default;

void TrayHost::start() {
    if (!impl_ || impl_->started.exchange(true)) return;
    impl_->thread = std::thread([p = impl_.get()]() { p->run_loop(); });
}

void TrayHost::stop() noexcept {
    if (impl_) impl_->stop();
}

void TrayHost::set_tooltip(const std::string& tip) {
    if (!impl_) return;
    HWND wnd = nullptr;
    {
        std::lock_guard<std::mutex> lk(impl_->hwnd_mutex);
        impl_->tooltip = utf8_to_wide(tip);
        wnd = impl_->hwnd;
    }
    if (wnd) {
        impl_->add_or_update_icon();
    }
}

}  // namespace app
}  // namespace fenxiang
