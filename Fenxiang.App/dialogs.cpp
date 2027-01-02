#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>

#include "dialogs.h"

#include <algorithm>
#include <cmath>
#include <string>
#include <vector>

#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")

namespace fenxiang {
namespace app {

namespace {

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                  nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr,
                          nullptr);
    return s;
}

struct ComInitGuard {
    bool uninit = false;
    ComInitGuard() {
        HRESULT hr = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        uninit = (hr == S_OK || hr == S_FALSE);
    }
    ~ComInitGuard() {
        if (uninit) ::CoUninitialize();
    }
};

bool shell_execute_open(const std::string& target) {
    const std::wstring target_w = utf8_to_wide(target);
    HINSTANCE res =
        ::ShellExecuteW(nullptr, L"open", target_w.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<intptr_t>(res) > 32;
}

struct TextInputDialogState {
    std::wstring prompt;
    std::wstring placeholder;
    std::wstring initial_value;
    int max_length = 0;
    float scale = 1.0f;

    HWND hwnd = nullptr;
    HWND edit_hwnd = nullptr;
    WNDPROC prev_edit_proc = nullptr;
    HWND ok_hwnd = nullptr;
    HWND cancel_hwnd = nullptr;
    HFONT font = nullptr;

    bool accepted = false;
    bool done = false;
    std::wstring result_text;

    static constexpr UINT kCtrlEdit = 101;
    static constexpr UINT kCtrlOk = 102;
    static constexpr UINT kCtrlCancel = 103;
    static constexpr wchar_t kEditStateProp[] = L"FenxiangEditDialogState";

    void collect_and_close(bool ok) {
        accepted = ok;
        if (ok && edit_hwnd) {
            const int len = ::GetWindowTextLengthW(edit_hwnd);
            if (len > 0) {
                std::wstring buf(static_cast<std::size_t>(len) + 1, L'\0');
                ::GetWindowTextW(edit_hwnd, buf.data(), len + 1);
                buf.resize(static_cast<std::size_t>(len));
                result_text = std::move(buf);
            }
        }
        done = true;
        if (hwnd) {
            ::DestroyWindow(hwnd);
        }
    }

    static LRESULT CALLBACK edit_subclass_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
        auto* state = reinterpret_cast<TextInputDialogState*>(::GetPropW(wnd, kEditStateProp));
        if (msg == WM_KEYDOWN && state) {
            if (wp == VK_RETURN) {
                state->collect_and_close(true);
                return 0;
            }
            if (wp == VK_ESCAPE) {
                state->collect_and_close(false);
                return 0;
            }
        }
        WNDPROC orig = state ? state->prev_edit_proc : nullptr;
        return orig ? ::CallWindowProcW(orig, wnd, msg, wp, lp) : ::DefWindowProcW(wnd, msg, wp, lp);
    }

    static LRESULT CALLBACK wnd_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            ::SetWindowLongPtrW(wnd, GWLP_USERDATA,
                                reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return ::DefWindowProcW(wnd, msg, wp, lp);
        }
        auto* state = reinterpret_cast<TextInputDialogState*>(
            ::GetWindowLongPtrW(wnd, GWLP_USERDATA));
        if (!state) return ::DefWindowProcW(wnd, msg, wp, lp);

        switch (msg) {
            case WM_CREATE: {
                state->hwnd = wnd;
                HINSTANCE inst = ::GetModuleHandleW(nullptr);
                auto sc = [&](int v) -> int { return static_cast<int>(std::lround(v * state->scale)); };

                state->font = ::CreateFontW(
                    -sc(14), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                    OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                    DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei UI");

                HWND lbl = ::CreateWindowExW(
                    0, L"STATIC", state->prompt.c_str(),
                    WS_CHILD | WS_VISIBLE | SS_LEFT,
                    sc(18), sc(16), sc(364), sc(36),
                    wnd, nullptr, inst, nullptr);

                state->edit_hwnd = ::CreateWindowExW(
                    WS_EX_CLIENTEDGE, L"EDIT", state->initial_value.c_str(),
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                    sc(18), sc(56), sc(364), sc(26),
                    wnd, reinterpret_cast<HMENU>(static_cast<uintptr_t>(kCtrlEdit)), inst, nullptr);

                state->ok_hwnd = ::CreateWindowExW(
                    0, L"BUTTON", L"确定",
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                    sc(214), sc(98), sc(80), sc(28),
                    wnd, reinterpret_cast<HMENU>(static_cast<uintptr_t>(kCtrlOk)), inst, nullptr);

                state->cancel_hwnd = ::CreateWindowExW(
                    0, L"BUTTON", L"取消",
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                    sc(302), sc(98), sc(80), sc(28),
                    wnd, reinterpret_cast<HMENU>(static_cast<uintptr_t>(kCtrlCancel)), inst, nullptr);

                if (state->font) {
                    if (lbl) ::SendMessageW(lbl, WM_SETFONT, reinterpret_cast<WPARAM>(state->font), TRUE);
                    if (state->edit_hwnd) ::SendMessageW(state->edit_hwnd, WM_SETFONT, reinterpret_cast<WPARAM>(state->font), TRUE);
                    if (state->ok_hwnd) ::SendMessageW(state->ok_hwnd, WM_SETFONT, reinterpret_cast<WPARAM>(state->font), TRUE);
                    if (state->cancel_hwnd) ::SendMessageW(state->cancel_hwnd, WM_SETFONT, reinterpret_cast<WPARAM>(state->font), TRUE);
                }

                if (state->edit_hwnd) {
                    if (!state->placeholder.empty()) {
                        ::SendMessageW(state->edit_hwnd, EM_SETCUEBANNER, TRUE,
                                       reinterpret_cast<LPARAM>(state->placeholder.c_str()));
                    }
                    if (state->max_length > 0) {
                        ::SendMessageW(state->edit_hwnd, EM_SETLIMITTEXT,
                                       static_cast<WPARAM>(state->max_length), 0);
                    }
                    ::SetPropW(state->edit_hwnd, kEditStateProp, state);
                    state->prev_edit_proc = reinterpret_cast<WNDPROC>(::SetWindowLongPtrW(
                        state->edit_hwnd, GWLP_WNDPROC,
                        reinterpret_cast<LONG_PTR>(&TextInputDialogState::edit_subclass_proc)));
                    ::SendMessageW(state->edit_hwnd, EM_SETSEL, 0, -1);
                    ::SetFocus(state->edit_hwnd);
                }
                return 0;
            }
            case WM_COMMAND: {
                const UINT id = LOWORD(wp);
                if (id == kCtrlOk || id == IDOK) {
                    state->collect_and_close(true);
                    return 0;
                }
                if (id == kCtrlCancel || id == IDCANCEL) {
                    state->collect_and_close(false);
                    return 0;
                }
                return 0;
            }
            case WM_CLOSE:
                state->collect_and_close(false);
                return 0;
            case WM_DESTROY:
                if (state->edit_hwnd) {
                    if (state->prev_edit_proc) {
                        ::SetWindowLongPtrW(state->edit_hwnd, GWLP_WNDPROC,
                                            reinterpret_cast<LONG_PTR>(state->prev_edit_proc));
                        state->prev_edit_proc = nullptr;
                    }
                    ::RemovePropW(state->edit_hwnd, kEditStateProp);
                }
                if (state->font) {
                    ::DeleteObject(state->font);
                    state->font = nullptr;
                }
                state->done = true;
                return 0;
            default:
                return ::DefWindowProcW(wnd, msg, wp, lp);
        }
    }
};

}  // namespace

std::vector<std::string> parse_open_file_buffer(std::span<const wchar_t> buffer) {
    std::vector<std::string> segments;
    std::size_t start = 0;
    for (std::size_t i = 0; i < buffer.size(); i++) {
        if (buffer[i] == L'\0') {
            if (i == start) {
                if (!segments.empty()) break;
            } else {
                std::string text = wide_to_utf8(std::wstring(buffer.data() + start, i - start));
                if (!text.empty()) segments.push_back(std::move(text));
            }
            start = i + 1;
        }
    }

    if (segments.empty()) return {};
    if (segments.size() == 1) return segments;

    std::string base = std::move(segments[0]);
    while (!base.empty() && (base.back() == '\\' || base.back() == '/')) base.pop_back();

    std::vector<std::string> out;
    out.reserve(segments.size() - 1);
    for (std::size_t i = 1; i < segments.size(); i++) {
        std::string name = std::move(segments[i]);
        std::size_t trim_pos = 0;
        while (trim_pos < name.size() && (name[trim_pos] == '\\' || name[trim_pos] == '/')) {
            trim_pos++;
        }
        out.push_back(base + "\\" + name.substr(trim_pos));
    }
    return out;
}

std::vector<std::string> pick_files() {
    ComInitGuard com;
    std::vector<wchar_t> buffer(65536, L'\0');
    static constexpr wchar_t kFilter[] = L"所有文件 (*.*)\0*.*\0\0";
    const std::wstring title = L"选择要发送的文件";

    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFilter = kFilter;
    ofn.lpstrFile = buffer.data();
    ofn.nMaxFile = static_cast<DWORD>(buffer.size());
    ofn.lpstrTitle = title.c_str();
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST |
                OFN_NOCHANGEDIR;

    if (!::GetOpenFileNameW(&ofn)) return {};
    return parse_open_file_buffer(buffer);
}

std::optional<std::string> pick_installer_file() {
    ComInitGuard com;
    std::vector<wchar_t> buffer(32768, L'\0');
    static constexpr wchar_t kFilter[] = L"安装包 (*.exe;*.zip;*.7z)\0*.exe;*.zip;*.7z\0所有文件 (*.*)\0*.*\0\0";
    const std::wstring title = L"选择华为电脑管家安装包";

    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFilter = kFilter;
    ofn.lpstrFile = buffer.data();
    ofn.nMaxFile = static_cast<DWORD>(buffer.size());
    ofn.lpstrTitle = title.c_str();
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if (!::GetOpenFileNameW(&ofn)) return std::nullopt;
    auto files = parse_open_file_buffer(buffer);
    if (files.empty()) return std::nullopt;
    return files.front();
}

std::optional<std::string> pick_folder() {
    ComInitGuard com;
    IFileOpenDialog* dialog = nullptr;
    if (SUCCEEDED(::CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL,
                                   IID_PPV_ARGS(&dialog)))) {
        DWORD options = 0;
        if (SUCCEEDED(dialog->GetOptions(&options))) {
            dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
        }
        dialog->SetTitle(L"选择接收文件夹");
        std::optional<std::string> picked;
        if (SUCCEEDED(dialog->Show(nullptr))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dialog->GetResult(&item)) && item) {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                    picked = wide_to_utf8(path);
                    ::CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dialog->Release();
        return picked;
    }

    wchar_t display[MAX_PATH] = {};
    const std::wstring title = L"选择接收文件夹";
    BROWSEINFOW bi{};
    bi.pszDisplayName = display;
    bi.lpszTitle = title.c_str();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;

    PIDLIST_ABSOLUTE pidl = ::SHBrowseForFolderW(&bi);
    if (!pidl) return std::nullopt;
    wchar_t path[MAX_PATH] = {};
    BOOL ok = ::SHGetPathFromIDListW(pidl, path);
    ::CoTaskMemFree(pidl);
    if (!ok || path[0] == L'\0') return std::nullopt;
    return wide_to_utf8(path);
}

std::optional<std::string> show_text_input_dialog(const std::string& title,
                                                  const std::string& prompt,
                                                  const std::string& placeholder,
                                                  const std::string& initial_value,
                                                  int max_length) {
    ComInitGuard com;

    static constexpr wchar_t kClassName[] = L"FenxiangInputDialogClass";
    HINSTANCE inst = ::GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &TextInputDialogState::wnd_proc;
    wc.hInstance = inst;
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = kClassName;
    ::RegisterClassExW(&wc);

    HDC hdc = ::GetDC(nullptr);
    UINT dpi = 96;
    if (hdc) {
        const int log_y = ::GetDeviceCaps(hdc, LOGPIXELSY);
        if (log_y >= 96) dpi = static_cast<UINT>(log_y);
        ::ReleaseDC(nullptr, hdc);
    }
    const float scale = static_cast<float>(dpi) / 96.0f;

    TextInputDialogState state;
    state.prompt = utf8_to_wide(prompt);
    state.placeholder = utf8_to_wide(placeholder);
    state.initial_value = utf8_to_wide(initial_value);
    state.max_length = max_length;
    state.scale = scale;

    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    RECT rc{0, 0, static_cast<LONG>(std::lround(400.0f * scale)),
            static_cast<LONG>(std::lround(142.0f * scale))};
    ::AdjustWindowRectEx(&rc, style, FALSE, WS_EX_DLGMODALFRAME);

    const int win_w = rc.right - rc.left;
    const int win_h = rc.bottom - rc.top;

    POINT cursor{};
    ::GetCursorPos(&cursor);
    RECT work{0, 0, ::GetSystemMetrics(SM_CXSCREEN), ::GetSystemMetrics(SM_CYSCREEN)};
    if (HMONITOR mon = ::MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST)) {
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        if (::GetMonitorInfoW(mon, &mi)) work = mi.rcWork;
    }
    const int pos_x = work.left + ((work.right - work.left) - win_w) / 2;
    const int pos_y = work.top + ((work.bottom - work.top) - win_h) / 2;

    const std::wstring wtitle = utf8_to_wide(title);
    HWND hwnd = ::CreateWindowExW(
        WS_EX_DLGMODALFRAME | WS_EX_TOPMOST, kClassName, wtitle.c_str(), style,
        pos_x, pos_y, win_w, win_h, nullptr, nullptr, inst, &state);
    if (!hwnd) return std::nullopt;

    ::ShowWindow(hwnd, SW_SHOW);
    ::SetForegroundWindow(hwnd);
    ::UpdateWindow(hwnd);

    MSG msg{};
    while (!state.done && ::IsWindow(hwnd)) {
        const BOOL ret = ::GetMessageW(&msg, nullptr, 0, 0);
        if (ret <= 0) {
            if (ret == 0) ::PostQuitMessage(static_cast<int>(msg.wParam));
            break;
        }
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            state.collect_and_close(false);
            break;
        }
        if (!::IsDialogMessageW(hwnd, &msg)) {
            ::TranslateMessage(&msg);
            ::DispatchMessageW(&msg);
        }
    }

    if (!state.accepted) return std::nullopt;
    return wide_to_utf8(state.result_text);
}

UpdateDialogChoice show_update_dialog(const std::string& title,
                                      const std::string& heading,
                                      const std::string& detail) {
    ComInitGuard com;
    const std::wstring wtitle = utf8_to_wide(title);
    const std::wstring whead = utf8_to_wide(heading);
    const std::wstring wbody = utf8_to_wide(detail);

    static constexpr int kBtnUpdate = 1001;
    static constexpr int kBtnRelease = 1002;
    static constexpr int kBtnLater = 1003;

    TASKDIALOG_BUTTON buttons[] = {
        {kBtnUpdate, L"立即更新"},
        {kBtnRelease, L"打开发布页"},
        {kBtnLater, L"稍后"},
    };

    TASKDIALOGCONFIG cfg{};
    cfg.cbSize = sizeof(cfg);
    cfg.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION;
    cfg.pszWindowTitle = wtitle.c_str();
    cfg.pszMainIcon = TD_INFORMATION_ICON;
    cfg.pszMainInstruction = whead.c_str();
    cfg.pszContent = wbody.c_str();
    cfg.cButtons = static_cast<UINT>(std::size(buttons));
    cfg.pButtons = buttons;
    cfg.nDefaultButton = kBtnUpdate;

    int pressed = kBtnLater;
    using TaskDialogIndirectFn =
        HRESULT(WINAPI*)(const TASKDIALOGCONFIG*, int*, int*, BOOL*);
    HMODULE comctl = ::LoadLibraryW(L"comctl32.dll");
    auto task_dialog_indirect = comctl
                                    ? reinterpret_cast<TaskDialogIndirectFn>(
                                          ::GetProcAddress(comctl, "TaskDialogIndirect"))
                                    : nullptr;
    const bool td_ok =
        task_dialog_indirect &&
        SUCCEEDED(task_dialog_indirect(&cfg, &pressed, nullptr, nullptr));
    if (comctl) ::FreeLibrary(comctl);
    if (td_ok) {
        if (pressed == kBtnUpdate) return UpdateDialogChoice::UpdateNow;
        if (pressed == kBtnRelease) return UpdateDialogChoice::OpenReleasePage;
        return UpdateDialogChoice::Later;
    }

    const int mb = ::MessageBoxW(nullptr, (whead + L"\n\n" + wbody).c_str(), wtitle.c_str(),
                                 MB_YESNO | MB_ICONINFORMATION);
    return (mb == IDYES) ? UpdateDialogChoice::OpenReleasePage : UpdateDialogChoice::Later;
}

bool show_message(const std::string& title, const std::string& message, MessageKind kind) {
    UINT icon = MB_ICONINFORMATION;
    switch (kind) {
        case MessageKind::Info: icon = MB_ICONINFORMATION; break;
        case MessageKind::Warning: icon = MB_ICONWARNING; break;
        case MessageKind::Error: icon = MB_ICONERROR; break;
        case MessageKind::Question: icon = MB_ICONQUESTION; break;
    }
    const std::wstring title_w = utf8_to_wide(title);
    const std::wstring msg_w = utf8_to_wide(message);
    return ::MessageBoxW(nullptr, msg_w.c_str(), title_w.c_str(), MB_OK | icon) == IDOK;
}

bool show_confirm(const std::string& title, const std::string& message) {
    const std::wstring title_w = utf8_to_wide(title);
    const std::wstring msg_w = utf8_to_wide(message);
    return ::MessageBoxW(nullptr, msg_w.c_str(), title_w.c_str(), MB_YESNO | MB_ICONQUESTION) ==
           IDYES;
}

bool open_url(const std::string& url) {
    return shell_execute_open(url);
}

bool open_directory(const std::string& path) {
    return shell_execute_open(path);
}

}  // namespace app
}  // namespace fenxiang
