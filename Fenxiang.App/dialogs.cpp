#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <commdlg.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>

#include "dialogs.h"

#pragma comment(lib, "comdlg32.lib")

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
        HRESULT hr = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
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
