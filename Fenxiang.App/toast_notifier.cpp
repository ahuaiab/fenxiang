#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "toast_notifier.h"

#include "fenxiang/service/service_common.h"

#include <winrt/Windows.Data.Xml.Dom.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.UI.Notifications.h>

#include <shellapi.h>

#include <cctype>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <fstream>
#include <mutex>

namespace fenxiang {
namespace app {

namespace {

namespace fs = std::filesystem;

std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string wide_to_utf8(std::wstring_view w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                  nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr,
                          nullptr);
    return s;
}

std::string trim_copy(std::string_view s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) b++;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) e--;
    return std::string(s.substr(b, e - b));
}

std::string path_to_file_uri(const fs::path& path) {
    std::string normalized = wide_to_utf8(path.wstring());
    for (char& c : normalized) {
        if (c == '\\') c = '/';
    }
    std::string encoded;
    encoded.reserve(normalized.size() + 16);
    for (unsigned char byte : normalized) {
        const bool is_unreserved =
            std::isalnum(byte) || byte == '-' || byte == '.' || byte == '_' || byte == '~' ||
            byte == '/' || byte == ':';
        if (is_unreserved) {
            encoded.push_back(static_cast<char>(byte));
        } else {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "%%%02X", static_cast<unsigned>(byte));
            encoded += buf;
        }
    }
    if (encoded.rfind("//", 0) == 0) {
        return "file:" + encoded;
    }
    if (!encoded.empty() && encoded[0] == '/') {
        return "file://" + encoded;
    }
    return "file:///" + encoded;
}

std::optional<std::string> resolve_existing_path_uri(const std::string& open_directory) {
    if (trim_copy(open_directory).empty()) return std::nullopt;
    std::error_code ec;
    fs::path full = fs::absolute(fs::path(utf8_to_wide(open_directory)), ec);
    if (ec) return std::nullopt;
    if (fs::is_directory(full, ec) || fs::is_regular_file(full, ec)) {
        return path_to_file_uri(full);
    }
    return std::nullopt;
}

bool is_existing_regular_file(const std::string& path) {
    if (trim_copy(path).empty()) return false;
    std::error_code ec;
    fs::path full = fs::absolute(fs::path(utf8_to_wide(path)), ec);
    if (ec) return false;
    return fs::is_regular_file(full, ec) && !ec;
}

std::mutex& active_toasts_mutex() {
    static std::mutex m;
    return m;
}

std::deque<winrt::Windows::UI::Notifications::ToastNotification>& active_toasts_cache() {
    static std::deque<winrt::Windows::UI::Notifications::ToastNotification> cache;
    return cache;
}

bool register_aumid(HKEY root, const std::optional<std::string>& icon_path) {
    const std::wstring subkey = L"Software\\Classes\\AppUserModelId\\" + utf8_to_wide(APP_USER_MODEL_ID);
    HKEY key = nullptr;
    if (::RegCreateKeyExW(root, subkey.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                          KEY_READ | KEY_WRITE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    const std::wstring display = utf8_to_wide(APP_DISPLAY_NAME);
    ::RegSetValueExW(key, L"DisplayName", 0, REG_SZ,
                     reinterpret_cast<const BYTE*>(display.c_str()),
                     static_cast<DWORD>((display.size() + 1) * sizeof(wchar_t)));
    DWORD show_in_settings = 1;
    ::RegSetValueExW(key, L"ShowInSettings", 0, REG_DWORD,
                     reinterpret_cast<const BYTE*>(&show_in_settings), sizeof(show_in_settings));
    if (icon_path.has_value() && !icon_path->empty()) {
        const std::wstring icon_w = utf8_to_wide(*icon_path);
        ::RegSetValueExW(key, L"IconUri", 0, REG_SZ,
                         reinterpret_cast<const BYTE*>(icon_w.c_str()),
                         static_cast<DWORD>((icon_w.size() + 1) * sizeof(wchar_t)));
    }
    ::RegCloseKey(key);
    return true;
}

std::optional<std::string> find_icon_in_dir(const std::string& dir) {
    if (trim_copy(dir).empty()) return std::nullopt;
    std::error_code ec;
    fs::path base(utf8_to_wide(dir));
    for (const wchar_t* name : {L"toast-icon.png", L"app.ico", L"Assets\\app.ico"}) {
        fs::path cand = base / name;
        if (fs::is_regular_file(cand, ec) && !ec && fs::file_size(cand, ec) > 0) {
            return wide_to_utf8(cand.wstring());
        }
    }
    return std::nullopt;
}

}  // namespace

std::string NativeToastNotifier::escape_xml(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (char ch : value) {
        switch (ch) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            default: out.push_back(ch); break;
        }
    }
    return out;
}

std::string NativeToastNotifier::build_toast_xml(
    const std::string& title, const std::string& body,
    const std::optional<std::string>& open_directory) {
    const std::string safe_title =
        escape_xml(trim_copy(title).empty() ? std::string(APP_DISPLAY_NAME) : title);
    const std::string safe_body = escape_xml(body);

    const bool reveal_file =
        open_directory.has_value() && is_existing_regular_file(*open_directory);
    std::optional<std::string> folder_uri;
    if (!reveal_file && open_directory.has_value()) {
        folder_uri = resolve_existing_path_uri(*open_directory);
    }

    std::string xml;
    xml.reserve(512);
    if (reveal_file) {
        xml += "<toast activationType=\"foreground\" launch=\"reveal\">";
    } else if (folder_uri.has_value()) {
        const std::string safe_uri = escape_xml(*folder_uri);
        xml += "<toast activationType=\"protocol\" launch=\"";
        xml += safe_uri;
        xml += "\">";
    } else {
        xml += "<toast>";
    }

    xml += "<visual><binding template=\"ToastGeneric\"><text>";
    xml += safe_title;
    xml += "</text>";
    if (!safe_body.empty()) {
        xml += "<text>";
        xml += safe_body;
        xml += "</text>";
    }
    xml += "</binding></visual>";

    if (reveal_file) {
        xml += "<actions><action content=\"打开文件夹\" activationType=\"foreground\" arguments=\"reveal\" /></actions>";
    } else if (folder_uri.has_value()) {
        const std::string safe_uri = escape_xml(*folder_uri);
        xml += "<actions><action content=\"打开文件夹\" activationType=\"protocol\" arguments=\"";
        xml += safe_uri;
        xml += "\" /></actions>";
    }

    xml += "</toast>";
    return xml;
}

void NativeToastNotifier::reveal_in_explorer(const std::string& path) {
    if (trim_copy(path).empty()) return;
    std::error_code ec;
    fs::path full = fs::absolute(fs::path(utf8_to_wide(path)), ec);
    if (ec) return;
    const std::wstring full_wide = full.wstring();
    if (fs::is_regular_file(full, ec) && !ec) {
        const std::wstring args = L"/select,\"" + full_wide + L"\"";
        ::ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    } else if (fs::is_directory(full, ec) && !ec) {
        ::ShellExecuteW(nullptr, L"open", full_wide.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
}

void NativeToastNotifier::ensure_machine_aumid_registered(const std::string& shared_data_dir) {
    auto icon = find_icon_in_dir(shared_data_dir);
    (void)register_aumid(HKEY_LOCAL_MACHINE, icon);
}

bool NativeToastNotifier::try_show(const std::string& title, const std::string& body,
                                   const std::optional<std::string>& open_directory,
                                   bool /*persistent*/) {
    try {
        wchar_t exe_buf[MAX_PATH] = {};
        DWORD len = ::GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
        std::optional<std::string> icon_path;
        if (len > 0 && len < MAX_PATH) {
            fs::path exe_dir = fs::path(std::wstring(exe_buf, len)).parent_path();
            icon_path = find_icon_in_dir(wide_to_utf8(exe_dir.wstring()));
        }
        (void)register_aumid(HKEY_CURRENT_USER, icon_path);

        const std::string xml = build_toast_xml(title, body, open_directory);
        winrt::Windows::Data::Xml::Dom::XmlDocument doc;
        doc.LoadXml(winrt::hstring(utf8_to_wide(xml)));

        winrt::Windows::UI::Notifications::ToastNotification toast(doc);
        if (open_directory.has_value() && is_existing_regular_file(*open_directory)) {
            const std::string target = *open_directory;
            toast.Activated(
                [target](winrt::Windows::UI::Notifications::ToastNotification const&,
                         winrt::Windows::Foundation::IInspectable const&) {
                    NativeToastNotifier::reveal_in_explorer(target);
                });
            std::lock_guard<std::mutex> lk(active_toasts_mutex());
            auto& cache = active_toasts_cache();
            cache.push_back(toast);
            while (cache.size() > 16) {
                cache.pop_front();
            }
        }
        auto notifier =
            winrt::Windows::UI::Notifications::ToastNotificationManager::CreateToastNotifier(
                winrt::hstring(utf8_to_wide(APP_USER_MODEL_ID)));
        notifier.Show(toast);
        return true;
    } catch (...) {
        fenxiang::service::startup_log_write("native_toast_err:Exception");
        return false;
    }
}

}  // namespace app
}  // namespace fenxiang
