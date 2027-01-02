#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "fenxiang/startup.h"

#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {

namespace {

// ---------------------------------------------------------------------------
// UTF-8 / UTF-16 helpers
// ---------------------------------------------------------------------------

std::wstring wide_from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string utf8_from_wide(const std::wstring& w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::string trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && static_cast<unsigned char>(s[b]) <= ' ') b++;
    while (e > b && static_cast<unsigned char>(s[e - 1]) <= ' ') e--;
    return s.substr(b, e - b);
}

// ---------------------------------------------------------------------------
// Registry helpers
// ---------------------------------------------------------------------------

struct RegKey {
    HKEY h = nullptr;

    RegKey() = default;
    explicit RegKey(HKEY k) : h(k) {}
    ~RegKey() {
        if (h) ::RegCloseKey(h);
    }
    RegKey(RegKey&& o) noexcept : h(o.h) { o.h = nullptr; }
    RegKey& operator=(RegKey&& o) noexcept {
        if (this != &o) {
            if (h) ::RegCloseKey(h);
            h = o.h;
            o.h = nullptr;
        }
        return *this;
    }
    RegKey(const RegKey&) = delete;
    RegKey& operator=(const RegKey&) = delete;
};

std::string win_err_msg(const char* context, LONG code) {
    return std::string(context) + " (win32 error " + std::to_string(code) + ")";
}

std::optional<RegKey> open_key(HKEY root, const std::string& subkey, bool writable) {
    std::wstring w = wide_from_utf8(subkey);
    REGSAM access = KEY_READ | (writable ? KEY_WRITE : 0);
    HKEY result = nullptr;
    LONG code = ::RegOpenKeyExW(root, w.c_str(), 0, access, &result);
    if (code == ERROR_SUCCESS) return RegKey(result);
    if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) return std::nullopt;
    if (code == ERROR_ACCESS_DENIED) {
        throw StartupError(StartupError::Kind::Unauthorized,
                           "Access denied opening registry key: " + subkey);
    }
    throw StartupError(StartupError::Kind::Io, win_err_msg("Unable to open registry key", code));
}

RegKey create_key(HKEY root, const std::string& subkey) {
    HKEY current = root;
    HKEY final_key = nullptr;
    size_t start = 0;
    while (start <= subkey.size()) {
        size_t pos = subkey.find('\\', start);
        std::string seg = (pos == std::string::npos) ? subkey.substr(start)
                                                     : subkey.substr(start, pos - start);
        if (!seg.empty()) {
            std::wstring w = wide_from_utf8(seg);
            HKEY created = nullptr;
            LONG code = ::RegCreateKeyExW(current, w.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                                          KEY_READ | KEY_WRITE, nullptr, &created, nullptr);
            if (code != ERROR_SUCCESS) {
                if (current != root) ::RegCloseKey(current);
                if (final_key) ::RegCloseKey(final_key);
                throw StartupError(StartupError::Kind::Io,
                                   win_err_msg("Unable to create registry key", code));
            }
            if (current != root) ::RegCloseKey(current);
            current = created;
            final_key = created;
        }
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    if (!final_key) {
        throw StartupError(StartupError::Kind::InvalidOperation,
                           "Unable to open the HKCU registry key.");
    }
    return RegKey(final_key);
}

std::optional<std::string> query_string(const RegKey& key, const std::string& value_name) {
    std::wstring name = wide_from_utf8(value_name);
    DWORD type = 0;
    DWORD size = 0;
    LONG code = ::RegQueryValueExW(key.h, name.c_str(), nullptr, &type, nullptr, &size);
    if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) return std::nullopt;
    if (code != ERROR_SUCCESS) {
        throw StartupError(StartupError::Kind::Io, win_err_msg("Unable to query registry value", code));
    }
    if (size == 0) return std::string();
    std::vector<uint8_t> data(size);
    code = ::RegQueryValueExW(key.h, name.c_str(), nullptr, &type, data.data(), &size);
    if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) return std::nullopt;
    if (code != ERROR_SUCCESS) {
        throw StartupError(StartupError::Kind::Io, win_err_msg("Unable to query registry value", code));
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) return std::nullopt;
    if (size < 2) return std::string();
    std::wstring w(static_cast<size_t>(size) / 2, L'\0');
    std::memcpy(w.data(), data.data(), static_cast<size_t>(size) & ~static_cast<size_t>(1));
    while (!w.empty() && w.back() == L'\0') w.pop_back();
    return utf8_from_wide(w);
}

void set_string(const RegKey& key, const std::string& value_name, const std::string& value) {
    std::wstring name = wide_from_utf8(value_name);
    std::wstring wval = wide_from_utf8(value);
    DWORD cb = static_cast<DWORD>((wval.size() + 1) * sizeof(wchar_t));
    LONG code = ::RegSetValueExW(key.h, name.c_str(), 0, REG_SZ,
                                 reinterpret_cast<const BYTE*>(wval.c_str()), cb);
    if (code != ERROR_SUCCESS) {
        throw StartupError(StartupError::Kind::Io, win_err_msg("Unable to set registry value", code));
    }
}

void delete_value(const RegKey& key, const std::string& value_name) {
    std::wstring name = wide_from_utf8(value_name);
    LONG code = ::RegDeleteValueW(key.h, name.c_str());
    if (code == ERROR_SUCCESS || code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) return;
    throw StartupError(StartupError::Kind::Io, win_err_msg("Unable to delete registry value", code));
}

void delete_tree(HKEY root, const std::string& subkey) {
    std::wstring w = wide_from_utf8(subkey);
    LONG code = ::RegDeleteTreeW(root, w.c_str());
    if (code == ERROR_SUCCESS || code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) return;
    if (code == ERROR_ACCESS_DENIED) {
        throw StartupError(StartupError::Kind::Unauthorized, "Access denied deleting registry key");
    }
    // Best-effort cleanup; a locked key must not break the UI.
}

}  // namespace

// ---------------------------------------------------------------------------
// AutoStartManager
// ---------------------------------------------------------------------------

AutoStartManager::AutoStartManager() : root_key_(HKEY_CURRENT_USER), run_key_path_(RUN_KEY_PATH) {}

AutoStartManager::AutoStartManager(HKEY root_key, std::string run_key_path)
    : root_key_(root_key), run_key_path_(std::move(run_key_path)) {}

bool AutoStartManager::is_enabled() const {
    auto key = open_key(root_key_, run_key_path_, false);
    if (!key) return false;
    auto value = query_string(*key, APP_NAME);
    return value && !value->empty();
}

void AutoStartManager::enable(const std::string& executable_path) const {
    if (trim(executable_path).empty()) {
        throw StartupError(StartupError::Kind::InvalidArgument, "executablePath must not be blank");
    }
    RegKey key = [&]() {
        try {
            return create_key(root_key_, run_key_path_);
        } catch (const StartupError& e) {
            if (e.kind() == StartupError::Kind::Io) {
                throw StartupError(StartupError::Kind::InvalidOperation,
                                   "Unable to open the HKCU Run registry key.");
            }
            throw;
        }
    }();
    set_string(key, APP_NAME, "\"" + executable_path + "\"");
}

void AutoStartManager::disable() const {
    auto key = open_key(root_key_, run_key_path_, true);
    if (!key) return;
    if (query_string(*key, APP_NAME)) {
        delete_value(*key, APP_NAME);
    }
}

void AutoStartManager::apply(bool enabled, const std::string& executable_path) const {
    if (enabled) {
        enable(executable_path);
    } else {
        disable();
    }
}

// ---------------------------------------------------------------------------
// ContextMenuManager
// ---------------------------------------------------------------------------

ContextMenuManager::ContextMenuManager()
    : root_key_(HKEY_CURRENT_USER),
      menu_key_path_(CONTEXT_MENU_KEY_PATH),
      command_key_path_(CONTEXT_MENU_COMMAND_KEY_PATH) {}

ContextMenuManager::ContextMenuManager(HKEY root_key, std::string menu_key_path)
    : root_key_(root_key), menu_key_path_(std::move(menu_key_path)) {
    command_key_path_ = menu_key_path_ + "\\command";
}

bool ContextMenuManager::is_enabled() const {
    auto key = open_key(root_key_, menu_key_path_, false);
    if (!key) return false;
    auto value = query_string(*key, "");
    return value && !trim(*value).empty();
}

void ContextMenuManager::enable(const std::string& executable_path) const {
    if (trim(executable_path).empty()) {
        throw StartupError(StartupError::Kind::InvalidArgument, "executablePath must not be blank");
    }
    std::string quoted = "\"" + executable_path + "\"";

    auto open_shell_key = [&](const std::string& path) {
        try {
            return create_key(root_key_, path);
        } catch (const StartupError& e) {
            if (e.kind() == StartupError::Kind::Io) {
                throw StartupError(StartupError::Kind::InvalidOperation,
                                   "Unable to open the HKCU Classes shell registry key.");
            }
            throw;
        }
    };

    RegKey menu = open_shell_key(menu_key_path_);
    set_string(menu, "", MENU_TEXT);
    set_string(menu, "Icon", quoted + ",0");

    RegKey cmd = open_shell_key(command_key_path_);
    set_string(cmd, "", quoted + " --shell-send \"%1\"");
}

void ContextMenuManager::disable() const {
    delete_tree(root_key_, menu_key_path_);
}

void ContextMenuManager::apply(bool enabled, const std::string& executable_path) const {
    if (enabled) {
        enable(executable_path);
    } else {
        disable();
    }
}

}  // namespace fenxiang
