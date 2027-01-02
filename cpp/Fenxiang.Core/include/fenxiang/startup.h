#pragma once

#include <stdexcept>
#include <string>

#include <windows.h>

namespace fenxiang {

class StartupError : public std::runtime_error {
public:
    enum class Kind { InvalidArgument, PlatformNotSupported, InvalidOperation, Unauthorized, Io };

    StartupError(Kind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind) {}

    Kind kind() const { return kind_; }

private:
    Kind kind_;
};

// Registry paths kept byte-for-byte compatible with the Rust
// `fenxiang_core::startup` constants.
inline constexpr const char* RUN_KEY_PATH = R"(Software\Microsoft\Windows\CurrentVersion\Run)";
inline constexpr const char* CONTEXT_MENU_KEY_PATH = R"(Software\Classes\*\shell\FenxiangSend)";
inline constexpr const char* CONTEXT_MENU_COMMAND_KEY_PATH = R"(Software\Classes\*\shell\FenxiangSend\command)";
inline constexpr const char* CONTEXT_MENU_TEXT = "发送";

// Manages the "Fenxiang" auto-start registry entry under HKCU. The registry
// root and Run sub-key path can be overridden so tests can exercise an
// isolated `Software\FenxiangTest\...` sub-key without touching the real
// HKCU Run key.
class AutoStartManager {
public:
    static constexpr const char* APP_NAME = "Fenxiang";

    AutoStartManager();  // real HKCU Run key
    AutoStartManager(HKEY root_key, std::string run_key_path);

    bool is_enabled() const;
    void enable(const std::string& executable_path) const;
    void disable() const;
    void apply(bool enabled, const std::string& executable_path) const;

private:
    HKEY root_key_ = nullptr;
    std::string run_key_path_ = RUN_KEY_PATH;
};

// Manages the Explorer "FenxiangSend" context menu under the HKCU `*` class
// (no elevation required). The registry root and menu key path can be
// overridden for isolated tests.
class ContextMenuManager {
public:
    static constexpr const char* MENU_KEY_PATH = CONTEXT_MENU_KEY_PATH;
    static constexpr const char* COMMAND_KEY_PATH = CONTEXT_MENU_COMMAND_KEY_PATH;
    static constexpr const char* MENU_TEXT = CONTEXT_MENU_TEXT;

    ContextMenuManager();  // real HKCU Classes key
    ContextMenuManager(HKEY root_key, std::string menu_key_path);  // isolated

    bool is_enabled() const;
    void enable(const std::string& executable_path) const;
    void disable() const;
    void apply(bool enabled, const std::string& executable_path) const;

private:
    HKEY root_key_ = nullptr;
    std::string menu_key_path_ = CONTEXT_MENU_KEY_PATH;
    std::string command_key_path_ = CONTEXT_MENU_COMMAND_KEY_PATH;
};

}  // namespace fenxiang
