#pragma once

#include <string>

namespace fenxiang {
namespace service {

inline constexpr const char* TASK_NAME = "Fenxiang";
inline constexpr const char* LEGACY_NOTIFY_TASK_NAME = "Fenxiang_Notify";

// High-privilege logon autostart via Windows Task Scheduler.
// Replaces both the HKCU Run entry and the Windows Service for desktop
// single-process mode.
class TaskSchedulerAutoStart {
public:
    static std::string validate_executable_path(const std::string& executable_path);
    static bool is_enabled();
    static void enable(const std::string& executable_path);
    static void disable();
    static void apply(bool enabled, const std::string& executable_path);
    static void delete_legacy_notify_task();
};

}  // namespace service
}  // namespace fenxiang
