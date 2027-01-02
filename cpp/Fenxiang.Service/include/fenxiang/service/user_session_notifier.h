#pragma once

#include <functional>
#include <optional>
#include <string>

namespace fenxiang {
namespace service {

using InProcessNotifyCallback =
    std::function<bool(const std::string& title, const std::string& body,
                       const std::optional<std::string>& open_directory, bool persistent)>;

// RAII owner for a Win32 HANDLE that must be closed with `CloseHandle`.
// Isolated from `<windows.h>`.
class OwnedHandle {
public:
    OwnedHandle() noexcept = default;
    ~OwnedHandle();

    OwnedHandle(const OwnedHandle&) = delete;
    OwnedHandle& operator=(const OwnedHandle&) = delete;
    OwnedHandle(OwnedHandle&& other) noexcept;
    OwnedHandle& operator=(OwnedHandle&& other) noexcept;

    static std::optional<OwnedHandle> from_raw(void* handle) noexcept;
    void* raw() const noexcept { return handle_; }
    void reset() noexcept;

private:
    explicit OwnedHandle(void* handle) noexcept : handle_(handle) {}
    void* handle_ = nullptr;
};

// Best-effort bridge that shows a desktop toast from a session-0 Windows
// Service by launching the interactive user's copy of the app inside that
// user's own session. Every failure is swallowed so the service is never
// disrupted or blocked.
class UserSessionNotifier {
public:
    static void set_in_process_handler(InProcessNotifyCallback handler);

    static void try_notify(const std::string& title, const std::string& body,
                           const std::optional<std::string>& open_directory = std::nullopt,
                           bool persistent = false);

    // Synchronous notification dispatch (executes in-process handler or launches
    // session notification on the calling thread).
    static void try_notify_core(const std::string& title, const std::string& body,
                                const std::optional<std::string>& open_directory = std::nullopt,
                                bool persistent = false) noexcept;

    // Pure helpers.
    static std::string escape_argument(const std::string& value);
    static std::string build_notify_args(const std::string& title, const std::string& body,
                                         const std::optional<std::string>& open_directory,
                                         bool persistent);
    static std::string format_interactive_user(const std::string& user_name,
                                               const std::string& domain_name);
};

}  // namespace service
}  // namespace fenxiang
