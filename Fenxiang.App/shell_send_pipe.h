#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace app {

inline constexpr const char* SHELL_IPC_DESCRIPTOR_FILE_NAME = "ipc.json";
inline constexpr uint64_t SHELL_IPC_DEBOUNCE_WINDOW_MS = 400;

struct ShellIpcDescriptor {
    int32_t port = 0;
    std::string token;
    int32_t pid = 0;

    bool operator==(const ShellIpcDescriptor& other) const noexcept = default;
};

// Loopback TCP IPC used by the Explorer context menu (`--shell-send`).
class ShellSendPipe {
public:
    static std::string descriptor_path();

    static bool try_deliver(const std::vector<std::string>& paths, uint64_t timeout_ms = 1000);
    static bool try_deliver_at(const std::string& descriptor_path,
                               const std::vector<std::string>& paths, uint64_t timeout_ms = 1000);

    static std::optional<ShellIpcDescriptor> read_descriptor();
    static std::optional<ShellIpcDescriptor> read_descriptor_at(const std::string& descriptor_path);

    static void delete_descriptor_if_owned(const std::string& token);
    static void delete_descriptor_if_owned_at(const std::string& descriptor_path,
                                              const std::string& token);
};

// Tray-side loopback TCP listener. Owns `ipc.json` and removes it on dispose.
class ShellSendIpcServer {
public:
    using BatchCallback = std::function<void(std::vector<std::string>)>;

    explicit ShellSendIpcServer(BatchCallback on_batch);
    ShellSendIpcServer(const std::string& descriptor_path, std::chrono::milliseconds debounce,
                       BatchCallback on_batch);
    ~ShellSendIpcServer();

    ShellSendIpcServer(const ShellSendIpcServer&) = delete;
    ShellSendIpcServer& operator=(const ShellSendIpcServer&) = delete;
    ShellSendIpcServer(ShellSendIpcServer&&) noexcept;
    ShellSendIpcServer& operator=(ShellSendIpcServer&&) noexcept;

    uint16_t port() const noexcept;
    const std::string& token() const noexcept;
    const std::string& descriptor_path() const noexcept;

    void dispose() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace app
}  // namespace fenxiang
