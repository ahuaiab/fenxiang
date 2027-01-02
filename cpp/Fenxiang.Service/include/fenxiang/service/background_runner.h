#pragma once

#include "fenxiang/ipc.h"
#include "fenxiang/service/service_common.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fenxiang {
namespace service {

// IPC mode tags written to `ipc.json`.
inline constexpr const char* IPC_MODE_SERVICE = "service";
inline constexpr const char* IPC_MODE_EMBEDDED = "embedded";

// Default named-pipe names for standalone service vs embedded app mode.
inline constexpr const char* DEFAULT_SERVICE_IPC_PIPE = "fenxiang-service-ipc";
inline constexpr const char* DEFAULT_EMBEDDED_IPC_PIPE = "fenxiang-embedded-ipc";

// Pure IPC command route classification used by the synchronous request table.
enum class CommandRoute {
    Status,
    Reload,
    Discover,
    Send,
    EnqueueSend,
    ClearLog,
    ModemConnect,
    ModemDisconnect,
    ModemBindStart,
    ModemBindPin,
    ModemBindCancel,
    ModemUnbind,
    Unknown,
};

// Maps one IPC command string to its handler route.
CommandRoute route_command(std::string_view command) noexcept;

// Single-broadcast policy decision for the BLE receive channel.
bool should_pause_receive_for_lan(bool single_broadcast_prefer_lan, bool has_lan_engine,
                                  bool has_lan_discovery,
                                  std::size_t active_physical_subnets) noexcept;

// Receive-channel start outcome derived from the single-broadcast policy.
enum class ReceiveStartDecision {
    PauseForLan,
    SkipNoKey,
    Start,
};

ReceiveStartDecision decide_receive_start(bool single_broadcast_prefer_lan, bool has_lan_engine,
                                          bool has_lan_discovery,
                                          std::size_t active_physical_subnets,
                                          bool has_usable_key) noexcept;

// Automatic transport channel selection decision.
enum class AutoTransportDecision {
    OfflineDirectOnly,
    LanFallbackNoKey,
    LanFallbackNoBluetooth,
    LanFallbackNoWlan,
    LanFallbackUnsupported,
    DualChannel,
};

AutoTransportDecision decide_auto_transport_mode(bool auto_mode, bool has_usable_key,
                                                 bool has_bluetooth_ble,
                                                 bool has_wlan_adapter,
                                                 bool offline_rx_supported = true) noexcept;

// Secret-free LAN transfer trace lines.
std::string format_lan_tx_done(std::size_t file_count, int64_t total_bytes, int64_t elapsed_ms);
std::string format_lan_rx_done(std::size_t file_count, int64_t total_bytes, int64_t elapsed_ms,
                               int64_t transfer_ms, std::string_view cipher);

// Deduplicates existing regular files case-insensitively, skipping directories
// and missing paths.
std::vector<std::string> collect_valid_files(
    const std::optional<std::vector<std::string>>& files);

// Machine-wide or embedded background radio/IPC engine runner.
// Uses PIMPL to keep Win32/Winsock headers out of public consumers.
class BackgroundRunner {
public:
    explicit BackgroundRunner(const std::string& data_dir,
                              std::optional<std::string> ipc_pipe_name = std::nullopt,
                              std::string ipc_mode = IPC_MODE_SERVICE);
    ~BackgroundRunner();

    BackgroundRunner(const BackgroundRunner&) = delete;
    BackgroundRunner& operator=(const BackgroundRunner&) = delete;
    BackgroundRunner(BackgroundRunner&&) noexcept;
    BackgroundRunner& operator=(BackgroundRunner&&) noexcept;

    const std::string& data_dir() const;
    const std::string& ipc_pipe_name() const;
    std::optional<std::string> ipc_token() const;

    // Runs until `ct` is cancelled, releasing all owned resources on exit.
    void run(const CancellationToken& ct);

    // Synchronously dispatches one IPC request (safe to call in unit tests
    // without calling `run`).
    fenxiang::ServiceIpcResponse handle_request(const fenxiang::ServiceIpcRequest& request,
                                                const CancellationToken& ct);

    // Triggers a debounced network-change reconciliation.
    void on_network_changed();

    // Runs one receive-channel reconciliation pass under the radio gate.
    void reconcile_receive_channel(const CancellationToken& ct);

    // Deterministic hooks for unit tests verifying ModemConnectGuard deferral.
    void set_modem_connecting_for_test(bool connecting) noexcept;
    bool is_modem_connecting_for_test() const noexcept;
    bool is_deferred_network_change_for_test() const noexcept;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

// Static facade mirroring `ServiceBackgroundRunner::run_async(ct)`.
class ServiceBackgroundRunner {
public:
    static void run(const CancellationToken& ct);
};

}  // namespace service
}  // namespace fenxiang
