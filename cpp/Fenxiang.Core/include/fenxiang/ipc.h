#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace fenxiang {

class IpcError : public std::runtime_error {
public:
    enum class Kind { InvalidArgument, Io };

    IpcError(Kind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind) {}

    Kind kind() const { return kind_; }

private:
    Kind kind_;
};

// Descriptor written next to the loopback transport, kept compatible with the
// Rust `fenxiang_core::ipc::ServiceIpcDescriptor`.
struct ServiceIpcDescriptor {
    int32_t port = 0;
    std::string token;
    int32_t pid = 0;
    std::string mode = "service";
};

struct ModemStatusSnapshot;
struct ServiceModemDisconnectEvent;
struct ServiceReceivedBatch;
struct ServiceSendEvent;
struct ServiceSendSummary;
struct ServiceDiscoveredDevice;
struct ServiceStatusSnapshot;

// Field names, defaults and JSON shape are byte-for-byte compatible with the
// Rust `fenxiang_core::ipc::ServiceIpcRequest` (serde camelCase, omitted nulls).
struct ServiceIpcRequest {
    std::string token;
    std::string command;
    std::optional<std::vector<std::string>> files;
    std::optional<std::string> target_summary_hex;
    std::optional<int32_t> scan_timeout_ms;
    std::optional<int32_t> accept_timeout_seconds;
    std::optional<std::string> modem_target_ip;
    std::optional<int32_t> modem_target_port;
    std::optional<std::string> modem_pin;
};

struct ModemStatusSnapshot {
    std::string state = "idle";
    bool bound = false;
    bool ready_for_bluetooth = false;
    std::string peer_device_name;
    std::string transport_mode;
    std::string peer_p2p_ip;
    std::string dns_summary;
    int32_t mtu = 0;
    int64_t rx_bytes = 0;
    int64_t tx_bytes = 0;
    std::string message;
};

struct ServiceModemDisconnectEvent {
    int64_t sequence = 0;
    int64_t rx_bytes = 0;
    int64_t tx_bytes = 0;
    int64_t duration_seconds = 0;
    std::string peer_device_name;
    std::optional<std::string> reason;
};

struct ServiceReceivedBatch {
    int64_t sequence = 0;
    int32_t file_count = 0;
    int64_t total_bytes = 0;
    std::string save_directory;
    std::string first_file_name;
};

struct ServiceSendEvent {
    int64_t sequence = 0;
    bool ok = false;
    std::string stage;
    std::optional<std::string> error_code;
    int32_t sent_files = 0;
    int64_t total_bytes = 0;
    std::string message;
};

struct ServiceSendSummary {
    bool ok = false;
    std::string target_summary_hex;
    int32_t file_count = 0;
    int64_t total_bytes = 0;
    bool dfile_percent100 = false;
    std::string stage;
    std::optional<std::string> error_code;
};

struct ServiceDiscoveredDevice {
    std::string summary_hex;
    std::string device_name;
    bool has_fe35 = false;
    int32_t best_rssi_dbm = 0;
    int32_t seen_count = 0;
};

struct ServiceStatusSnapshot {
    bool running = false;
    bool sending = false;
    bool has_key = false;
    std::string status_text;
    std::string save_directory;
    std::string device_name;
    int64_t received_sequence = 0;
    std::optional<ServiceReceivedBatch> last_received_batch;
    int64_t send_event_sequence = 0;
    std::optional<ServiceSendEvent> last_send_event;
    std::optional<ModemStatusSnapshot> modem;
    int64_t modem_disconnect_sequence = 0;
    std::optional<ServiceModemDisconnectEvent> last_modem_disconnect;
};

struct ServiceIpcResponse {
    bool ok = false;
    std::optional<std::string> error;
    std::optional<ServiceStatusSnapshot> status;
    std::optional<ServiceSendSummary> send_result;
    std::optional<std::vector<ServiceDiscoveredDevice>> devices;
    std::optional<ModemStatusSnapshot> modem;
    std::optional<ServiceModemDisconnectEvent> modem_disconnect;

    static ServiceIpcResponse failure(const std::string& error);
};

// JSON codec. Serialization emits compact camelCase JSON with optional fields
// omitted when absent, matching serde_json; parsing accepts the Rust output.
std::string serialize_request(const ServiceIpcRequest& r);
std::optional<ServiceIpcRequest> parse_request(const std::string& json);

std::string serialize_response(const ServiceIpcResponse& r);
std::optional<ServiceIpcResponse> parse_response(const std::string& json);

std::string serialize_modem_snapshot(const ModemStatusSnapshot& m);
std::optional<ModemStatusSnapshot> parse_modem_snapshot(const std::string& json);

// Named-pipe loopback server. Accepts a custom pipe name so tests never clash
// with a real service. Each connection is handled on the accept thread.
class ServiceIpcServer {
public:
    using Handler = std::function<ServiceIpcResponse(const ServiceIpcRequest&)>;

    // `pipe_name` may be a bare name ("fenxiang-test-123") or a full
    // "\\.\pipe\..." path. Throws IpcError on invalid input or startup failure.
    ServiceIpcServer(std::string pipe_name, Handler handler);
    ~ServiceIpcServer();

    ServiceIpcServer(const ServiceIpcServer&) = delete;
    ServiceIpcServer& operator=(const ServiceIpcServer&) = delete;

    void dispose();

    const std::string& pipe_name() const;
    const std::string& token() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class ServiceIpcClient {
public:
    // Connects to `pipe_name`, sends `request` (injecting `token`) and reads a
    // single response line. Returns nullopt on connect/IO failure or timeout.
    static std::optional<ServiceIpcResponse> try_send(const std::string& pipe_name,
                                                      const std::string& token,
                                                      ServiceIpcRequest& request,
                                                      int32_t timeout_ms);
};

}  // namespace fenxiang
