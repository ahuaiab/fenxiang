#pragma once

#include "fenxiang/auth.h"
#include "fenxiang/identity.h"
#include "fenxiang/protocol/error.h"
#include "fenxiang/radio/error.h"

#include <chrono>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

namespace fenxiang {
namespace service {

// Version string matching `crates/fenxiang-service/Cargo.toml`.
const char* crate_version() noexcept;

// Lightweight cloneable cancellation token matching `fenxiang_service::CancellationToken`.
class CancellationToken {
public:
    CancellationToken();
    static CancellationToken none() noexcept;

    bool is_none() const noexcept;
    bool is_cancelled() const noexcept;
    void cancel() const noexcept;
    CancellationToken child() const;

    void wait() const;
    bool wait_for(std::chrono::milliseconds timeout) const;

private:
    struct Inner;
    explicit CancellationToken(std::shared_ptr<Inner> inner) noexcept;
    std::shared_ptr<Inner> inner_;
};

// Formats the current UTC time in round-trip ISO 8601 (`YYYY-MM-DDTHH:MM:SS.fffffff+00:00`).
std::string timestamp_o();

// Redirects trace lines to an explicit path (service.log).
void use_startup_log_path(const std::string& path);

// Clears the trace file; returns false on any error.
bool clear_startup_log(const std::optional<std::string>& explicit_path = std::nullopt);

// Appends one fixed event tag with a UTC timestamp. Never throws or fails the caller.
void startup_log_write(const std::string& event_tag) noexcept;

// Shared engine error type mirroring `fenxiang_service::ServiceEngineError`.
class ServiceEngineError : public std::runtime_error {
public:
    enum class Kind {
        Cancelled,
        Timeout,
        InvalidOperation,
        ObjectDisposed,
        Argument,
        ArgumentOutOfRange,
        InvalidData,
        Io,
        FileNotFound,
        Unauthorized,
        Network,
        Radio,
        Dtcp,
        Dfile,
        Protocol,
        Auth,
        Identity,
        Internal,
    };

    ServiceEngineError(Kind kind, const std::string& message);

    static ServiceEngineError cancelled();
    static ServiceEngineError timeout(const std::string& message);
    static ServiceEngineError invalid_operation(const std::string& message);
    static ServiceEngineError object_disposed(const std::string& message);
    static ServiceEngineError argument(const std::string& message);
    static ServiceEngineError argument_out_of_range(const std::string& message);
    static ServiceEngineError invalid_data(const std::string& message);
    static ServiceEngineError io(const std::string& message);
    static ServiceEngineError file_not_found(const std::string& message);
    static ServiceEngineError unauthorized(const std::string& message);
    static ServiceEngineError network(const std::string& message);
    static ServiceEngineError auth(const std::string& message);
    static ServiceEngineError identity(const std::string& message);
    static ServiceEngineError internal(const std::string& message);

    static ServiceEngineError from_radio(const fenxiang::radio::RadioError& error);
    static ServiceEngineError from_protocol(const fenxiang::protocol::ProtocolError& error);
    static ServiceEngineError from_auth(const fenxiang::AuthError& error);
    static ServiceEngineError from_identity(const fenxiang::IdentityError& error);

    Kind kind() const noexcept { return kind_; }
    bool is_cancelled() const noexcept { return kind_ == Kind::Cancelled; }
    const std::string& type_name() const noexcept { return type_name_; }
    const std::string& message() const noexcept { return message_; }
    std::optional<fenxiang::radio::RadioFailureReason> radio_reason() const noexcept {
        return radio_reason_;
    }
    std::optional<fenxiang::protocol::ProtocolError::Kind> protocol_kind() const noexcept {
        return protocol_kind_;
    }

private:
    Kind kind_;
    std::string type_name_;
    std::string message_;
    std::optional<fenxiang::radio::RadioFailureReason> radio_reason_;
    std::optional<fenxiang::protocol::ProtocolError::Kind> protocol_kind_;
};

// Maps an unhandled error to the privacy-safe code used by status/events.
std::string safe_error_code(const ServiceEngineError& error);

}  // namespace service
}  // namespace fenxiang
