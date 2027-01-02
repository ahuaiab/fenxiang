#pragma once

#include "fenxiang/ipc.h"
#include "fenxiang/service/service_common.h"

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace service {

inline constexpr int32_t DEFAULT_MODEM_AUTH_PORT = 39777;

// Summary snapshot emitted once when an active communication-sharing session
// disconnects.
struct ModemSessionSummary {
    std::string peer_device_name;
    int64_t rx_bytes = 0;
    int64_t tx_bytes = 0;
    std::chrono::milliseconds duration{0};
    std::optional<std::string> reason;

    bool operator==(const ModemSessionSummary& other) const noexcept = default;
};

// Formats a traffic notification body with redacted byte totals.
std::string format_traffic_notification(int64_t rx_bytes, int64_t tx_bytes);

// Pure helpers exposed for deterministic unit testing without touching
// Bluetooth/Wi-Fi hardware or host routing.
namespace modem_share_helpers {

// Single-assignment wait cell (TaskCompletionSource parity).
template <typename T>
class WaitCell {
public:
    WaitCell() : inner_(std::make_shared<Inner>()) {}

    bool try_set(T value) {
        {
            std::lock_guard<std::mutex> lk(inner_->mutex);
            if (inner_->value.has_value()) {
                return false;
            }
            inner_->value = std::move(value);
        }
        inner_->cv.notify_all();
        return true;
    }

    bool is_completed() const {
        std::lock_guard<std::mutex> lk(inner_->mutex);
        return inner_->value.has_value();
    }

    T wait() const {
        std::unique_lock<std::mutex> lk(inner_->mutex);
        inner_->cv.wait(lk, [this]() { return inner_->value.has_value(); });
        return *inner_->value;
    }

    std::optional<T> wait_with_timeout(std::chrono::milliseconds timeout,
                                       const CancellationToken& ct) const {
        if (ct.is_cancelled()) {
            throw ServiceEngineError::cancelled();
        }
        std::unique_lock<std::mutex> lk(inner_->mutex);
        if (inner_->value.has_value()) {
            return *inner_->value;
        }
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;) {
            if (inner_->value.has_value()) {
                return *inner_->value;
            }
            if (ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                return std::nullopt;
            }
            const auto remaining =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
            const auto slice = remaining.count() > 20 ? std::chrono::milliseconds(20) : remaining;
            inner_->cv.wait_for(lk, slice);
        }
    }

private:
    struct Inner {
        mutable std::mutex mutex;
        std::condition_variable cv;
        std::optional<T> value;
    };

    std::shared_ptr<Inner> inner_;
};

std::string unknown_mac_address();

std::string build_device_id_json(const std::string& te_cmd, const std::string& local_uuid,
                                 const std::string& local_udid, const std::string& local_ip,
                                 int32_t local_user_id, int32_t peer_access_user_sk_id,
                                 const std::vector<uint8_t>& derived_key,
                                 const std::string& local_account_id);

std::string build_device_info_json(int32_t code, const std::string& local_device_name,
                                   const std::string& local_udid, const std::string& local_uuid,
                                   const std::string& local_network_id,
                                   const std::string& local_ip,
                                   const std::string& local_account_id, int32_t local_user_id,
                                   const std::string& bt_mac, const std::string& p2p_mac,
                                   const std::string& hml_mac);

bool verify_normalized_data_true(const std::vector<uint8_t>& derived_key,
                                 const std::string& reply_json);

// AES-256-GCM encryption with an explicit 12-byte nonce (returns ciphertext || tag16).
std::vector<uint8_t> aes256_gcm_encrypt_nonce(const std::vector<uint8_t>& key,
                                              const std::array<uint8_t, 12>& nonce,
                                              const std::vector<uint8_t>& plaintext);

std::optional<int32_t> try_get_msg_type(const std::vector<uint8_t>& payload);
bool is_heartbeat_payload(const std::vector<uint8_t>& payload);
std::string decode_null_trimmed_utf8(const std::vector<uint8_t>& bytes);

bool try_handle_p2p_link_reply(const std::vector<uint8_t>& derived_key,
                               const std::vector<uint8_t>& body,
                               WaitCell<std::string>& cell);

bool try_handle_p2p_go_offer_reply(const std::vector<uint8_t>& derived_key,
                                   const std::vector<uint8_t>& body,
                                   std::string& out_ssid);

bool try_handle_verify_p2p_reply(const std::vector<uint8_t>& derived_key,
                                 const std::vector<uint8_t>& body,
                                 std::optional<std::string>& out_ip,
                                 int32_t& out_port,
                                 int32_t& out_err_code);

}  // namespace modem_share_helpers

// Manages one-time DeviceManager PIN binding, trust persistence, router-less
// Classic BT RFCOMM triggering, Wi-Fi Direct GO/GC hosting, the verified
// `dmodem` control plane, and Mode B default-route lifecycle.
class ModemShareEngine {
public:
    using TraceCallback = std::function<void(const std::string&)>;
    using SessionDisconnectedCallback = std::function<void(ModemSessionSummary)>;

    explicit ModemShareEngine(const std::string& trust_file_path, TraceCallback trace = {});
    ~ModemShareEngine();

    ModemShareEngine(const ModemShareEngine&) = delete;
    ModemShareEngine& operator=(const ModemShareEngine&) = delete;
    ModemShareEngine(ModemShareEngine&&) noexcept;
    ModemShareEngine& operator=(ModemShareEngine&&) noexcept;

    const std::string& trust_file_path() const;

    void on_session_disconnected(SessionDisconnectedCallback handler);

    // Returns a redacted, non-blocking status snapshot.
    ModemStatusSnapshot get_snapshot() const;

    // Two-phase PIN bind.
    ModemStatusSnapshot start_pin_bind(const std::optional<std::string>& peer_ip,
                                       int32_t peer_port, const std::string& local_device_name,
                                       const CancellationToken& ct = CancellationToken::none());

    ModemStatusSnapshot submit_pin(const std::string& pin_code,
                                   const CancellationToken& ct = CancellationToken::none());

    ModemStatusSnapshot cancel_pin_bind();

    ModemStatusSnapshot unbind();

    // Connect / Disconnect.
    ModemStatusSnapshot connect(const std::string& local_device_name,
                                bool apply_system_route = true,
                                const CancellationToken& ct = CancellationToken::none());

    ModemStatusSnapshot disconnect(const std::optional<std::string>& reason = std::nullopt);

    void dispose();

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

}  // namespace service
}  // namespace fenxiang
