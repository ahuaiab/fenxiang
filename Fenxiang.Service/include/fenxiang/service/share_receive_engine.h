#pragma once

#include "fenxiang/config.h"
#include "fenxiang/protocol/ccmp.h"
#include "fenxiang/protocol/dfile.h"
#include "fenxiang/service/service_common.h"

#include <algorithm>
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

// One automatically delivered inbound batch. Contains only local final paths,
// byte counts and the DFile transaction id.
struct ReceivedBatchResult {
    uint16_t trans_id = 0;
    std::vector<std::string> file_paths;
    int64_t total_bytes = 0;
    std::size_t file_count = 0;

    bool operator==(const ReceivedBatchResult& other) const noexcept = default;
};

// Builds the public result for one completed DFile batch.
ReceivedBatchResult received_batch_from_result(const fenxiang::protocol::DfileReceiveResult& result);

// Builds the plaintext header-0 TCP channel response (records 2/4/6).
std::vector<uint8_t> build_tcp_channel_response(
    const fenxiang::protocol::CcmpControlFrame& request,
    const std::vector<uint8_t>& summary6);

// True when `frame` is a plaintext initial FE35 query carrying records 1/3/5.
bool is_receive_initial_query(const fenxiang::protocol::CcmpControlFrame& frame);

// Generates a 4-digit ASCII session token in [1000, 9999].
std::vector<uint8_t> build_session_token();

// Maps an engine error to the receive-side privacy-safe code.
std::string safe_code_receive(const ServiceEngineError& error);

// Single-assignment result slot with cancellation semantics matching the
// Rust `BatchSlot<T>` / C# `TaskCompletionSource` fields on `ActiveBatch`.
template <typename T>
class BatchSlot {
public:
    BatchSlot() = default;
    BatchSlot(const BatchSlot&) = delete;
    BatchSlot& operator=(const BatchSlot&) = delete;

    void try_set(T value) {
        std::lock_guard<std::mutex> lk(mutex_);
        if (state_ == State::Unset) {
            value_ = std::move(value);
            state_ = State::Value;
            cv_.notify_all();
        }
    }

    void cancel() {
        std::lock_guard<std::mutex> lk(mutex_);
        if (state_ == State::Unset) {
            state_ = State::Cancelled;
            cv_.notify_all();
        }
    }

    T wait(const CancellationToken& ct) const {
        std::unique_lock<std::mutex> lk(mutex_);
        for (;;) {
            if (state_ == State::Value) {
                return *value_;
            }
            if (state_ == State::Cancelled || ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            cv_.wait_for(lk, std::chrono::milliseconds(20));
        }
    }

    T wait_with_timeout(std::chrono::milliseconds timeout, const CancellationToken& ct) const {
        auto deadline = std::chrono::steady_clock::now() + timeout;
        std::unique_lock<std::mutex> lk(mutex_);
        for (;;) {
            if (state_ == State::Value) {
                return *value_;
            }
            if (state_ == State::Cancelled || ct.is_cancelled()) {
                throw ServiceEngineError::cancelled();
            }
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                throw ServiceEngineError::timeout(
                    "Timed out while waiting for the inbound batch stage");
            }
            auto remaining =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
            auto slice = (std::min)(remaining, std::chrono::milliseconds(20));
            cv_.wait_for(lk, slice);
        }
    }

private:
    enum class State { Unset, Value, Cancelled };
    mutable std::mutex mutex_;
    mutable std::condition_variable cv_;
    State state_ = State::Unset;
    std::optional<T> value_;
};

// Background phone -> PC auto-receiver.
class ShareReceiveEngine {
public:
    using FilesReceivedCallback = std::function<void(ReceivedBatchResult)>;
    using StatusChangedCallback = std::function<void(std::string)>;

    explicit ShareReceiveEngine(const std::optional<std::string>& data_directory = std::nullopt);
    ~ShareReceiveEngine();

    ShareReceiveEngine(const ShareReceiveEngine&) = delete;
    ShareReceiveEngine& operator=(const ShareReceiveEngine&) = delete;
    ShareReceiveEngine(ShareReceiveEngine&&) noexcept;
    ShareReceiveEngine& operator=(ShareReceiveEngine&&) noexcept;

    bool is_running() const;
    std::string status_text() const;

    void set_on_files_received(FilesReceivedCallback handler);
    void set_on_status_changed(StatusChangedCallback handler);

    // Loads the local identity, Auth3 key and Bluetooth MAC, then starts the
    // passive advertisement and auto-receive loop.
    void start(const fenxiang::AppConfig& config,
               const CancellationToken& ct = CancellationToken::none());

    // Stops advertising/listeners and releases every owned resource.
    void stop();

    // Stops and marks this engine disposed so subsequent start() calls fail.
    void dispose();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace service
}  // namespace fenxiang
