#include "fenxiang/radio/ble_advertiser.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <winrt/base.h>
#include <winrt/Windows.Devices.Bluetooth.h>
#include <winrt/Windows.Devices.Bluetooth.Advertisement.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.Streams.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

namespace fenxiang {
namespace radio {
namespace ble_advertiser {

namespace {

using winrt::Windows::Devices::Bluetooth::BluetoothError;
using winrt::Windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementDataSection;
using winrt::Windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisher;
using winrt::Windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisherStatus;
using winrt::Windows::Devices::Bluetooth::Advertisement::
    BluetoothLEAdvertisementPublisherStatusChangedEventArgs;
using winrt::Windows::Devices::Bluetooth::Advertisement::BluetoothLEManufacturerData;
using winrt::Windows::Storage::Streams::DataWriter;
using winrt::Windows::Storage::Streams::IBuffer;

constexpr std::chrono::milliseconds kStartTimeout(3000);
constexpr std::chrono::milliseconds kStopTimeout(2000);
constexpr std::chrono::milliseconds kPollInterval(50);

RadioError map_start_hresult(int32_t hr) {
    const uint32_t hru = hresult_of(hr);
    return RadioError::with_native(
        RadioFailureReason::BluetoothUnavailable,
        "The Windows BLE advertisement publisher could not start (" +
            describe_hresult("Exception", hru) + ").",
        static_cast<int32_t>(hru));
}

IBuffer make_buffer(const std::vector<uint8_t>& bytes) {
    DataWriter writer;
    if (!bytes.empty()) {
        writer.WriteBytes(winrt::array_view<uint8_t const>(
            bytes.data(), bytes.data() + bytes.size()));
    }
    return writer.DetachBuffer();
}

struct PublisherHandle {
    BluetoothLEAdvertisementPublisher publisher{nullptr};

    PublisherHandle() = default;
    explicit PublisherHandle(BluetoothLEAdvertisementPublisher p) noexcept
        : publisher(std::move(p)) {}
    ~PublisherHandle() { try_stop_quietly(); }

    PublisherHandle(const PublisherHandle&) = delete;
    PublisherHandle& operator=(const PublisherHandle&) = delete;
    PublisherHandle(PublisherHandle&&) noexcept = default;
    PublisherHandle& operator=(PublisherHandle&&) noexcept = default;

    void try_stop_quietly() noexcept {
        if (publisher) {
            try {
                publisher.Stop();
            } catch (...) {
            }
        }
    }
};

BluetoothLEAdvertisementPublisher create_manufacturer_publisher(
    uint16_t company_id, const std::vector<uint8_t>& payload) {
    BluetoothLEAdvertisementPublisher publisher;
    IBuffer buffer = make_buffer(payload);
    BluetoothLEManufacturerData manufacturer(company_id, buffer);
    publisher.Advertisement().ManufacturerData().Append(manufacturer);
    return publisher;
}

std::optional<BluetoothLEAdvertisementPublisher> try_start_service_data_publisher(
    const std::vector<uint8_t>& payload) noexcept {
    try {
        BluetoothLEAdvertisementPublisher publisher;
        IBuffer buffer = make_buffer(payload);
        BluetoothLEAdvertisementDataSection section(SERVICE_DATA16_DATA_TYPE, buffer);
        publisher.Advertisement().DataSections().Append(section);
        publisher.Start();
        if (publisher.Status() == BluetoothLEAdvertisementPublisherStatus::Aborted) {
            try {
                publisher.Stop();
            } catch (...) {
            }
            return std::nullopt;
        }
        return publisher;
    } catch (...) {
        return std::nullopt;
    }
}

struct ProbeSync {
    std::mutex mutex;
    std::condition_variable cv;
    BluetoothLEAdvertisementPublisherStatus status =
        BluetoothLEAdvertisementPublisherStatus::Created;
    int32_t error = 0;
};

struct ProbePublisherGuard {
    BluetoothLEAdvertisementPublisher publisher{nullptr};
    winrt::event_token token{};
    bool has_token = false;

    ~ProbePublisherGuard() {
        if (publisher && has_token) {
            try {
                publisher.StatusChanged(token);
            } catch (...) {
            }
            has_token = false;
        }
        if (publisher) {
            try {
                publisher.Stop();
            } catch (...) {
            }
        }
    }
};

enum class StopKind {
    Stopped,
    Aborted,
    Timeout,
    Error,
};

struct StopOutcome {
    StopKind kind = StopKind::Stopped;
    int32_t code = 0;
    int32_t hr = 0;
};

std::string stop_outcome_text(const StopOutcome& outcome) {
    switch (outcome.kind) {
        case StopKind::Stopped:
            return "stop_status=stopped";
        case StopKind::Aborted:
            return "stop_status=aborted_error=" + std::to_string(outcome.code);
        case StopKind::Timeout:
            return "stop_status=timeout";
        case StopKind::Error:
            return "stop_status=error_win32=" + std::to_string(win32_of(outcome.hr));
    }
    return "stop_status=timeout";
}

StopOutcome stop_and_verify(const BluetoothLEAdvertisementPublisher& publisher) noexcept {
    try {
        publisher.Stop();
    } catch (const winrt::hresult_error& e) {
        return StopOutcome{StopKind::Error, 0, static_cast<int32_t>(e.code())};
    } catch (...) {
        return StopOutcome{StopKind::Error, 0, static_cast<int32_t>(0x80004005u)};
    }

    const auto deadline = std::chrono::steady_clock::now() + kStopTimeout;
    while (true) {
        try {
            const auto status = publisher.Status();
            if (status == BluetoothLEAdvertisementPublisherStatus::Stopped) {
                return StopOutcome{StopKind::Stopped, 0, 0};
            }
            if (status == BluetoothLEAdvertisementPublisherStatus::Aborted) {
                return StopOutcome{StopKind::Aborted, 0, 0};
            }
        } catch (const winrt::hresult_error& e) {
            return StopOutcome{StopKind::Error, 0, static_cast<int32_t>(e.code())};
        } catch (...) {
            return StopOutcome{StopKind::Error, 0, static_cast<int32_t>(0x80004005u)};
        }

        if (std::chrono::steady_clock::now() >= deadline) {
            return StopOutcome{StopKind::Timeout, 0, 0};
        }
        std::this_thread::sleep_for(kPollInterval);
    }
}

}  // namespace

struct WinRtBleAdvertiser::Impl {
    std::mutex mutex;
    std::vector<PublisherHandle> publishers;
    bool started = false;
    bool disposed = false;

    void stop_locked() noexcept {
        for (auto& publisher : publishers) {
            publisher.try_stop_quietly();
        }
        publishers.clear();
        started = false;
    }
};

std::array<uint8_t, 16> build_passive_adv_frame(
    const std::array<uint8_t, 6>& summary6) noexcept {
    std::array<uint8_t, 16> frame{};
    frame[0] = 0x0E;
    frame[1] = 0x50;
    frame[2] = 0xF8;
    frame[3] = 0x00;
    frame[4] = 0x00;
    frame[5] = 0x00;
    frame[6] = 0x01;
    frame[7] = 0x00;
    frame[8] = 0x01;
    frame[9] = 0x06;
    std::copy(summary6.begin(), summary6.end(), frame.begin() + 10);
    return frame;
}

std::vector<uint8_t> build_test_payload() {
    const auto frame = build_passive_adv_frame(TEST_SUMMARY);
    return std::vector<uint8_t>(frame.begin(), frame.end());
}

std::vector<uint8_t> build_manufacturer_ad_section(uint16_t company_id,
                                                   const std::vector<uint8_t>& payload) {
    const std::size_t payload_with_company = 2 + payload.size();
    if (payload_with_company + 2 > BLE_LEGACY_MAX) {
        throw RadioError::invalid_configuration(
            "advertising section exceeds the 31-byte BLE legacy limit");
    }

    std::vector<uint8_t> section;
    section.reserve(payload_with_company + 2);
    section.push_back(static_cast<uint8_t>(payload_with_company + 1));
    section.push_back(0xFF);
    section.push_back(static_cast<uint8_t>(company_id & 0xFFu));
    section.push_back(static_cast<uint8_t>((company_id >> 8) & 0xFFu));
    section.insert(section.end(), payload.begin(), payload.end());
    return section;
}

ExtractedPayloads extract_payloads(const fenxiang::protocol::BleAdvertisementConfig& config) {
    if (config.instances.empty()) {
        throw RadioError::invalid_configuration(
            "At least one advertising instance is required.");
    }
    std::vector<std::vector<uint8_t>> sections;
    sections.reserve(config.instances.size() * 2);
    for (const auto& instance : config.instances) {
        sections.push_back(instance.advertising);
        sections.push_back(instance.scan_response);
    }
    const auto parsed = fenxiang::protocol::parse_ad_sections(sections);
    ExtractedPayloads out;
    out.company_id = parsed.company_id;
    out.manufacturer_payload = parsed.manufacturer_payload;
    out.service_data16_payloads = parsed.service_data16_payloads;
    return out;
}

WinRtBleAdvertiser::WinRtBleAdvertiser() : impl_(std::make_unique<Impl>()) {}

WinRtBleAdvertiser::~WinRtBleAdvertiser() {
    if (impl_) {
        dispose();
    }
}

WinRtBleAdvertiser::WinRtBleAdvertiser(WinRtBleAdvertiser&&) noexcept = default;
WinRtBleAdvertiser& WinRtBleAdvertiser::operator=(WinRtBleAdvertiser&&) noexcept = default;

const char* WinRtBleAdvertiser::backend_name() const noexcept {
    return BACKEND_NAME;
}

bool WinRtBleAdvertiser::is_running() const noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->started;
}

void WinRtBleAdvertiser::start(const fenxiang::protocol::BleAdvertisementConfig& config) {
    const ExtractedPayloads payloads = extract_payloads(config);
    if (payloads.manufacturer_payload.empty()) {
        throw RadioError::invalid_configuration(
            "The configuration must contain manufacturer data with a non-empty payload.");
    }

    const int32_t init_hr = init_winrt();
    if (init_hr != 0) {
        throw map_start_hresult(init_hr);
    }

    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->disposed) {
        throw RadioError::invalid_configuration("WinRtBleAdvertiser was disposed.");
    }
    if (impl_->started) {
        throw RadioError::invalid_configuration("WinRT BLE advertising is already running.");
    }

    try {
        auto primary_pub =
            create_manufacturer_publisher(payloads.company_id, payloads.manufacturer_payload);
        std::vector<PublisherHandle> handles;
        handles.emplace_back(std::move(primary_pub));
        handles[0].publisher.Start();
        if (handles[0].publisher.Status() == BluetoothLEAdvertisementPublisherStatus::Aborted) {
            throw RadioError::bluetooth_unavailable(
                "The Windows BLE advertisement publisher was aborted immediately.");
        }

        for (const auto& service_data : payloads.service_data16_payloads) {
            auto aux = try_start_service_data_publisher(service_data);
            if (aux.has_value()) {
                handles.emplace_back(std::move(*aux));
            }
        }

        impl_->publishers = std::move(handles);
        impl_->started = true;
    } catch (const RadioError&) {
        impl_->stop_locked();
        throw;
    } catch (const winrt::hresult_error& e) {
        impl_->stop_locked();
        throw map_start_hresult(static_cast<int32_t>(e.code()));
    } catch (...) {
        impl_->stop_locked();
        throw RadioError::bluetooth_unavailable(
            "The Windows BLE advertisement publisher could not start.");
    }
}

bool WinRtBleAdvertiser::try_keepalive() noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->disposed || !impl_->started || impl_->publishers.empty() ||
        !impl_->publishers[0].publisher) {
        return false;
    }
    try {
        const auto status = impl_->publishers[0].publisher.Status();
        return status != BluetoothLEAdvertisementPublisherStatus::Aborted &&
               status != BluetoothLEAdvertisementPublisherStatus::Stopped;
    } catch (...) {
        return false;
    }
}

void WinRtBleAdvertiser::stop() noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->stop_locked();
}

void WinRtBleAdvertiser::dispose() noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->disposed) {
        return;
    }
    impl_->disposed = true;
    impl_->stop_locked();
}

ProbeResult run_ble_probe() {
    const auto started_at = std::chrono::steady_clock::now();
    ProbeResult result("ble");
    auto finish = [&](ProbeFailure failure) {
        result.status = std::move(failure.status);
        result.hresult = failure.hresult;
        result.error_code = failure.error_code;
        result.detail = std::move(failure.detail);
        result.elapsed_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started_at)
                .count());
        return result;
    };

    const int32_t init_hr = init_winrt();
    if (init_hr != 0) {
        return finish(ProbeFailure::from_winrt(init_hr, "winrt_init"));
    }

    const std::vector<uint8_t> payload = build_test_payload();
    auto sync = std::make_shared<ProbeSync>();
    ProbePublisherGuard guard;

    try {
        BluetoothLEAdvertisementPublisher inner;
        std::weak_ptr<ProbeSync> weak_sync = sync;
        guard.token = inner.StatusChanged(
            [weak_sync](
                const BluetoothLEAdvertisementPublisher&,
                const BluetoothLEAdvertisementPublisherStatusChangedEventArgs& args) {
                auto s = weak_sync.lock();
                if (!s || !args) {
                    return;
                }
                try {
                    const auto st = args.Status();
                    int32_t err = 0;
                    try {
                        err = static_cast<int32_t>(args.Error());
                    } catch (...) {
                        err = 0;
                    }
                    {
                        std::lock_guard<std::mutex> lock(s->mutex);
                        s->status = st;
                        s->error = err;
                    }
                    s->cv.notify_all();
                } catch (...) {
                }
            });
        guard.has_token = true;
        guard.publisher = std::move(inner);

        IBuffer buffer = make_buffer(payload);
        BluetoothLEManufacturerData manufacturer(COMPANY_ID, buffer);
        guard.publisher.Advertisement().ManufacturerData().Append(manufacturer);
    } catch (const winrt::hresult_error& e) {
        return finish(ProbeFailure::from_winrt(static_cast<int32_t>(e.code()), "publisher_create"));
    } catch (...) {
        return finish(ProbeFailure::from_winrt(static_cast<int32_t>(0x80004005u),
                                               "publisher_create"));
    }

    try {
        guard.publisher.Start();
    } catch (const winrt::hresult_error& e) {
        return finish(ProbeFailure::from_winrt(static_cast<int32_t>(e.code()), "publisher_start"));
    } catch (...) {
        return finish(ProbeFailure::from_winrt(static_cast<int32_t>(0x80004005u),
                                               "publisher_start"));
    }

    const auto deadline = std::chrono::steady_clock::now() + kStartTimeout;
    bool timed_out = false;
    while (true) {
        try {
            const auto direct = guard.publisher.Status();
            if (direct == BluetoothLEAdvertisementPublisherStatus::Started) {
                break;
            }
            if (direct == BluetoothLEAdvertisementPublisherStatus::Aborted) {
                int32_t err = 0;
                {
                    std::lock_guard<std::mutex> lock(sync->mutex);
                    err = sync->error;
                }
                const StopOutcome stop = stop_and_verify(guard.publisher);
                return finish(ProbeFailure::simple(
                    "failed", static_cast<uint32_t>(err),
                    "started=false;publisher_aborted_error=" + std::to_string(err) + ";" +
                        stop_outcome_text(stop)));
            }
        } catch (const winrt::hresult_error& e) {
            const StopOutcome stop = stop_and_verify(guard.publisher);
            auto failure = ProbeFailure::from_winrt(static_cast<int32_t>(e.code()),
                                                   "publisher_status");
            failure.detail.push_back(';');
            failure.detail.append(stop_outcome_text(stop));
            return finish(std::move(failure));
        }

        std::unique_lock<std::mutex> lock(sync->mutex);
        if (sync->status == BluetoothLEAdvertisementPublisherStatus::Started) {
            break;
        }
        if (sync->status == BluetoothLEAdvertisementPublisherStatus::Aborted) {
            const int32_t err = sync->error;
            lock.unlock();
            const StopOutcome stop = stop_and_verify(guard.publisher);
            return finish(ProbeFailure::simple(
                "failed", static_cast<uint32_t>(err),
                "started=false;publisher_aborted_error=" + std::to_string(err) + ";" +
                    stop_outcome_text(stop)));
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            timed_out = true;
            break;
        }
        const auto prev = sync->status;
        sync->cv.wait_until(lock, deadline, [&]() { return sync->status != prev; });
    }

    if (timed_out) {
        const StopOutcome stop = stop_and_verify(guard.publisher);
        return finish(ProbeFailure::simple(
            "timeout", std::nullopt,
            "started=false;timeout_ms=3000;" + stop_outcome_text(stop)));
    }

    const StopOutcome stop = stop_and_verify(guard.publisher);
    switch (stop.kind) {
        case StopKind::Stopped: {
            char buf[128]{};
            std::snprintf(buf, sizeof(buf),
                          "company_id=0x%04X;payload_len=%zu;started=true;stop_status=stopped",
                          static_cast<unsigned int>(COMPANY_ID), payload.size());
            result.status = "ok";
            result.detail = buf;
            result.elapsed_ms = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - started_at)
                    .count());
            return result;
        }
        case StopKind::Aborted:
            return finish(ProbeFailure::simple(
                "failed", static_cast<uint32_t>(stop.code),
                "started=true;stop_status=aborted_error=" + std::to_string(stop.code)));
        case StopKind::Timeout:
            return finish(ProbeFailure::simple(
                "timeout", std::nullopt,
                "started=true;stop_status=timeout;stop_timeout_ms=2000"));
        case StopKind::Error: {
            auto failure = ProbeFailure::from_winrt(stop.hr, "publisher_stop");
            failure.detail.append(";started=true");
            return finish(std::move(failure));
        }
    }
    return result;
}

}  // namespace ble_advertiser
}  // namespace radio
}  // namespace fenxiang
