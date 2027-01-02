#include "fenxiang/radio/ble_scanner.h"

#include "fenxiang/radio/probe.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <winrt/base.h>
#include <winrt/Windows.Devices.Bluetooth.Advertisement.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.Streams.h>

#include <algorithm>
#include <climits>
#include <condition_variable>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace fenxiang {
namespace radio {
namespace ble_scanner {

namespace {

using winrt::Windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementReceivedEventArgs;
using winrt::Windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementWatcher;
using winrt::Windows::Devices::Bluetooth::Advertisement::BluetoothLEScanningMode;
using winrt::Windows::Storage::Streams::DataReader;
using winrt::Windows::Storage::Streams::IBuffer;

constexpr std::chrono::milliseconds kStopEarlyGracePeriod(600);

Uuid128 winrt_guid_to_uuid128(const winrt::guid& g) noexcept {
    Uuid128 out{};
    out[0] = static_cast<uint8_t>((g.Data1 >> 24) & 0xFFu);
    out[1] = static_cast<uint8_t>((g.Data1 >> 16) & 0xFFu);
    out[2] = static_cast<uint8_t>((g.Data1 >> 8) & 0xFFu);
    out[3] = static_cast<uint8_t>(g.Data1 & 0xFFu);
    out[4] = static_cast<uint8_t>((g.Data2 >> 8) & 0xFFu);
    out[5] = static_cast<uint8_t>(g.Data2 & 0xFFu);
    out[6] = static_cast<uint8_t>((g.Data3 >> 8) & 0xFFu);
    out[7] = static_cast<uint8_t>(g.Data3 & 0xFFu);
    for (std::size_t i = 0; i < 8; ++i) {
        out[8 + i] = g.Data4[i];
    }
    return out;
}

std::vector<uint8_t> read_buffer(const IBuffer& buffer) {
    const uint32_t length = buffer.Length();
    if (length == 0) {
        return {};
    }
    std::vector<uint8_t> data(length, 0);
    DataReader reader = DataReader::FromBuffer(buffer);
    reader.ReadBytes(winrt::array_view<uint8_t>(data.data(), data.data() + data.size()));
    return data;
}

RadioError map_scan_hresult(int32_t hr) {
    const uint32_t hru = hresult_of(hr);
    return RadioError::with_native(
        RadioFailureReason::BluetoothUnavailable,
        "BLE scanning failed (" + describe_hresult("Exception", hru) + ").",
        static_cast<int32_t>(hru));
}

std::optional<std::vector<uint8_t>> extract_tlv_summary(const std::vector<uint8_t>& data) {
    if (data.size() < MINIMUM_DISCOVERY_RECORD_BYTES) {
        return std::nullopt;
    }
    std::size_t cursor = 9;
    while (cursor < data.size()) {
        const uint8_t header = data[cursor];
        ++cursor;
        const uint8_t record_type = static_cast<uint8_t>(header >> 5);
        const std::size_t length = static_cast<std::size_t>(header & 0x1Fu);
        if (length > data.size() - cursor) {
            return std::nullopt;
        }
        if (length == SUMMARY_BYTES && record_type == 0) {
            return std::vector<uint8_t>(
                data.begin() + static_cast<std::ptrdiff_t>(cursor),
                data.begin() + static_cast<std::ptrdiff_t>(cursor + SUMMARY_BYTES));
        }
        cursor += length;
    }
    return std::nullopt;
}

std::string hex_lower(const std::vector<uint8_t>& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

bool is_ascii_whitespace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

bool is_utf8_valid_and_clean(const std::string& s, std::size_t& out_char_count) noexcept {
    out_char_count = 0;
    std::size_t i = 0;
    while (i < s.size()) {
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        uint32_t cp = 0;
        std::size_t len = 1;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            len = 2;
            cp = b0 & 0x1Fu;
        } else if ((b0 & 0xF0u) == 0xE0u) {
            len = 3;
            cp = b0 & 0x0Fu;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            len = 4;
            cp = b0 & 0x07u;
        } else {
            return false;
        }
        if (i + len > s.size()) {
            return false;
        }
        for (std::size_t j = 1; j < len; ++j) {
            const uint8_t c = static_cast<uint8_t>(s[i + j]);
            if ((c & 0xC0u) != 0x80u) {
                return false;
            }
            cp = (cp << 6) | (c & 0x3Fu);
        }
        if ((len == 2 && cp < 0x80u) || (len == 3 && cp < 0x800u) ||
            (len == 4 && cp < 0x10000u) || cp > 0x10FFFFu ||
            (cp >= 0xD800u && cp <= 0xDFFFu)) {
            return false;
        }
        if (cp < 0x20u || (cp >= 0x7Fu && cp <= 0x9Fu) || cp == 0xFFFDu) {
            return false;
        }
        ++out_char_count;
        i += len;
    }
    return true;
}

std::string trim_ascii(const std::string& s) {
    std::size_t begin = 0;
    std::size_t end = s.size();
    while (begin < end && is_ascii_whitespace(s[begin])) {
        ++begin;
    }
    while (end > begin && is_ascii_whitespace(s[end - 1])) {
        --end;
    }
    return s.substr(begin, end - begin);
}

struct MutableDevice {
    uint64_t bluetooth_address = 0;
    std::optional<std::string> device_name;
    bool has_fe35 = false;
    int32_t best_rssi_dbm = INT32_MIN;
    int32_t seen_count = 0;
};

struct ScanSync {
    ScanAccumulator accumulator;
    std::mutex mutex;
    std::condition_variable cv;
    bool notified_fe35 = false;
};

struct WatcherGuard {
    BluetoothLEAdvertisementWatcher watcher{nullptr};
    winrt::event_token token{};
    bool has_token = false;

    ~WatcherGuard() {
        if (watcher) {
            try {
                watcher.Stop();
            } catch (...) {
            }
            if (has_token) {
                try {
                    watcher.Received(token);
                } catch (...) {
                }
                has_token = false;
            }
        }
    }
};

void observe_event(ScanAccumulator& accumulator,
                   const BluetoothLEAdvertisementReceivedEventArgs& received) {
    uint64_t address = 0;
    try {
        address = received.BluetoothAddress();
    } catch (...) {
        return;
    }

    int32_t rssi = 0;
    try {
        rssi = static_cast<int32_t>(received.RawSignalStrengthInDBm());
    } catch (...) {
        rssi = 0;
    }

    winrt::Windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisement advertisement{
        nullptr};
    try {
        advertisement = received.Advertisement();
    } catch (...) {
        return;
    }
    if (!advertisement) {
        return;
    }

    std::vector<Uuid128> service_uuids;
    try {
        const auto uuids = advertisement.ServiceUuids();
        if (uuids) {
            for (const auto& uuid : uuids) {
                service_uuids.push_back(winrt_guid_to_uuid128(uuid));
            }
        }
    } catch (...) {
    }

    std::vector<std::vector<uint8_t>> manufacturer_data;
    try {
        const auto entries = advertisement.GetManufacturerDataByCompanyId(MANUFACTURER_COMPANY_ID);
        if (entries) {
            for (const auto& entry : entries) {
                try {
                    const auto buffer = entry.Data();
                    if (buffer) {
                        manufacturer_data.push_back(read_buffer(buffer));
                    }
                } catch (...) {
                }
            }
        }
    } catch (...) {
    }

    std::vector<std::pair<uint8_t, std::vector<uint8_t>>> data_sections;
    try {
        const auto sections = advertisement.DataSections();
        if (sections) {
            for (const auto& section : sections) {
                try {
                    const uint8_t data_type = section.DataType();
                    const auto buffer = section.Data();
                    if (buffer) {
                        data_sections.emplace_back(data_type, read_buffer(buffer));
                    }
                } catch (...) {
                }
            }
        }
    } catch (...) {
    }

    accumulator.observe_raw(address, rssi, service_uuids, manufacturer_data, data_sections);
}

}  // namespace

struct ScanAccumulator::Impl {
    mutable std::mutex mutex;
    std::map<std::string, MutableDevice> devices;
    std::map<uint64_t, std::string> summary_by_address;
    std::map<uint64_t, std::string> names_by_address;
    std::set<uint64_t> fe35_addresses;
};

std::string DiscoveredShareDevice::to_string() const {
    return "DiscoveredShareDevice { SummaryHex = " + summary_hex +
           ", DeviceName = " + (device_name.has_value() ? *device_name : "(unknown)") +
           ", HasFe35 = " + (has_fe35 ? "true" : "false") +
           ", BestRssiDbm = " + std::to_string(best_rssi_dbm) +
           ", SeenCount = " + std::to_string(seen_count) + " }";
}

std::string DiscoveredShareDevice::to_debug_string() const {
    return "DiscoveredShareDevice { summary_hex: \"" + summary_hex +
           "\", device_name: " +
           (device_name.has_value() ? ("\"" + *device_name + "\"") : "none") +
           ", has_fe35: " + (has_fe35 ? "true" : "false") +
           ", best_rssi_dbm: " + std::to_string(best_rssi_dbm) +
           ", seen_count: " + std::to_string(seen_count) +
           ", bluetooth_address: \"redacted\" }";
}

void validate_timeout(std::optional<std::chrono::milliseconds> timeout) {
    if (!timeout.has_value()) {
        return;
    }
    const auto ms = timeout->count();
    if (ms <= 0 || static_cast<double>(ms) > MAXIMUM_TIMEOUT_MILLISECONDS) {
        throw RadioError::invalid_configuration(
            "The scan timeout must be positive and within the WinRT timer limit, or infinite.");
    }
}

std::optional<std::vector<uint8_t>> extract_nearby_summary(
    const std::vector<std::vector<uint8_t>>& manufacturer_data) {
    for (const auto& data : manufacturer_data) {
        if (data.size() > MAX_MANUFACTURER_DATA_BYTES) {
            continue;
        }
        if (data.size() >= 9 && data[0] == DISCOVERY_RECORD_TYPE) {
            auto summary = extract_tlv_summary(data);
            if (summary.has_value()) {
                return summary;
            }
        }
    }
    return std::nullopt;
}

std::optional<std::vector<uint8_t>> extract_fe35_summary(
    const std::vector<std::pair<uint8_t, std::vector<uint8_t>>>& data_sections) {
    for (const auto& [data_type, data] : data_sections) {
        if (data_type != SERVICE_DATA_DATA_TYPE) {
            continue;
        }
        if (data.size() >= 12 && data[0] == FE35_UUID_LOW && data[1] == FE35_UUID_HIGH &&
            data[2] == FE35_SUMMARY_SUBTYPE && data[3] == 0x03 && data[4] == 0x00 &&
            data[5] == 0x03) {
            return std::vector<uint8_t>(data.begin() + 6, data.begin() + 12);
        }
    }
    return std::nullopt;
}

std::optional<std::string> extract_fe35_device_name(
    const std::vector<std::pair<uint8_t, std::vector<uint8_t>>>& data_sections) {
    for (const auto& [data_type, data] : data_sections) {
        if (data_type != SERVICE_DATA_DATA_TYPE) {
            continue;
        }
        if (data.size() < 5 || data[0] != FE35_UUID_LOW || data[1] != FE35_UUID_HIGH ||
            data[2] != FE35_NAME_SUBTYPE) {
            continue;
        }
        std::size_t end = data.size();
        while (end > 4 && data[end - 1] < 0x20u) {
            --end;
        }
        if (end <= 4) {
            return std::nullopt;
        }
        std::string raw(reinterpret_cast<const char*>(data.data() + 4), end - 4);
        std::string name = trim_ascii(raw);
        std::size_t char_count = 0;
        if (name.empty() || !is_utf8_valid_and_clean(name, char_count) ||
            char_count > MAX_DEVICE_NAME_CHARACTERS) {
            return std::nullopt;
        }
        return name;
    }
    return std::nullopt;
}

ScanAccumulator::ScanAccumulator() : impl_(std::make_unique<Impl>()) {}
ScanAccumulator::~ScanAccumulator() = default;
ScanAccumulator::ScanAccumulator(ScanAccumulator&&) noexcept = default;
ScanAccumulator& ScanAccumulator::operator=(ScanAccumulator&&) noexcept = default;

void ScanAccumulator::observe_raw(
    uint64_t address, int32_t rssi_dbm, const std::vector<Uuid128>& service_uuids,
    const std::vector<std::vector<uint8_t>>& manufacturer_data,
    const std::vector<std::pair<uint8_t, std::vector<uint8_t>>>& data_sections) {
    bool has_fe35 =
        std::find(service_uuids.begin(), service_uuids.end(), SHARE_SERVICE_UUID) !=
        service_uuids.end();
    const auto fe35_summary = extract_fe35_summary(data_sections);
    if (fe35_summary.has_value()) {
        has_fe35 = true;
    }
    const auto nearby = extract_nearby_summary(manufacturer_data);
    const auto summary_bytes = nearby.has_value() ? nearby : fe35_summary;
    const auto device_name = extract_fe35_device_name(data_sections);

    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (has_fe35) {
        impl_->fe35_addresses.insert(address);
    }
    if (device_name.has_value()) {
        impl_->names_by_address[address] = *device_name;
    }
    const bool fe35_seen =
        has_fe35 || (impl_->fe35_addresses.find(address) != impl_->fe35_addresses.end());
    std::optional<std::string> known_name;
    if (const auto it = impl_->names_by_address.find(address);
        it != impl_->names_by_address.end()) {
        known_name = it->second;
    }

    if (summary_bytes.has_value()) {
        const std::string summary = hex_lower(*summary_bytes);
        impl_->summary_by_address[address] = summary;

        MutableDevice& device = impl_->devices[summary];
        device.seen_count += 1;
        if (rssi_dbm > device.best_rssi_dbm) {
            device.best_rssi_dbm = rssi_dbm;
            device.bluetooth_address = address;
        }
        if (device_name.has_value()) {
            device.device_name = device_name;
        } else if (known_name.has_value()) {
            device.device_name = known_name;
        }
        device.has_fe35 = device.has_fe35 || fe35_seen;
        return;
    }

    if (device_name.has_value() || has_fe35) {
        const auto sum_it = impl_->summary_by_address.find(address);
        if (sum_it != impl_->summary_by_address.end()) {
            const auto dev_it = impl_->devices.find(sum_it->second);
            if (dev_it != impl_->devices.end()) {
                if (device_name.has_value()) {
                    dev_it->second.device_name = device_name;
                }
                if (fe35_seen) {
                    dev_it->second.has_fe35 = true;
                }
            }
        }
    }
}

bool ScanAccumulator::has_named_fe35() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    for (const auto& [summary, device] : impl_->devices) {
        (void)summary;
        if (device.has_fe35 && device.device_name.has_value() &&
            !trim_ascii(*device.device_name).empty()) {
            return true;
        }
    }
    return false;
}

std::vector<DiscoveredShareDevice> ScanAccumulator::snapshot() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    std::vector<DiscoveredShareDevice> devices;
    devices.reserve(impl_->devices.size());
    for (const auto& [summary, device] : impl_->devices) {
        DiscoveredShareDevice out;
        out.summary_hex = summary;
        out.device_name = device.device_name;
        out.has_fe35 = device.has_fe35;
        out.best_rssi_dbm = (device.best_rssi_dbm == INT32_MIN) ? 0 : device.best_rssi_dbm;
        out.seen_count = device.seen_count;
        out.bluetooth_address_ = device.bluetooth_address;
        devices.push_back(std::move(out));
    }
    std::sort(devices.begin(), devices.end(),
              [](const DiscoveredShareDevice& left, const DiscoveredShareDevice& right) {
                  if (left.best_rssi_dbm != right.best_rssi_dbm) {
                      return left.best_rssi_dbm > right.best_rssi_dbm;
                  }
                  return left.summary_hex < right.summary_hex;
              });
    return devices;
}

std::vector<DiscoveredShareDevice> BleShareScanner::scan(std::chrono::milliseconds timeout,
                                                       bool stop_early_on_fe35) const {
    validate_timeout(timeout);
    return scan_with_timeout(timeout, stop_early_on_fe35, nullptr);
}

std::vector<DiscoveredShareDevice> BleShareScanner::scan_with_timeout(
    std::optional<std::chrono::milliseconds> timeout, bool stop_early_on_fe35,
    const std::atomic<bool>* cancel_flag) const {
    validate_timeout(timeout);

    const int32_t init_hr = init_winrt();
    if (init_hr != 0) {
        throw map_scan_hresult(init_hr);
    }

    auto sync = std::make_shared<ScanSync>();
    WatcherGuard guard;

    try {
        BluetoothLEAdvertisementWatcher watcher;
        watcher.ScanningMode(BluetoothLEScanningMode::Active);
        watcher.AllowExtendedAdvertisements(true);

        std::weak_ptr<ScanSync> weak_sync = sync;
        guard.token = watcher.Received(
            [weak_sync, stop_early_on_fe35](
                const BluetoothLEAdvertisementWatcher&,
                const BluetoothLEAdvertisementReceivedEventArgs& args) {
                auto s = weak_sync.lock();
                if (!s || !args) {
                    return;
                }
                observe_event(s->accumulator, args);
                if (stop_early_on_fe35 && s->accumulator.has_named_fe35()) {
                    {
                        std::lock_guard<std::mutex> lock(s->mutex);
                        s->notified_fe35 = true;
                    }
                    s->cv.notify_all();
                }
            });
        guard.has_token = true;
        guard.watcher = std::move(watcher);
        guard.watcher.Start();
    } catch (const winrt::hresult_error& e) {
        throw map_scan_hresult(static_cast<int32_t>(e.code()));
    } catch (const RadioError&) {
        throw;
    } catch (...) {
        throw RadioError::bluetooth_unavailable("BLE scanning failed.");
    }

    const auto is_cancelled = [&]() -> bool {
        return cancel_flag != nullptr && cancel_flag->load(std::memory_order_acquire);
    };

    const std::optional<std::chrono::steady_clock::time_point> deadline =
        timeout.has_value()
            ? std::optional<std::chrono::steady_clock::time_point>(
                  std::chrono::steady_clock::now() + *timeout)
            : std::nullopt;

    auto wait_slice = [&](std::chrono::steady_clock::time_point target) {
        std::unique_lock<std::mutex> lock(sync->mutex);
        while (!is_cancelled()) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= target) {
                break;
            }
            const auto step = std::min(target, now + std::chrono::milliseconds(50));
            sync->cv.wait_until(lock, step);
        }
    };

    if (stop_early_on_fe35) {
        std::unique_lock<std::mutex> lock(sync->mutex);
        while (!sync->notified_fe35 && !sync->accumulator.has_named_fe35() && !is_cancelled()) {
            if (deadline.has_value()) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= *deadline) {
                    break;
                }
                const auto step = std::min(*deadline, now + std::chrono::milliseconds(50));
                sync->cv.wait_until(lock, step);
            } else {
                sync->cv.wait_for(lock, std::chrono::milliseconds(50));
            }
        }
        const bool found = sync->notified_fe35 || sync->accumulator.has_named_fe35();
        lock.unlock();
        if (found && !is_cancelled()) {
            auto grace_target = std::chrono::steady_clock::now() + kStopEarlyGracePeriod;
            if (deadline.has_value() && *deadline < grace_target) {
                grace_target = *deadline;
            }
            wait_slice(grace_target);
        }
    } else if (deadline.has_value()) {
        wait_slice(*deadline);
    } else {
        while (!is_cancelled()) {
            std::unique_lock<std::mutex> lock(sync->mutex);
            sync->cv.wait_for(lock, std::chrono::milliseconds(50));
        }
    }

    return sync->accumulator.snapshot();
}

}  // namespace ble_scanner
}  // namespace radio
}  // namespace fenxiang
