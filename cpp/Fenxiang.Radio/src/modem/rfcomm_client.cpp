#include "fenxiang/radio/modem/rfcomm_client.h"

#include "fenxiang/radio/probe.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <winrt/base.h>
#include <winrt/Windows.Devices.Bluetooth.h>
#include <winrt/Windows.Foundation.h>

#include "modem_radio_internal.h"

#include <algorithm>
#include <climits>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fenxiang {
namespace radio {
namespace modem {

namespace {

struct WsaSession {
    bool initialized = false;

    WsaSession() = default;
    ~WsaSession() noexcept { reset(); }

    WsaSession(const WsaSession&) = delete;
    WsaSession& operator=(const WsaSession&) = delete;

    static std::unique_ptr<WsaSession> acquire(int32_t& out_error) {
        WSADATA data{};
        const int rc = ::WSAStartup(MAKEWORD(2, 2), &data);
        if (rc != 0) {
            out_error = static_cast<int32_t>(rc);
            return nullptr;
        }
        auto session = std::make_unique<WsaSession>();
        session->initialized = true;
        out_error = 0;
        return session;
    }

    void reset() noexcept {
        if (initialized) {
            ::WSACleanup();
            initialized = false;
        }
    }
};

struct OwnedSocket {
    SOCKET handle = INVALID_SOCKET;

    OwnedSocket() noexcept = default;
    explicit OwnedSocket(SOCKET s) noexcept : handle(s) {}
    ~OwnedSocket() noexcept { reset(); }

    OwnedSocket(const OwnedSocket&) = delete;
    OwnedSocket& operator=(const OwnedSocket&) = delete;
    OwnedSocket(OwnedSocket&& other) noexcept : handle(other.handle) {
        other.handle = INVALID_SOCKET;
    }
    OwnedSocket& operator=(OwnedSocket&& other) noexcept {
        if (this != &other) {
            reset();
            handle = other.handle;
            other.handle = INVALID_SOCKET;
        }
        return *this;
    }

    void reset() noexcept {
        if (handle != INVALID_SOCKET) {
            ::closesocket(handle);
            handle = INVALID_SOCKET;
        }
    }

    bool valid() const noexcept { return handle != INVALID_SOCKET; }
};

}  // namespace

struct BluetoothRfcommClient::Impl {
    std::mutex mutex;
    OwnedSocket socket;
    std::unique_ptr<WsaSession> wsa_session;
    bool disposed = false;

    void close_socket_internal() noexcept {
        OwnedSocket to_close;
        std::unique_ptr<WsaSession> to_release;
        {
            std::lock_guard<std::mutex> lock(mutex);
            to_close = std::move(socket);
            to_release = std::move(wsa_session);
        }
        to_close.reset();
        to_release.reset();
    }

    SOCKET active_socket_handle() {
        std::lock_guard<std::mutex> lock(mutex);
        if (disposed || !socket.valid()) {
            throw RfcommError::disposed();
        }
        return socket.handle;
    }
};

std::string format_bt_address(uint64_t address) {
    const std::array<uint8_t, 6> mac6 = {
        static_cast<uint8_t>((address >> 40) & 0xFFu),
        static_cast<uint8_t>((address >> 32) & 0xFFu),
        static_cast<uint8_t>((address >> 24) & 0xFFu),
        static_cast<uint8_t>((address >> 16) & 0xFFu),
        static_cast<uint8_t>((address >> 8) & 0xFFu),
        static_cast<uint8_t>(address & 0xFFu),
    };
    return format_mac6(mac6);
}

BluetoothRfcommClient::BluetoothRfcommClient() : impl_(std::make_unique<Impl>()) {}

BluetoothRfcommClient::~BluetoothRfcommClient() {
    if (impl_) {
        dispose();
    }
}

BluetoothRfcommClient::BluetoothRfcommClient(BluetoothRfcommClient&&) noexcept = default;
BluetoothRfcommClient& BluetoothRfcommClient::operator=(BluetoothRfcommClient&&) noexcept = default;

bool BluetoothRfcommClient::is_connected() const noexcept {
    if (!impl_) {
        return false;
    }
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return !impl_->disposed && impl_->socket.valid();
}

void BluetoothRfcommClient::connect(uint64_t bt_mac48, std::chrono::milliseconds timeout,
                                    const CancelToken* cancel) {
    if (!is_valid_bt_mac48(bt_mac48)) {
        throw RfcommError::argument_out_of_range(
            "btMac48", "Bluetooth address must be a nonzero 48-bit value.");
    }
    if (timeout.count() <= 0) {
        throw RfcommError::argument_out_of_range("timeout", "Timeout must be positive.");
    }

    int32_t wsa_init_err = 0;
    auto wsa = WsaSession::acquire(wsa_init_err);
    if (!wsa) {
        throw RfcommError::from_radio(RadioError::with_native(
            RadioFailureReason::BluetoothUnavailable,
            "RFCOMM socket creation failed (WSA=" + std::to_string(wsa_init_err) + ").",
            wsa_init_err));
    }

    const SOCKET raw = ::socket(RFCOMM_AF_BTH, RFCOMM_SOCK_STREAM, RFCOMM_BTHPROTO_RFCOMM);
    if (raw == INVALID_SOCKET) {
        const int32_t err = static_cast<int32_t>(::WSAGetLastError());
        throw RfcommError::from_radio(RadioError::with_native(
            RadioFailureReason::BluetoothUnavailable,
            "RFCOMM socket creation failed (WSA=" + std::to_string(err) + ").", err));
    }
    OwnedSocket sock(raw);

    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->disposed) {
            throw RfcommError::disposed();
        }
        if (impl_->socket.valid()) {
            throw RfcommError::already_connected();
        }
        impl_->wsa_session = std::move(wsa);
        impl_->socket = std::move(sock);
    }

    const int32_t zero = 0;
    (void)::setsockopt(raw, RFCOMM_SOL_RFCOMM, RFCOMM_SO_BTH_AUTHENTICATE,
                       reinterpret_cast<const char*>(&zero), static_cast<int>(sizeof(zero)));
    (void)::setsockopt(raw, RFCOMM_SOL_RFCOMM, RFCOMM_SO_BTH_ENCRYPT,
                       reinterpret_cast<const char*>(&zero), static_cast<int>(sizeof(zero)));

    SockAddrBth address{};
    address.address_family = static_cast<uint16_t>(RFCOMM_AF_BTH);
    address.bt_addr = bt_mac48;
    address.service_class_id = SOFTBUS_BR_SPP_UUID;
    address.port = 0;

    std::mutex wait_mutex;
    std::condition_variable wait_cv;
    bool done = false;
    int32_t connect_wsa_error = 0;

    std::thread worker([&]() {
        const int rc = ::connect(raw, reinterpret_cast<const sockaddr*>(&address),
                                 static_cast<int>(sizeof(SockAddrBth)));
        const int32_t err = (rc == 0) ? 0 : static_cast<int32_t>(::WSAGetLastError());
        {
            std::lock_guard<std::mutex> lk(wait_mutex);
            connect_wsa_error = err;
            done = true;
        }
        wait_cv.notify_all();
    });

    uint64_t cancel_listener_id = 0;
    if (cancel != nullptr) {
        cancel_listener_id = cancel->add_listener([&]() {
            std::lock_guard<std::mutex> lk(wait_mutex);
            wait_cv.notify_all();
        });
    }

    const auto deadline = std::chrono::steady_clock::now() + timeout;
    bool completed = false;
    {
        std::unique_lock<std::mutex> lk(wait_mutex);
        wait_cv.wait_until(lk, deadline, [&]() {
            return done || check_cancel(cancel);
        });
        completed = done;
    }

    if (cancel != nullptr && cancel_listener_id != 0) {
        cancel->remove_listener(cancel_listener_id);
    }

    if (!completed) {
        impl_->close_socket_internal();
        worker.join();
        if (check_cancel(cancel)) {
            throw RfcommError::cancelled();
        }
        throw RfcommError::from_radio(RadioError::timeout("RFCOMM connect timed out."));
    }

    worker.join();
    if (check_cancel(cancel)) {
        impl_->close_socket_internal();
        throw RfcommError::cancelled();
    }

    if (connect_wsa_error != 0) {
        impl_->close_socket_internal();
        throw RfcommError::from_radio(RadioError::with_native(
            RadioFailureReason::BluetoothUnavailable,
            "RFCOMM connect failed (WSA=" + std::to_string(connect_wsa_error) + ").",
            connect_wsa_error));
    }
}

void BluetoothRfcommClient::send_all(const uint8_t* data, std::size_t len) {
    const SOCKET sock = impl_->active_socket_handle();
    std::size_t total = 0;
    while (total < len) {
        const std::size_t remaining = len - total;
        const int chunk_len = static_cast<int>(
            std::min<std::size_t>(remaining, static_cast<std::size_t>(INT_MAX)));
        const int sent =
            ::send(sock, reinterpret_cast<const char*>(data + total), chunk_len, 0);
        if (sent <= 0) {
            const int32_t err = static_cast<int32_t>(::WSAGetLastError());
            throw RfcommError::io("RFCOMM send failed (WSA=" + std::to_string(err) + ").", err);
        }
        total += static_cast<std::size_t>(sent);
    }
}

void BluetoothRfcommClient::send_all(const std::vector<uint8_t>& data) {
    send_all(data.empty() ? nullptr : data.data(), data.size());
}

std::vector<uint8_t> BluetoothRfcommClient::read_exact(int32_t count) {
    if (count < 0) {
        throw RfcommError::argument_out_of_range("count", "Count must be non-negative.");
    }
    if (count == 0) {
        return {};
    }

    const SOCKET sock = impl_->active_socket_handle();
    const std::size_t count_usize = static_cast<std::size_t>(count);
    std::vector<uint8_t> dst(count_usize, 0);
    std::vector<uint8_t> temp(std::min<std::size_t>(count_usize, 4096), 0);
    std::size_t got = 0;

    while (got < count_usize) {
        const int want = static_cast<int>(std::min(temp.size(), count_usize - got));
        const int n = ::recv(sock, reinterpret_cast<char*>(temp.data()), want, 0);
        if (n <= 0) {
            const int32_t err = static_cast<int32_t>(::WSAGetLastError());
            throw RfcommError::end_of_stream(
                "RFCOMM closed (read=" + std::to_string(n) + ", WSA=" + std::to_string(err) +
                    ").",
                static_cast<int32_t>(n), err);
        }
        const std::size_t n_usize = static_cast<std::size_t>(n);
        std::copy_n(temp.data(), n_usize, dst.data() + got);
        got += n_usize;
    }

    return dst;
}

std::string BluetoothRfcommClient::try_get_local_bluetooth_mac() {
    const std::string unknown = format_mac6({0, 0, 0, 0, 0, 0});
    if (init_winrt() != 0) {
        return unknown;
    }
    try {
        auto adapter =
            winrt::Windows::Devices::Bluetooth::BluetoothAdapter::GetDefaultAsync().get();
        if (!adapter) {
            return unknown;
        }
        const uint64_t address = adapter.BluetoothAddress();
        if (address == 0) {
            return unknown;
        }
        return format_bt_address(address);
    } catch (...) {
        return unknown;
    }
}

void BluetoothRfcommClient::dispose() noexcept {
    if (!impl_) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->disposed) {
            return;
        }
        impl_->disposed = true;
    }
    impl_->close_socket_internal();
}

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
