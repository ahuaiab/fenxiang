#pragma once

#include "fenxiang/radio/error.h"
#include "fenxiang/radio/modem/modem_radio.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace fenxiang {
namespace radio {
namespace modem {

// Standard OpenHarmony SoftBus BR SPP service UUID.
inline constexpr Guid SOFTBUS_BR_SPP_UUID = {
    0x8ce255c0u,
    0x200au,
    0x11e0u,
    {0xac, 0x64, 0x08, 0x00, 0x20, 0x0c, 0x9a, 0x66},
};

// WinSock RFCOMM constants (prefixed to avoid collisions with `<winsock2.h>` macros).
inline constexpr int32_t RFCOMM_AF_BTH = 32;
inline constexpr int32_t RFCOMM_SOCK_STREAM = 1;
inline constexpr int32_t RFCOMM_BTHPROTO_RFCOMM = 3;
inline constexpr int32_t RFCOMM_SOL_RFCOMM = 3;
inline constexpr int32_t RFCOMM_SO_BTH_AUTHENTICATE = static_cast<int32_t>(0x80000001u);
inline constexpr int32_t RFCOMM_SO_BTH_ENCRYPT = 2;

#pragma pack(push, 1)
struct SockAddrBth {
    uint16_t address_family = static_cast<uint16_t>(RFCOMM_AF_BTH);
    uint64_t bt_addr = 0;
    Guid service_class_id{};
    uint32_t port = 0;
};
#pragma pack(pop)

static_assert(sizeof(SockAddrBth) == 30, "SockAddrBth must be packed to 30 bytes");
static_assert(alignof(SockAddrBth) == 1, "SockAddrBth must have 1-byte alignment");

class RfcommError : public std::runtime_error {
public:
    enum class Kind {
        ArgumentOutOfRange,
        Disposed,
        AlreadyConnected,
        Radio,
        Cancelled,
        Io,
        EndOfStream,
    };

    RfcommError(Kind kind, const std::string& message, std::string param = {},
                std::optional<RadioFailureReason> radio_reason = std::nullopt,
                int32_t wsa_error = 0, int32_t read_bytes = 0)
        : std::runtime_error(message),
          kind_(kind),
          param_(std::move(param)),
          radio_reason_(radio_reason),
          wsa_error_(wsa_error),
          read_bytes_(read_bytes) {}

    static RfcommError argument_out_of_range(std::string param, const std::string& message) {
        return RfcommError(Kind::ArgumentOutOfRange, message, std::move(param));
    }

    static RfcommError disposed() {
        return RfcommError(Kind::Disposed,
                           "Cannot access a disposed object: BluetoothRfcommClient.");
    }

    static RfcommError already_connected() {
        return RfcommError(Kind::AlreadyConnected,
                           "The RFCOMM client is already connected.");
    }

    static RfcommError from_radio(const RadioError& err) {
        return RfcommError(Kind::Radio, err.message(), {}, err.reason(),
                           err.native_error_code());
    }

    static RfcommError cancelled() {
        return RfcommError(Kind::Cancelled, "The operation was canceled.");
    }

    static RfcommError io(const std::string& message, int32_t wsa_error) {
        return RfcommError(Kind::Io, message, {}, std::nullopt, wsa_error);
    }

    static RfcommError end_of_stream(const std::string& message, int32_t read_bytes,
                                     int32_t wsa_error) {
        return RfcommError(Kind::EndOfStream, message, {}, std::nullopt, wsa_error,
                           read_bytes);
    }

    Kind kind() const noexcept { return kind_; }
    const std::string& param() const noexcept { return param_; }
    std::optional<RadioFailureReason> radio_reason() const noexcept { return radio_reason_; }
    int32_t wsa_error() const noexcept { return wsa_error_; }
    int32_t read_bytes() const noexcept { return read_bytes_; }

private:
    Kind kind_;
    std::string param_;
    std::optional<RadioFailureReason> radio_reason_;
    int32_t wsa_error_ = 0;
    int32_t read_bytes_ = 0;
};

// Formats a 48-bit Bluetooth address into lowercase colon-separated MAC text.
std::string format_bt_address(uint64_t address);

// Opens an unauthenticated/unpaired Classic Bluetooth RFCOMM stream to
// HarmonyOS `softbus_server`'s `BrManagerInsecure` listener.
class BluetoothRfcommClient {
public:
    BluetoothRfcommClient();
    ~BluetoothRfcommClient();

    BluetoothRfcommClient(const BluetoothRfcommClient&) = delete;
    BluetoothRfcommClient& operator=(const BluetoothRfcommClient&) = delete;
    BluetoothRfcommClient(BluetoothRfcommClient&&) noexcept;
    BluetoothRfcommClient& operator=(BluetoothRfcommClient&&) noexcept;

    bool is_connected() const noexcept;

    void connect(uint64_t bt_mac48, std::chrono::milliseconds timeout,
                 const CancelToken* cancel = nullptr);

    void send_all(const uint8_t* data, std::size_t len);
    void send_all(const std::vector<uint8_t>& data);

    std::vector<uint8_t> read_exact(int32_t count);

    static std::string try_get_local_bluetooth_mac();

    void dispose() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
