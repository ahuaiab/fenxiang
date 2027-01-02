#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fenxiang {
namespace radio {
namespace modem {

// Portable 128-bit GUID value mirroring Windows `GUID` without exposing Windows SDK headers.
struct Guid {
    uint32_t data1 = 0;
    uint16_t data2 = 0;
    uint16_t data3 = 0;
    std::array<uint8_t, 8> data4{};

    bool operator==(const Guid& other) const noexcept = default;
};

inline constexpr Guid EMPTY_GUID{};

inline bool is_empty_guid(const Guid& guid) noexcept {
    return guid == EMPTY_GUID;
}

// Cooperative cancellation token shared across blocking modem operations.
// Copies share the same underlying cancellation state.
class CancelToken {
public:
    CancelToken();
    ~CancelToken();

    CancelToken(const CancelToken&) noexcept = default;
    CancelToken& operator=(const CancelToken&) noexcept = default;
    CancelToken(CancelToken&&) noexcept = default;
    CancelToken& operator=(CancelToken&&) noexcept = default;

    void cancel() const noexcept;
    bool is_cancelled() const noexcept;

    // Waits up to `duration` for cancellation. Returns true if cancelled, false on timeout.
    bool wait_for(std::chrono::milliseconds duration) const;

    // Registers a callback invoked immediately if already cancelled, or upon `cancel()`.
    // Returns a non-zero registration id that can be passed to `remove_listener`.
    uint64_t add_listener(std::function<void()> callback) const;
    void remove_listener(uint64_t listener_id) const noexcept;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

// Sleeps for `duration`, returning `false` early if `cancel` is triggered.
bool sleep_cancellable(std::chrono::milliseconds duration,
                       const CancelToken* cancel = nullptr);

// Returns true when `cancel` is non-null and cancelled.
bool check_cancel(const CancelToken* cancel) noexcept;

// Formats six MAC bytes as lowercase colon-separated hex (e.g. "0a:1b:2c:3d:4e:5f").
std::string format_mac6(const std::array<uint8_t, 6>& mac6);

// Escapes `&`, `<`, `>`, `"` and `'` for XML text nodes (`SecurityElement.Escape`).
std::string escape_xml(std::string_view value);

// Uppercase hexadecimal encoding of raw bytes or UTF-8 text.
std::string hex_upper(const uint8_t* data, std::size_t len);
std::string hex_upper(const std::vector<uint8_t>& bytes);
std::string hex_upper(std::string_view utf8);

// Removes embedded double quotes and trims surrounding whitespace for `netsh` args.
std::string escape_netsh_arg(std::string_view value);

// True when `description` is non-blank and contains case-insensitive `"Wi-Fi Direct"`.
bool is_wifi_direct_description(std::string_view description) noexcept;

// True when a 48-bit Bluetooth address is nonzero and fits in 48 bits.
bool is_valid_bt_mac48(uint64_t bt_mac48) noexcept;

// Parses a GUID from `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` or unbraced form.
std::optional<Guid> parse_adapter_guid(std::string_view text);

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
