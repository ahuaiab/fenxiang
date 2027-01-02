#include "modem_radio_internal.h"

#include <algorithm>
#include <cctype>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <utility>

namespace fenxiang {
namespace radio {
namespace modem {

namespace {

struct UniqueWinHandle {
    HANDLE handle = nullptr;
    UniqueWinHandle() noexcept = default;
    explicit UniqueWinHandle(HANDLE h) noexcept
        : handle(h == INVALID_HANDLE_VALUE ? nullptr : h) {}
    ~UniqueWinHandle() noexcept { reset(); }
    UniqueWinHandle(const UniqueWinHandle&) = delete;
    UniqueWinHandle& operator=(const UniqueWinHandle&) = delete;
    UniqueWinHandle(UniqueWinHandle&& other) noexcept : handle(other.handle) {
        other.handle = nullptr;
    }
    UniqueWinHandle& operator=(UniqueWinHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle = other.handle;
            other.handle = nullptr;
        }
        return *this;
    }
    void reset() noexcept {
        if (handle != nullptr) {
            ::CloseHandle(handle);
            handle = nullptr;
        }
    }
    explicit operator bool() const noexcept { return handle != nullptr; }
};

bool is_ascii_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool is_whitespace_char(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

std::string_view trim_view(std::string_view s) noexcept {
    while (!s.empty() && is_whitespace_char(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && is_whitespace_char(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

template <typename UInt>
bool parse_hex_exact(std::string_view s, UInt& out) noexcept {
    UInt val = 0;
    for (char ch : s) {
        if (!is_ascii_hex(ch)) {
            return false;
        }
        UInt digit = 0;
        if (ch >= '0' && ch <= '9') {
            digit = static_cast<UInt>(ch - '0');
        } else if (ch >= 'a' && ch <= 'f') {
            digit = static_cast<UInt>(ch - 'a' + 10);
        } else {
            digit = static_cast<UInt>(ch - 'A' + 10);
        }
        val = static_cast<UInt>((val << 4) | digit);
    }
    out = val;
    return true;
}

}  // namespace

struct CancelToken::Impl {
    mutable std::mutex mutex;
    std::condition_variable cv;
    bool cancelled = false;
    uint64_t next_id = 1;
    std::vector<std::pair<uint64_t, std::function<void()>>> listeners;
};

CancelToken::CancelToken() : impl_(std::make_shared<Impl>()) {}
CancelToken::~CancelToken() = default;

void CancelToken::cancel() const noexcept {
    if (!impl_) {
        return;
    }
    std::vector<std::function<void()>> to_invoke;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->cancelled) {
            return;
        }
        impl_->cancelled = true;
        to_invoke.reserve(impl_->listeners.size());
        for (auto& entry : impl_->listeners) {
            if (entry.second) {
                to_invoke.push_back(std::move(entry.second));
            }
        }
        impl_->listeners.clear();
    }
    impl_->cv.notify_all();
    for (const auto& cb : to_invoke) {
        try {
            cb();
        } catch (...) {
        }
    }
}

bool CancelToken::is_cancelled() const noexcept {
    if (!impl_) {
        return false;
    }
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->cancelled;
}

bool CancelToken::wait_for(std::chrono::milliseconds duration) const {
    if (!impl_) {
        std::this_thread::sleep_for(duration);
        return false;
    }
    std::unique_lock<std::mutex> lock(impl_->mutex);
    if (impl_->cancelled) {
        return true;
    }
    if (duration.count() <= 0) {
        return impl_->cancelled;
    }
    return impl_->cv.wait_for(lock, duration, [this] { return impl_->cancelled; });
}

uint64_t CancelToken::add_listener(std::function<void()> callback) const {
    if (!impl_ || !callback) {
        return 0;
    }
    bool already_cancelled = false;
    uint64_t id = 0;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->cancelled) {
            already_cancelled = true;
        } else {
            id = impl_->next_id++;
            impl_->listeners.emplace_back(id, std::move(callback));
        }
    }
    if (already_cancelled) {
        try {
            callback();
        } catch (...) {
        }
        return 0;
    }
    return id;
}

void CancelToken::remove_listener(uint64_t listener_id) const noexcept {
    if (!impl_ || listener_id == 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(impl_->mutex);
    auto& listeners = impl_->listeners;
    listeners.erase(
        std::remove_if(listeners.begin(), listeners.end(),
                       [listener_id](const auto& item) { return item.first == listener_id; }),
        listeners.end());
}

bool sleep_cancellable(std::chrono::milliseconds duration, const CancelToken* cancel) {
    if (cancel != nullptr) {
        if (cancel->is_cancelled()) {
            return false;
        }
        return !cancel->wait_for(duration);
    }
    if (duration.count() > 0) {
        std::this_thread::sleep_for(duration);
    }
    return true;
}

bool check_cancel(const CancelToken* cancel) noexcept {
    return cancel != nullptr && cancel->is_cancelled();
}

std::string format_mac6(const std::array<uint8_t, 6>& mac6) {
    char buf[18]{};
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x", mac6[0], mac6[1],
                  mac6[2], mac6[3], mac6[4], mac6[5]);
    return std::string(buf);
}

std::string escape_xml(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (char ch : value) {
        switch (ch) {
            case '&':
                out.append("&amp;");
                break;
            case '<':
                out.append("&lt;");
                break;
            case '>':
                out.append("&gt;");
                break;
            case '"':
                out.append("&quot;");
                break;
            case '\'':
                out.append("&apos;");
                break;
            default:
                out.push_back(ch);
                break;
        }
    }
    return out;
}

std::string hex_upper(const uint8_t* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        const uint8_t b = data[i];
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::string hex_upper(const std::vector<uint8_t>& bytes) {
    if (bytes.empty()) {
        return {};
    }
    return hex_upper(bytes.data(), bytes.size());
}

std::string hex_upper(std::string_view utf8) {
    if (utf8.empty()) {
        return {};
    }
    return hex_upper(reinterpret_cast<const uint8_t*>(utf8.data()), utf8.size());
}

std::string escape_netsh_arg(std::string_view value) {
    std::string stripped;
    stripped.reserve(value.size());
    for (char ch : value) {
        if (ch != '"') {
            stripped.push_back(ch);
        }
    }
    return std::string(trim_view(stripped));
}

bool is_wifi_direct_description(std::string_view description) noexcept {
    if (trim_view(description).empty()) {
        return false;
    }
    constexpr std::string_view kNeedle = "wi-fi direct";
    if (description.size() < kNeedle.size()) {
        return false;
    }
    for (std::size_t i = 0; i + kNeedle.size() <= description.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < kNeedle.size(); ++j) {
            unsigned char c = static_cast<unsigned char>(description[i + j]);
            if (c >= 'A' && c <= 'Z') {
                c = static_cast<unsigned char>(c - 'A' + 'a');
            }
            if (static_cast<char>(c) != kNeedle[j]) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

bool is_valid_bt_mac48(uint64_t bt_mac48) noexcept {
    return bt_mac48 != 0 && bt_mac48 <= 0x0000FFFFFFFFFFFFULL;
}

std::optional<Guid> parse_adapter_guid(std::string_view text) {
    std::string_view trimmed = trim_view(text);
    if (trimmed.size() >= 2 && trimmed.front() == '{' && trimmed.back() == '}') {
        trimmed.remove_prefix(1);
        trimmed.remove_suffix(1);
    }

    std::array<std::string_view, 5> parts{};
    std::size_t part_count = 0;
    std::size_t start = 0;
    while (start <= trimmed.size()) {
        const std::size_t dash = trimmed.find('-', start);
        if (part_count >= 5) {
            return std::nullopt;
        }
        if (dash == std::string_view::npos) {
            parts[part_count++] = trimmed.substr(start);
            break;
        }
        parts[part_count++] = trimmed.substr(start, dash - start);
        start = dash + 1;
    }
    if (part_count != 5) {
        return std::nullopt;
    }

    constexpr std::array<std::size_t, 5> kExpectedLengths = {8, 4, 4, 4, 12};
    for (std::size_t i = 0; i < 5; ++i) {
        if (parts[i].size() != kExpectedLengths[i]) {
            return std::nullopt;
        }
        for (char c : parts[i]) {
            if (!is_ascii_hex(c)) {
                return std::nullopt;
            }
        }
    }

    Guid g{};
    if (!parse_hex_exact(parts[0], g.data1) || !parse_hex_exact(parts[1], g.data2) ||
        !parse_hex_exact(parts[2], g.data3)) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < 2; ++i) {
        if (!parse_hex_exact(parts[3].substr(i * 2, 2), g.data4[i])) {
            return std::nullopt;
        }
    }
    for (std::size_t i = 0; i < 6; ++i) {
        if (!parse_hex_exact(parts[4].substr(i * 2, 2), g.data4[2 + i])) {
            return std::nullopt;
        }
    }
    return g;
}

namespace detail {

std::string wide_slice_to_utf8(const wchar_t* ptr, std::size_t max_units) {
    if (ptr == nullptr || max_units == 0) {
        return {};
    }
    std::size_t len = 0;
    while (len < max_units && ptr[len] != L'\0') {
        ++len;
    }
    if (len == 0) {
        return {};
    }
    const int needed = ::WideCharToMultiByte(CP_UTF8, 0, ptr, static_cast<int>(len), nullptr, 0,
                                             nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(needed), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, ptr, static_cast<int>(len), out.data(), needed, nullptr,
                          nullptr);
    return out;
}

std::string wide_ptr_to_utf8(const wchar_t* ptr) {
    return wide_slice_to_utf8(ptr, 32768);
}

std::wstring utf8_to_wide(std::string_view value) {
    if (value.empty()) {
        return {};
    }
    const int needed = ::MultiByteToWideChar(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), out.data(),
                          needed);
    return out;
}

std::string read_pstr(const char* ptr) {
    if (ptr == nullptr) {
        return {};
    }
    std::size_t len = 0;
    while (len < 32768 && ptr[len] != '\0') {
        ++len;
    }
    return std::string(ptr, len);
}

bool parse_ipv4_octets(std::string_view text, std::array<uint8_t, 4>& out) noexcept {
    if (text.empty() || text.size() > 15) {
        return false;
    }
    std::size_t octet_index = 0;
    std::size_t i = 0;
    while (i < text.size()) {
        if (octet_index >= 4) {
            return false;
        }
        const std::size_t start = i;
        uint32_t value = 0;
        while (i < text.size() && text[i] != '.') {
            const char ch = text[i];
            if (ch < '0' || ch > '9') {
                return false;
            }
            value = value * 10u + static_cast<uint32_t>(ch - '0');
            if (value > 255u) {
                return false;
            }
            ++i;
        }
        const std::size_t digits = i - start;
        if (digits == 0 || (digits > 1 && text[start] == '0')) {
            return false;
        }
        out[octet_index++] = static_cast<uint8_t>(value);
        if (i < text.size()) {
            if (text[i] != '.' || i + 1 == text.size()) {
                return false;
            }
            ++i;
        }
    }
    return octet_index == 4;
}

std::string format_ipv4_octets(const std::array<uint8_t, 4>& octets) {
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", octets[0], octets[1], octets[2], octets[3]);
    return std::string(buf);
}

ToolOutput try_run_tool(std::string_view file_name, std::string_view arguments,
                        std::chrono::milliseconds timeout) {
    ToolOutput output{};

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE raw_read = nullptr;
    HANDLE raw_write = nullptr;
    if (!::CreatePipe(&raw_read, &raw_write, &sa, 0)) {
        return output;
    }
    UniqueWinHandle read_pipe(raw_read);
    UniqueWinHandle write_pipe(raw_write);
    ::SetHandleInformation(read_pipe.handle, HANDLE_FLAG_INHERIT, 0);

    UniqueWinHandle nul_handle(::CreateFileW(
        L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul_handle.handle;
    si.hStdOutput = write_pipe.handle;
    si.hStdError = nul_handle.handle;

    std::wstring cmd_line = utf8_to_wide(file_name);
    if (!arguments.empty()) {
        cmd_line.push_back(L' ');
        cmd_line.append(utf8_to_wide(arguments));
    }

    PROCESS_INFORMATION pi{};
    const BOOL created = ::CreateProcessW(
        nullptr, cmd_line.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr,
        &si, &pi);

    write_pipe.reset();
    nul_handle.reset();

    if (!created) {
        return output;
    }

    UniqueWinHandle process_handle(pi.hProcess);
    UniqueWinHandle thread_handle(pi.hThread);

    std::string collected;
    std::thread reader([&]() {
        char buf[4096]{};
        DWORD bytes_read = 0;
        while (::ReadFile(read_pipe.handle, buf, static_cast<DWORD>(sizeof(buf)), &bytes_read,
                          nullptr) &&
               bytes_read > 0) {
            collected.append(buf, bytes_read);
        }
    });

    const DWORD wait_ms =
        timeout.count() <= 0 ? 0u : static_cast<DWORD>(std::min<int64_t>(timeout.count(), INFINITE - 1));
    const DWORD wait_rc = ::WaitForSingleObject(process_handle.handle, wait_ms);

    if (wait_rc == WAIT_OBJECT_0) {
        DWORD exit_code = 1;
        ::GetExitCodeProcess(process_handle.handle, &exit_code);
        reader.join();
        output.success = (exit_code == 0);
        output.stdout_text = std::move(collected);
        return output;
    }

    // Hard timeout or wait failure: terminate process tree via taskkill, then TerminateProcess.
    const DWORD pid = ::GetProcessId(process_handle.handle);
    if (pid != 0) {
        std::wstring kill_cmd = L"taskkill.exe /PID " + std::to_wstring(pid) + L" /T /F";
        STARTUPINFOW kill_si{};
        kill_si.cb = sizeof(kill_si);
        PROCESS_INFORMATION kill_pi{};
        if (::CreateProcessW(nullptr, kill_cmd.data(), nullptr, nullptr, FALSE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &kill_si, &kill_pi)) {
            ::WaitForSingleObject(kill_pi.hProcess, 2000);
            ::CloseHandle(kill_pi.hProcess);
            ::CloseHandle(kill_pi.hThread);
        }
    }
    ::TerminateProcess(process_handle.handle, 1);
    ::WaitForSingleObject(process_handle.handle, 1000);
    reader.join();
    read_pipe.reset();
    return output;
}

WlanHandle::~WlanHandle() noexcept {
    reset();
}

WlanHandle::WlanHandle(WlanHandle&& other) noexcept : handle_(other.handle_) {
    other.handle_ = nullptr;
}

WlanHandle& WlanHandle::operator=(WlanHandle&& other) noexcept {
    if (this != &other) {
        reset();
        handle_ = other.handle_;
        other.handle_ = nullptr;
    }
    return *this;
}

void WlanHandle::reset() noexcept {
    if (handle_ != nullptr) {
        ::WlanCloseHandle(handle_, nullptr);
        handle_ = nullptr;
    }
}

std::optional<WlanHandle> WlanHandle::open(uint32_t client_version,
                                           uint32_t* out_error) noexcept {
    DWORD negotiated = 0;
    HANDLE raw = nullptr;
    const DWORD err = ::WlanOpenHandle(client_version, nullptr, &negotiated, &raw);
    if (out_error != nullptr) {
        *out_error = static_cast<uint32_t>(err);
    }
    if (err != ERROR_SUCCESS || raw == nullptr) {
        if (raw != nullptr) {
            ::WlanCloseHandle(raw, nullptr);
        }
        return std::nullopt;
    }
    return WlanHandle(raw);
}

WlanMemory::~WlanMemory() noexcept {
    reset();
}

WlanMemory::WlanMemory(WlanMemory&& other) noexcept : ptr_(other.ptr_) {
    other.ptr_ = nullptr;
}

WlanMemory& WlanMemory::operator=(WlanMemory&& other) noexcept {
    if (this != &other) {
        reset();
        ptr_ = other.ptr_;
        other.ptr_ = nullptr;
    }
    return *this;
}

void WlanMemory::reset() noexcept {
    if (ptr_ != nullptr) {
        ::WlanFreeMemory(ptr_);
        ptr_ = nullptr;
    }
}

std::optional<WlanInterfaceList> WlanInterfaceList::enumerate(const WlanHandle& handle) noexcept {
    if (!handle) {
        return std::nullopt;
    }
    PWLAN_INTERFACE_INFO_LIST raw_list = nullptr;
    const DWORD err = ::WlanEnumInterfaces(handle.raw(), nullptr, &raw_list);
    WlanMemory mem(raw_list);
    if (err != ERROR_SUCCESS || !mem) {
        return std::nullopt;
    }
    return WlanInterfaceList(std::move(mem));
}

std::size_t WlanInterfaceList::count() const noexcept {
    const auto* list = memory_.cast<WLAN_INTERFACE_INFO_LIST>();
    return list != nullptr ? static_cast<std::size_t>(list->dwNumberOfItems) : 0;
}

const WLAN_INTERFACE_INFO* WlanInterfaceList::get(std::size_t index) const noexcept {
    if (index >= count()) {
        return nullptr;
    }
    const auto* list = memory_.cast<WLAN_INTERFACE_INFO_LIST>();
    return &list->InterfaceInfo[index];
}

std::optional<AdapterTable> AdapterTable::load() noexcept {
    const ULONG flags =
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG size = 15u * 1024u;
    std::vector<uint64_t> buffer;
    for (int attempt = 0; attempt < 5; ++attempt) {
        const std::size_t words = (static_cast<std::size_t>(size) + 7u) / 8u;
        if (buffer.size() < words) {
            buffer.resize(words, 0);
        }
        const ULONG ret = ::GetAdaptersAddresses(
            AF_INET, flags, nullptr,
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()), &size);
        if (ret == NO_ERROR) {
            return AdapterTable(std::move(buffer));
        }
        if (ret != ERROR_BUFFER_OVERFLOW || attempt == 4) {
            return std::nullopt;
        }
    }
    return std::nullopt;
}

const IP_ADAPTER_ADDRESSES_LH* AdapterTable::first_ptr() const noexcept {
    if (buffer_.empty()) {
        return nullptr;
    }
    return reinterpret_cast<const IP_ADAPTER_ADDRESSES_LH*>(buffer_.data());
}

std::optional<std::array<uint8_t, 4>> unicast_ipv4(const SOCKET_ADDRESS& addr) noexcept {
    if (addr.lpSockaddr == nullptr ||
        static_cast<std::size_t>(addr.iSockaddrLength) < sizeof(SOCKADDR_IN) ||
        addr.lpSockaddr->sa_family != AF_INET) {
        return std::nullopt;
    }
    const auto* sin = reinterpret_cast<const SOCKADDR_IN*>(addr.lpSockaddr);
    std::array<uint8_t, 4> bytes{};
    std::memcpy(bytes.data(), &sin->sin_addr.S_un.S_addr, 4);
    return bytes;
}

std::optional<Guid> adapter_guid(const IP_ADAPTER_ADDRESSES_LH& adapter) {
    return parse_adapter_guid(read_pstr(adapter.AdapterName));
}

std::string adapter_name(const IP_ADAPTER_ADDRESSES_LH& adapter) {
    return wide_ptr_to_utf8(adapter.FriendlyName);
}

}  // namespace detail
}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
