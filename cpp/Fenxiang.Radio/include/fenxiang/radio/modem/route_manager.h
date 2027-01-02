#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fenxiang {
namespace radio {
namespace modem {

inline constexpr int32_t DEFAULT_INTERFACE_METRIC = 5;
inline constexpr int32_t DEFAULT_ROUTE_METRIC = 1;
inline constexpr std::chrono::milliseconds ROUTE_PROCESS_TIMEOUT{5000};

class RouteError : public std::runtime_error {
public:
    enum class Kind {
        Argument,
        ArgumentOutOfRange,
        InvalidOperation,
    };

    RouteError(Kind kind, const std::string& message, std::string param = {})
        : std::runtime_error(message), kind_(kind), param_(std::move(param)) {}

    static RouteError argument(std::string param, const std::string& message) {
        return RouteError(Kind::Argument, message, std::move(param));
    }

    static RouteError argument_out_of_range(std::string param, const std::string& message) {
        return RouteError(Kind::ArgumentOutOfRange, message, std::move(param));
    }

    static RouteError invalid_operation(const std::string& code) {
        return RouteError(Kind::InvalidOperation, code);
    }

    Kind kind() const noexcept { return kind_; }
    const std::string& param() const noexcept { return param_; }

private:
    Kind kind_;
    std::string param_;
};

// Pure helpers exposed for deterministic unit testing without touching host routing.
namespace route_helpers {

int32_t clamp_mtu(int32_t mtu) noexcept;
std::string metric_args(int32_t if_index);
std::string route_add_args(std::string_view gateway_ip, int32_t if_index);
std::string route_change_args(std::string_view gateway_ip, int32_t if_index);
std::string route_delete_args(std::string_view gateway_ip);
std::string cleanup_delete_args(std::string_view gateway_ip);
std::string primary_dns_args(std::string_view if_name, std::string_view dns);
std::string secondary_dns_args(std::string_view if_name, std::string_view dns);
std::string rollback_dns_args(std::string_view if_name);
std::string rollback_metric_args(int32_t if_index);
std::string subinterface_mtu_args(int32_t if_index, int32_t mtu);

std::vector<std::string> build_preferred_dns_list(
    const std::optional<std::vector<std::string>>& carrier_dns_servers);

bool is_stale_p2p_gateway(std::string_view ip_text) noexcept;
std::vector<std::string> parse_stale_gateways(std::string_view output);

}  // namespace route_helpers

// RAII Mode B default route, DNS, and MTU manager for communication sharing.
// Destruction automatically rolls back any route, DNS, and metric it installed.
class WindowsModemRouteManager {
public:
    WindowsModemRouteManager();
    ~WindowsModemRouteManager();

    WindowsModemRouteManager(const WindowsModemRouteManager&) = delete;
    WindowsModemRouteManager& operator=(const WindowsModemRouteManager&) = delete;
    WindowsModemRouteManager(WindowsModemRouteManager&&) noexcept;
    WindowsModemRouteManager& operator=(WindowsModemRouteManager&&) noexcept;

    bool is_applied() const noexcept;

    void apply(int32_t go_interface_index, std::string_view go_interface_name,
               std::string_view peer_p2p_gateway_ip,
               const std::optional<std::vector<std::string>>& dns_servers, int32_t mtu,
               bool is_gc_mode);

    void rollback() noexcept;

    static std::size_t cleanup_stale_routes();

    static bool is_valid_p2p_gateway(std::string_view ip_text,
                                     bool allow_pc_go_address) noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
