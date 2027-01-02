#include "fenxiang/radio/modem/route_manager.h"

#include "fenxiang/modem/dmodem_protocol.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "modem_radio_internal.h"

#include <algorithm>
#include <array>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace fenxiang {
namespace radio {
namespace modem {

namespace {

constexpr const char* kFallbackDnsServers[2] = {"223.5.5.5", "119.29.29.29"};

bool is_blank(std::string_view sv) noexcept {
    for (unsigned char c : sv) {
        if (c > ' ') {
            return false;
        }
    }
    return true;
}

}  // namespace

namespace route_helpers {

int32_t clamp_mtu(int32_t mtu) noexcept {
    if (mtu >= fenxiang::modem::MIN_MTU && mtu <= fenxiang::modem::MAX_MTU) {
        return mtu;
    }
    return fenxiang::modem::DEFAULT_MTU;
}

std::string metric_args(int32_t if_index) {
    return "interface ipv4 set interface " + std::to_string(if_index) +
           " metric=" + std::to_string(DEFAULT_INTERFACE_METRIC);
}

std::string route_add_args(std::string_view gateway_ip, int32_t if_index) {
    return "add 0.0.0.0 mask 0.0.0.0 " + std::string(gateway_ip) + " metric " +
           std::to_string(DEFAULT_ROUTE_METRIC) + " if " + std::to_string(if_index);
}

std::string route_change_args(std::string_view gateway_ip, int32_t if_index) {
    return "change 0.0.0.0 mask 0.0.0.0 " + std::string(gateway_ip) + " metric " +
           std::to_string(DEFAULT_ROUTE_METRIC) + " if " + std::to_string(if_index);
}

std::string route_delete_args(std::string_view gateway_ip) {
    return "delete 0.0.0.0 mask 0.0.0.0 " + std::string(gateway_ip);
}

std::string cleanup_delete_args(std::string_view gateway_ip) {
    return "delete 0.0.0.0 mask 0.0.0.0 " + std::string(gateway_ip);
}

std::string primary_dns_args(std::string_view if_name, std::string_view dns) {
    return "interface ipv4 set dnsservers name=\"" + escape_netsh_arg(if_name) + "\" static " +
           std::string(dns) + " primary validate=no";
}

std::string secondary_dns_args(std::string_view if_name, std::string_view dns) {
    return "interface ipv4 add dnsservers name=\"" + escape_netsh_arg(if_name) + "\" " +
           std::string(dns) + " index=2 validate=no";
}

std::string rollback_dns_args(std::string_view if_name) {
    return "interface ipv4 set dnsservers name=\"" + escape_netsh_arg(if_name) +
           "\" source=dhcp";
}

std::string rollback_metric_args(int32_t if_index) {
    return "interface ipv4 set interface " + std::to_string(if_index) + " metric=automatic";
}

std::string subinterface_mtu_args(int32_t if_index, int32_t mtu) {
    return "interface ipv4 set subinterface \"" + std::to_string(if_index) +
           "\" mtu=" + std::to_string(mtu) + " store=active";
}

std::vector<std::string> build_preferred_dns_list(
    const std::optional<std::vector<std::string>>& carrier_dns_servers) {
    std::vector<std::string> result = {kFallbackDnsServers[0], kFallbackDnsServers[1]};
    if (!carrier_dns_servers.has_value()) {
        return result;
    }
    for (const std::string& candidate : *carrier_dns_servers) {
        std::array<uint8_t, 4> octets{};
        if (!detail::parse_ipv4_octets(candidate, octets)) {
            continue;
        }
        const std::string canonical = detail::format_ipv4_octets(octets);
        if (std::find(result.begin(), result.end(), canonical) == result.end()) {
            result.push_back(canonical);
        }
    }
    return result;
}

bool is_stale_p2p_gateway(std::string_view ip_text) noexcept {
    std::array<uint8_t, 4> b{};
    if (!detail::parse_ipv4_octets(ip_text, b)) {
        return false;
    }
    return (b[0] == 192 && b[1] == 168 && b[2] == 137 && b[3] >= 2 && b[3] <= 254) ||
           (b[0] == 192 && b[1] == 168 && b[2] == 49 && b[3] == 1);
}

std::vector<std::string> parse_stale_gateways(std::string_view output) {
    std::set<std::string> gateways;
    std::size_t pos = 0;
    while (pos < output.size()) {
        const std::size_t end = output.find_first_of("\r\n", pos);
        const std::string_view line =
            (end == std::string_view::npos) ? output.substr(pos) : output.substr(pos, end - pos);
        pos = (end == std::string_view::npos) ? output.size() : end + 1;
        if (line.empty()) {
            continue;
        }

        std::vector<std::string_view> parts;
        std::size_t cur = 0;
        while (cur < line.size()) {
            while (cur < line.size() &&
                   (line[cur] == ' ' || line[cur] == '\t' || line[cur] == '\v')) {
                ++cur;
            }
            if (cur >= line.size()) {
                break;
            }
            const std::size_t tok_start = cur;
            while (cur < line.size() && line[cur] != ' ' && line[cur] != '\t' &&
                   line[cur] != '\v') {
                ++cur;
            }
            parts.push_back(line.substr(tok_start, cur - tok_start));
            if (parts.size() >= 4) {
                break;
            }
        }
        if (parts.size() < 4) {
            continue;
        }
        if (parts[0] != "0.0.0.0" || parts[1] != "0.0.0.0") {
            continue;
        }
        if (is_stale_p2p_gateway(parts[2])) {
            gateways.emplace(parts[2]);
        }
    }
    return std::vector<std::string>(gateways.begin(), gateways.end());
}

}  // namespace route_helpers

struct WindowsModemRouteManager::Impl {
    std::mutex sync;
    bool route_applied = false;
    bool dns_applied = false;
    bool metric_applied = false;
    int32_t if_index = 0;
    std::string if_name;
    std::string gateway_ip;

    void rollback_locked() noexcept {
        if (route_applied && !is_blank(gateway_ip)) {
            (void)detail::try_run_tool("route.exe", route_helpers::route_delete_args(gateway_ip),
                                       ROUTE_PROCESS_TIMEOUT);
            route_applied = false;
        }

        if (dns_applied && !is_blank(if_name)) {
            (void)detail::try_run_tool("netsh.exe", route_helpers::rollback_dns_args(if_name),
                                       ROUTE_PROCESS_TIMEOUT);
            dns_applied = false;
        }

        if (metric_applied && if_index > 0) {
            (void)detail::try_run_tool("netsh.exe", route_helpers::rollback_metric_args(if_index),
                                       ROUTE_PROCESS_TIMEOUT);
            metric_applied = false;
        }

        (void)detail::try_run_tool("ipconfig.exe", "/flushdns", ROUTE_PROCESS_TIMEOUT);
    }

    void apply_locked(const std::vector<std::string>& effective_dns, int32_t clamped_mtu) {
        if (detail::try_run_tool("netsh.exe", route_helpers::metric_args(if_index),
                                 ROUTE_PROCESS_TIMEOUT)
                .success) {
            metric_applied = true;
        }

        if (!detail::try_run_tool("route.exe",
                                  route_helpers::route_add_args(gateway_ip, if_index),
                                  ROUTE_PROCESS_TIMEOUT)
                 .success) {
            if (!detail::try_run_tool("route.exe",
                                      route_helpers::route_change_args(gateway_ip, if_index),
                                      ROUTE_PROCESS_TIMEOUT)
                     .success) {
                throw RouteError::invalid_operation("route_add_failed");
            }
        }
        route_applied = true;

        if (!detail::try_run_tool("netsh.exe",
                                  route_helpers::primary_dns_args(if_name, effective_dns[0]),
                                  ROUTE_PROCESS_TIMEOUT)
                 .success) {
            throw RouteError::invalid_operation("dns_set_failed");
        }
        dns_applied = true;

        if (effective_dns.size() > 1) {
            (void)detail::try_run_tool(
                "netsh.exe", route_helpers::secondary_dns_args(if_name, effective_dns[1]),
                ROUTE_PROCESS_TIMEOUT);
        }

        (void)detail::try_run_tool("netsh.exe",
                                   route_helpers::subinterface_mtu_args(if_index, clamped_mtu),
                                   ROUTE_PROCESS_TIMEOUT);
        (void)detail::try_run_tool("ipconfig.exe", "/flushdns", ROUTE_PROCESS_TIMEOUT);
    }
};

WindowsModemRouteManager::WindowsModemRouteManager() : impl_(std::make_unique<Impl>()) {}

WindowsModemRouteManager::~WindowsModemRouteManager() {
    if (impl_) {
        rollback();
    }
}

WindowsModemRouteManager::WindowsModemRouteManager(WindowsModemRouteManager&&) noexcept = default;
WindowsModemRouteManager& WindowsModemRouteManager::operator=(
    WindowsModemRouteManager&&) noexcept = default;

bool WindowsModemRouteManager::is_applied() const noexcept {
    if (!impl_) {
        return false;
    }
    std::lock_guard<std::mutex> lock(impl_->sync);
    return impl_->route_applied;
}

void WindowsModemRouteManager::apply(
    int32_t go_interface_index, std::string_view go_interface_name,
    std::string_view peer_p2p_gateway_ip,
    const std::optional<std::vector<std::string>>& dns_servers, int32_t mtu,
    bool is_gc_mode) {
    if (is_blank(go_interface_name)) {
        throw RouteError::argument(
            "goInterfaceName",
            "Value cannot be null or whitespace. (Parameter 'goInterfaceName')");
    }
    if (go_interface_index <= 0) {
        throw RouteError::argument_out_of_range("goInterfaceIndex",
                                                "Interface index must be positive.");
    }
    if (!is_valid_p2p_gateway(peer_p2p_gateway_ip, is_gc_mode)) {
        throw RouteError::argument(
            "peerP2pGatewayIp",
            "Gateway IP must be a valid private RFC1918 IPv4 address for the P2P link.");
    }

    const int32_t clamped_mtu = route_helpers::clamp_mtu(mtu);
    const std::vector<std::string> effective_dns =
        route_helpers::build_preferred_dns_list(dns_servers);

    std::lock_guard<std::mutex> lock(impl_->sync);
    if (impl_->route_applied || impl_->dns_applied || impl_->metric_applied) {
        impl_->rollback_locked();
    }

    impl_->if_index = go_interface_index;
    impl_->if_name = std::string(go_interface_name);
    impl_->gateway_ip = std::string(peer_p2p_gateway_ip);

    try {
        impl_->apply_locked(effective_dns, clamped_mtu);
    } catch (...) {
        impl_->rollback_locked();
        throw;
    }
}

void WindowsModemRouteManager::rollback() noexcept {
    if (!impl_) {
        return;
    }
    std::lock_guard<std::mutex> lock(impl_->sync);
    impl_->rollback_locked();
}

std::size_t WindowsModemRouteManager::cleanup_stale_routes() {
    const detail::ToolOutput output =
        detail::try_run_tool("route.exe", "print 0.0.0.0", ROUTE_PROCESS_TIMEOUT);
    if (!output.success || is_blank(output.stdout_text)) {
        return 0;
    }

    const std::vector<std::string> gateways =
        route_helpers::parse_stale_gateways(output.stdout_text);
    std::size_t removed = 0;
    for (const std::string& gw : gateways) {
        if (detail::try_run_tool("route.exe", route_helpers::cleanup_delete_args(gw),
                                 ROUTE_PROCESS_TIMEOUT)
                .success) {
            ++removed;
        }
    }
    return removed;
}

bool WindowsModemRouteManager::is_valid_p2p_gateway(std::string_view ip_text,
                                                    bool allow_pc_go_address) noexcept {
    std::array<uint8_t, 4> b{};
    if (!detail::parse_ipv4_octets(ip_text, b)) {
        return false;
    }
    if (b[3] == 0 || b[3] == 255) {
        return false;
    }
    if (!allow_pc_go_address && b[0] == 192 && b[1] == 168 && b[2] == 137 && b[3] == 1) {
        return false;
    }
    return (b[0] == 192 && b[1] == 168) || b[0] == 10 ||
           (b[0] == 172 && b[1] >= 16 && b[1] <= 31);
}

}  // namespace modem
}  // namespace radio
}  // namespace fenxiang
