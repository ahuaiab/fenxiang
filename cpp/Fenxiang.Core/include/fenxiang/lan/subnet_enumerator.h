#pragma once

#include <string>
#include <vector>

namespace fenxiang {
namespace lan {

// Describes a physical IPv4 LAN interface together with its subnet mask and
// directed broadcast address (all in canonical dotted-quad form).
struct LanInterfaceInfo {
    std::string name;
    std::string local_address;
    std::string subnet_mask;
    std::string broadcast_address;
};

// Computes the directed broadcast address for an IPv4 address and mask by
// OR-ing the address with the inverse of the mask, byte by byte. Throws
// LanError (Argument) when either value is not an IPv4 address.
std::string compute_directed_broadcast(const std::string& address, const std::string& mask);

// Returns the usable IPv4 addresses of physical LAN interfaces, excluding
// loopback, APIPA, the Windows mobile-hotspot address and virtual adapters.
// Interfaces are de-duplicated by local address.
std::vector<LanInterfaceInfo> get_physical_lan_interfaces();

}  // namespace lan
}  // namespace fenxiang
