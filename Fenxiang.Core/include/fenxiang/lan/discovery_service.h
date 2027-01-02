#pragma once

#include "fenxiang/lan/coap_discovery_codec.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace fenxiang {
namespace lan {

namespace detail {
struct DiscoveryServiceState;
}

// Broadcasts CoAP discovery requests on every physical LAN interface and
// collects the peers that answer.
class LanCoapDiscoveryService {
public:
    // Creates a discovery service that announces `local_device_id` and listens
    // on `port`. Throws LanError (Argument / ArgumentOutOfRange) for invalid
    // arguments.
    LanCoapDiscoveryService(std::string local_device_id, std::string local_device_name,
                            int32_t port);
    ~LanCoapDiscoveryService();

    LanCoapDiscoveryService(const LanCoapDiscoveryService&) = delete;
    LanCoapDiscoveryService& operator=(const LanCoapDiscoveryService&) = delete;

    // Registers a handler invoked when the set of known peers changes.
    void set_peers_changed_handler(std::function<void()> handler);

    // Starts receiving and broadcasting. Calling this method more than once
    // while already running has no effect. Throws LanError (Socket /
    // ObjectDisposed) on failure.
    void start();

    // Stops the background loops. Safe to call repeatedly.
    void stop();

    // Returns a point-in-time copy of the known peers, newest first.
    std::vector<LanDiscoveredPeer> get_peers_snapshot() const;

private:
    std::shared_ptr<detail::DiscoveryServiceState> state_;
};

}  // namespace lan
}  // namespace fenxiang
