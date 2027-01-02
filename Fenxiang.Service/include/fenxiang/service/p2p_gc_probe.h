#pragma once

#include "fenxiang/config.h"
#include "fenxiang/protocol/ccmp.h"
#include "fenxiang/service/service_common.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace service {

// Result of selecting a single probe target from BLE scan flags.
struct ProbeTargetSelection {
    std::optional<std::size_t> selected_index;
    std::size_t fe35_count = 0;
    std::size_t all_count = 0;
};

// Picks the single probe target from a scan snapshot.
// FE35 devices win; when none has FE35 and exactly one device was seen, that
// device is used. Returns `selected_index == std::nullopt` with counts when ambiguous.
ProbeTargetSelection select_probe_target_indices(const std::vector<bool>& fe35_flags) noexcept;

// True when `frame` is a plaintext initial FE35 query carrying records 1/3/5.
bool is_initial_query(const fenxiang::protocol::CcmpControlFrame& frame);

// Builds the candidate probe frame for variant 1..7.
std::vector<uint8_t> build_candidate(int32_t variant, const std::vector<uint8_t>& summary6,
                                     const std::vector<uint8_t>& peer_summary6,
                                     const std::vector<uint8_t>& context32);

// Runs the diagnostic BLE P2P GC probe. Returns exit code
// (`0` normal, `1` scan failure, `2` missing Auth3 key).
int32_t run_probe(const fenxiang::AppConfig& config,
                  const std::optional<std::string>& data_directory, const std::string& mode,
                  int32_t variant, int32_t timeout_seconds,
                  const std::function<void(const std::string&)>& write_line,
                  const CancellationToken& ct);

}  // namespace service
}  // namespace fenxiang
