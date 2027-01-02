#pragma once

#include <string>

namespace fenxiang {
namespace app {

enum class ServiceBootstrapResult {
    AlreadyRunning = 0,
    Installed = 1,
    Declined = 2,  // user cancelled the UAC prompt (or declined on a previous launch)
    Failed = 3,
};

struct ServiceBootstrapOutcome {
    ServiceBootstrapResult result = ServiceBootstrapResult::Failed;
    std::string detail;
};

// Makes sure `FenxiangService` is installed and running when the GUI starts.
//
// When the service is not running this either installs it directly (if the
// current process is already elevated) or launches
// `Fenxiang.App.exe --install-service` through a UAC prompt. With
// `force == false` the prompt is skipped when a previous attempt was declined or
// failed (marker stored in `data_dir`), and a Running service is returned as-is.
// Pass `force == true` to force a reinstall/restart even when the service is
// marked Running (e.g. an older/stale service instance) or was declined before.
ServiceBootstrapOutcome ensure_background_service(const std::string& data_dir, bool force);

struct ServiceUninstallOutcome {
    bool ok = false;
    bool declined = false;  // user cancelled the UAC prompt
    std::string detail;
};

// Stops and removes `FenxiangService` (elevating through a UAC prompt when the
// process is not already elevated) and deletes its firewall rules. On success
// the auto-install marker is written so the next launch does not silently
// prompt for administrator rights again; the user can re-install on demand.
ServiceUninstallOutcome uninstall_background_service(const std::string& data_dir);

// Banner text shown in the settings window when the app had to fall back to the
// embedded runner. Empty when no banner is needed.
std::string service_bootstrap_banner(const ServiceBootstrapOutcome& outcome);

}  // namespace app
}  // namespace fenxiang
