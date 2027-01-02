#pragma once

#include "cli.h"
#include "fenxiang/update.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace fenxiang {
namespace app {

struct StagedUpdateResult {
    bool ok = false;
    std::string staging_dir;
    std::string staged_exe;
    std::string error_message;
};

// Callback invoked during `download_and_stage` with a short status label
// (e.g. "下载中 42%" / "校验中..." / "解压中...") and optional 0..100 percentage.
using UpdateProgressCallback = std::function<void(const std::string& status_text, int percent)>;

class SelfUpdater {
public:
    static StagedUpdateResult download_and_stage(
        const fenxiang::ReleaseUpdateInfo& release,
        const std::optional<std::string>& mirror_prefix,
        const UpdateProgressCallback& on_progress = {});

    static bool launch_staged_updater(const std::string& staged_exe,
                                      const std::string& source_dir,
                                      const std::string& target_dir,
                                      uint32_t wait_pid,
                                      bool restart_service,
                                      bool reopen_ui,
                                      std::string* error_out = nullptr);

    static bool copy_directory_with_retry(const std::string& source_dir,
                                          const std::string& target_dir,
                                          std::string* error_out = nullptr);

    static int32_t apply_update(const ApplyUpdateArgs& args);
};

}  // namespace app
}  // namespace fenxiang
