#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace app {

struct CliError {
    int32_t code = 2;
    std::string message;

    bool operator==(const CliError& other) const noexcept = default;
};

struct NotifyArgs {
    std::string title;
    std::string body;
    std::string open_dir;
    bool persistent = false;

    bool operator==(const NotifyArgs& other) const noexcept = default;
};

struct ApplyUpdateArgs {
    std::optional<std::string> source;
    std::optional<std::string> target;
    int32_t wait_pid = 0;
    bool restart_service = false;
    bool reopen_ui = false;

    bool operator==(const ApplyUpdateArgs& other) const noexcept = default;
};

struct ImportDirArgs {
    std::optional<std::string> directory_path;
    std::optional<std::string> data_dir;

    bool operator==(const ImportDirArgs& other) const noexcept = default;
};

struct P2pGcArgs {
    std::string mode = "send";
    int32_t variant = 0;
    int32_t seconds = 30;
    std::optional<std::string> auth3_path;

    bool operator==(const P2pGcArgs& other) const noexcept = default;
};

// Pure argument parsers (unit-testable).
bool should_attach_parent_console(const std::vector<std::string>& args) noexcept;
bool is_headless_cli_invocation(const std::vector<std::string>& args) noexcept;
NotifyArgs parse_notify_args(const std::vector<std::string>& args);
std::optional<ApplyUpdateArgs> parse_apply_update_args(const std::vector<std::string>& args,
                                                       CliError* error_out = nullptr);
int32_t parse_probe_lan_args(const std::vector<std::string>& args) noexcept;
ImportDirArgs parse_import_dir_args(const std::vector<std::string>& args);
std::optional<P2pGcArgs> parse_p2p_gc_args(const std::vector<std::string>& args,
                                           CliError* error_out = nullptr);

// Splits the process command line (excluding argv[0]) into UTF-8 arguments.
std::vector<std::string> get_process_cli_args();

// Runs a headless CLI command and returns the process exit code.
int32_t run_headless_cli(const std::vector<std::string>& args);

}  // namespace app
}  // namespace fenxiang
