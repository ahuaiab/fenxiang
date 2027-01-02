#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>

#include "cli.h"

#include "app_backend.h"
#include "self_updater.h"
#include "shell_send_pipe.h"
#include "toast_notifier.h"
#include "tray.h"

#include "fenxiang/auth.h"
#include "fenxiang/config.h"
#include "fenxiang/lan/discovery_service.h"
#include "fenxiang/radio/hci_probe.h"
#include "fenxiang/service/background_runner.h"
#include "fenxiang/service/p2p_gc_probe.h"
#include "fenxiang/service/service_common.h"
#include "fenxiang/service/service_installer.h"
#include "fenxiang/service/share_send_engine.h"
#include "fenxiang/service/windows_service_host.h"

#include <chrono>
#include <cstdio>
#include <iostream>
#include <string_view>
#include <thread>

namespace fenxiang {
namespace app {

namespace {

std::string wide_to_utf8(std::wstring_view w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                  nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr,
                          nullptr);
    return s;
}

std::string current_exe_path_utf8() {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return {};
    return wide_to_utf8(std::wstring_view(buf, len));
}

void print_stdout(const std::string& text) {
    HANDLE h = ::GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        ::WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    } else {
        std::fwrite(text.data(), 1, text.size(), stdout);
        std::fflush(stdout);
    }
}

void print_stderr(const std::string& text) {
    HANDLE h = ::GetStdHandle(STD_ERROR_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        ::WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    } else {
        std::fwrite(text.data(), 1, text.size(), stderr);
        std::fflush(stderr);
    }
}

void attach_console_if_needed(const std::vector<std::string>& args) {
    if (!should_attach_parent_console(args)) return;
    HANDLE out = ::GetStdHandle(STD_OUTPUT_HANDLE);
    if (out && out != INVALID_HANDLE_VALUE && ::GetFileType(out) != FILE_TYPE_UNKNOWN) {
        // Stdout is already redirected to a pipe or file; do not overwrite it with CONOUT$.
        return;
    }
    if (::AttachConsole(ATTACH_PARENT_PROCESS)) {
        FILE* dummy = nullptr;
        ::freopen_s(&dummy, "CONOUT$", "w", stdout);
        ::freopen_s(&dummy, "CONOUT$", "w", stderr);
    }
}

}  // namespace

bool should_attach_parent_console(const std::vector<std::string>& args) noexcept {
    if (args.empty()) return false;
    const std::string& cmd = args[0];
    return cmd == "--version" || cmd == "--help" || cmd == "-h" || cmd == "--install-service" ||
           cmd == "--uninstall-service" || cmd == "--import-dir" || cmd == "--probe-bt" ||
           cmd == "--probe-lan" || cmd == "--probe-p2p-gc" || cmd == "--probe-modem" ||
           cmd == "--discover" || cmd == "--send" || cmd == "poc-radio";
}

bool is_headless_cli_invocation(const std::vector<std::string>& args) noexcept {
    if (args.empty()) return false;
    const std::string& cmd = args[0];
    return cmd == "--version" || cmd == "--help" || cmd == "-h" || cmd == "--service" ||
           cmd == "--run-background" || cmd == "--notify" || cmd == "--shell-send" ||
           cmd == "--apply-update" || cmd == "--install-service" ||
           cmd == "--uninstall-service" || cmd == "--import-dir" || cmd == "--probe-bt" ||
           cmd == "--probe-lan" || cmd == "--probe-p2p-gc" || cmd == "--probe-modem" ||
           cmd == "--discover" || cmd == "--send" || cmd == "poc-radio";
}

NotifyArgs parse_notify_args(const std::vector<std::string>& args) {
    auto get_opt = [&](const char* name) -> std::string {
        for (std::size_t i = 0; i + 1 < args.size(); i++) {
            if (args[i] == name) return args[i + 1];
        }
        return {};
    };
    NotifyArgs out;
    out.title = get_opt("--title");
    out.body = get_opt("--body");
    out.open_dir = get_opt("--open");
    for (const auto& a : args) {
        if (a == "--persistent") {
            out.persistent = true;
            break;
        }
    }
    return out;
}

std::optional<ApplyUpdateArgs> parse_apply_update_args(const std::vector<std::string>& args,
                                                       CliError* error_out) {
    ApplyUpdateArgs out;
    for (std::size_t i = 1; i < args.size(); i++) {
        const std::string& arg = args[i];
        if (arg == "--source") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = {2, "missing value for --source"};
                return std::nullopt;
            }
            out.source = args[++i];
        } else if (arg == "--target") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = {2, "missing value for --target"};
                return std::nullopt;
            }
            out.target = args[++i];
        } else if (arg == "--wait-pid") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = {2, "invalid --wait-pid"};
                return std::nullopt;
            }
            try {
                std::size_t pos = 0;
                int32_t v = std::stoi(args[i + 1], &pos);
                if (pos != args[i + 1].size()) throw std::invalid_argument("trailing");
                out.wait_pid = v;
                i++;
            } catch (...) {
                if (error_out) *error_out = {2, "invalid --wait-pid"};
                return std::nullopt;
            }
        } else if (arg == "--restart-service") {
            out.restart_service = true;
        } else if (arg == "--reopen-ui") {
            out.reopen_ui = true;
        } else if (arg.rfind("--", 0) == 0) {
            if (error_out) *error_out = {2, "unknown option: " + arg};
            return std::nullopt;
        }
    }
    return out;
}

int32_t parse_probe_lan_args(const std::vector<std::string>& args) noexcept {
    int32_t seconds = 12;
    for (std::size_t i = 0; i + 1 < args.size(); i++) {
        if (args[i] == "--seconds") {
            try {
                int32_t v = std::stoi(args[i + 1]);
                if (v > 0 && v <= 600) seconds = v;
            } catch (...) {
            }
        }
    }
    return seconds;
}

ImportDirArgs parse_import_dir_args(const std::vector<std::string>& args) {
    ImportDirArgs out;
    for (std::size_t i = 0; i < args.size(); i++) {
        if (args[i] == "--import-dir" && i + 1 < args.size()) {
            out.directory_path = args[++i];
        } else if (args[i] == "--data-dir" && i + 1 < args.size()) {
            out.data_dir = args[++i];
        }
    }
    return out;
}

std::optional<P2pGcArgs> parse_p2p_gc_args(const std::vector<std::string>& args,
                                           CliError* error_out) {
    P2pGcArgs out;
    for (std::size_t i = 1; i < args.size(); i++) {
        const std::string& arg = args[i];
        if (arg == "--mode") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = {2, "missing value for --mode"};
                return std::nullopt;
            }
            out.mode = args[++i];
            if (out.mode != "send" && out.mode != "recv") {
                if (error_out) *error_out = {2, "invalid --mode (expected send or recv)"};
                return std::nullopt;
            }
        } else if (arg == "--variant") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = {2, "invalid --variant (expected 0..7)"};
                return std::nullopt;
            }
            try {
                int32_t v = std::stoi(args[i + 1]);
                if (v < 0 || v > 7) throw std::out_of_range("range");
                out.variant = v;
                i++;
            } catch (...) {
                if (error_out) *error_out = {2, "invalid --variant (expected 0..7)"};
                return std::nullopt;
            }
        } else if (arg == "--seconds") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = {2, "invalid --seconds (expected 5..120)"};
                return std::nullopt;
            }
            try {
                int32_t v = std::stoi(args[i + 1]);
                if (v < 5 || v > 120) throw std::out_of_range("range");
                out.seconds = v;
                i++;
            } catch (...) {
                if (error_out) *error_out = {2, "invalid --seconds (expected 5..120)"};
                return std::nullopt;
            }
        } else if (arg == "--auth3") {
            if (i + 1 >= args.size()) {
                if (error_out) *error_out = {2, "missing value for --auth3"};
                return std::nullopt;
            }
            out.auth3_path = args[++i];
        } else if (arg.rfind("--", 0) == 0) {
            if (error_out) *error_out = {2, "unknown option: " + arg};
            return std::nullopt;
        }
    }
    return out;
}

std::vector<std::string> get_process_cli_args() {
    int argc = 0;
    LPWSTR* argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc);
    if (!argv) return {};
    std::vector<std::string> out;
    for (int i = 1; i < argc; i++) {
        out.push_back(wide_to_utf8(argv[i]));
    }
    ::LocalFree(argv);
    return out;
}

int32_t run_headless_cli(const std::vector<std::string>& args) {
    if (args.empty()) return 0;
    attach_console_if_needed(args);
    const std::string& cmd = args[0];

    if (cmd == "--version") {
        print_stdout(std::string("Fenxiang v") + APP_VERSION_STRING + "\n");
        return 0;
    }

    if (cmd == "--help" || cmd == "-h") {
        print_stdout(
            "Fenxiang v" + std::string(APP_VERSION_STRING) +
            " (C++20 / WinUI 3)\n"
            "Usage:\n"
            "  Fenxiang.App.exe [--minimized]         Launch settings UI and tray\n"
            "  Fenxiang.App.exe --version             Print version\n"
            "  Fenxiang.App.exe --help                Show this help\n"
            "  Fenxiang.App.exe --service             Run as Windows Service\n"
            "  Fenxiang.App.exe --run-background      Run background engine in foreground\n"
            "  Fenxiang.App.exe --install-service     Install and start Windows Service\n"
            "  Fenxiang.App.exe --uninstall-service   Stop and uninstall Windows Service\n"
            "  Fenxiang.App.exe --shell-send <files>  Deliver files to running instance\n"
            "  Fenxiang.App.exe --notify ...          Show native toast notification\n"
            "  Fenxiang.App.exe --discover            Discover nearby Huawei Share devices\n"
            "  Fenxiang.App.exe --send <files...>     Send files to nearby device\n");
        return 0;
    }

    if (cmd == "--notify") {
        const auto na = parse_notify_args(args);
        std::optional<std::string> open_dir;
        if (!na.open_dir.empty()) open_dir = na.open_dir;
        return NativeToastNotifier::try_show(na.title, na.body, open_dir, na.persistent) ? 0 : 1;
    }

    if (cmd == "--shell-send") {
        std::vector<std::string> paths(args.begin() + 1, args.end());
        if (paths.empty()) return 2;
        if (ShellSendPipe::try_deliver(paths, 1500)) {
            fenxiang::service::startup_log_write("shell_send_pipe_ok");
            return 0;
        }
        fenxiang::service::startup_log_write("shell_send_pipe_fallback");
        AppBackend backend;
        const bool ok = backend.enqueue_send(paths);
        fenxiang::service::startup_log_write(ok ? "shell_send_ipc_ok" : "shell_send_failed");
        return ok ? 0 : 1;
    }

    if (cmd == "--service") {
        try {
            fenxiang::service::run_service(
                [](fenxiang::service::CancellationToken ct) {
                    fenxiang::service::ServiceBackgroundRunner::run(ct);
                });
            return 0;
        } catch (const std::exception& ex) {
            print_stderr(std::string("service failed: ") + ex.what() + "\n");
            return 1;
        }
    }

    if (cmd == "--run-background") {
        fenxiang::service::CancellationToken ct;
        try {
            fenxiang::service::ServiceBackgroundRunner::run(ct);
            return 0;
        } catch (const std::exception& ex) {
            print_stderr(std::string("background failed: ") + ex.what() + "\n");
            return 1;
        }
    }

    if (cmd == "--apply-update") {
        CliError err;
        const auto parsed = parse_apply_update_args(args, &err);
        if (!parsed.has_value()) {
            print_stderr(err.message + "\n");
            return err.code;
        }
        return SelfUpdater::apply_update(*parsed);
    }

    if (cmd == "--install-service") {
        try {
            fenxiang::service::ServiceInstaller::install_and_start(current_exe_path_utf8(), true);
            print_stdout("FenxiangService installed and started.\n");
            return 0;
        } catch (const std::exception& ex) {
            print_stderr(std::string("install failed: ") + ex.what() + "\n");
            return 1;
        }
    }

    if (cmd == "--uninstall-service") {
        try {
            fenxiang::service::ServiceInstaller::stop_and_uninstall();
            print_stdout("FenxiangService stopped and uninstalled.\n");
            return 0;
        } catch (const std::exception& ex) {
            print_stderr(std::string("uninstall failed: ") + ex.what() + "\n");
            return 1;
        }
    }

    if (cmd == "--import-dir") {
        const auto parsed = parse_import_dir_args(args);
        if (!parsed.directory_path.has_value() || parsed.directory_path->empty()) {
            print_stderr("missing path for --import-dir\n");
            return 2;
        }
        auto outcome =
            fenxiang::LocalKeyExtractor::extract_to_share_key(*parsed.directory_path, parsed.data_dir);
        print_stdout(outcome.message + "\n");
        return outcome.success ? 0 : 1;
    }

    if (cmd == "--probe-bt" || cmd == "poc-radio") {
        const auto res = fenxiang::radio::hci_probe::run_read_only_probe();
        print_stdout(res.to_json_line() + "\n");
        return res.status == "ok" ? 0 : 1;
    }

    if (cmd == "--probe-lan") {
        const int32_t seconds = parse_probe_lan_args(args);
        try {
            fenxiang::lan::LanCoapDiscoveryService svc("fenxiang-probe", "FenxiangProbe", 5684);
            svc.start();
            std::this_thread::sleep_for(std::chrono::seconds(seconds));
            const auto peers = svc.get_peers_snapshot();
            svc.stop();
            print_stdout("LAN peers discovered: " + std::to_string(peers.size()) + "\n");
            return 0;
        } catch (const std::exception& ex) {
            print_stderr(std::string("probe-lan failed: ") + ex.what() + "\n");
            return 1;
        }
    }

    if (cmd == "--probe-p2p-gc") {
        CliError err;
        const auto parsed = parse_p2p_gc_args(args, &err);
        if (!parsed.has_value()) {
            print_stderr(err.message + "\n");
            return err.code;
        }
        fenxiang::AppConfigStore store;
        auto cfg = store.load();
        if (parsed->auth3_path.has_value() && !parsed->auth3_path->empty()) {
            cfg.auth3_key_path = parsed->auth3_path;
        }
        fenxiang::service::CancellationToken ct;
        return fenxiang::service::run_probe(
            cfg, std::nullopt, parsed->mode, parsed->variant, parsed->seconds,
            [](const std::string& line) { print_stdout(line + "\n"); }, ct);
    }

    if (cmd == "--discover") {
        try {
            fenxiang::AppConfigStore store;
            const auto cfg = store.load();
            fenxiang::service::ShareSendEngine engine;
            const auto devices = engine.discover(cfg, std::chrono::milliseconds(8000));
            print_stdout("Discovered " + std::to_string(devices.size()) + " device(s).\n");
            return 0;
        } catch (const std::exception& ex) {
            print_stderr(std::string("discover failed: ") + ex.what() + "\n");
            return 1;
        }
    }

    if (cmd == "--send") {
        std::vector<std::string> files(args.begin() + 1, args.end());
        if (files.empty()) {
            print_stderr("usage: --send <file...>\n");
            return 2;
        }
        try {
            fenxiang::AppConfigStore store;
            const auto cfg = store.load();
            fenxiang::service::ShareSendEngine engine;
            const auto res = engine.send_files(cfg, files);
            print_stdout(res.ok ? "Send succeeded.\n"
                                : ("Send failed: " + res.error_code.value_or("unknown") + "\n"));
            return res.ok ? 0 : 1;
        } catch (const std::exception& ex) {
            print_stderr(std::string("send failed: ") + ex.what() + "\n");
            return 1;
        }
    }

    print_stderr("unknown command: " + cmd + "\n");
    return 2;
}

}  // namespace app
}  // namespace fenxiang
