#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <winrt/base.h>

#include "app_backend.h"
#include "cli.h"
#include "dialogs.h"
#include "self_updater.h"
#include "shell_send_pipe.h"
#include "toast_notifier.h"
#include "tray.h"
#include "fenxiang/config.h"
#include "fenxiang/service/service_common.h"
#include "fenxiang/service/user_session_notifier.h"
#include "fenxiang/update.h"

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

std::string wide_to_utf8(std::wstring_view w) {
    if (w.empty()) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                        nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr,
                          nullptr);
    return s;
}

std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string trim_copy(std::string s) {
    while (!s.empty() && static_cast<unsigned char>(s.front()) <= ' ') s.erase(s.begin());
    while (!s.empty() && static_cast<unsigned char>(s.back()) <= ' ') s.pop_back();
    return s;
}

std::string current_exe_dir_utf8() {
    wchar_t buf[MAX_PATH]{};
    const DWORD len = ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return {};
    return wide_to_utf8(std::filesystem::path(std::wstring(buf, len)).parent_path().wstring());
}

void notify_toast(const std::string& title, const std::string& body) {
    (void)fenxiang::app::NativeToastNotifier::try_show(title, body, std::nullopt, false);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    const auto args = fenxiang::app::get_process_cli_args();
    fenxiang::service::startup_log_write("main_start");

    // 1. Headless CLI / Probe / Updater commands run without tray UI.
    if (fenxiang::app::is_headless_cli_invocation(args)) {
        return fenxiang::app::run_headless_cli(args);
    }

    // 2. Single-instance enforcement.
    auto single_instance = fenxiang::app::SingleInstanceGuard::try_acquire();
    if (!single_instance.has_value()) {
        (void)fenxiang::app::try_activate_existing_instance();
        return 0;
    }

    winrt::init_apartment(winrt::apartment_type::multi_threaded);

    fenxiang::service::UserSessionNotifier::set_in_process_handler(
        [](const std::string& title, const std::string& body,
           const std::optional<std::string>& open_dir, bool persistent) -> bool {
            return fenxiang::app::NativeToastNotifier::try_show(title, body, open_dir, persistent);
        });

    auto backend = std::make_shared<fenxiang::app::AppBackend>();
    backend->ensure_shell_context_menu();
    (void)backend->start_engine();

    std::unique_ptr<fenxiang::app::ShellSendIpcServer> shell_pipe;
    try {
        shell_pipe = std::make_unique<fenxiang::app::ShellSendIpcServer>(
            [backend](std::vector<std::string> paths) {
                if (backend && !paths.empty()) {
                    (void)backend->enqueue_send(paths);
                }
            });
    } catch (...) {
    }

    std::mutex exit_mutex;
    std::condition_variable exit_cv;
    bool exit_requested = false;
    auto request_exit = [&]() {
        {
            std::lock_guard<std::mutex> lk(exit_mutex);
            exit_requested = true;
        }
        exit_cv.notify_all();
    };

    std::mutex update_label_mutex;
    std::string update_label;
    auto set_update_label = [&](const std::string& text) {
        std::lock_guard<std::mutex> lk(update_label_mutex);
        update_label = text;
    };

    std::atomic<bool> modem_busy{false};
    std::atomic<bool> key_busy{false};
    std::atomic<bool> update_busy{false};
    std::unique_ptr<fenxiang::app::TrayHost> tray;

    fenxiang::app::TrayCallbacks cb;
    cb.query_status = [backend, &update_label_mutex, &update_label]() -> fenxiang::app::TrayMenuStatus {
        fenxiang::app::TrayMenuStatus out;
        out.version = std::string("v") + fenxiang::app::APP_VERSION_STRING;
        {
            std::lock_guard<std::mutex> lk(update_label_mutex);
            out.update_label = update_label;
        }
        if (!backend) return out;

        const auto st = backend->get_status();
        const auto cfg = backend->load_config();
        out.engine_running = st.service_running;
        out.engine_status = st.service_running ? "后台引擎：已就绪" : "后台引擎：未运行";
        out.modem_state = st.modem.state;
        out.modem_bound = st.modem.bound;
        out.auto_start = cfg.auto_start;
        out.has_key = st.has_key;

        if (st.modem.state == "connected") {
            out.modem_summary = "通信共享：已连接";
        } else if (st.modem.state == "connecting") {
            out.modem_summary = "通信共享：连接中";
        } else if (st.modem.state == "binding") {
            out.modem_summary = "通信共享：绑定中";
        } else if (st.modem.bound) {
            out.modem_summary = "通信共享：已绑定";
        } else {
            out.modem_summary = "通信共享：未绑定";
        }
        return out;
    };

    cb.on_modem_action = [backend, &modem_busy]() {
        if (!backend || modem_busy.exchange(true)) return;
        std::thread([backend, &modem_busy]() {
            struct Guard {
                std::atomic<bool>& flag;
                ~Guard() { flag.store(false); }
            } guard{modem_busy};

            const auto st = backend->get_status();
            const auto action = fenxiang::app::modem_menu_action(st.modem.state, st.modem.bound);
            if (action == fenxiang::app::ModemMenuAction::Disconnect) {
                const auto res = backend->modem_disconnect();
                notify_toast("Fenxiang 通信共享",
                             res.message.empty() ? (res.ok ? "已断开通信共享" : "断开通信共享失败")
                                                 : res.message);
                return;
            }
            if (action == fenxiang::app::ModemMenuAction::Connect) {
                const auto res = backend->modem_connect();
                notify_toast("Fenxiang 通信共享",
                             res.message.empty() ? (res.ok ? "已开启通信共享" : "开启通信共享失败")
                                                 : res.message);
                return;
            }

            const auto start_res = backend->modem_bind_start();
            if (!start_res.ok) {
                notify_toast("Fenxiang 通信共享",
                             start_res.message.empty() ? "发起绑定失败" : start_res.message);
                return;
            }

            const auto pin = fenxiang::app::show_text_input_dialog(
                "绑定通信共享", "请在手机上查看并输入 6 位连接码：", "6 位数字连接码", {}, 6);
            if (!pin.has_value()) {
                (void)backend->modem_bind_cancel();
                return;
            }
            const std::string clean_pin = trim_copy(*pin);
            if (clean_pin.size() != 6) {
                (void)backend->modem_bind_cancel();
                notify_toast("Fenxiang 通信共享", "请输入完整的 6 位连接码。");
                return;
            }
            const auto pin_res = backend->modem_bind_pin(clean_pin);
            notify_toast("Fenxiang 通信共享",
                         pin_res.message.empty() ? (pin_res.ok ? "通信共享绑定成功" : "绑定失败")
                                                 : pin_res.message);
        }).detach();
    };

    cb.on_modem_unbind = [backend, &modem_busy]() {
        if (!backend || modem_busy.exchange(true)) return;
        std::thread([backend, &modem_busy]() {
            struct Guard {
                std::atomic<bool>& flag;
                ~Guard() { flag.store(false); }
            } guard{modem_busy};

            if (!fenxiang::app::show_confirm("解除通信共享绑定",
                                             "确定要解除与手机的通信共享绑定吗？")) {
                return;
            }
            const auto res = backend->modem_unbind();
            notify_toast("Fenxiang 通信共享",
                         res.message.empty() ? (res.ok ? "已解除通信共享绑定" : "解除绑定失败")
                                             : res.message);
        }).detach();
    };

    cb.on_toggle_auto_start = [backend]() {
        if (!backend) return;
        std::thread([backend]() {
            auto cfg = backend->load_config();
            cfg.auto_start = !cfg.auto_start;
            std::string warning;
            if (backend->save_config(cfg, &warning)) {
                notify_toast("Fenxiang",
                             cfg.auto_start ? "已开启开机自启" : "已关闭开机自启");
            } else {
                notify_toast("Fenxiang", warning.empty() ? "保存开机自启设置失败" : warning);
            }
        }).detach();
    };

    cb.on_pick_save_dir = [backend]() {
        if (!backend) return;
        std::thread([backend]() {
            const auto picked = fenxiang::app::pick_folder();
            if (!picked.has_value() || picked->empty()) return;
            auto cfg = backend->load_config();
            cfg.save_directory = *picked;
            std::string warning;
            if (backend->save_config(cfg, &warning)) {
                notify_toast("Fenxiang", "接收目录已设为：" + *picked);
            } else {
                notify_toast("Fenxiang", warning.empty() ? "保存接收目录失败" : warning);
            }
        }).detach();
    };

    cb.on_import_key = [backend, &key_busy]() {
        if (!backend || key_busy.exchange(true)) return;
        std::thread([backend, &key_busy]() {
            struct Guard {
                std::atomic<bool>& flag;
                ~Guard() { flag.store(false); }
            } guard{key_busy};

            const auto picked = fenxiang::app::pick_installer_file();
            if (!picked.has_value() || picked->empty()) return;
            notify_toast("Fenxiang 离线密钥", "正在从安装包提取密钥，请稍候...");
            const auto outcome = backend->extract_installer(*picked);
            notify_toast("Fenxiang 离线密钥", outcome.message);
        }).detach();
    };

    cb.on_config_mirror = [backend]() {
        if (!backend) return;
        std::thread([backend]() {
            auto cfg = backend->load_config();
            const auto entered = fenxiang::app::show_text_input_dialog(
                "配置更新镜像",
                "GitHub 加速镜像前缀（留空恢复直连，镜像失败自动回退直连）：",
                "例如 https://gh-proxy.com/",
                cfg.update_mirror_prefix.value_or(""));
            if (!entered.has_value()) return;
            const std::string trimmed = trim_copy(*entered);
            if (trimmed.empty()) {
                cfg.update_mirror_prefix = std::nullopt;
                (void)backend->save_config(cfg);
                notify_toast("Fenxiang 更新镜像", "已清除镜像，恢复 GitHub 直连。");
                return;
            }
            const auto norm = fenxiang::ReleaseUpdateClient::normalize_mirror_prefix(trimmed);
            if (!norm.has_value()) {
                (void)fenxiang::app::show_message(
                    "更新镜像无效", "请输入以 http:// 或 https:// 开头的有效前缀。",
                    fenxiang::app::MessageKind::Warning);
                return;
            }
            cfg.update_mirror_prefix = *norm;
            (void)backend->save_config(cfg);
            notify_toast("Fenxiang 更新镜像", "已保存：" + *norm);
        }).detach();
    };

    cb.on_check_update = [backend, &tray, &update_busy, &set_update_label, &request_exit]() {
        if (!backend || update_busy.exchange(true)) return;
        std::thread([backend, &tray, &update_busy, &set_update_label, &request_exit]() {
            auto reset_ui = [&]() {
                set_update_label({});
                if (tray) tray->set_tooltip("Fenxiang");
                update_busy.store(false);
            };

            set_update_label("检查更新中...");
            if (tray) tray->set_tooltip("Fenxiang — 检查更新中...");

            const auto cfg = backend->load_config();
            const std::string current = fenxiang::app::APP_VERSION_STRING;
            const auto parsed = fenxiang::ReleaseUpdateClient::try_parse_semver(current);
            const auto result = fenxiang::ReleaseUpdateClient::check_latest(
                fenxiang::ReleaseUpdateClient::winhttp_get,
                parsed.value_or(fenxiang::Version{}),
                fenxiang::PublishVariant::Fdd,
                std::nullopt,
                cfg.update_mirror_prefix);

            set_update_label({});
            if (tray) tray->set_tooltip("Fenxiang");

            if (result.error_message) {
                update_busy.store(false);
                notify_toast("Fenxiang 检查更新", *result.error_message);
                return;
            }
            if (!result.has_update || !result.latest) {
                update_busy.store(false);
                notify_toast("Fenxiang 检查更新", "当前版本 v" + current + "，已是最新");
                return;
            }

            const auto& latest = *result.latest;
            const std::string skipped = cfg.skipped_update_version.value_or("");
            if (!skipped.empty() && skipped == latest.version.to_string()) {
                update_busy.store(false);
                notify_toast("Fenxiang 检查更新", "当前版本 v" + current + "，已是最新");
                return;
            }

            const auto norm_mirror =
                fenxiang::ReleaseUpdateClient::normalize_mirror_prefix(cfg.update_mirror_prefix);
            std::string detail = "安装包：" + latest.asset_name;
            if (latest.asset_size_bytes > 0) {
                const double mb = static_cast<double>(latest.asset_size_bytes) / (1024.0 * 1024.0);
                char mb_buf[32]{};
                std::snprintf(mb_buf, sizeof(mb_buf), " (%.1f MB)", mb);
                detail += mb_buf;
            }
            detail += "\n下载源：";
            detail += norm_mirror ? ("镜像加速 " + *norm_mirror + "（失败自动回退直连）")
                                  : "GitHub 官方直连（可在托盘菜单配置镜像）";
            detail += "\n点击「立即更新」后将自动下载、校验并原地替换重启。";

            const auto choice = fenxiang::app::show_update_dialog(
                "Fenxiang 检查更新",
                "发现新版本 v" + latest.version.to_string(),
                detail);
            if (choice == fenxiang::app::UpdateDialogChoice::OpenReleasePage) {
                update_busy.store(false);
                (void)fenxiang::app::open_url(latest.html_url);
                return;
            }
            if (choice != fenxiang::app::UpdateDialogChoice::UpdateNow) {
                update_busy.store(false);
                return;
            }

            const auto staged = fenxiang::app::SelfUpdater::download_and_stage(
                latest, cfg.update_mirror_prefix,
                [&](const std::string& status_text, int) {
                    set_update_label(status_text);
                    if (tray) tray->set_tooltip("Fenxiang — " + status_text);
                });
            if (!staged.ok) {
                reset_ui();
                notify_toast("Fenxiang 更新失败", staged.error_message);
                return;
            }

            std::string launch_err;
            const std::string target_dir = current_exe_dir_utf8();
            const bool launched = fenxiang::app::SelfUpdater::launch_staged_updater(
                staged.staged_exe, staged.staging_dir, target_dir,
                static_cast<uint32_t>(::GetCurrentProcessId()),
                false, true, &launch_err);
            if (!launched) {
                reset_ui();
                notify_toast("Fenxiang 更新失败", launch_err);
                return;
            }
            request_exit();
        }).detach();
    };

    cb.on_open_logs = [backend]() {
        const std::string data_dir = backend
            ? backend->data_dir()
            : fenxiang::SharedDataPaths::default_program_data_dir();
        const std::string service_log = fenxiang::SharedDataPaths::service_log_path(data_dir);
        std::error_code ec;
        if (std::filesystem::is_regular_file(std::filesystem::path(utf8_to_wide(service_log)), ec) &&
            !ec) {
            (void)fenxiang::app::NativeToastNotifier::reveal_in_explorer(service_log);
        } else {
            (void)fenxiang::app::NativeToastNotifier::reveal_in_explorer(data_dir);
        }
    };

    cb.on_clear_logs = [backend]() {
        if (!backend) return;
        std::thread([backend]() {
            const auto res = backend->clear_logs();
            notify_toast("Fenxiang 日志", res.message);
        }).detach();
    };

    cb.on_submit_feedback = [backend]() {
        const std::string data_dir = backend
            ? backend->data_dir()
            : fenxiang::SharedDataPaths::default_program_data_dir();
        const std::string service_log = fenxiang::SharedDataPaths::service_log_path(data_dir);
        std::error_code ec;
        if (std::filesystem::is_regular_file(std::filesystem::path(utf8_to_wide(service_log)), ec) &&
            !ec) {
            (void)fenxiang::app::NativeToastNotifier::reveal_in_explorer(service_log);
        } else {
            (void)fenxiang::app::NativeToastNotifier::reveal_in_explorer(data_dir);
        }
        (void)fenxiang::app::open_url(
            "https://github.com/ahuaiab/fenxiang/issues/new?template=bug_report.yml");
        notify_toast("Fenxiang 问题反馈",
                     "已打开反馈页面与日志目录，请上传 service.log 与 startup.log。");
    };

    cb.on_open_config = [backend]() {
        const std::string data_dir = backend
            ? backend->data_dir()
            : fenxiang::SharedDataPaths::default_program_data_dir();
        const std::string config_json = fenxiang::SharedDataPaths::config_path(data_dir);
        std::error_code ec;
        if (std::filesystem::is_regular_file(std::filesystem::path(utf8_to_wide(config_json)), ec) &&
            !ec) {
            (void)fenxiang::app::NativeToastNotifier::reveal_in_explorer(config_json);
        } else {
            (void)fenxiang::app::NativeToastNotifier::reveal_in_explorer(data_dir);
        }
    };

    cb.on_exit = [&]() {
        request_exit();
    };

    tray = std::make_unique<fenxiang::app::TrayHost>(std::move(cb));
    tray->start();

    {
        std::unique_lock<std::mutex> lk(exit_mutex);
        exit_cv.wait(lk, [&]() { return exit_requested; });
    }

    if (tray) {
        tray->stop();
        tray.reset();
    }
    if (shell_pipe) {
        shell_pipe->dispose();
        shell_pipe.reset();
    }
    if (backend) {
        backend->stop_engine();
        backend.reset();
    }
    single_instance.reset();
    return 0;
}
