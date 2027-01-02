#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "app_backend.h"

#include "fenxiang/modem/dmodem_protocol.h"
#include "fenxiang/service/background_runner.h"
#include "fenxiang/service/service_common.h"
#include "fenxiang/service/service_installer.h"
#include "fenxiang/service/task_autostart.h"
#include "fenxiang/startup.h"

#include <atomic>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <thread>

namespace fenxiang {
namespace app {

namespace {

namespace fs = std::filesystem;

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string wide_to_utf8(const std::wstring& w) {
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
    return wide_to_utf8(std::wstring(buf, len));
}

bool is_dir_writable(const std::string& dir) {
    try {
        std::error_code ec;
        fs::path base(utf8_to_wide(dir));
        fs::create_directories(base, ec);
        if (ec) return false;

        fs::path probe = base / (L".write-probe-" + std::to_wstring(::GetCurrentProcessId()));
        {
            std::ofstream ofs(probe, std::ios::binary | std::ios::trunc);
            if (!ofs) return false;
        }
        fs::remove(probe, ec);

        fs::path cfg = base / L"config.json";
        if (fs::exists(cfg, ec)) {
            std::ofstream ofs(cfg, std::ios::binary | std::ios::app);
            if (!ofs) return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

void copy_missing_asset(const fs::path& src, const fs::path& dst) {
    std::error_code ec;
    if (!fs::is_regular_file(src, ec) || ec) return;
    if (fs::exists(dst, ec)) return;
    if (dst.has_parent_path()) {
        fs::create_directories(dst.parent_path(), ec);
    }
    fs::copy_file(src, dst, fs::copy_options::skip_existing, ec);
}

void inherit_program_data_assets(const std::string& user_dir) {
    try {
        const fs::path src_root(utf8_to_wide(fenxiang::SharedDataPaths::default_program_data_dir()));
        const fs::path dst_root(utf8_to_wide(user_dir));
        if (src_root == dst_root) return;

        copy_missing_asset(src_root / L"auth" / L"share.key", dst_root / L"auth" / L"share.key");
        copy_missing_asset(src_root / L"modem_trust.json", dst_root / L"modem_trust.json");
        copy_missing_asset(src_root / L"keys" / L"device-private.pkcs8.der",
                           dst_root / L"keys" / L"device-private.pkcs8.der");
        copy_missing_asset(src_root / L"keys" / L"device-public.spki.der",
                           dst_root / L"keys" / L"device-public.spki.der");
        copy_missing_asset(src_root / L"keys" / L"starriver_id.pem",
                           dst_root / L"keys" / L"starriver_id.pem");
    } catch (...) {
    }
}

void ensure_auth3_key_configured(const std::string& data_dir, fenxiang::AppConfigStore& store) {
    try {
        auto cfg = store.load();
        std::error_code ec;
        bool valid = cfg.auth3_key_path.has_value() && !cfg.auth3_key_path->empty() &&
                     fs::is_regular_file(fs::path(utf8_to_wide(*cfg.auth3_key_path)), ec) && !ec;
        if (valid) return;

        const std::string local_key = fenxiang::SharedDataPaths::auth_key_path(data_dir);
        const std::string prog_key = fenxiang::SharedDataPaths::auth_key_path(
            fenxiang::SharedDataPaths::default_program_data_dir());
        for (const auto& cand : {local_key, prog_key}) {
            if (!cand.empty() && fs::is_regular_file(fs::path(utf8_to_wide(cand)), ec) && !ec) {
                cfg.auth3_key_path = cand;
                (void)store.save(cfg);
                return;
            }
        }
    } catch (...) {
    }
}

std::string resolve_writable_data_dir() {
    try {
        const std::string prog_dir = fenxiang::SharedDataPaths::default_program_data_dir();
        if (is_dir_writable(prog_dir)) {
            return fenxiang::SharedDataPaths::ensure_created(prog_dir);
        }
    } catch (...) {
    }

    std::string user_dir = fenxiang::AppConfigStore::default_app_data_dir();
    try {
        user_dir = fenxiang::SharedDataPaths::ensure_created(user_dir);
    } catch (...) {
    }
    inherit_program_data_assets(user_dir);
    return user_dir;
}

std::optional<std::pair<std::string, std::string>> read_service_ipc_descriptor(
    const std::string& ipc_path) {
    std::ifstream ifs(fs::path(utf8_to_wide(ipc_path)), std::ios::binary);
    if (!ifs) return std::nullopt;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    const std::string json = oss.str();

    auto find_str = [&](const std::string& key) -> std::optional<std::string> {
        const std::string needle = "\"" + key + "\"";
        std::size_t pos = json.find(needle);
        if (pos == std::string::npos) return std::nullopt;
        pos = json.find(':', pos + needle.size());
        if (pos == std::string::npos) return std::nullopt;
        pos++;
        while (pos < json.size() && static_cast<unsigned char>(json[pos]) <= ' ') pos++;
        if (pos >= json.size() || json[pos] != '"') return std::nullopt;
        pos++;
        std::string out;
        while (pos < json.size() && json[pos] != '"') {
            if (json[pos] == '\\' && pos + 1 < json.size()) {
                pos++;
                out.push_back(json[pos]);
            } else {
                out.push_back(json[pos]);
            }
            pos++;
        }
        return out;
    };

    auto pipe = find_str("pipeName");
    auto token = find_str("token");
    if (!pipe.has_value() || pipe->empty() || !token.has_value() || token->empty()) {
        return std::nullopt;
    }
    return std::make_pair(*pipe, *token);
}

}  // namespace

// ---------------------------------------------------------------------------
// InProcessEngineController
// ---------------------------------------------------------------------------

struct InProcessEngineController::Impl {
    std::string data_dir;
    mutable std::mutex mutex;
    std::shared_ptr<fenxiang::service::BackgroundRunner> runner;
    fenxiang::service::CancellationToken cancel = fenxiang::service::CancellationToken::none();
    std::thread worker;
    std::atomic<bool> running{false};

    explicit Impl(std::string dir) : data_dir(std::move(dir)) {}
    ~Impl() { stop(); }

    bool start() {
        std::lock_guard<std::mutex> lk(mutex);
        if (running.load(std::memory_order_acquire) && worker.joinable()) {
            return true;
        }
        if (worker.joinable()) {
            worker.join();
        }
        try {
            const std::string pipe_name =
                std::string(fenxiang::service::DEFAULT_EMBEDDED_IPC_PIPE) + "-" +
                std::to_string(::GetCurrentProcessId());
            auto r = std::make_shared<fenxiang::service::BackgroundRunner>(
                data_dir, pipe_name, fenxiang::service::IPC_MODE_EMBEDDED);
            fenxiang::service::CancellationToken ct;
            runner = r;
            cancel = ct;
            running.store(true, std::memory_order_release);
            worker = std::thread([this, r, ct]() {
                try {
                    r->run(ct);
                } catch (...) {
                }
                running.store(false, std::memory_order_release);
            });
            return true;
        } catch (...) {
            running.store(false, std::memory_order_release);
            return false;
        }
    }

    void stop() noexcept {
        std::thread to_join;
        {
            std::lock_guard<std::mutex> lk(mutex);
            if (!cancel.is_none()) {
                cancel.cancel();
            }
            to_join = std::move(worker);
            runner.reset();
        }
        if (to_join.joinable()) {
            to_join.join();
        }
        running.store(false, std::memory_order_release);
    }

    std::optional<fenxiang::ServiceIpcResponse> send_request(
        const fenxiang::ServiceIpcRequest& req) {
        std::shared_ptr<fenxiang::service::BackgroundRunner> r;
        fenxiang::service::CancellationToken ct = fenxiang::service::CancellationToken::none();
        {
            std::lock_guard<std::mutex> lk(mutex);
            r = runner;
            ct = cancel;
        }
        if (!r || !running.load(std::memory_order_acquire)) return std::nullopt;
        try {
            return r->handle_request(req, ct);
        } catch (...) {
            return std::nullopt;
        }
    }
};

InProcessEngineController::InProcessEngineController(std::string data_dir)
    : impl_(std::make_unique<Impl>(std::move(data_dir))) {}

InProcessEngineController::~InProcessEngineController() = default;

const std::string& InProcessEngineController::data_dir() const noexcept {
    return impl_->data_dir;
}

bool InProcessEngineController::is_running() const noexcept {
    return impl_->running.load(std::memory_order_acquire);
}

bool InProcessEngineController::start() {
    return impl_->start();
}

void InProcessEngineController::stop() noexcept {
    impl_->stop();
}

bool InProcessEngineController::restart() {
    impl_->stop();
    return impl_->start();
}

std::optional<fenxiang::ServiceIpcResponse> InProcessEngineController::send_request(
    const fenxiang::ServiceIpcRequest& req) {
    return impl_->send_request(req);
}

// ---------------------------------------------------------------------------
// AppBackend
// ---------------------------------------------------------------------------

struct AppBackend::Impl {
    std::string data_dir;
    fenxiang::AppConfigStore store;
    InProcessEngineController engine;

    explicit Impl(std::string dir) : data_dir(dir), store(dir), engine(dir) {
        ensure_auth3_key_configured(data_dir, store);
    }

    std::optional<fenxiang::ServiceIpcResponse> dispatch_ipc(
        fenxiang::ServiceIpcRequest req, int32_t timeout_ms = 2000) {
        // 1. Prefer running embedded engine directly (zero-overhead in-process).
        if (engine.is_running()) {
            if (auto resp = engine.send_request(req)) {
                return resp;
            }
        }
        // 2. Fallback to embedded or machine-wide Windows Service IPC pipe if present.
        try {
            const std::string embedded_ipc = wide_to_utf8(
                (fs::path(utf8_to_wide(data_dir)) / L"service_ipc.json").wstring());
            const std::string svc_ipc = fenxiang::SharedDataPaths::ipc_path(
                fenxiang::SharedDataPaths::default_program_data_dir());
            for (const std::string& ipc_path : {embedded_ipc, svc_ipc}) {
                if (auto desc = read_service_ipc_descriptor(ipc_path)) {
                    if (auto resp = fenxiang::ServiceIpcClient::try_send(desc->first, desc->second,
                                                                         req, timeout_ms)) {
                        return resp;
                    }
                }
            }
        } catch (...) {
        }
        return std::nullopt;
    }
};

AppBackend::AppBackend() : AppBackend(resolve_writable_data_dir()) {}

AppBackend::AppBackend(std::string data_dir)
    : impl_(std::make_unique<Impl>(std::move(data_dir))) {}

AppBackend::~AppBackend() = default;

const std::string& AppBackend::data_dir() const noexcept {
    return impl_->data_dir;
}

bool AppBackend::start_engine() {
    return impl_->engine.start();
}

void AppBackend::stop_engine() noexcept {
    impl_->engine.stop();
}

bool AppBackend::restart_engine() {
    return impl_->engine.restart();
}

bool AppBackend::is_engine_running() const noexcept {
    if (impl_->engine.is_running()) return true;
    return fenxiang::service::ServiceInstaller::query_state() ==
           fenxiang::service::ServiceState::Running;
}

fenxiang::AppConfig AppBackend::load_config() const {
    return impl_->store.load();
}

void AppBackend::ensure_shell_context_menu() noexcept {
    const std::string exe = current_exe_path_utf8();
    if (exe.empty()) return;
    try {
        fenxiang::ContextMenuManager menu;
        menu.apply(true, exe);
    } catch (...) {
    }
}

bool AppBackend::save_config(fenxiang::AppConfig& config, std::string* warning_out) {
    config.device_name = fenxiang::AppConfig::default_device_name();
    config.single_broadcast_prefer_lan = true;
    config.shell_context_menu = true;
    config.close_to_tray = true;
    if (!impl_->store.save(config)) {
        return false;
    }

    const std::string exe = current_exe_path_utf8();
    if (!exe.empty()) {
        try {
            fenxiang::ContextMenuManager menu;
            menu.apply(true, exe);
        } catch (...) {
            if (warning_out) *warning_out = "右键菜单注册失败";
        }
        try {
            fenxiang::AutoStartManager autostart;
            autostart.apply(config.auto_start, exe);
        } catch (...) {
            if (warning_out) *warning_out = "开机自启设置失败";
        }
    }

    fenxiang::ServiceIpcRequest reload;
    reload.command = "reload";
    (void)impl_->dispatch_ipc(std::move(reload), 1500);
    return true;
}

StatusResponse AppBackend::get_status() {
    StatusResponse out;
    const auto cfg = impl_->store.load();
    out.device_name = cfg.device_name;
    out.save_directory = cfg.save_directory;
    out.auto_start = cfg.auto_start;
    out.shell_context_menu = cfg.shell_context_menu;
    out.single_broadcast_prefer_lan = cfg.single_broadcast_prefer_lan;
    out.close_to_tray = cfg.close_to_tray;

    if (cfg.auth3_key_path.has_value() && !cfg.auth3_key_path->empty()) {
        std::error_code ec;
        out.has_key = fs::is_regular_file(fs::path(utf8_to_wide(*cfg.auth3_key_path)), ec) && !ec;
    }

    fenxiang::ServiceIpcRequest req;
    req.command = "status";
    if (auto resp = impl_->dispatch_ipc(std::move(req), 1000)) {
        if (resp->ok && resp->status.has_value()) {
            const auto& st = *resp->status;
            out.service_running = st.running;
            out.service_connected = true;
            out.service_state = st.running ? "running" : "idle";
            out.service_status_text = st.status_text;
            out.has_key = st.has_key;
            out.received_sequence = st.received_sequence;
            out.send_event_sequence = st.send_event_sequence;
            out.source = impl_->engine.is_running() ? "embedded" : "service";
            if (st.modem.has_value()) {
                out.modem = *st.modem;
                out.traffic.rx_bytes = st.modem->rx_bytes;
                out.traffic.tx_bytes = st.modem->tx_bytes;
                out.traffic.rx_display =
                    fenxiang::modem::format_traffic_bytes(st.modem->rx_bytes);
                out.traffic.tx_display =
                    fenxiang::modem::format_traffic_bytes(st.modem->tx_bytes);
            }
            return out;
        }
    }

    const auto svc_state = fenxiang::service::ServiceInstaller::query_state();
    out.service_running =
        impl_->engine.is_running() || svc_state == fenxiang::service::ServiceState::Running;
    out.service_state = out.service_running ? "running" : "stopped";
    out.service_status_text = out.service_running ? "后台引擎运行中" : "后台引擎：未运行";
    out.traffic.rx_display = fenxiang::modem::format_traffic_bytes(0);
    out.traffic.tx_display = fenxiang::modem::format_traffic_bytes(0);
    return out;
}

fenxiang::KeyExtractionOutcome AppBackend::extract_installer(const std::string& installer_path) {
    auto outcome = fenxiang::LocalKeyExtractor::extract_to_share_key(installer_path, impl_->data_dir);
    if (outcome.success && !outcome.key_path.empty()) {
        auto cfg = impl_->store.load();
        cfg.auth3_key_path = outcome.key_path;
        (void)impl_->store.save(cfg);

        fenxiang::ServiceIpcRequest reload;
        reload.command = "reload";
        (void)impl_->dispatch_ipc(std::move(reload), 1500);
    }
    return outcome;
}

ClearLogsResult AppBackend::clear_logs() {
    ClearLogsResult res;
    res.startup_log = fenxiang::service::clear_startup_log();

    std::error_code ec;
    fs::remove(fs::path(utf8_to_wide(impl_->data_dir)) / L"startup.log", ec);
    fs::remove_all(fs::path(utf8_to_wide(impl_->data_dir)) / L"logs", ec);

    fenxiang::ServiceIpcRequest req;
    req.command = "clear_log";
    if (auto resp = impl_->dispatch_ipc(std::move(req), 1000)) {
        res.service_log = resp->ok;
    } else {
        fs::remove(fs::path(utf8_to_wide(impl_->data_dir)) / L"service.log", ec);
        res.service_log = true;
    }
    res.ok = res.startup_log || res.service_log;
    res.message = res.ok ? "已清理日志" : "清理日志失败";
    return res;
}

bool AppBackend::enqueue_send(const std::vector<std::string>& paths) {
    if (paths.empty()) return false;
    fenxiang::ServiceIpcRequest req;
    req.command = "enqueue_send";
    req.files = paths;
    auto resp = impl_->dispatch_ipc(std::move(req), 1500);
    return resp.has_value() && resp->ok;
}

ModemActionResult AppBackend::modem_connect() {
    fenxiang::ServiceIpcRequest req;
    req.command = "modem_connect";
    auto resp = impl_->dispatch_ipc(std::move(req), 30000);
    ModemActionResult res;
    if (!resp.has_value()) {
        res.error = "service_unavailable";
        res.message = "后台引擎未运行";
        return res;
    }
    res.ok = resp->ok;
    res.error = resp->error;
    if (resp->modem.has_value()) res.modem = *resp->modem;
    res.message = res.ok ? "已开启通信共享" : (res.modem.message.empty() ? "开启通信共享失败" : res.modem.message);
    return res;
}

ModemActionResult AppBackend::modem_disconnect() {
    fenxiang::ServiceIpcRequest req;
    req.command = "modem_disconnect";
    auto resp = impl_->dispatch_ipc(std::move(req), 10000);
    ModemActionResult res;
    if (!resp.has_value()) {
        res.error = "service_unavailable";
        res.message = "后台引擎未运行";
        return res;
    }
    res.ok = resp->ok;
    res.error = resp->error;
    if (resp->modem.has_value()) res.modem = *resp->modem;
    res.message = res.ok ? "已断开通信共享" : "断开通信共享失败";
    return res;
}

ModemActionResult AppBackend::modem_bind_start(const std::optional<std::string>& target_ip,
                                               std::optional<int32_t> target_port) {
    fenxiang::ServiceIpcRequest req;
    req.command = "modem_bind_start";
    req.modem_target_ip = target_ip;
    req.modem_target_port = target_port;
    auto resp = impl_->dispatch_ipc(std::move(req), 15000);
    ModemActionResult res;
    if (!resp.has_value()) {
        res.error = "service_unavailable";
        res.message = "后台引擎未运行";
        return res;
    }
    res.ok = resp->ok;
    res.error = resp->error;
    if (resp->modem.has_value()) res.modem = *resp->modem;
    res.message = res.ok ? "请在手机上查看 PIN 码" : (res.modem.message.empty() ? "发起绑定失败" : res.modem.message);
    return res;
}

ModemActionResult AppBackend::modem_bind_pin(const std::string& pin) {
    fenxiang::ServiceIpcRequest req;
    req.command = "modem_bind_pin";
    req.modem_pin = pin;
    auto resp = impl_->dispatch_ipc(std::move(req), 15000);
    ModemActionResult res;
    if (!resp.has_value()) {
        res.error = "service_unavailable";
        res.message = "后台引擎未运行";
        return res;
    }
    res.ok = resp->ok;
    res.error = resp->error;
    if (resp->modem.has_value()) res.modem = *resp->modem;
    res.message = res.ok ? "通信共享绑定成功" : (res.modem.message.empty() ? "PIN 校验失败" : res.modem.message);
    return res;
}

ModemActionResult AppBackend::modem_bind_cancel() {
    fenxiang::ServiceIpcRequest req;
    req.command = "modem_bind_cancel";
    auto resp = impl_->dispatch_ipc(std::move(req), 5000);
    ModemActionResult res;
    if (!resp.has_value()) {
        res.error = "service_unavailable";
        res.message = "后台引擎未运行";
        return res;
    }
    res.ok = resp->ok;
    if (resp->modem.has_value()) res.modem = *resp->modem;
    res.message = "已取消绑定";
    return res;
}

ModemActionResult AppBackend::modem_unbind() {
    fenxiang::ServiceIpcRequest req;
    req.command = "modem_unbind";
    auto resp = impl_->dispatch_ipc(std::move(req), 5000);
    ModemActionResult res;
    if (!resp.has_value()) {
        res.error = "service_unavailable";
        res.message = "后台引擎未运行";
        return res;
    }
    res.ok = resp->ok;
    res.error = resp->error;
    if (resp->modem.has_value()) res.modem = *resp->modem;
    res.message = res.ok ? "已解绑通信共享" : "解绑失败";
    return res;
}

fenxiang::UpdateCheckResult AppBackend::check_update() const {
    // Derive the comparison version from APP_VERSION_STRING so bumping the
    // version only requires changing that one constant.
    const fenxiang::Version current =
        fenxiang::ReleaseUpdateClient::try_parse_semver(APP_VERSION_STRING)
            .value_or(fenxiang::Version{0, 0, 0});
    return fenxiang::ReleaseUpdateClient::check_latest(
        fenxiang::ReleaseUpdateClient::winhttp_get, current, fenxiang::PublishVariant::Fdd,
        std::nullopt);
}

}  // namespace app
}  // namespace fenxiang
