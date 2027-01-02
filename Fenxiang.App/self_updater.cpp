#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>

#include "self_updater.h"

#include "app_backend.h"
#include "fenxiang/config.h"
#include "fenxiang/service/service_common.h"
#include "fenxiang/service/service_installer.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

namespace fenxiang {
namespace app {

namespace {

std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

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

bool is_skipped_staging_extension(const std::filesystem::path& p) {
    std::wstring ext = p.extension().wstring();
    for (wchar_t& ch : ext) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    return ext == L".pdb" || ext == L".lib" || ext == L".exp" || ext == L".ilk";
}

bool is_directory_writable(const std::filesystem::path& dir) {
    const std::filesystem::path probe =
        dir / (L".fenxiang_write_probe_" + std::to_wstring(::GetCurrentProcessId()) + L".tmp");
    HANDLE h = ::CreateFileW(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    ::CloseHandle(h);
    return true;
}

bool is_process_elevated() {
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const bool ok =
        ::GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) != 0;
    ::CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

bool extract_zip_with_tar(const std::filesystem::path& zip_path,
                          const std::filesystem::path& dest_dir,
                          std::string* error_out) {
    std::error_code ec;
    std::filesystem::create_directories(dest_dir, ec);
    if (ec) {
        if (error_out) *error_out = "无法创建解压暂存目录";
        return false;
    }

    wchar_t sys_dir[MAX_PATH]{};
    const UINT sys_len = ::GetSystemDirectoryW(sys_dir, MAX_PATH);
    std::wstring tar_exe = (sys_len > 0 && sys_len < MAX_PATH)
                               ? (std::wstring(sys_dir, sys_len) + L"\\tar.exe")
                               : L"tar.exe";

    std::wstring cmd = L"\"" + tar_exe + L"\" -xf \"" + zip_path.wstring() + L"\" -C \"" +
                       dest_dir.wstring() + L"\"";

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};

    std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back(L'\0');

    if (!::CreateProcessW(nullptr, cmd_buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                          nullptr, dest_dir.c_str(), &si, &pi)) {
        if (error_out) *error_out = "启动 tar.exe 解压失败";
        return false;
    }

    const DWORD wait = ::WaitForSingleObject(pi.hProcess, 120000);
    DWORD exit_code = 1;
    if (wait == WAIT_OBJECT_0) {
        ::GetExitCodeProcess(pi.hProcess, &exit_code);
    }
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);

    if (wait != WAIT_OBJECT_0 || exit_code != 0) {
        if (error_out) *error_out = "解压更新包失败（tar exit " + std::to_string(exit_code) + "）";
        return false;
    }
    return true;
}

bool launch_non_elevated_from_shell(const std::wstring& exe_path,
                                    const std::wstring& work_dir) {
    HWND shell_wnd = ::GetShellWindow();
    if (!shell_wnd) return false;
    DWORD shell_pid = 0;
    ::GetWindowThreadProcessId(shell_wnd, &shell_pid);
    if (shell_pid == 0) return false;

    HANDLE shell_proc = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shell_pid);
    if (!shell_proc) return false;

    HANDLE shell_token = nullptr;
    const BOOL tok_ok = ::OpenProcessToken(shell_proc, TOKEN_DUPLICATE, &shell_token);
    ::CloseHandle(shell_proc);
    if (!tok_ok || !shell_token) return false;

    HANDLE primary_token = nullptr;
    const BOOL dup_ok = ::DuplicateTokenEx(
        shell_token, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT |
                         TOKEN_ADJUST_SESSIONID,
        nullptr, SecurityImpersonation, TokenPrimary, &primary_token);
    ::CloseHandle(shell_token);
    if (!dup_ok || !primary_token) return false;

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exe_path + L"\"";
    std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back(L'\0');

    const BOOL launched = ::CreateProcessWithTokenW(
        primary_token, 0, exe_path.c_str(), cmd_buf.data(), 0, nullptr,
        work_dir.empty() ? nullptr : work_dir.c_str(), &si, &pi);
    ::CloseHandle(primary_token);
    if (!launched) return false;

    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    return true;
}

void launch_direct(const std::wstring& exe_path, const std::wstring& work_dir) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exe_path + L"\"";
    std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back(L'\0');
    if (::CreateProcessW(exe_path.c_str(), cmd_buf.data(), nullptr, nullptr, FALSE, 0, nullptr,
                         work_dir.empty() ? nullptr : work_dir.c_str(), &si, &pi)) {
        ::CloseHandle(pi.hThread);
        ::CloseHandle(pi.hProcess);
    }
}

}  // namespace

StagedUpdateResult SelfUpdater::download_and_stage(
    const fenxiang::ReleaseUpdateInfo& release,
    const std::optional<std::string>& mirror_prefix,
    const UpdateProgressCallback& on_progress) {
    StagedUpdateResult out;

    if (!fenxiang::ReleaseUpdateClient::is_trusted_download_url(release.asset_download_url)) {
        out.error_message = "下载地址不受信任";
        return out;
    }
    if (release.checksums_download_url &&
        !fenxiang::ReleaseUpdateClient::is_trusted_download_url(*release.checksums_download_url)) {
        out.error_message = "校验文件地址不受信任";
        return out;
    }

    const std::string local_root = fenxiang::AppConfigStore::default_app_data_dir();
    const std::filesystem::path updates_root =
        std::filesystem::path(utf8_to_wide(local_root)) / L"updates";
    const std::filesystem::path ver_dir = updates_root / utf8_to_wide("v" + release.version.to_string());
    const std::filesystem::path staging_dir = ver_dir / L"staging";
    const std::filesystem::path zip_path = ver_dir / utf8_to_wide(release.asset_name);

    std::error_code ec;
    // Clean old staged updates to reclaim disk space before downloading.
    std::filesystem::remove_all(ver_dir, ec);
    std::filesystem::create_directories(staging_dir, ec);
    if (ec) {
        out.error_message = "无法创建更新缓存目录";
        return out;
    }

    const std::string ua = std::string("Fenxiang/") + APP_VERSION_STRING;
    const std::string primary_url =
        fenxiang::ReleaseUpdateClient::apply_mirror_prefix(release.asset_download_url, mirror_prefix);

    int last_reported_pct = -1;
    auto progress_cb = [&](uint64_t downloaded, uint64_t total) {
        if (!on_progress) return;
        const uint64_t denom =
            total > 0 ? total
                      : (release.asset_size_bytes > 0 ? static_cast<uint64_t>(release.asset_size_bytes)
                                                     : 0);
        if (denom > 0) {
            const int pct = static_cast<int>(std::min<uint64_t>(100, (downloaded * 100) / denom));
            if (pct != last_reported_pct) {
                last_reported_pct = pct;
                on_progress("下载中 " + std::to_string(pct) + "%", pct);
            }
        } else if (last_reported_pct < 0) {
            last_reported_pct = 0;
            on_progress("下载中...", 0);
        }
    };

    if (on_progress) on_progress("下载中 0%", 0);
    auto dl_err = fenxiang::ReleaseUpdateClient::winhttp_download_file(
        primary_url, wide_to_utf8(zip_path.wstring()), ua, progress_cb);
    if (dl_err.has_value() && primary_url != release.asset_download_url) {
        last_reported_pct = -1;
        if (on_progress) on_progress("回退直连下载...", 0);
        dl_err = fenxiang::ReleaseUpdateClient::winhttp_download_file(
            release.asset_download_url, wide_to_utf8(zip_path.wstring()), ua, progress_cb);
    }
    if (dl_err.has_value()) {
        out.error_message = "下载更新包失败：" + dl_err->message;
        return out;
    }

    if (release.checksums_download_url) {
        if (on_progress) on_progress("校验中...", 100);
        const std::string sum_primary = fenxiang::ReleaseUpdateClient::apply_mirror_prefix(
            *release.checksums_download_url, mirror_prefix);
        auto sum_res = fenxiang::ReleaseUpdateClient::winhttp_get(sum_primary, ua, std::nullopt);
        if (std::holds_alternative<fenxiang::UpdateTransportError>(sum_res) &&
            sum_primary != *release.checksums_download_url) {
            sum_res = fenxiang::ReleaseUpdateClient::winhttp_get(*release.checksums_download_url,
                                                                 ua, std::nullopt);
        }
        if (const auto* data = std::get_if<fenxiang::HttpResponseData>(&sum_res)) {
            const std::string sum_text(data->bytes.begin(), data->bytes.end());
            const auto expected =
                fenxiang::ReleaseUpdateClient::parse_sha256_for_asset(sum_text, release.asset_name);
            if (expected.has_value()) {
                const auto actual = fenxiang::ReleaseUpdateClient::compute_file_sha256_hex(
                    wide_to_utf8(zip_path.wstring()));
                if (!actual.has_value() || *actual != *expected) {
                    std::filesystem::remove(zip_path, ec);
                    out.error_message = "更新包 SHA-256 校验失败，已中止安装";
                    return out;
                }
            }
        }
    }

    const std::filesystem::path staged_exe = staging_dir / L"Fenxiang.App.exe";
    std::wstring asset_ext = zip_path.extension().wstring();
    for (wchar_t& ch : asset_ext) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    if (asset_ext == L".exe") {
        if (on_progress) on_progress("准备中...", 100);
        std::filesystem::copy_file(zip_path, staged_exe,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            out.error_message = "准备更新程序失败";
            return out;
        }
    } else {
        if (on_progress) on_progress("解压中...", 100);
        std::string extract_err;
        if (!extract_zip_with_tar(zip_path, staging_dir, &extract_err)) {
            out.error_message = extract_err;
            return out;
        }
    }

    if (!std::filesystem::is_regular_file(staged_exe, ec) || ec) {
        out.error_message = "更新包内缺少 Fenxiang.App.exe";
        return out;
    }

    out.ok = true;
    out.staging_dir = wide_to_utf8(staging_dir.wstring());
    out.staged_exe = wide_to_utf8(staged_exe.wstring());
    return out;
}

bool SelfUpdater::launch_staged_updater(const std::string& staged_exe,
                                        const std::string& source_dir,
                                        const std::string& target_dir,
                                        uint32_t wait_pid,
                                        bool restart_service,
                                        bool reopen_ui,
                                        std::string* error_out) {
    const std::wstring wexe = utf8_to_wide(staged_exe);
    const std::wstring wsrc = utf8_to_wide(source_dir);
    const std::wstring wdst = utf8_to_wide(target_dir);
    if (wexe.empty() || wsrc.empty() || wdst.empty()) {
        if (error_out) *error_out = "更新参数路径无效";
        return false;
    }

    std::wstring params = L"--apply-update --source \"" + wsrc + L"\" --target \"" + wdst +
                          L"\" --wait-pid " + std::to_wstring(wait_pid);
    if (restart_service) params += L" --restart-service";
    if (reopen_ui) params += L" --reopen-ui";

    const bool need_elevation =
        !is_process_elevated() &&
        (restart_service || !is_directory_writable(std::filesystem::path(wdst)));

    if (need_elevation) {
        SHELLEXECUTEINFOW sei{};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_FLAG_NO_UI;
        sei.lpVerb = L"runas";
        sei.lpFile = wexe.c_str();
        sei.lpParameters = params.c_str();
        sei.lpDirectory = wsrc.c_str();
        sei.nShow = SW_HIDE;
        if (!::ShellExecuteExW(&sei)) {
            const DWORD err = ::GetLastError();
            if (error_out) {
                *error_out = (err == ERROR_CANCELLED)
                                 ? "已取消管理员权限授权"
                                 : ("拉起更新器失败（错误码 " + std::to_string(err) + "）");
            }
            return false;
        }
        return true;
    }

    std::wstring cmd = L"\"" + wexe + L"\" " + params;
    std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!::CreateProcessW(wexe.c_str(), cmd_buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                          nullptr, wsrc.c_str(), &si, &pi)) {
        if (error_out) {
            *error_out = "启动更新器进程失败（错误码 " + std::to_string(::GetLastError()) + "）";
        }
        return false;
    }
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    return true;
}

bool SelfUpdater::copy_directory_with_retry(const std::string& source_dir,
                                            const std::string& target_dir,
                                            std::string* error_out) {
    const std::filesystem::path src_root(utf8_to_wide(source_dir));
    const std::filesystem::path dst_root(utf8_to_wide(target_dir));
    std::error_code ec;
    if (!std::filesystem::is_directory(src_root, ec) || ec) {
        if (error_out) *error_out = "更新源目录不存在";
        return false;
    }
    std::filesystem::create_directories(dst_root, ec);
    if (ec) {
        if (error_out) *error_out = "无法创建目标安装目录";
        return false;
    }

    for (std::filesystem::recursive_directory_iterator it(src_root, ec), end; it != end && !ec;
         it.increment(ec)) {
        const std::filesystem::path rel = std::filesystem::relative(it->path(), src_root, ec);
        if (ec || rel.empty()) continue;
        const std::filesystem::path dst_path = dst_root / rel;

        if (it->is_directory(ec)) {
            std::filesystem::create_directories(dst_path, ec);
            if (ec) {
                if (error_out) *error_out = "创建目录失败：" + wide_to_utf8(rel.wstring());
                return false;
            }
            continue;
        }
        if (!it->is_regular_file(ec) || is_skipped_staging_extension(it->path())) {
            continue;
        }

        std::filesystem::create_directories(dst_path.parent_path(), ec);
        bool copied = false;
        DWORD last_err = 0;
        for (int attempt = 0; attempt < 15; ++attempt) {
            if (::CopyFileW(it->path().c_str(), dst_path.c_str(), FALSE)) {
                copied = true;
                break;
            }
            last_err = ::GetLastError();
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
        }
        if (!copied) {
            if (error_out) {
                *error_out = "覆盖文件失败（" + wide_to_utf8(rel.wstring()) + "，Win32 错误 " +
                             std::to_string(last_err) + "）";
            }
            return false;
        }
    }

    if (ec) {
        if (error_out) *error_out = "遍历更新目录失败";
        return false;
    }
    return true;
}

int32_t SelfUpdater::apply_update(const ApplyUpdateArgs& args) {
    if (!args.source.has_value() || args.source->empty() || !args.target.has_value() ||
        args.target->empty()) {
        return 2;
    }

    fenxiang::service::startup_log_write("apply_update_begin");

    if (args.wait_pid > 0) {
        HANDLE proc = ::OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(args.wait_pid));
        if (proc) {
            ::WaitForSingleObject(proc, 20000);
            ::CloseHandle(proc);
        }
    }

    // Stop any leftover legacy FenxiangService if present so files are not locked.
    try {
        const auto state = fenxiang::service::ServiceInstaller::query_state();
        if (state == fenxiang::service::ServiceState::Running ||
            state == fenxiang::service::ServiceState::StartPending) {
            fenxiang::service::ServiceInstaller::stop_if_running();
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
        }
    } catch (...) {
    }

    std::string copy_err;
    if (!copy_directory_with_retry(*args.source, *args.target, &copy_err)) {
        fenxiang::service::startup_log_write("apply_update_copy_failed");
        const std::wstring msg =
            L"自动更新未能替换程序文件：\n" + utf8_to_wide(copy_err);
        ::MessageBoxW(nullptr, msg.c_str(), L"Fenxiang 更新失败", MB_OK | MB_ICONERROR);
        return 1;
    }

    const std::filesystem::path target_dir(utf8_to_wide(*args.target));
    const std::filesystem::path target_exe = target_dir / L"Fenxiang.App.exe";

    if (args.reopen_ui) {
        if (!launch_non_elevated_from_shell(target_exe.wstring(), target_dir.wstring())) {
            launch_direct(target_exe.wstring(), target_dir.wstring());
        }
    }

    fenxiang::service::startup_log_write("apply_update_done");
    return 0;
}

}  // namespace app
}  // namespace fenxiang
