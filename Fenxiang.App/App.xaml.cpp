#include "pch.h"
#include "App.xaml.h"
#include "MainWindow.xaml.h"

#include "cli.h"
#include "dialogs.h"
#include "service_bootstrap.h"
#include "toast_notifier.h"
#include "fenxiang/service/service_common.h"
#include "fenxiang/service/service_installer.h"
#include "fenxiang/service/user_session_notifier.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <string>
#include <thread>

using namespace winrt;
using namespace Microsoft::UI::Xaml;

namespace
{
    std::atomic<bool> g_launchMinimized{ false };

    std::string current_exe_utf8()
    {
        std::wstring buf(MAX_PATH, L'\0');
        for (;;)
        {
            const DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
            if (len == 0)
            {
                return {};
            }
            if (len < buf.size())
            {
                buf.resize(len);
                break;
            }
            buf.resize(buf.size() * 2);
        }
        const int n = ::WideCharToMultiByte(CP_UTF8, 0, buf.data(), static_cast<int>(buf.size()),
                                            nullptr, 0, nullptr, nullptr);
        if (n <= 0)
        {
            return {};
        }
        std::string out(static_cast<std::size_t>(n), '\0');
        ::WideCharToMultiByte(CP_UTF8, 0, buf.data(), static_cast<int>(buf.size()), out.data(), n,
                              nullptr, nullptr);
        return out;
    }

    bool same_exe_path(const std::string& a, const std::string& b)
    {
        if (a.size() != b.size())
        {
            return false;
        }
        for (std::size_t i = 0; i < a.size(); ++i)
        {
            char ca = a[i];
            char cb = b[i];
            if (ca == '/') ca = '\\';
            if (cb == '/') cb = '\\';
            if (std::tolower(static_cast<unsigned char>(ca)) !=
                std::tolower(static_cast<unsigned char>(cb)))
            {
                return false;
            }
        }
        return true;
    }

    // True when FenxiangService is registered against a different executable
    // than the one we are running from: either an older version installed in
    // another folder (user unzipped an update next to it), or a stale path.
    bool service_points_to_other_exe()
    {
        try
        {
            const auto svc_exe = fenxiang::service::ServiceInstaller::query_binary_path();
            if (!svc_exe.has_value() || svc_exe->empty())
            {
                return false;
            }
            const std::string self = current_exe_utf8();
            if (self.empty())
            {
                return false;
            }
            return !same_exe_path(*svc_exe, self);
        }
        catch (...)
        {
            return false;
        }
    }
}

namespace winrt::FenxiangApp::implementation
{
    void App::SetLaunchMinimized(bool minimized) noexcept
    {
        g_launchMinimized.store(minimized, std::memory_order_release);
    }

    App::App()
    {
        // InitializeComponent is invoked automatically by C++/WinRT after
        // construction. Do not call it explicitly here.
    }

    App::~App()
    {
        if (m_tray)
        {
            m_tray->stop();
            m_tray.reset();
        }
        if (m_shellPipe)
        {
            m_shellPipe->dispose();
            m_shellPipe.reset();
        }
        if (m_backend)
        {
            m_backend->stop_engine();
            m_backend.reset();
        }
    }

    void App::ShowOrActivateSettingsWindow()
    {
        if (!m_dispatcher)
        {
            return;
        }
        m_dispatcher.TryEnqueue([this]()
        {
            if (m_mainWindow)
            {
                m_mainWindow->ShowAndActivate();
            }
        });
    }

    void App::ShutdownApp()
    {
        if (!m_dispatcher)
        {
            return;
        }
        m_dispatcher.TryEnqueue([this]()
        {
            if (m_tray)
            {
                m_tray->stop();
                m_tray.reset();
            }
            if (m_shellPipe)
            {
                m_shellPipe->dispose();
                m_shellPipe.reset();
            }
            if (m_backend)
            {
                m_backend->stop_engine();
            }
            if (m_mainWindow)
            {
                m_mainWindow->AllowCloseAndClose();
                m_mainWindow = nullptr;
            }
            this->Exit();
        });
    }

    void App::OnLaunched(LaunchActivatedEventArgs const&)
    {
        m_dispatcher = winrt::Microsoft::UI::Dispatching::DispatcherQueue::GetForCurrentThread();

        // Register in-process toast notifier so BackgroundRunner notifications
        // render natively without spawning a helper process.
        fenxiang::service::UserSessionNotifier::set_in_process_handler(
            [](const std::string& title, const std::string& body,
               const std::optional<std::string>& open_dir, bool persistent) -> bool
            {
                return fenxiang::app::NativeToastNotifier::try_show(title, body, open_dir, persistent);
            });

        m_backend = std::make_shared<fenxiang::app::AppBackend>();
        m_backend->ensure_shell_context_menu();

        // Make sure the Windows Service is installed and running. On the first
        // launch this raises a single UAC prompt (skipped after a decline); only
        // if that fails do we fall back to the in-process runner and explain why.
        std::string serviceBanner;
        try
        {
            const auto state = fenxiang::service::ServiceInstaller::query_state();
            const bool serviceRunning = (state == fenxiang::service::ServiceState::Running);
            bool serviceUsable = false;
            if (serviceRunning)
            {
                // SCM reports Running, but a stale service image (e.g. the binary
                // was replaced on disk) may be unreachable over its IPC pipe.
                const auto probe = m_backend->get_status();
                serviceUsable = probe.service_connected;

                // The user unzipped an update into a new folder and launched it
                // while the old service was still running: re-point the service
                // to this binary so the update actually takes effect.
                if (serviceUsable && service_points_to_other_exe())
                {
                    serviceUsable = false;
                }
            }
            if (!serviceUsable)
            {
                // When a running-but-unreachable service is detected, force a
                // reinstall/restart so the service runs the current binary.
                const auto bootstrap = fenxiang::app::ensure_background_service(
                    m_backend->data_dir(), serviceRunning);
                if (bootstrap.result == fenxiang::app::ServiceBootstrapResult::Installed ||
                    bootstrap.result == fenxiang::app::ServiceBootstrapResult::AlreadyRunning)
                {
                    // Elevated helper installed and started FenxiangService; the
                    // service owns the background runner, so do not start an
                    // in-process duplicate.
                }
                else
                {
                    if (!serviceRunning)
                    {
                        (void)m_backend->start_engine();
                    }
                    // Otherwise a stale service still holds the channels; do not
                    // start a conflicting in-process runner, just show the banner.
                    serviceBanner = fenxiang::app::service_bootstrap_banner(bootstrap);
                }
            }
        }
        catch (...)
        {
            (void)m_backend->start_engine();
            fenxiang::app::ServiceBootstrapOutcome failed;
            failed.result = fenxiang::app::ServiceBootstrapResult::Failed;
            failed.detail = "unknown error";
            serviceBanner = fenxiang::app::service_bootstrap_banner(failed);
        }

        // Start Explorer context-menu shell-send loopback pipe.
        try
        {
            auto backend = m_backend;
            m_shellPipe = std::make_unique<fenxiang::app::ShellSendIpcServer>(
                [backend](std::vector<std::string> paths)
                {
                    if (backend && !paths.empty())
                    {
                        (void)backend->enqueue_send(paths);
                    }
                });
        }
        catch (...)
        {
            // Best-effort shell-send listener.
        }

        // Create settings window bound to AppBackend.
        m_mainWindow = winrt::make_self<MainWindow>();
        m_mainWindow->AttachBackend(m_backend);
        if (!serviceBanner.empty())
        {
            m_mainWindow->SetServiceBanner(serviceBanner);
        }

        // Start system tray icon.
        fenxiang::app::TrayCallbacks cb;
        cb.on_open_settings = [this]()
        {
            ShowOrActivateSettingsWindow();
        };
        cb.on_send_files = [backend = m_backend]()
        {
            std::thread([backend]()
            {
                auto files = fenxiang::app::pick_files();
                if (!files.empty() && backend)
                {
                    (void)backend->enqueue_send(files);
                }
            }).detach();
        };
        cb.on_modem_action = [this, backend = m_backend]()
        {
            if (!backend) return;
            auto st = backend->get_status();
            auto action = fenxiang::app::modem_menu_action(st.modem.state, st.modem.bound);
            if (action == fenxiang::app::ModemMenuAction::Bind)
            {
                ShowOrActivateSettingsWindow();
                return;
            }
            std::thread([backend, action]()
            {
                if (action == fenxiang::app::ModemMenuAction::Disconnect)
                {
                    (void)backend->modem_disconnect();
                }
                else
                {
                    (void)backend->modem_connect();
                }
            }).detach();
        };
        cb.on_exit = [this]()
        {
            ShutdownApp();
        };
        cb.query_modem_state = [backend = m_backend]() -> std::pair<std::string, bool>
        {
            if (!backend) return { "idle", false };
            auto st = backend->get_status();
            return { st.modem.state, st.modem.bound };
        };

        m_tray = std::make_unique<fenxiang::app::TrayHost>(std::move(cb));
        m_tray->start();

        if (!g_launchMinimized.load(std::memory_order_acquire))
        {
            m_mainWindow->Activate();
        }
    }
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
    const auto args = fenxiang::app::get_process_cli_args();
    fenxiang::service::startup_log_write("main_start");

    // 1. Headless CLI / Service / Probe commands execute without initializing WinUI 3.
    if (fenxiang::app::is_headless_cli_invocation(args))
    {
        return fenxiang::app::run_headless_cli(args);
    }

    // 2. GUI mode single-instance enforcement.
    auto singleInstance = fenxiang::app::SingleInstanceGuard::try_acquire();
    if (!singleInstance.has_value())
    {
        (void)fenxiang::app::try_activate_existing_instance();
        return 0;
    }

    const bool minimized = std::any_of(args.begin(), args.end(), [](const std::string& a)
    {
        return a == "--minimized";
    });
    winrt::FenxiangApp::implementation::App::SetLaunchMinimized(minimized);

    winrt::init_apartment(winrt::apartment_type::single_threaded);
    ::winrt::Microsoft::UI::Xaml::Application::Start(
        [](auto&&)
        {
            ::winrt::make<::winrt::FenxiangApp::implementation::App>();
        });

    return 0;
}
