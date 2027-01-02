#include "pch.h"
#include "MainWindow.xaml.h"
#if __has_include("MainWindow.g.cpp")
#include "MainWindow.g.cpp"
#endif
#include <commctrl.h>

#include <chrono>
#include <filesystem>
#include <thread>

#include "toast_notifier.h"
#include "service_bootstrap.h"
#include "fenxiang/auth.h"
#include "fenxiang/service/service_installer.h"
#include "fenxiang/startup.h"
#include "fenxiang/update.h"

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "comctl32.lib")

using namespace winrt;
using namespace Microsoft::UI::Xaml;

namespace
{
    std::wstring Utf8ToWstring(std::string const& s)
    {
        if (s.empty()) return {};
        int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (n <= 0) return {};
        std::wstring w(static_cast<size_t>(n), L'\0');
        ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
        return w;
    }

    winrt::hstring Utf8ToHstring(std::string const& s)
    {
        return winrt::hstring(Utf8ToWstring(s));
    }

    std::string HstringToUtf8(winrt::hstring const& h)
    {
        if (h.empty()) return {};
        int n = ::WideCharToMultiByte(CP_UTF8, 0, h.data(), static_cast<int>(h.size()), nullptr, 0, nullptr, nullptr);
        if (n <= 0) return {};
        std::string s(static_cast<size_t>(n), '\0');
        ::WideCharToMultiByte(CP_UTF8, 0, h.data(), static_cast<int>(h.size()), s.data(), n, nullptr, nullptr);
        return s;
    }

    winrt::Microsoft::UI::Xaml::Media::Brush LookupBrush(wchar_t const* key, winrt::Windows::UI::Color fallback)
    {
        auto resources = winrt::Microsoft::UI::Xaml::Application::Current().Resources();
        auto found = resources.TryLookup(winrt::box_value(key));
        if (found)
        {
            if (auto brush = found.try_as<winrt::Microsoft::UI::Xaml::Media::Brush>())
            {
                return brush;
            }
        }
        return winrt::Microsoft::UI::Xaml::Media::SolidColorBrush(fallback);
    }

    bool ShowWin10ConfirmDialog(HWND owner,
                                wchar_t const* windowTitle,
                                wchar_t const* mainInstruction,
                                wchar_t const* content,
                                wchar_t const* confirmButtonText,
                                wchar_t const* cancelButtonText,
                                PCWSTR icon)
    {
        TASKDIALOG_BUTTON buttons[] = {
            { IDOK, confirmButtonText },
            { IDCANCEL, cancelButtonText },
        };

        TASKDIALOGCONFIG config{};
        config.cbSize = sizeof(config);
        config.hwndParent = owner;
        config.dwFlags = TDF_POSITION_RELATIVE_TO_WINDOW | TDF_ALLOW_DIALOG_CANCELLATION;
        config.pszWindowTitle = windowTitle;
        config.pszMainIcon = icon;
        config.pszMainInstruction = mainInstruction;
        config.pszContent = content;
        config.cButtons = static_cast<UINT>(ARRAYSIZE(buttons));
        config.pButtons = buttons;
        config.nDefaultButton = IDOK;

        int pressed = 0;
        if (FAILED(::TaskDialogIndirect(&config, &pressed, nullptr, nullptr)))
        {
            const UINT flags = MB_OKCANCEL | (icon == TD_WARNING_ICON ? MB_ICONWARNING : MB_ICONINFORMATION);
            return ::MessageBoxW(owner, content, windowTitle, flags) == IDOK;
        }
        return pressed == IDOK;
    }

    std::wstring PickPath(HWND owner, bool folder)
    {
        std::wstring result;
        IFileOpenDialog* dialog = nullptr;
        if (FAILED(::CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&dialog))))
        {
            return result;
        }
        DWORD options = 0;
        if (SUCCEEDED(dialog->GetOptions(&options)))
        {
            options |= FOS_FORCEFILESYSTEM;
            options |= folder ? FOS_PICKFOLDERS : FOS_FILEMUSTEXIST;
            dialog->SetOptions(options);
        }
        if (SUCCEEDED(dialog->Show(owner)))
        {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dialog->GetResult(&item)) && item)
            {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path)
                {
                    result = path;
                    ::CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dialog->Release();
        return result;
    }
}

namespace winrt::FenxiangApp::implementation
{
    MainWindow::MainWindow()
        : m_store(), m_config(fenxiang::AppConfig::defaults())
    {
        m_config = m_store.load();

        this->Title(L"Fenxiang 设置");

        try
        {
            auto appWindow = this->AppWindow();
            if (auto presenter = appWindow.Presenter().try_as<winrt::Microsoft::UI::Windowing::OverlappedPresenter>())
            {
                presenter.IsMinimizable(false);
                presenter.IsMaximizable(false);
                presenter.IsResizable(false);
            }
            appWindow.Closing([this](winrt::Microsoft::UI::Windowing::AppWindow const& sender,
                                     winrt::Microsoft::UI::Windowing::AppWindowClosingEventArgs const& args)
            {
                if (!m_allowClose)
                {
                    args.Cancel(true);
                    sender.Hide();
                }
            });
        }
        catch (...)
        {
            // Best-effort window configuration.
        }
    }

    MainWindow::~MainWindow()
    {
        if (m_pollTimer)
        {
            m_pollTimer.Stop();
            m_pollTimer = nullptr;
        }
    }

    void MainWindow::AttachBackend(std::shared_ptr<fenxiang::app::AppBackend> backend)
    {
        m_backend = std::move(backend);
        if (m_backend)
        {
            m_config = m_backend->load_config();
        }
    }

    void MainWindow::ShowAndActivate()
    {
        try
        {
            this->AppWindow().Show();
        }
        catch (...)
        {
        }
        this->Activate();
        if (HWND hwnd = GetHwnd())
        {
            ::SetForegroundWindow(hwnd);
        }
        RefreshBackendStatusAsync();
    }

    void MainWindow::AllowCloseAndClose()
    {
        m_allowClose = true;
        if (m_pollTimer)
        {
            m_pollTimer.Stop();
        }
        this->Close();
    }

    void MainWindow::SetServiceBanner(std::string const& message)
    {
        m_serviceBannerMessage = message;
        ApplyServiceBanner();
        if (m_rootLoaded)
        {
            ResizeWindowForLayout(false);
        }
    }

    void MainWindow::ApplyServiceBanner()
    {
        const bool show = !m_serviceBannerMessage.empty();
        try
        {
            ServiceBanner().Visibility(show ? Visibility::Visible : Visibility::Collapsed);
            ServiceBannerText().Text(show ? Utf8ToHstring(m_serviceBannerMessage) : winrt::hstring{});
        }
        catch (...)
        {
            return;
        }
        if (!show)
        {
            m_serviceBannerHeight = 0.0;
        }
    }

    void MainWindow::OnServiceBannerSizeChanged(winrt::Windows::Foundation::IInspectable const&,
                                                winrt::Microsoft::UI::Xaml::SizeChangedEventArgs const& e)
    {
        const double height = e.NewSize().Height;
        if (height <= 0.0)
        {
            return;
        }
        const double diff = height - m_serviceBannerHeight;
        if (diff < 0.5 && diff > -0.5)
        {
            return;
        }
        m_serviceBannerHeight = height;
        if (m_rootLoaded)
        {
            ResizeWindowForLayout(false);
        }
    }

    void MainWindow::OnRetryInstallServiceClick(winrt::Windows::Foundation::IInspectable const&,
                                                winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        if (m_retryingServiceInstall)
        {
            return;
        }
        m_retryingServiceInstall = true;

        // Stop the embedded runner before the elevated install starts the
        // service so both never hold the same ports/devices at once.
        if (m_backend)
        {
            m_backend->stop_engine();
        }

        try
        {
            ServiceRetryButton().IsEnabled(false);
            ServiceBannerText().Text(L"正在请求管理员权限并安装后台服务，请在弹出的提示中点击「是」…");
        }
        catch (...)
        {
        }
        ResizeWindowForLayout(false);

        const std::string data_dir = m_backend ? m_backend->data_dir() : std::string();
        std::thread([weak = get_weak(), data_dir]()
        {
            auto outcome = fenxiang::app::ensure_background_service(data_dir, true);
            if (auto self = weak.get())
            {
                self->DispatcherQueue().TryEnqueue([weak, outcome]()
                {
                    auto self = weak.get();
                    if (!self)
                    {
                        return;
                    }
                    self->m_retryingServiceInstall = false;
                    try
                    {
                        self->ServiceRetryButton().IsEnabled(true);
                    }
                    catch (...)
                    {
                    }

                    if (outcome.result == fenxiang::app::ServiceBootstrapResult::Installed ||
                        outcome.result == fenxiang::app::ServiceBootstrapResult::AlreadyRunning)
                    {
                        self->SetServiceBanner({});
                        self->NotifyUser("Fenxiang 后台服务",
                                         "后台服务已安装并启动，已切换为系统服务模式。");
                    }
                    else
                    {
                        bool serviceRunning = false;
                        try
                        {
                            serviceRunning =
                                fenxiang::service::ServiceInstaller::query_state() ==
                                fenxiang::service::ServiceState::Running;
                        }
                        catch (...)
                        {
                        }
                        if (!serviceRunning && self->m_backend)
                        {
                            (void)self->m_backend->start_engine();
                        }
                        self->SetServiceBanner(fenxiang::app::service_bootstrap_banner(outcome));
                    }
                    self->RefreshBackendStatusAsync();
                });
            }
        }).detach();
    }

    HWND MainWindow::GetHwnd()
    {
        auto native = this->try_as<::IWindowNative>();
        if (!native)
        {
            return nullptr;
        }
        HWND hwnd = nullptr;
        native->get_WindowHandle(&hwnd);
        return hwnd;
    }

    void MainWindow::ResizeWindowForLayout(bool centerWindow)
    {
        HWND hwnd = GetHwnd();
        UINT dpi = hwnd ? ::GetDpiForWindow(hwnd) : 96;
        if (dpi == 0) dpi = 96;

        int logicalHeight = 184 + (m_pinPanelOpen ? 56 : 0);
        if (ServiceBanner().Visibility() == Visibility::Visible)
        {
            const int bannerHeight = m_serviceBannerHeight > 0.0
                ? static_cast<int>(m_serviceBannerHeight) + 1 + 12
                : 64;
            logicalHeight += bannerHeight;
        }
        int w = ::MulDiv(680, static_cast<int>(dpi), 96);
        int h = ::MulDiv(logicalHeight, static_cast<int>(dpi), 96);

        try
        {
            auto appWindow = this->AppWindow();
            appWindow.Resize({ w, h });

            if (centerWindow)
            {
                auto displayArea = winrt::Microsoft::UI::Windowing::DisplayArea::GetFromWindowId(
                    appWindow.Id(), winrt::Microsoft::UI::Windowing::DisplayAreaFallback::Primary);
                auto workArea = displayArea.WorkArea();
                auto size = appWindow.Size();
                int x = workArea.X + (workArea.Width - size.Width) / 2;
                int y = workArea.Y + (workArea.Height - size.Height) / 2;
                appWindow.Move({ x, y });
            }
        }
        catch (...)
        {
            // Best-effort sizing/centering.
        }

    }

    void MainWindow::NotifyUser(std::string const& title, std::string const& body)
    {
        (void)fenxiang::app::NativeToastNotifier::try_show(title, body);
    }

    void MainWindow::UpdateSaveDirTooltip()
    {
        winrt::Microsoft::UI::Xaml::Controls::ToolTipService::SetToolTip(
            PickSaveDirButton(),
            winrt::box_value(Utf8ToHstring("当前接收目录：" + m_config.save_directory + "（点击更改）")));
    }

    void MainWindow::PopulateUiFromConfig()
    {
        m_loading = true;
        m_config.device_name = fenxiang::AppConfig::default_device_name();
        UpdateSaveDirTooltip();
        AutoStartToggle().IsOn(m_config.auto_start);
        m_loading = false;
    }

    void MainWindow::PersistConfig()
    {
        m_config.device_name = fenxiang::AppConfig::default_device_name();
        m_config.single_broadcast_prefer_lan = true;
        m_config.shell_context_menu = true;
        m_config.auto_start = AutoStartToggle().IsOn();
        m_config.close_to_tray = true;

        bool ok = false;
        std::string warning;
        if (m_backend)
        {
            ok = m_backend->save_config(m_config, &warning);
        }
        else
        {
            ok = m_store.save(m_config);
        }

        if (ok)
        {
            if (!warning.empty())
            {
                NotifyUser("Fenxiang 设置", warning);
            }
        }
        else
        {
            NotifyUser("Fenxiang 设置", "保存失败：无法写入配置文件");
        }
    }

    void MainWindow::ApplyStatusToUi(fenxiang::app::StatusResponse const& status)
    {
        m_hasKey = status.has_key;
        m_modemState = status.modem.state;
        m_modemBound = status.modem.bound;

        if (status.service_running)
        {
            EngineStatusDot().Fill(LookupBrush(
                L"SystemFillColorSuccessBrush",
                winrt::Windows::UI::ColorHelper::FromArgb(255, 15, 123, 15)));
            const std::string raw = status.service_status_text.empty()
                ? std::string("运行中")
                : status.service_status_text;
            const std::string label =
                raw.rfind("后台引擎", 0) == 0 ? raw : ("后台引擎：" + raw);
            EngineStatusText().Text(Utf8ToHstring(label));
        }
        else
        {
            EngineStatusDot().Fill(LookupBrush(
                L"SystemFillColorNeutralBrush",
                winrt::Windows::UI::ColorHelper::FromArgb(255, 107, 114, 128)));
            EngineStatusText().Text(L"后台引擎：未运行");
        }

        const auto neutralBrush = LookupBrush(
            L"SystemFillColorNeutralBrush",
            winrt::Windows::UI::ColorHelper::FromArgb(255, 107, 114, 128));
        const auto successBrush = LookupBrush(
            L"SystemFillColorSuccessBrush",
            winrt::Windows::UI::ColorHelper::FromArgb(255, 15, 123, 15));
        const auto cautionBrush = LookupBrush(
            L"SystemFillColorCautionBrush",
            winrt::Windows::UI::ColorHelper::FromArgb(255, 157, 93, 0));
        const auto criticalBrush = LookupBrush(
            L"SystemFillColorCriticalBrush",
            winrt::Windows::UI::ColorHelper::FromArgb(255, 196, 43, 28));

        bool showPinPanel = false;
        if (status.modem.state == "connected")
        {
            ShareStatusDot().Fill(successBrush);
            std::string txt = "通信共享：已连接";
            if (!status.modem.peer_device_name.empty())
            {
                txt += " (" + status.modem.peer_device_name + ")";
            }
            ShareStatusText().Text(Utf8ToHstring(txt));
            ShareActionButton().Content(winrt::box_value(winrt::hstring(L"断开共享")));
            ShareActionButton().IsEnabled(true);
            ShareUnbindButton().Visibility(winrt::Microsoft::UI::Xaml::Visibility::Visible);
            ShareUnbindButton().IsEnabled(true);
        }
        else if (status.modem.state == "connecting")
        {
            ShareStatusDot().Fill(cautionBrush);
            ShareStatusText().Text(L"通信共享：正在连接...");
            ShareActionButton().Content(winrt::box_value(winrt::hstring(L"断开共享")));
            ShareActionButton().IsEnabled(true);
            ShareUnbindButton().Visibility(winrt::Microsoft::UI::Xaml::Visibility::Visible);
            ShareUnbindButton().IsEnabled(false);
        }
        else if (status.modem.state == "disconnecting")
        {
            ShareStatusDot().Fill(cautionBrush);
            ShareStatusText().Text(L"通信共享：正在断开...");
            ShareActionButton().Content(winrt::box_value(winrt::hstring(L"断开中...")));
            ShareActionButton().IsEnabled(false);
            ShareUnbindButton().Visibility(winrt::Microsoft::UI::Xaml::Visibility::Visible);
            ShareUnbindButton().IsEnabled(false);
        }
        else if (status.modem.state == "binding")
        {
            ShareStatusDot().Fill(cautionBrush);
            ShareStatusText().Text(L"通信共享：正在发起绑定...");
            ShareActionButton().Content(winrt::box_value(winrt::hstring(L"绑定中...")));
            ShareActionButton().IsEnabled(false);
            ShareUnbindButton().Visibility(winrt::Microsoft::UI::Xaml::Visibility::Collapsed);
        }
        else if (status.modem.state == "awaiting_pin")
        {
            ShareStatusDot().Fill(cautionBrush);
            ShareStatusText().Text(L"通信共享：等待输入 6 位连接码");
            ShareActionButton().Content(winrt::box_value(winrt::hstring(L"提交绑定")));
            ShareActionButton().IsEnabled(true);
            ShareUnbindButton().Visibility(winrt::Microsoft::UI::Xaml::Visibility::Collapsed);
            showPinPanel = true;
        }
        else if (status.modem.bound)
        {
            const bool isError = (status.modem.state == "error");
            ShareStatusDot().Fill(isError ? criticalBrush : neutralBrush);
            ShareStatusText().Text(isError ? L"通信共享：异常" : L"通信共享：已绑定");
            ShareActionButton().Content(winrt::box_value(winrt::hstring(L"开启共享")));
            ShareActionButton().IsEnabled(true);
            ShareUnbindButton().Visibility(winrt::Microsoft::UI::Xaml::Visibility::Visible);
            ShareUnbindButton().IsEnabled(true);
        }
        else
        {
            const bool isError = (status.modem.state == "error");
            ShareStatusDot().Fill(isError ? criticalBrush : neutralBrush);
            ShareStatusText().Text(isError ? L"通信共享：异常" : L"通信共享：未绑定");
            ShareActionButton().Content(winrt::box_value(winrt::hstring(L"发起绑定")));
            ShareActionButton().IsEnabled(true);
            ShareUnbindButton().Visibility(winrt::Microsoft::UI::Xaml::Visibility::Collapsed);
        }

        ConnectionCodePanel().Visibility(showPinPanel
            ? winrt::Microsoft::UI::Xaml::Visibility::Visible
            : winrt::Microsoft::UI::Xaml::Visibility::Collapsed);
        if (m_pinPanelOpen != showPinPanel)
        {
            m_pinPanelOpen = showPinPanel;
            ResizeWindowForLayout(false);
        }
    }

    void MainWindow::RefreshBackendStatusAsync()
    {
        auto backend = m_backend;
        if (!backend)
        {
            return;
        }
        auto dispatcher = this->DispatcherQueue();
        std::thread([dispatcher, weak = get_weak(), backend]()
        {
            auto st = backend->get_status();
            dispatcher.TryEnqueue([weak, st = std::move(st)]()
            {
                if (auto self = weak.get())
                {
                    self->ApplyStatusToUi(st);
                }
            });
        }).detach();
    }

    void MainWindow::OnRootLoaded(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        ApplyServiceBanner();
        m_rootLoaded = true;
        ResizeWindowForLayout(true);

        if (HWND hwnd = GetHwnd())
        {
            wchar_t exePath[MAX_PATH]{};
            DWORD len = ::GetModuleFileNameW(nullptr, exePath, MAX_PATH);
            if (len > 0)
            {
                std::wstring exeDir(exePath, len);
                auto pos = exeDir.find_last_of(L'\\');
                if (pos != std::wstring::npos)
                {
                    exeDir = exeDir.substr(0, pos);
                    try
                    {
                        this->AppWindow().SetIcon(winrt::hstring(exeDir + L"\\Assets\\app.ico"));
                    }
                    catch (...)
                    {
                        // Icon is best-effort.
                    }
                }
            }
        }

        PopulateUiFromConfig();
        RefreshBackendStatusAsync();

        if (!m_pollTimer)
        {
            m_pollTimer = winrt::Microsoft::UI::Xaml::DispatcherTimer{};
            m_pollTimer.Interval(std::chrono::seconds(2));
            m_pollTimer.Tick([weak = get_weak()](winrt::Windows::Foundation::IInspectable const&,
                                                 winrt::Windows::Foundation::IInspectable const&)
            {
                if (auto self = weak.get())
                {
                    self->RefreshBackendStatusAsync();
                }
            });
            m_pollTimer.Start();
        }

        this->DispatcherQueue().TryEnqueue([weak = get_weak()]()
        {
            if (auto self = weak.get())
            {
                self->FocusSink().Focus(FocusState::Programmatic);
            }
        });
    }

    void MainWindow::OnRootPointerPressed(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::Input::PointerRoutedEventArgs const&)
    {
        FocusSink().Focus(FocusState::Programmatic);
    }

    void MainWindow::OnPickSaveDirClick(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        auto path = PickPath(GetHwnd(), true);
        if (!path.empty())
        {
            m_config.save_directory = HstringToUtf8(winrt::hstring(path));
            UpdateSaveDirTooltip();
            PersistConfig();
            NotifyUser("Fenxiang 接收目录", "已保存：" + m_config.save_directory);
        }
    }

    void MainWindow::OnAutoStartToggled(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        if (m_loading) return;
        PersistConfig();
    }

    void MainWindow::OnShareActionClick(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        auto backend = m_backend;
        if (!backend)
        {
            NotifyUser("Fenxiang 通信共享", "后台引擎未初始化");
            return;
        }

        const std::string state = m_modemState;
        const bool bound = m_modemBound;
        const std::string pin = HstringToUtf8(ConnectionCodeBox().Text());
        auto dispatcher = this->DispatcherQueue();

        if (state == "connected" || state == "connecting")
        {
            std::thread([dispatcher, weak = get_weak(), backend]()
            {
                auto res = backend->modem_disconnect();
                dispatcher.TryEnqueue([weak, res]()
                {
                    if (auto self = weak.get())
                    {
                        if (!res.ok)
                        {
                            self->NotifyUser("Fenxiang 通信共享", res.message);
                        }
                        self->RefreshBackendStatusAsync();
                    }
                });
            }).detach();
        }
        else if (state == "awaiting_pin")
        {
            if (pin.empty())
            {
                NotifyUser("Fenxiang 通信共享", "请输入手机显示的 6 位连接码");
                return;
            }
            std::thread([dispatcher, weak = get_weak(), backend, pin]()
            {
                auto res = backend->modem_bind_pin(pin);
                dispatcher.TryEnqueue([weak, res]()
                {
                    if (auto self = weak.get())
                    {
                        self->NotifyUser("Fenxiang 通信共享", res.message);
                        self->RefreshBackendStatusAsync();
                    }
                });
            }).detach();
        }
        else if (bound)
        {
            std::thread([dispatcher, weak = get_weak(), backend]()
            {
                auto res = backend->modem_connect();
                dispatcher.TryEnqueue([weak, res]()
                {
                    if (auto self = weak.get())
                    {
                        if (!res.ok)
                        {
                            self->NotifyUser("Fenxiang 通信共享", res.message);
                        }
                        self->RefreshBackendStatusAsync();
                    }
                });
            }).detach();
        }
        else
        {
            if (!m_hasKey)
            {
                const bool confirmed = ShowWin10ConfirmDialog(
                    GetHwnd(),
                    L"选择华为电脑管家安装包",
                    L"首次绑定通信共享需要提取密钥",
                    L"请先选择华为电脑管家安装包，提取离线互传密钥后将自动继续绑定。",
                    L"选择安装包",
                    L"取消",
                    TD_INFORMATION_ICON);
                if (!confirmed)
                {
                    return;
                }

                auto installerWide = PickPath(GetHwnd(), false);
                if (installerWide.empty())
                {
                    return;
                }
                std::string installerPath = HstringToUtf8(winrt::hstring(installerWide));
                std::thread([dispatcher, weak = get_weak(), backend, installerPath]()
                {
                    auto outcome = backend->extract_installer(installerPath);
                    if (!outcome.success)
                    {
                        dispatcher.TryEnqueue([weak, msg = outcome.message]()
                        {
                            if (auto s = weak.get())
                            {
                                s->NotifyUser("Fenxiang 密钥提取失败", msg);
                                s->RefreshBackendStatusAsync();
                            }
                        });
                        return;
                    }
                    auto res = backend->modem_bind_start();
                    dispatcher.TryEnqueue([weak, extractMsg = outcome.message, res]()
                    {
                        if (auto s = weak.get())
                        {
                            s->m_hasKey = true;
                            s->NotifyUser("Fenxiang 通信共享", extractMsg + "；" + res.message);
                            s->RefreshBackendStatusAsync();
                        }
                    });
                }).detach();
                return;
            }

            std::thread([dispatcher, weak = get_weak(), backend]()
            {
                auto res = backend->modem_bind_start();
                dispatcher.TryEnqueue([weak, res]()
                {
                    if (auto self = weak.get())
                    {
                        self->NotifyUser("Fenxiang 通信共享", res.message);
                        self->RefreshBackendStatusAsync();
                    }
                });
            }).detach();
        }
    }

    void MainWindow::OnShareUnbindClick(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        auto backend = m_backend;
        if (!backend)
        {
            NotifyUser("Fenxiang 通信共享", "后台引擎未初始化");
            return;
        }
        if (!ShowWin10ConfirmDialog(
                GetHwnd(),
                L"解除绑定",
                L"确定要解除通信共享绑定吗？",
                L"解除后下次使用需要重新输入 6 位连接码进行绑定。",
                L"解除绑定",
                L"取消",
                TD_WARNING_ICON))
        {
            return;
        }

        auto dispatcher = this->DispatcherQueue();
        std::thread([dispatcher, weak = get_weak(), backend]()
        {
            auto res = backend->modem_unbind();
            dispatcher.TryEnqueue([weak, res]()
            {
                if (auto s = weak.get())
                {
                    s->NotifyUser("Fenxiang 通信共享", res.message);
                    s->RefreshBackendStatusAsync();
                }
            });
        }).detach();
    }

    void MainWindow::OnCancelPinClick(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        auto backend = m_backend;
        if (!backend)
        {
            return;
        }

        ConnectionCodeBox().Text(L"");
        auto dispatcher = this->DispatcherQueue();
        std::thread([dispatcher, weak = get_weak(), backend]()
        {
            auto res = backend->modem_bind_cancel();
            dispatcher.TryEnqueue([weak, res]()
            {
                if (auto self = weak.get())
                {
                    self->NotifyUser("Fenxiang 通信共享", res.message);
                    self->RefreshBackendStatusAsync();
                }
            });
        }).detach();
    }

    void MainWindow::OnVersionClick(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        std::string skipped = m_config.skipped_update_version.value_or(std::string());
        auto dispatcher = this->DispatcherQueue();
        auto backend = m_backend;

        std::thread([dispatcher, weak = get_weak(), backend, skipped]()
        {
            fenxiang::UpdateCheckResult result = backend
                ? backend->check_update()
                : fenxiang::ReleaseUpdateClient::check_latest(
                    fenxiang::ReleaseUpdateClient::winhttp_get,
                    fenxiang::Version{ 0, 6, 0 },
                    fenxiang::PublishVariant::Fdd,
                    std::nullopt);

            std::string message;
            if (result.error_message)
            {
                message = *result.error_message;
            }
            else if (result.has_update && result.latest)
            {
                std::string latest = result.latest->version.to_string();
                if (!skipped.empty() && skipped == latest)
                {
                    message = "当前版本 v0.6.0，已是最新";
                }
                else
                {
                    message = "发现新版本 v" + latest + "，请前往发布页下载";
                }
            }
            else
            {
                message = "当前版本 v0.5.0，已是最新";
            }

            dispatcher.TryEnqueue([weak, message]()
            {
                if (auto self = weak.get())
                {
                    self->NotifyUser("Fenxiang 检查更新", message);
                }
            });
        }).detach();
    }

    void MainWindow::OnClearLogsClick(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        if (m_backend)
        {
            auto res = m_backend->clear_logs();
            NotifyUser("Fenxiang 日志", res.message);
            return;
        }
        try
        {
            std::string local = fenxiang::AppConfigStore::default_app_data_dir();
            ::DeleteFileW(Utf8ToWstring(local + "\\startup.log").c_str());
            std::error_code ec;
            std::filesystem::remove_all(std::filesystem::path(Utf8ToWstring(local + "\\logs")), ec);
            NotifyUser("Fenxiang 日志", "已清理日志");
        }
        catch (...)
        {
            NotifyUser("Fenxiang 日志", "清理日志失败");
        }
    }

    void MainWindow::OnOpenLogsDirClick(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        const std::string dataDir = m_backend
            ? m_backend->data_dir()
            : fenxiang::SharedDataPaths::default_program_data_dir();
        const std::string serviceLog = fenxiang::SharedDataPaths::service_log_path(dataDir);
        std::error_code ec;
        if (std::filesystem::is_regular_file(std::filesystem::path(Utf8ToWstring(serviceLog)), ec) && !ec)
        {
            fenxiang::app::NativeToastNotifier::reveal_in_explorer(serviceLog);
        }
        else
        {
            fenxiang::app::NativeToastNotifier::reveal_in_explorer(dataDir);
        }
    }

    void MainWindow::OnOpenConfigDirClick(winrt::Windows::Foundation::IInspectable const&, winrt::Microsoft::UI::Xaml::RoutedEventArgs const&)
    {
        const std::string dataDir = m_backend
            ? m_backend->data_dir()
            : fenxiang::SharedDataPaths::default_program_data_dir();
        const std::string configJson = fenxiang::SharedDataPaths::config_path(dataDir);
        std::error_code ec;
        if (std::filesystem::is_regular_file(std::filesystem::path(Utf8ToWstring(configJson)), ec) && !ec)
        {
            fenxiang::app::NativeToastNotifier::reveal_in_explorer(configJson);
        }
        else
        {
            fenxiang::app::NativeToastNotifier::reveal_in_explorer(dataDir);
        }
    }
}
