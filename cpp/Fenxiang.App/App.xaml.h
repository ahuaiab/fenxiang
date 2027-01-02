#pragma once

#include "App.xaml.g.h"

#include "app_backend.h"
#include "shell_send_pipe.h"
#include "tray.h"

#include <memory>

namespace winrt::FenxiangApp::implementation
{
    struct MainWindow;

    struct App : AppT<App>
    {
        App();
        ~App();

        void OnLaunched(winrt::Microsoft::UI::Xaml::LaunchActivatedEventArgs const&);

        static void SetLaunchMinimized(bool minimized) noexcept;

    private:
        void ShowOrActivateSettingsWindow();
        void ShutdownApp();

        winrt::com_ptr<MainWindow> m_mainWindow;
        std::shared_ptr<fenxiang::app::AppBackend> m_backend;
        std::unique_ptr<fenxiang::app::ShellSendIpcServer> m_shellPipe;
        std::unique_ptr<fenxiang::app::TrayHost> m_tray;
        winrt::Microsoft::UI::Dispatching::DispatcherQueue m_dispatcher{ nullptr };
    };
}
