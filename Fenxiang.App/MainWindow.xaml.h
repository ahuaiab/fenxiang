#pragma once

#include "MainWindow.g.h"
#include "app_backend.h"
#include "fenxiang/config.h"

#include <atomic>
#include <memory>
#include <string>

namespace winrt::FenxiangApp::implementation
{
    struct MainWindow : MainWindowT<MainWindow>
    {
        MainWindow();
        ~MainWindow();

        void AttachBackend(std::shared_ptr<fenxiang::app::AppBackend> backend);
        void ShowAndActivate();
        void AllowCloseAndClose();
        // Empty message hides the banner. Safe to call before the window loads.
        void SetServiceBanner(std::string const& message);

        void OnRootLoaded(winrt::Windows::Foundation::IInspectable const& sender,
                          winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnPickSaveDirClick(winrt::Windows::Foundation::IInspectable const& sender,
                                winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnAutoStartToggled(winrt::Windows::Foundation::IInspectable const& sender,
                                winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnShareActionClick(winrt::Windows::Foundation::IInspectable const& sender,
                                winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnShareUnbindClick(winrt::Windows::Foundation::IInspectable const& sender,
                                winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnCancelPinClick(winrt::Windows::Foundation::IInspectable const& sender,
                              winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnVersionClick(winrt::Windows::Foundation::IInspectable const& sender,
                            winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnClearLogsClick(winrt::Windows::Foundation::IInspectable const& sender,
                              winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnOpenLogsDirClick(winrt::Windows::Foundation::IInspectable const& sender,
                                winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnOpenConfigDirClick(winrt::Windows::Foundation::IInspectable const& sender,
                                  winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnRootPointerPressed(winrt::Windows::Foundation::IInspectable const& sender,
                                  winrt::Microsoft::UI::Xaml::Input::PointerRoutedEventArgs const& e);
        void OnRetryInstallServiceClick(winrt::Windows::Foundation::IInspectable const& sender,
                                        winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnServiceToggleClick(winrt::Windows::Foundation::IInspectable const& sender,
                                  winrt::Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OnServiceBannerSizeChanged(winrt::Windows::Foundation::IInspectable const& sender,
                                        winrt::Microsoft::UI::Xaml::SizeChangedEventArgs const& e);

    private:
        void PopulateUiFromConfig();
        void ApplyServiceBanner();
        void BeginInstallService();
        void BeginUninstallService();
        void RefreshServiceToggle();
        void UpdateSaveDirTooltip();
        void PersistConfig();
        void NotifyUser(std::string const& title, std::string const& body);
        void RefreshBackendStatusAsync();
        void ApplyStatusToUi(fenxiang::app::StatusResponse const& status);
        HWND GetHwnd();
        void ResizeWindowForLayout(bool centerWindow = false);

        std::shared_ptr<fenxiang::app::AppBackend> m_backend;
        fenxiang::AppConfigStore m_store;
        fenxiang::AppConfig m_config;
        bool m_loading = false;
        bool m_allowClose = false;
        bool m_hasKey = false;
        bool m_pinPanelOpen = false;
        std::string m_modemState = "idle";
        bool m_modemBound = false;
        std::string m_serviceBannerMessage;
        double m_serviceBannerHeight = 0.0;
        bool m_rootLoaded = false;
        bool m_serviceOpInProgress = false;
        int m_serviceToggleState = -1;

        winrt::Microsoft::UI::Xaml::DispatcherTimer m_pollTimer{ nullptr };
    };
}

namespace winrt::FenxiangApp::factory_implementation
{
    struct MainWindow : MainWindowT<MainWindow, implementation::MainWindow>
    {
    };
}
