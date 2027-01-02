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

    private:
        void PopulateUiFromConfig();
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

        winrt::Microsoft::UI::Xaml::DispatcherTimer m_pollTimer{ nullptr };
    };
}

namespace winrt::FenxiangApp::factory_implementation
{
    struct MainWindow : MainWindowT<MainWindow, implementation::MainWindow>
    {
    };
}
