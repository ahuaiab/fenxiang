#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <objidl.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace Gdiplus {
using std::max;
using std::min;
}  // namespace Gdiplus
#include <gdiplus.h>

#include "tray.h"

#include "shell_send_pipe.h"

#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "gdiplus.lib")

namespace fenxiang {
namespace app {

namespace {

constexpr UINT TRAY_ICON_ID = 1;
constexpr UINT WM_TRAY_ICON = WM_APP + 1;

constexpr UINT MENU_ID_MODEM = 1001;
constexpr UINT MENU_ID_MODEM_UNBIND = 1002;
constexpr UINT MENU_ID_AUTO_START = 1003;
constexpr UINT MENU_ID_PICK_SAVE_DIR = 1004;
constexpr UINT MENU_ID_CHECK_UPDATE = 1005;
constexpr UINT MENU_ID_CONFIG_MIRROR = 1006;
constexpr UINT MENU_ID_OPEN_LOGS = 1007;
constexpr UINT MENU_ID_CLEAR_LOGS = 1008;
constexpr UINT MENU_ID_OPEN_CONFIG = 1009;
constexpr UINT MENU_ID_EXIT = 1010;
constexpr UINT MENU_ID_SUBMIT_FEEDBACK = 1011;
constexpr UINT MENU_ID_IMPORT_KEY = 1012;

constexpr wchar_t TRAY_CLASS_NAME[] = L"FenxiangTrayWindowClass";
constexpr wchar_t TRAY_MENU_CLASS_NAME[] = L"FenxiangTrayMenuWindowClass";
constexpr wchar_t TRAY_WINDOW_TITLE[] = L"Fenxiang";
constexpr wchar_t ACTIVATE_MESSAGE_NAME[] = L"FenxiangActivateSettings";
constexpr wchar_t SINGLE_INSTANCE_MUTEX[] = L"Local\\Fenxiang_SingleInstance";

std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

HICON load_app_icon(bool& owned) {
    owned = false;
    HINSTANCE inst = ::GetModuleHandleW(nullptr);
    HICON res_icon = static_cast<HICON>(
        ::LoadImageW(inst, MAKEINTRESOURCEW(1), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    if (res_icon) {
        owned = true;
        return res_icon;
    }

    wchar_t exe_buf[MAX_PATH] = {};
    DWORD len = ::GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::filesystem::path ico =
            std::filesystem::path(std::wstring(exe_buf, len)).parent_path() / L"Assets" /
            L"app.ico";
        HICON file_icon = static_cast<HICON>(
            ::LoadImageW(nullptr, ico.c_str(), IMAGE_ICON, 16, 16, LR_LOADFROMFILE));
        if (file_icon) {
            owned = true;
            return file_icon;
        }
    }
    return ::LoadIconW(nullptr, IDI_APPLICATION);
}

bool read_personalize_dword(const wchar_t* value_name, DWORD& out_value) {
    HKEY key = nullptr;
    if (::RegOpenKeyExW(HKEY_CURRENT_USER,
                        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", 0,
                        KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD size = sizeof(out_value);
    const LSTATUS status = ::RegQueryValueExW(key, value_name, nullptr, &type,
                                              reinterpret_cast<LPBYTE>(&out_value), &size);
    ::RegCloseKey(key);
    return status == ERROR_SUCCESS && type == REG_DWORD && size == sizeof(out_value);
}

bool is_system_light_theme() {
    DWORD value = 1;
    if (read_personalize_dword(L"SystemUsesLightTheme", value)) {
        return value != 0;
    }
    if (read_personalize_dword(L"AppsUseLightTheme", value)) {
        return value != 0;
    }
    return true;
}

UINT query_window_dpi(HWND hwnd) {
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    HMODULE user32 = ::GetModuleHandleW(L"user32.dll");
    if (user32) {
        auto fn = reinterpret_cast<GetDpiForWindowFn>(
            ::GetProcAddress(user32, "GetDpiForWindow"));
        if (fn && hwnd) {
            const UINT dpi = fn(hwnd);
            if (dpi >= 96) return dpi;
        }
    }
    HDC hdc = ::GetDC(hwnd);
    UINT dpi = 96;
    if (hdc) {
        const int log_y = ::GetDeviceCaps(hdc, LOGPIXELSY);
        if (log_y >= 96) dpi = static_cast<UINT>(log_y);
        ::ReleaseDC(hwnd, hdc);
    }
    return dpi;
}

void apply_dwm_menu_attributes(HWND hwnd, COLORREF border_colorref) {
    using DwmSetWindowAttributeFn = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    HMODULE dwmapi = ::LoadLibraryW(L"dwmapi.dll");
    if (!dwmapi) return;
    auto fn = reinterpret_cast<DwmSetWindowAttributeFn>(
        ::GetProcAddress(dwmapi, "DwmSetWindowAttribute"));
    if (fn) {
        constexpr DWORD kDwmwaWindowCornerPreference = 33;
        constexpr DWORD kDwmwcpRound = 2;
        constexpr DWORD kDwmwaBorderColor = 34;
        const DWORD corner = kDwmwcpRound;
        (void)fn(hwnd, kDwmwaWindowCornerPreference, &corner, sizeof(corner));
        (void)fn(hwnd, kDwmwaBorderColor, &border_colorref, sizeof(border_colorref));
    }
    ::FreeLibrary(dwmapi);
}

struct MenuTheme {
    Gdiplus::Color background;
    Gdiplus::Color border;
    COLORREF border_colorref;
    Gdiplus::Color hover_bg;
    Gdiplus::Color pressed_bg;
    Gdiplus::Color text;
    Gdiplus::Color muted_text;
    Gdiplus::Color icon;
    Gdiplus::Color accent;
    Gdiplus::Color ok_dot;
    Gdiplus::Color neutral_dot;
    Gdiplus::Color separator;
};

MenuTheme get_menu_theme(bool light) {
    if (light) {
        return {
            Gdiplus::Color(255, 0xF9, 0xF9, 0xF9),
            Gdiplus::Color(255, 0xD6, 0xD6, 0xD6),
            RGB(0xD6, 0xD6, 0xD6),
            Gdiplus::Color(255, 0xEB, 0xEB, 0xEB),
            Gdiplus::Color(255, 0xE0, 0xE0, 0xE0),
            Gdiplus::Color(255, 0x1A, 0x1A, 0x1A),
            Gdiplus::Color(255, 0x60, 0x60, 0x60),
            Gdiplus::Color(255, 0x44, 0x44, 0x44),
            Gdiplus::Color(255, 0x00, 0x78, 0xD7),
            Gdiplus::Color(255, 0x10, 0x7C, 0x10),
            Gdiplus::Color(255, 0x8A, 0x8A, 0x8A),
            Gdiplus::Color(255, 0xE5, 0xE5, 0xE5),
        };
    }
    return {
        Gdiplus::Color(255, 0x2C, 0x2C, 0x2C),
        Gdiplus::Color(255, 0x43, 0x43, 0x43),
        RGB(0x43, 0x43, 0x43),
        Gdiplus::Color(255, 0x3A, 0x3A, 0x3A),
        Gdiplus::Color(255, 0x45, 0x45, 0x45),
        Gdiplus::Color(255, 0xF3, 0xF3, 0xF3),
        Gdiplus::Color(255, 0xA8, 0xA8, 0xA8),
        Gdiplus::Color(255, 0xCC, 0xCC, 0xCC),
        Gdiplus::Color(255, 0x4C, 0xC2, 0xFF),
        Gdiplus::Color(255, 0x6C, 0xCB, 0x5F),
        Gdiplus::Color(255, 0x8A, 0x8A, 0x8A),
        Gdiplus::Color(255, 0x3E, 0x3E, 0x3E),
    };
}

void add_rounded_rect(Gdiplus::GraphicsPath& path, Gdiplus::RectF rect, Gdiplus::REAL radius) {
    const Gdiplus::REAL d = radius * 2.0f;
    if (d <= 0.0f || d > rect.Width || d > rect.Height) {
        path.AddRectangle(rect);
        return;
    }
    path.AddArc(rect.X, rect.Y, d, d, 180.0f, 90.0f);
    path.AddArc(rect.X + rect.Width - d, rect.Y, d, d, 270.0f, 90.0f);
    path.AddArc(rect.X + rect.Width - d, rect.Y + rect.Height - d, d, d, 0.0f, 90.0f);
    path.AddArc(rect.X, rect.Y + rect.Height - d, d, d, 90.0f, 90.0f);
    path.CloseFigure();
}

struct PopupMenuItem {
    UINT command_id = 0;
    std::wstring icon_glyph;
    std::wstring label;
    std::wstring sub_label;
    bool is_separator = false;
    bool is_header = false;
    bool accent_icon = false;
    bool checked = false;
    bool enabled = true;
    RECT bounds{};
};

struct PopupMenuState {
    std::vector<PopupMenuItem> items;
    MenuTheme theme;
    float scale = 1.0f;
    int width = 236;
    int height = 100;
    int hover_index = -1;
    int pressed_index = -1;
    bool tracking_mouse_leave = false;
    bool running = true;
    UINT chosen_command = 0;

    bool is_selectable(std::size_t i) const noexcept {
        return i < items.size() && !items[i].is_separator && !items[i].is_header && items[i].enabled;
    }

    int hit_test(int x, int y) const noexcept {
        POINT pt{x, y};
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (!is_selectable(i)) continue;
            if (::PtInRect(&items[i].bounds, pt)) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    int find_next_selectable(int start, int delta) const noexcept {
        if (items.empty()) return -1;
        const int count = static_cast<int>(items.size());
        int idx = start;
        for (int step = 0; step < count; ++step) {
            if (idx < 0) {
                idx = (delta >= 0) ? 0 : (count - 1);
            } else {
                idx = (idx + delta + count) % count;
            }
            if (is_selectable(static_cast<std::size_t>(idx))) {
                return idx;
            }
        }
        return -1;
    }

    void paint(HWND hwnd) const {
        PAINTSTRUCT ps{};
        HDC hdc = ::BeginPaint(hwnd, &ps);
        if (!hdc) return;

        RECT client{};
        ::GetClientRect(hwnd, &client);
        const int w = client.right - client.left;
        const int h = client.bottom - client.top;
        if (w <= 0 || h <= 0) {
            ::EndPaint(hwnd, &ps);
            return;
        }

        HDC mem_dc = ::CreateCompatibleDC(hdc);
        HBITMAP mem_bmp = ::CreateCompatibleBitmap(hdc, w, h);
        HGDIOBJ old_bmp = ::SelectObject(mem_dc, mem_bmp);

        {
            Gdiplus::Graphics g(mem_dc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);
            g.Clear(theme.background);

            const Gdiplus::REAL radius = 4.0f * scale;
            const Gdiplus::REAL h_pad = 10.0f * scale;
            const Gdiplus::REAL icon_w = 18.0f * scale;
            const Gdiplus::REAL icon_gap = 10.0f * scale;

            Gdiplus::Font text_font(L"Microsoft YaHei UI", 13.0f * scale,
                                    Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
            Gdiplus::Font icon_font(L"Segoe MDL2 Assets", 14.0f * scale,
                                    Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);

            Gdiplus::StringFormat text_fmt;
            text_fmt.SetAlignment(Gdiplus::StringAlignmentNear);
            text_fmt.SetLineAlignment(Gdiplus::StringAlignmentCenter);
            text_fmt.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);
            text_fmt.SetTrimming(Gdiplus::StringTrimmingEllipsisCharacter);

            Gdiplus::StringFormat right_fmt;
            right_fmt.SetAlignment(Gdiplus::StringAlignmentFar);
            right_fmt.SetLineAlignment(Gdiplus::StringAlignmentCenter);
            right_fmt.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);

            Gdiplus::StringFormat icon_fmt;
            icon_fmt.SetAlignment(Gdiplus::StringAlignmentCenter);
            icon_fmt.SetLineAlignment(Gdiplus::StringAlignmentCenter);

            for (std::size_t i = 0; i < items.size(); ++i) {
                const auto& item = items[i];
                const Gdiplus::RectF row_rect(
                    static_cast<Gdiplus::REAL>(item.bounds.left),
                    static_cast<Gdiplus::REAL>(item.bounds.top),
                    static_cast<Gdiplus::REAL>(item.bounds.right - item.bounds.left),
                    static_cast<Gdiplus::REAL>(item.bounds.bottom - item.bounds.top));

                if (item.is_separator) {
                    const Gdiplus::REAL sep_y = row_rect.Y + row_rect.Height * 0.5f;
                    const Gdiplus::REAL inset = 10.0f * scale;
                    Gdiplus::Pen sep_pen(theme.separator, 1.0f);
                    g.DrawLine(&sep_pen, row_rect.X + inset, sep_y,
                               row_rect.X + row_rect.Width - inset, sep_y);
                    continue;
                }

                if (item.is_header) {
                    const Gdiplus::REAL dot_sz = 7.0f * scale;
                    const Gdiplus::REAL dot_x = row_rect.X + h_pad + (icon_w - dot_sz) * 0.5f;
                    const Gdiplus::REAL dot_y = row_rect.Y + (row_rect.Height - dot_sz) * 0.5f;
                    Gdiplus::Color dot_color = theme.neutral_dot;
                    if (item.accent_icon) {
                        dot_color = theme.ok_dot;
                    } else if (item.checked) {
                        dot_color = theme.accent;
                    }
                    Gdiplus::SolidBrush dot_brush(dot_color);
                    g.FillEllipse(&dot_brush, dot_x, dot_y, dot_sz, dot_sz);

                    Gdiplus::REAL sub_w = 0.0f;
                    if (!item.sub_label.empty()) {
                        Gdiplus::RectF sub_box{};
                        g.MeasureString(item.sub_label.c_str(), -1, &text_font,
                                        Gdiplus::PointF(0.0f, 0.0f), &sub_box);
                        sub_w = sub_box.Width + 8.0f * scale;
                        const Gdiplus::RectF sub_rect(
                            row_rect.X + row_rect.Width - h_pad - sub_w,
                            row_rect.Y, sub_w, row_rect.Height);
                        Gdiplus::SolidBrush ver_brush(theme.accent);
                        g.DrawString(item.sub_label.c_str(), -1, &text_font, sub_rect,
                                     &right_fmt, &ver_brush);
                    }

                    const Gdiplus::REAL text_x = row_rect.X + h_pad + icon_w + icon_gap;
                    const Gdiplus::RectF text_rect(
                        text_x, row_rect.Y,
                        std::max(1.0f, row_rect.X + row_rect.Width - h_pad - sub_w - text_x),
                        row_rect.Height);
                    Gdiplus::SolidBrush muted_brush(theme.muted_text);
                    g.DrawString(item.label.c_str(), -1, &text_font, text_rect,
                                 &text_fmt, &muted_brush);
                    continue;
                }

                const int idx = static_cast<int>(i);
                if (idx == pressed_index || idx == hover_index) {
                    Gdiplus::GraphicsPath pill;
                    add_rounded_rect(pill, row_rect, radius);
                    Gdiplus::SolidBrush fill_brush(
                        idx == pressed_index ? theme.pressed_bg : theme.hover_bg);
                    g.FillPath(&fill_brush, &pill);
                }

                const Gdiplus::RectF icon_rect(
                    row_rect.X + h_pad, row_rect.Y, icon_w, row_rect.Height);
                Gdiplus::SolidBrush icon_brush(
                    (item.accent_icon || item.checked) ? theme.accent : theme.icon);
                g.DrawString(item.icon_glyph.c_str(), -1, &icon_font, icon_rect,
                             &icon_fmt, &icon_brush);

                const Gdiplus::REAL text_x = row_rect.X + h_pad + icon_w + icon_gap;
                const Gdiplus::RectF text_rect(
                    text_x, row_rect.Y,
                    std::max(1.0f, row_rect.X + row_rect.Width - h_pad - text_x),
                    row_rect.Height);
                Gdiplus::SolidBrush text_brush(theme.text);
                g.DrawString(item.label.c_str(), -1, &text_font, text_rect,
                             &text_fmt, &text_brush);
            }

            Gdiplus::Pen border_pen(theme.border, 1.0f);
            g.DrawRectangle(&border_pen, 0, 0, w - 1, h - 1);
        }

        ::BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
        ::SelectObject(mem_dc, old_bmp);
        ::DeleteObject(mem_bmp);
        ::DeleteDC(mem_dc);
        ::EndPaint(hwnd, &ps);
    }

    static LRESULT CALLBACK menu_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA,
                                reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return ::DefWindowProcW(hwnd, msg, wp, lp);
        }
        auto* state = reinterpret_cast<PopupMenuState*>(
            ::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (!state) return ::DefWindowProcW(hwnd, msg, wp, lp);

        switch (msg) {
            case WM_ERASEBKGND:
                return 1;
            case WM_PAINT:
                state->paint(hwnd);
                return 0;
            case WM_MOUSEMOVE: {
                if (!state->tracking_mouse_leave) {
                    TRACKMOUSEEVENT tme{};
                    tme.cbSize = sizeof(tme);
                    tme.dwFlags = TME_LEAVE;
                    tme.hwndTrack = hwnd;
                    if (::TrackMouseEvent(&tme)) {
                        state->tracking_mouse_leave = true;
                    }
                }
                const int x = static_cast<int>(static_cast<short>(LOWORD(lp)));
                const int y = static_cast<int>(static_cast<short>(HIWORD(lp)));
                const int hit = state->hit_test(x, y);
                if (hit != state->hover_index) {
                    state->hover_index = hit;
                    ::InvalidateRect(hwnd, nullptr, FALSE);
                }
                return 0;
            }
            case WM_MOUSELEAVE:
                state->tracking_mouse_leave = false;
                if (state->hover_index != -1 || state->pressed_index != -1) {
                    state->hover_index = -1;
                    state->pressed_index = -1;
                    ::InvalidateRect(hwnd, nullptr, FALSE);
                }
                return 0;
            case WM_LBUTTONDOWN: {
                const int x = static_cast<int>(static_cast<short>(LOWORD(lp)));
                const int y = static_cast<int>(static_cast<short>(HIWORD(lp)));
                const int hit = state->hit_test(x, y);
                state->pressed_index = hit;
                state->hover_index = hit;
                ::SetCapture(hwnd);
                ::InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            case WM_LBUTTONUP: {
                if (::GetCapture() == hwnd) {
                    ::ReleaseCapture();
                }
                const int x = static_cast<int>(static_cast<short>(LOWORD(lp)));
                const int y = static_cast<int>(static_cast<short>(HIWORD(lp)));
                const int hit = state->hit_test(x, y);
                const int pressed = state->pressed_index;
                state->pressed_index = -1;
                if (hit >= 0 && hit == pressed) {
                    state->chosen_command = state->items[static_cast<std::size_t>(hit)].command_id;
                    state->running = false;
                    ::DestroyWindow(hwnd);
                } else {
                    ::InvalidateRect(hwnd, nullptr, FALSE);
                }
                return 0;
            }
            case WM_KEYDOWN: {
                if (wp == VK_ESCAPE) {
                    state->running = false;
                    ::DestroyWindow(hwnd);
                    return 0;
                }
                if (wp == VK_DOWN) {
                    state->hover_index = state->find_next_selectable(state->hover_index, +1);
                    ::InvalidateRect(hwnd, nullptr, FALSE);
                    return 0;
                }
                if (wp == VK_UP) {
                    state->hover_index = state->find_next_selectable(state->hover_index, -1);
                    ::InvalidateRect(hwnd, nullptr, FALSE);
                    return 0;
                }
                if (wp == VK_RETURN || wp == VK_SPACE) {
                    if (state->hover_index >= 0 &&
                        state->is_selectable(static_cast<std::size_t>(state->hover_index))) {
                        state->chosen_command =
                            state->items[static_cast<std::size_t>(state->hover_index)].command_id;
                        state->running = false;
                        ::DestroyWindow(hwnd);
                    }
                    return 0;
                }
                return 0;
            }
            case WM_ACTIVATE:
                if (LOWORD(wp) == WA_INACTIVE) {
                    state->running = false;
                    ::DestroyWindow(hwnd);
                }
                return 0;
            case WM_KILLFOCUS:
            case WM_CANCELMODE:
            case WM_CLOSE:
                state->running = false;
                ::DestroyWindow(hwnd);
                return 0;
            case WM_DESTROY:
                state->running = false;
                return 0;
            default:
                return ::DefWindowProcW(hwnd, msg, wp, lp);
        }
    }
};

std::wstring icon_for_menu_item(const TrayMenuItemInfo& item) {
    if (item.id == "modem") return L"\uE701";
    if (item.id == "modem_unbind") return L"\uE711";
    if (item.id == "auto_start") return item.checked ? L"\uE73E" : L"\uE739";
    if (item.id == "pick_save_dir") return L"\uE8B7";
    if (item.id == "import_key") return L"\uE8D7";
    if (item.id == "check_update") return L"\uE895";
    if (item.id == "config_mirror") return L"\uE774";
    if (item.id == "open_logs") return L"\uE7C3";
    if (item.id == "clear_logs") return L"\uE74D";
    if (item.id == "submit_feedback") return L"\uE939";
    if (item.id == "open_config") return L"\uE713";
    if (item.id == "exit") return L"\uE7E8";
    return {};
}

UINT command_for_menu_id(std::string_view id) {
    if (id == "modem") return MENU_ID_MODEM;
    if (id == "modem_unbind") return MENU_ID_MODEM_UNBIND;
    if (id == "auto_start") return MENU_ID_AUTO_START;
    if (id == "pick_save_dir") return MENU_ID_PICK_SAVE_DIR;
    if (id == "import_key") return MENU_ID_IMPORT_KEY;
    if (id == "check_update") return MENU_ID_CHECK_UPDATE;
    if (id == "config_mirror") return MENU_ID_CONFIG_MIRROR;
    if (id == "open_logs") return MENU_ID_OPEN_LOGS;
    if (id == "clear_logs") return MENU_ID_CLEAR_LOGS;
    if (id == "submit_feedback") return MENU_ID_SUBMIT_FEEDBACK;
    if (id == "open_config") return MENU_ID_OPEN_CONFIG;
    if (id == "exit") return MENU_ID_EXIT;
    return 0;
}

}  // namespace

ModemMenuAction modem_menu_action(std::string_view state, bool bound) noexcept {
    if (state == "connected" || state == "connecting") {
        return ModemMenuAction::Disconnect;
    }
    if (bound) {
        return ModemMenuAction::Connect;
    }
    return ModemMenuAction::Bind;
}

const char* modem_menu_label(std::string_view state, bool bound) noexcept {
    switch (modem_menu_action(state, bound)) {
        case ModemMenuAction::Disconnect: return "断开通信共享";
        case ModemMenuAction::Connect: return "开启通信共享";
        case ModemMenuAction::Bind: return "通信共享（未绑定）";
    }
    return "通信共享（未绑定）";
}

std::vector<TrayMenuItemInfo> build_tray_menu_items(const TrayMenuStatus& status) {
    const auto action = modem_menu_action(status.modem_state, status.modem_bound);
    const bool modem_accent = (action == ModemMenuAction::Disconnect);
    const bool modem_dot_blue = (action == ModemMenuAction::Connect);

    std::vector<TrayMenuItemInfo> items;

    TrayMenuItemInfo h_engine;
    h_engine.id = "header_engine";
    h_engine.label = status.engine_status.empty() ? "后台引擎：未运行" : status.engine_status;
    h_engine.is_header = true;
    h_engine.accent_icon = status.engine_running;
    h_engine.enabled = false;
    items.push_back(std::move(h_engine));

    TrayMenuItemInfo h_modem;
    h_modem.id = "header_modem";
    h_modem.label = status.modem_summary.empty() ? "通信共享：未绑定" : status.modem_summary;
    h_modem.is_header = true;
    h_modem.accent_icon = modem_accent;
    h_modem.checked = modem_dot_blue;
    h_modem.enabled = false;
    items.push_back(std::move(h_modem));

    items.push_back({"separator", "", "", true, false, false, false, false});

    std::string modem_text =
        (action == ModemMenuAction::Bind) ? "绑定通信共享" : modem_menu_label(status.modem_state, status.modem_bound);
    items.push_back({"modem", std::move(modem_text), "", false, false, modem_accent, false, true});

    if (status.modem_bound) {
        items.push_back({"modem_unbind", "解除通信绑定", "", false, false, false, false, true});
    }

    items.push_back({"auto_start", "开机自动启动", "", false, false, false, status.auto_start, true});
    items.push_back({"separator", "", "", true, false, false, false, false});

    items.push_back({"pick_save_dir", "设置接收目录", "", false, false, false, false, true});
    items.push_back({"import_key", "从安装包提取", "", false, false, !status.has_key, false, true});
    std::string update_text = status.update_label;
    if (update_text.empty()) {
        update_text = status.version.empty() ? "检查版本更新" : ("检查更新 " + status.version);
    }
    items.push_back({
        "check_update",
        std::move(update_text),
        "",
        false,
        false,
        false,
        false,
        true,
    });
    items.push_back({"config_mirror", "配置更新镜像", "", false, false, false, false, true});
    items.push_back({"separator", "", "", true, false, false, false, false});

    items.push_back({"open_logs", "打开运行日志", "", false, false, false, false, true});
    items.push_back({"clear_logs", "清理历史日志", "", false, false, false, false, true});
    items.push_back({"submit_feedback", "提交反馈日志", "", false, false, false, false, true});
    items.push_back({"open_config", "打开配置目录", "", false, false, false, false, true});
    items.push_back({"separator", "", "", true, false, false, false, false});

    items.push_back({"exit", "退出程序", "", false, false, false, false, true});
    return items;
}

std::vector<TrayMenuItemInfo> build_tray_menu_items(std::string_view modem_state, bool modem_bound) {
    TrayMenuStatus st;
    st.modem_state = std::string(modem_state);
    st.modem_bound = modem_bound;
    return build_tray_menu_items(st);
}

bool try_activate_existing_instance(const std::optional<std::vector<std::string>>& shell_send_paths) {
    if (shell_send_paths.has_value() && !shell_send_paths->empty()) {
        if (ShellSendPipe::try_deliver(*shell_send_paths, 1000)) {
            return true;
        }
    }
    HWND existing = ::FindWindowW(TRAY_CLASS_NAME, TRAY_WINDOW_TITLE);
    if (!existing) return false;
    UINT msg = ::RegisterWindowMessageW(ACTIVATE_MESSAGE_NAME);
    if (msg != 0) {
        ::PostMessageW(existing, msg, 0, 0);
    }
    return true;
}

// ---------------------------------------------------------------------------
// SingleInstanceGuard
// ---------------------------------------------------------------------------

SingleInstanceGuard::~SingleInstanceGuard() {
    release();
}

SingleInstanceGuard::SingleInstanceGuard(SingleInstanceGuard&& other) noexcept
    : handle_(other.handle_) {
    other.handle_ = nullptr;
}

SingleInstanceGuard& SingleInstanceGuard::operator=(SingleInstanceGuard&& other) noexcept {
    if (this != &other) {
        release();
        handle_ = other.handle_;
        other.handle_ = nullptr;
    }
    return *this;
}

std::optional<SingleInstanceGuard> SingleInstanceGuard::try_acquire() {
    HANDLE h = ::CreateMutexW(nullptr, FALSE, SINGLE_INSTANCE_MUTEX);
    if (!h) return std::nullopt;
    if (::GetLastError() == ERROR_ALREADY_EXISTS) {
        ::CloseHandle(h);
        return std::nullopt;
    }
    return SingleInstanceGuard(h);
}

void SingleInstanceGuard::release() noexcept {
    if (handle_) {
        ::CloseHandle(static_cast<HANDLE>(handle_));
        handle_ = nullptr;
    }
}

// ---------------------------------------------------------------------------
// TrayHost
// ---------------------------------------------------------------------------

struct TrayHost::Impl {
    TrayCallbacks callbacks;
    std::atomic<bool> started{false};
    std::atomic<bool> stopping{false};
    std::thread thread;

    mutable std::mutex hwnd_mutex;
    HWND hwnd = nullptr;
    HWND active_menu_hwnd = nullptr;
    NOTIFYICONDATAW nid{};
    bool icon_added = false;
    HICON icon = nullptr;
    bool icon_owned = false;
    UINT wm_activate = 0;
    UINT wm_taskbar_created = 0;
    std::wstring tooltip = L"Fenxiang";

    static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA,
                                reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return ::DefWindowProcW(hwnd, msg, wp, lp);
        }
        auto* self = reinterpret_cast<Impl*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (!self) return ::DefWindowProcW(hwnd, msg, wp, lp);

        if (self->wm_activate != 0 && msg == self->wm_activate) {
            self->show_context_menu(hwnd);
            return 0;
        }
        if (self->wm_taskbar_created != 0 && msg == self->wm_taskbar_created) {
            self->add_or_update_icon();
            return 0;
        }

        switch (msg) {
            case WM_TRAY_ICON:
                if (lp == WM_LBUTTONUP || lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                    self->show_context_menu(hwnd);
                    return 0;
                }
                return 0;
            case WM_CLOSE:
                ::DestroyWindow(hwnd);
                return 0;
            case WM_DESTROY:
                self->remove_icon();
                ::PostQuitMessage(0);
                return 0;
            default:
                return ::DefWindowProcW(hwnd, msg, wp, lp);
        }
    }

    void add_or_update_icon() {
        if (!hwnd) return;
        nid.cbSize = sizeof(nid);
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = icon;
        std::wstring tip;
        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            tip = tooltip;
        }
        std::size_t n = std::min<std::size_t>(tip.size(), std::size(nid.szTip) - 1);
        std::copy_n(tip.data(), n, nid.szTip);
        nid.szTip[n] = L'\0';

        if (!icon_added) {
            icon_added = (::Shell_NotifyIconW(NIM_ADD, &nid) != FALSE);
        } else {
            ::Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    void remove_icon() {
        if (icon_added) {
            ::Shell_NotifyIconW(NIM_DELETE, &nid);
            icon_added = false;
        }
    }

    void show_context_menu(HWND owner_wnd) {
        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            if (active_menu_hwnd && ::IsWindow(active_menu_hwnd)) {
                ::PostMessageW(active_menu_hwnd, WM_CLOSE, 0, 0);
                return;
            }
        }

        TrayMenuStatus status;
        if (callbacks.query_status) {
            status = callbacks.query_status();
        }

        const auto descriptors = build_tray_menu_items(status);

        PopupMenuState menu_state;
        menu_state.theme = get_menu_theme(is_system_light_theme());

        const UINT dpi = query_window_dpi(owner_wnd);
        const float scale = static_cast<float>(dpi) / 96.0f;
        menu_state.scale = scale;

        const int outer_pad = static_cast<int>(std::lround(6.0f * scale));
        const int header_h = static_cast<int>(std::lround(28.0f * scale));
        const int row_h = static_cast<int>(std::lround(32.0f * scale));
        const int sep_h = static_cast<int>(std::lround(9.0f * scale));
        const int h_pad = static_cast<int>(std::lround(10.0f * scale));
        const int icon_w = static_cast<int>(std::lround(18.0f * scale));
        const int icon_gap = static_cast<int>(std::lround(10.0f * scale));
        const int right_extra = static_cast<int>(std::lround(10.0f * scale));
        int menu_w = static_cast<int>(std::lround(168.0f * scale));

        {
            HDC screen_dc = ::GetDC(nullptr);
            if (screen_dc) {
                Gdiplus::Graphics measurer(screen_dc);
                measurer.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);
                Gdiplus::Font text_font(L"Microsoft YaHei UI", 13.0f * scale,
                                        Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                for (const auto& d : descriptors) {
                    if (d.is_separator) continue;
                    const std::wstring wlabel = utf8_to_wide(d.label);
                    Gdiplus::RectF bbox{};
                    measurer.MeasureString(wlabel.c_str(), -1, &text_font,
                                           Gdiplus::PointF(0.0f, 0.0f), &bbox);
                    int sub_w = 0;
                    if (!d.sub_label.empty()) {
                        const std::wstring wsub = utf8_to_wide(d.sub_label);
                        Gdiplus::RectF sbox{};
                        measurer.MeasureString(wsub.c_str(), -1, &text_font,
                                               Gdiplus::PointF(0.0f, 0.0f), &sbox);
                        sub_w = static_cast<int>(std::ceil(sbox.Width)) +
                                static_cast<int>(std::lround(10.0f * scale));
                    }
                    const int needed = outer_pad * 2 + h_pad * 2 + icon_w + icon_gap +
                                       static_cast<int>(std::ceil(bbox.Width)) + sub_w + right_extra;
                    menu_w = std::max(menu_w, needed);
                }
                ::ReleaseDC(nullptr, screen_dc);
            }
        }

        int cur_y = outer_pad;
        for (const auto& d : descriptors) {
            PopupMenuItem item;
            item.is_separator = d.is_separator;
            item.is_header = d.is_header;
            item.accent_icon = d.accent_icon;
            item.checked = d.checked;
            item.enabled = d.enabled;
            if (d.is_separator) {
                item.bounds = {outer_pad, cur_y, menu_w - outer_pad, cur_y + sep_h};
                cur_y += sep_h;
            } else if (d.is_header) {
                item.label = utf8_to_wide(d.label);
                item.sub_label = utf8_to_wide(d.sub_label);
                item.bounds = {outer_pad, cur_y, menu_w - outer_pad, cur_y + header_h};
                cur_y += header_h;
            } else {
                item.command_id = command_for_menu_id(d.id);
                item.icon_glyph = icon_for_menu_item(d);
                item.label = utf8_to_wide(d.label);
                item.bounds = {outer_pad, cur_y, menu_w - outer_pad, cur_y + row_h};
                cur_y += row_h;
            }
            menu_state.items.push_back(std::move(item));
        }

        const int menu_h = cur_y + outer_pad;
        menu_state.width = menu_w;
        menu_state.height = menu_h;

        POINT pt{};
        ::GetCursorPos(&pt);

        RECT work_area{0, 0, ::GetSystemMetrics(SM_CXSCREEN), ::GetSystemMetrics(SM_CYSCREEN)};
        HMONITOR mon = ::MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
        if (mon) {
            MONITORINFO mi{};
            mi.cbSize = sizeof(mi);
            if (::GetMonitorInfoW(mon, &mi)) {
                work_area = mi.rcWork;
            }
        }

        const int edge_margin = static_cast<int>(std::lround(4.0f * scale));
        int pos_x = pt.x;
        if (pos_x + menu_w > work_area.right - edge_margin) {
            pos_x = pt.x - menu_w;
        }
        int pos_y = pt.y - menu_h;
        if (pos_y < work_area.top + edge_margin) {
            pos_y = pt.y;
        }

        const int max_x = std::max(work_area.left + edge_margin,
                                   work_area.right - menu_w - edge_margin);
        const int max_y = std::max(work_area.top + edge_margin,
                                   work_area.bottom - menu_h - edge_margin);
        pos_x = std::clamp(pos_x, static_cast<int>(work_area.left + edge_margin), max_x);
        pos_y = std::clamp(pos_y, static_cast<int>(work_area.top + edge_margin), max_y);

        HINSTANCE inst = ::GetModuleHandleW(nullptr);
        HWND menu_hwnd = ::CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST, TRAY_MENU_CLASS_NAME, L"", WS_POPUP,
            pos_x, pos_y, menu_w, menu_h, owner_wnd, nullptr, inst, &menu_state);
        if (!menu_hwnd) return;

        apply_dwm_menu_attributes(menu_hwnd, menu_state.theme.border_colorref);

        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            active_menu_hwnd = menu_hwnd;
        }

        ::SetForegroundWindow(menu_hwnd);
        ::ShowWindow(menu_hwnd, SW_SHOW);
        ::SetFocus(menu_hwnd);
        ::UpdateWindow(menu_hwnd);

        MSG msg{};
        while (menu_state.running && ::IsWindow(menu_hwnd)) {
            const BOOL ret = ::GetMessageW(&msg, nullptr, 0, 0);
            if (ret <= 0) {
                if (ret == 0) {
                    ::PostQuitMessage(static_cast<int>(msg.wParam));
                }
                break;
            }
            ::TranslateMessage(&msg);
            ::DispatchMessageW(&msg);
        }

        if (::IsWindow(menu_hwnd)) {
            ::DestroyWindow(menu_hwnd);
        }

        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            if (active_menu_hwnd == menu_hwnd) {
                active_menu_hwnd = nullptr;
            }
        }

        switch (menu_state.chosen_command) {
            case MENU_ID_MODEM:
                if (callbacks.on_modem_action) callbacks.on_modem_action();
                break;
            case MENU_ID_MODEM_UNBIND:
                if (callbacks.on_modem_unbind) callbacks.on_modem_unbind();
                break;
            case MENU_ID_AUTO_START:
                if (callbacks.on_toggle_auto_start) callbacks.on_toggle_auto_start();
                break;
            case MENU_ID_PICK_SAVE_DIR:
                if (callbacks.on_pick_save_dir) callbacks.on_pick_save_dir();
                break;
            case MENU_ID_IMPORT_KEY:
                if (callbacks.on_import_key) callbacks.on_import_key();
                break;
            case MENU_ID_CHECK_UPDATE:
                if (callbacks.on_check_update) callbacks.on_check_update();
                break;
            case MENU_ID_CONFIG_MIRROR:
                if (callbacks.on_config_mirror) callbacks.on_config_mirror();
                break;
            case MENU_ID_OPEN_LOGS:
                if (callbacks.on_open_logs) callbacks.on_open_logs();
                break;
            case MENU_ID_CLEAR_LOGS:
                if (callbacks.on_clear_logs) callbacks.on_clear_logs();
                break;
            case MENU_ID_SUBMIT_FEEDBACK:
                if (callbacks.on_submit_feedback) callbacks.on_submit_feedback();
                break;
            case MENU_ID_OPEN_CONFIG:
                if (callbacks.on_open_config) callbacks.on_open_config();
                break;
            case MENU_ID_EXIT:
                if (callbacks.on_exit) callbacks.on_exit();
                break;
            default:
                break;
        }
    }

    void run_loop() {
        ULONG_PTR gdiplus_token = 0;
        Gdiplus::GdiplusStartupInput gdiplus_input{};
        const bool gdiplus_ok =
            (Gdiplus::GdiplusStartup(&gdiplus_token, &gdiplus_input, nullptr) == Gdiplus::Ok);

        HINSTANCE inst = ::GetModuleHandleW(nullptr);
        WNDCLASSW wc{};
        wc.lpfnWndProc = &Impl::wnd_proc;
        wc.hInstance = inst;
        wc.lpszClassName = TRAY_CLASS_NAME;
        ::RegisterClassW(&wc);

        WNDCLASSW menu_wc{};
        menu_wc.style = CS_DROPSHADOW;
        menu_wc.lpfnWndProc = &PopupMenuState::menu_wnd_proc;
        menu_wc.hInstance = inst;
        menu_wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
        menu_wc.lpszClassName = TRAY_MENU_CLASS_NAME;
        ::RegisterClassW(&menu_wc);

        wm_activate = ::RegisterWindowMessageW(ACTIVATE_MESSAGE_NAME);
        wm_taskbar_created = ::RegisterWindowMessageW(L"TaskbarCreated");

        HWND wnd = ::CreateWindowExW(0, TRAY_CLASS_NAME, TRAY_WINDOW_TITLE, 0, 0, 0, 0, 0, nullptr,
                                     nullptr, inst, this);
        if (!wnd) {
            if (gdiplus_ok) Gdiplus::GdiplusShutdown(gdiplus_token);
            return;
        }

        if (wm_activate != 0) {
            ::ChangeWindowMessageFilterEx(wnd, wm_activate, MSGFLT_ALLOW, nullptr);
        }

        icon = load_app_icon(icon_owned);
        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            hwnd = wnd;
        }
        add_or_update_icon();

        MSG msg{};
        while (::GetMessageW(&msg, nullptr, 0, 0) > 0) {
            ::TranslateMessage(&msg);
            ::DispatchMessageW(&msg);
        }

        remove_icon();
        if (icon_owned && icon) {
            ::DestroyIcon(icon);
            icon = nullptr;
            icon_owned = false;
        }
        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            hwnd = nullptr;
            active_menu_hwnd = nullptr;
        }
        if (gdiplus_ok) {
            Gdiplus::GdiplusShutdown(gdiplus_token);
        }
    }

    void stop() noexcept {
        if (stopping.exchange(true)) return;
        HWND wnd = nullptr;
        HWND menu_wnd = nullptr;
        {
            std::lock_guard<std::mutex> lk(hwnd_mutex);
            wnd = hwnd;
            menu_wnd = active_menu_hwnd;
        }
        if (menu_wnd) {
            ::PostMessageW(menu_wnd, WM_CLOSE, 0, 0);
        }
        if (wnd) {
            ::PostMessageW(wnd, WM_CLOSE, 0, 0);
        }
        if (thread.joinable()) {
            thread.join();
        }
    }

    ~Impl() { stop(); }
};

TrayHost::TrayHost(TrayCallbacks callbacks) : impl_(std::make_unique<Impl>()) {
    impl_->callbacks = std::move(callbacks);
}

TrayHost::~TrayHost() = default;

void TrayHost::start() {
    if (!impl_ || impl_->started.exchange(true)) return;
    impl_->thread = std::thread([p = impl_.get()]() { p->run_loop(); });
}

void TrayHost::stop() noexcept {
    if (impl_) impl_->stop();
}

void TrayHost::set_tooltip(const std::string& tip) {
    if (!impl_) return;
    HWND wnd = nullptr;
    {
        std::lock_guard<std::mutex> lk(impl_->hwnd_mutex);
        impl_->tooltip = utf8_to_wide(tip);
        wnd = impl_->hwnd;
    }
    if (wnd) {
        impl_->add_or_update_icon();
    }
}

}  // namespace app
}  // namespace fenxiang
