#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace fenxiang {
namespace app {

enum class MessageKind {
    Info,
    Warning,
    Error,
    Question,
};

enum class UpdateDialogChoice {
    UpdateNow,
    OpenReleasePage,
    Later,
};

// Parses the double-NUL-terminated UTF-16 buffer produced by
// `GetOpenFileNameW` with `OFN_ALLOWMULTISELECT | OFN_EXPLORER`.
std::vector<std::string> parse_open_file_buffer(std::span<const wchar_t> buffer);

std::vector<std::string> pick_files();
std::optional<std::string> pick_installer_file();
std::optional<std::string> pick_folder();
std::optional<std::string> show_text_input_dialog(const std::string& title,
                                                  const std::string& prompt,
                                                  const std::string& placeholder,
                                                  const std::string& initial_value = {},
                                                  int max_length = 0);
UpdateDialogChoice show_update_dialog(const std::string& title,
                                      const std::string& heading,
                                      const std::string& detail);
bool show_message(const std::string& title, const std::string& message, MessageKind kind);
bool show_confirm(const std::string& title, const std::string& message);
bool open_url(const std::string& url);
bool open_directory(const std::string& path);

}  // namespace app
}  // namespace fenxiang
