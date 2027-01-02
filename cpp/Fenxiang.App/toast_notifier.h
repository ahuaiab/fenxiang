#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace fenxiang {
namespace app {

inline constexpr const char* APP_USER_MODEL_ID = "Fenxiang.App";
inline constexpr const char* APP_DISPLAY_NAME = "Fenxiang";

class NativeToastNotifier {
public:
    static std::string escape_xml(std::string_view value);

    static std::string build_toast_xml(const std::string& title, const std::string& body,
                                       const std::optional<std::string>& open_directory = std::nullopt);

    static void ensure_machine_aumid_registered(const std::string& shared_data_dir);

    static void reveal_in_explorer(const std::string& path);

    static bool try_show(const std::string& title, const std::string& body,
                         const std::optional<std::string>& open_directory = std::nullopt,
                         bool persistent = false);
};

}  // namespace app
}  // namespace fenxiang
