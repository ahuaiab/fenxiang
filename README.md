 Fenxiang

> A lightweight, zero-dependency, native C++20 / WinUI 3 Windows app and background service for local near-field wireless file transfer.

Fenxiang 是一个面向 Windows 10（x64）的开源近场互传工具，支持同局域网高速直传、跨网 / 无局域网的 BLE + Wi-Fi Direct 双向文件互传，以及通信共享。

---

 免责与非官方声明 / Disclaimer

- 本项目为独立开源的协议互操作实现，与任何硬件厂商、手机厂商或操作系统厂商均无隶属、赞助、授权或背书关系。
- 本仓库不包含、不分发任何第三方专有二进制文件、私钥、证书、设备凭据或密钥派生常量。
- 使用者需自行承担合规使用责任，并自行准备所需的外部密钥配置文件。
- ⚠️ 非商用声明：本项目包含的局域网高速传输模块（`Fenxiang.Core/include/fenxiang/starriver/`、`Fenxiang.Core/src/starriver/`）参考自 `SoulLinkIly/HiShare`（`PolyForm Noncommercial License 1.0.0`），因此本项目整体仅限个人学习与开源非商业用途使用与分发；如需商业用途，须先移除或替换该模块，或向原作者取得商业授权（详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。

---

同局域网 5684 高速通道可独立工作；如需启用跨网 / 无局域网的 BLE + Wi-Fi Direct 通道，首次使用前请在「Fenxiang 设置」窗口的「密钥配置」区域点击 「选择」，选择用户自行下载的官方华为电脑管家安装包后点击 「提取」。

---

 首次启动与后台服务

- 首次启动（或检测到后台服务未运行时）会弹出一次 UAC 提示，以管理员权限执行 `Fenxiang.App.exe --install-service`：注册并启动系统服务 `FenxiangService`（`LocalSystem`、自动启动）、更新服务可执行文件路径，并写入 5684 防火墙规则。允许后蓝牙发现、跨网 Wi-Fi Direct、通信共享与局域网直传功能全部可用。
- 若取消 UAC 或安装失败，程序会降级为**进程内嵌模式**（仅当前用户权限）运行，并在设置窗口顶部显示黄色提示条：此时蓝牙广播（需要 `SeLoadDriverPrivilege`）、通信共享与防火墙规则不可用。点击提示条中的「安装服务」可再次触发安装；也可手动以管理员身份运行 `Fenxiang.App.exe --install-service`。
- 自动安装每次安装只会尝试一次：取消或失败后会写入 `%LOCALAPPDATA%\Fenxiang\service_install_declined.flag`，之后启动直接进入内嵌模式并显示提示条，不再重复弹 UAC；成功安装后该标记会自动删除。
- 设置窗口右上角有「安装服务 / 卸载服务」开关按钮，实时反映 SCM 状态：服务运行中显示「卸载服务」，未安装或已停止显示「安装服务」。
  - 点击「安装服务」：提权（UAC）重新注册并启动 `FenxiangService`，服务会指向当前目录的 `Fenxiang.App.exe`。
  - 点击「卸载服务」：确认后提权停止并删除 `FenxiangService`、移除 5684 防火墙规则，然后自动回退到进程内嵌模式，并在顶部提示功能受限；同时写入跳过标记，下次启动不会自动再弹 UAC（按钮仍可随时重新安装）。
  - 等价命令行：`Fenxiang.App.exe --uninstall-service`（管理员身份）。
- 更新版本：**不要原地覆盖旧目录**（运行中的服务会锁住旧 exe）。下载新版本 zip → 解压到新目录 → 直接运行新目录里的 `Fenxiang.App.exe` → 若服务指向别的目录，程序会强制提权重装并把服务改指向新版本（UAC 点「是」）；确认新版本工作后删除旧目录即可。点击窗口左下角版本号可检查更新并打开下载页。

---

 已知边界

1. 跨网 / 无局域网回退通道的速率与时长限制：同局域网下优先走 5684 高速通道，可稳定传输 GB 级大文件；当设备不在同一局域网而回退至 Windows 10/11 标准 WinRT Wi-Fi Direct Legacy SoftAP 时，受系统 SoftAP 速率与对端无账号会话时长限制（约 120 秒）影响，更适合日常文档、照片、视频与中小批次文件（约 350–600 MB 以内），数 GB 级大文件建议在同一局域网下传输。
2. 局域网高速通道前提：需电脑与手机处于同一物理局域网且路由器未开启 AP 隔离，系统防火墙允许 UDP/TCP `5684` 通信。
3. Windows Defender SmartScreen 提示：本地自行编译的未签名 `.exe` 在首次运行时可能触发 SmartScreen 提示，属 Windows 对未签名可执行文件的常规保护行为。
4. 通信共享与手机「个人热点」互斥：HarmonyOS 在系统层面将通信共享与个人热点互斥，开启通信共享前请先关闭手机个人热点；此外，若本机开启了系统代理（如 Clash/Mihomo），网络切换至蜂窝直连后建议重置代理连接或切换节点以避免旧连接超时。
5. 通信共享与跨网 Wi-Fi Direct 文件互传互斥（已知问题）：通信共享运行期间，手机端 HarmonyOS 的 5684 局域网互传服务不在通信共享所在的 P2P 接口（`192.168.49.1`）开放，且手机底层 Wi-Fi Direct 接口（`p2p-wlan0-0`）同一时间仅支持单个 P2P 群组。若在通信共享已连接状态下发起文件互传并触发 BLE + Wi-Fi Direct 回退通道，手机会拆除通信共享群组导致断网且本次文件发送可能超时；如需互传文件，建议先断开通信共享，或在电脑与手机连接同一局域网后使用 5684 高速通道。

---

 问题反馈与日志提交

- 4 步日志收集与提交指引：
  1. 打开「Fenxiang 后台服务设置」窗口，点击 「清理日志」 清空历史记录。
  2. 复现一次需要反馈的问题（发送、接收或通知异常等）。
  3. 获取以下两个已脱敏的纯文本日志（可通过 `Win + R` 打开对应目录）：
     - 后台服务与传输主日志（最关键）：`%PROGRAMDATA%\Fenxiang\service.log`（`Win + R` 输入 `%PROGRAMDATA%\Fenxiang`）
     - 界面 / 右键发送 / 桌面通知日志：`%LOCALAPPDATA%\Fenxiang\startup.log`（`Win + R` 输入 `%LOCALAPPDATA%\Fenxiang`）
  4. 前往 GitHub 仓库的 Issues → New issue → Bug 反馈 模板上传这两个日志文件，并注明：Fenxiang 版本（窗口标题或 `Fenxiang.App.exe --version`）、Windows 版本、蓝牙网卡型号、手机型号与系统版本，以及传输场景（同局域网 5684 / 跨网 BLE+Wi-Fi Direct）。
- 隐私与安全提示：
  - 上述两个日志仅记录 UTC 时间戳、事件标签与脱敏统计，不包含密钥、热点口令、蓝牙 MAC 原文、文件名或用户路径，可安全公开提交。
  - 切勿上传 `share.key`、`modem_trust.json`、`config.json`、`ipc.json` 或任何私钥/密钥文件。
  - 若发现安全漏洞，请按 [SECURITY.md](SECURITY.md) 通过 GitHub Security Advisories 私密反馈，勿公开提交。

---

 许可证与代码签名

- 除 `Fenxiang.Core/include/fenxiang/starriver/` 与 `Fenxiang.Core/src/starriver/` 外，本项目自研代码采用 [MIT License](LICENSE) 开源。
- 通信共享模块（`Fenxiang.Core/include/fenxiang/modem/`、`Fenxiang.Core/src/modem/`、`Fenxiang.Radio/include/fenxiang/radio/modem/`、`Fenxiang.Radio/src/modem/`、`Fenxiang.Service/src/modem_share_engine.cpp`、`Fenxiang.Service/src/modem_share_engine_session.cpp`）为纯 C++20 独立净室自研实现（MIT License），未拷贝或复用任何第三方源码（仅参考 OpenHarmony 公开软总线与设备认证协议规范实现互操作）。
- `Fenxiang.Core/include/fenxiang/starriver/` 与 `Fenxiang.Core/src/starriver/` 参考自 [SoulLinkIly/HiShare](https://github.com/SoulLinkIly/HiShare)（`Copyright (c) 2026 LCH`），受 [PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0/) 约束，仅限个人与开源非商用；包含该模块的整体仓库与发布产物须遵守非商用限制，详情见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- 代码签名策略与隐私声明见 [SECURITY.md](SECURITY.md)。

---

## 构建与发布

仓库根目录即 C++20 / WinUI 3 工程根目录，解决方案为 [`Fenxiang.sln`](Fenxiang.sln)（`x64` 平台，`Release` / `Debug`）：

| 项目 | 类型 | 说明 |
| --- | --- | --- |
| `Fenxiang.Core` | 静态库 | 协议、配置、认证、局域网（StarRiver）/ 通信共享核心实现 |
| `Fenxiang.Radio` | 静态库 | BLE、Wi-Fi Direct、射频与通信共享射频通道 |
| `Fenxiang.Service` | 静态库 | 后台服务（`--service`）与通信共享引擎 |
| `Fenxiang.App` | WinUI 3 应用 | 桌面界面、托盘、CLI、通知（产物 `Fenxiang.App.exe`，Windows App SDK 自包含） |
| `Fenxiang.Tests` | 控制台 | 单元测试与控制台测试程序 `Fenxiang.Tests.exe` |

本地构建（需 Visual Studio 2022 Build Tools、`v143` 工具集、Windows SDK `10.0.26100`）：

```powershell
msbuild Fenxiang.sln /m /restore /p:Configuration=Release /p:Platform=x64
.\x64\Release\Fenxiang.Tests.exe
```

- 构建产物输出到 `x64\Release\Fenxiang.App\`（整个文件夹为一个自包含运行目录，不能只拷 `.exe`）。
- 版本号来源：`Fenxiang.App/app_backend.h` 中的 `APP_VERSION_STRING`，同时需同步 `Fenxiang.App/Fenxiang.rc` 与 `Fenxiang.App/MainWindow.xaml` 中显示的版本。


自动构建与发布（GitHub Actions）：
- 推送到 `main` / Pull Request：只编译、跑测试并把 zip 上传为 Actions Artifact（`fenxiang-win-x64-unsigned`），不发布 Release。
- 推送 `vX.Y.Z` 标签（先同步上述三处版本号）：自动编译、打包，并创建或更新对应 Release（仅正式版，无预发布）附加 `fenxiang-vX.Y.Z-win-x64.zip` 与 `SHA256SUMS.txt`。
