 Fenxiang

> A lightweight, zero-dependency, native C++20 / Win32 Windows tray app for local near-field wireless file transfer.

Fenxiang 是一个面向 Windows 10（x64）的开源近场互传工具，支持同局域网高速直传、跨网 / 无局域网的 BLE + Wi-Fi Direct 双向文件互传，以及通信共享。

---

 免责与非官方声明 / Disclaimer

- 本项目为独立开源的协议互操作实现，与任何硬件厂商、手机厂商或操作系统厂商均无隶属、赞助、授权或背书关系。
- 本仓库不包含、不分发任何第三方专有二进制文件、私钥、证书、设备凭据或密钥派生常量。
- 使用者需自行承担合规使用责任，并自行准备所需的外部密钥配置文件。
- ⚠️ 非商用声明：本项目包含的局域网高速传输模块（`Fenxiang.Core/include/fenxiang/starriver/`、`Fenxiang.Core/src/starriver/`）参考自 `SoulLinkIly/HiShare`（`PolyForm Noncommercial License 1.0.0`），因此本项目整体仅限个人学习与开源非商业用途使用与分发；如需商业用途，须先移除或替换该模块，或向原作者取得商业授权（详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。

---

同局域网 5684 高速通道可独立工作；如需启用跨网 / 无局域网的 BLE + Wi-Fi Direct 通道，首次使用前可执行 `Fenxiang.App.exe --import-dir <已解压的官方华为电脑管家目录>` 导入密钥，或将提取好的 `share.key` 放入 `%PROGRAMDATA%\Fenxiang\auth\share.key`。

---

 运行模式与自动更新

- 本程序为 `/MT` 静态链接的**单文件纯 Win32 托盘应用**（进程内嵌后台传输与射频引擎），零 VC++ / .NET / WinUI 运行时依赖，双击即用；托盘退出后后台引擎随之中止，不会在系统服务列表驻留后台服务。
- 左键或右键点击托盘图标即可打开全部控制菜单（后台引擎/通信共享状态、开启/断开/绑定通信共享、解除通信绑定、开机自动启动、设置接收目录、检查更新、配置更新镜像、打开/清理/提交反馈日志、打开配置目录、退出程序）。
- 点击菜单中的「检查更新 vX.Y.Z」可手动检查 GitHub 新版本（「配置更新镜像」支持自定义 GitHub 加速前缀，失败自动回退直连），发现新版本后可一键下载、校验 SHA-256 并原地替换重启。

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
  1. 点击托盘菜单中的 「清理历史日志」 清空历史记录。
  2. 复现一次需要反馈的问题（发送、接收或通知异常等）。
  3. 点击托盘菜单中的 「提交反馈日志」（会自动定位日志目录并打开 GitHub Bug 反馈页面）；也可通过 `Win + R` 手动获取以下两个已脱敏的纯文本日志：
     - 后台引擎与传输主日志（最关键）：`%PROGRAMDATA%\Fenxiang\service.log`（`Win + R` 输入 `%PROGRAMDATA%\Fenxiang`）
     - 托盘 / 右键发送 / 桌面通知日志：`%LOCALAPPDATA%\Fenxiang\startup.log`（`Win + R` 输入 `%LOCALAPPDATA%\Fenxiang`）
  4. 在 GitHub Bug 反馈页面上传这两个日志文件，并注明：Fenxiang 版本（托盘菜单「检查更新 vX.Y.Z」或 `Fenxiang.App.exe --version`）、Windows 版本、蓝牙网卡型号、手机型号与系统版本，以及传输场景（同局域网 5684 / 跨网 BLE+Wi-Fi Direct）。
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

仓库根目录即 C++20 / Win32 工程根目录，解决方案为 [`Fenxiang.sln`](Fenxiang.sln)（`x64` 平台，`Release` / `Debug`）：

| 项目 | 类型 | 说明 |
| --- | --- | --- |
| `Fenxiang.Core` | 静态库 | 协议、配置、认证、局域网（StarRiver）/ 通信共享核心实现 |
| `Fenxiang.Radio` | 静态库 | BLE、Wi-Fi Direct、射频与通信共享射频通道 |
| `Fenxiang.Service` | 静态库 | 后台引擎（`BackgroundRunner`）与通信共享引擎 |
| `Fenxiang.App` | Win32 应用 | 纯托盘桌面应用、CLI、原生通知（产物 `Fenxiang.App.exe`） |
| `Fenxiang.Tests` | 控制台 | 单元测试与控制台测试程序 `Fenxiang.Tests.exe` |

本地构建（需 Visual Studio 2022 Build Tools、`v143` 工具集、Windows SDK `10.0.26100`）：

```powershell
msbuild Fenxiang.sln /m /restore /p:Configuration=Release /p:Platform=x64
.\x64\Release\Fenxiang.Tests.exe
```

- 构建产物输出为单文件 `x64\Release\Fenxiang.App\Fenxiang.App.exe`（`/MT` 静态链接，零外部运行库依赖）。
- 版本号来源：`Fenxiang.App/app_backend.h` 中的 `APP_VERSION_STRING`，同时需同步 `Fenxiang.App/Fenxiang.rc` 中显示的版本。


自动构建与发布（GitHub Actions）：
- 推送到 `main` / Pull Request：只编译、跑测试并把 zip 上传为 Actions Artifact（`fenxiang-win-x64-unsigned`），不发布 Release。
- 推送 `vX.Y.Z` 标签（先同步上述两处版本号）：自动编译、打包，并创建或更新对应 Release（仅正式版，无预发布）附加 `fenxiang-vX.Y.Z-win-x64.zip` 与 `SHA256SUMS.txt`。
