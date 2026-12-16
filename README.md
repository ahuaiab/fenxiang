# Fenxiang

> A lightweight, zero-dependency, pure C# / .NET 8 Windows background service for local near-field wireless file transfer.

**Fenxiang** 是一个面向 Windows 10/11（x64）的纯 C# / .NET 8 开源近场文件互传工具，支持**同局域网高速直传（5684 StarRiver 通道）**与**跨网 / 无局域网 BLE + Wi-Fi Direct 自动回退**的双向文件互传。

---

## 免责与非官方声明 / Disclaimer

- 本项目为**独立开源的协议互操作实现**，与任何硬件厂商、手机厂商或操作系统厂商均无隶属、赞助、授权或背书关系。
- 本仓库**不包含、不分发**任何第三方专有二进制文件、私钥、证书、设备凭据或密钥派生常量。
- 使用者需自行承担合规使用责任，并自行准备所需的外部密钥配置文件。
- **⚠️ 非商用声明**：本项目包含的局域网高速传输模块（`Fenxiang.Core/StarRiver/`）参考自 `SoulLinkIly/HiShare`（`PolyForm Noncommercial License 1.0.0`），因此**本项目整体仅限个人学习与开源非商业用途使用与分发**；如需商业用途，须先移除或替换该模块，或向原作者取得商业授权（详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。

---

## 核心特性

- **双通道自适应传输（局域网高速优先 + BLE/Wi-Fi Direct 自动回退）**：
  - **同局域网高速通道（UDP/TCP 5684 + DFile）**：同网段自动发现与高速双向传输，支持多文件及 GB 级大文件，不再受 Wi-Fi Direct 约 120 秒会话限制；内置 VPN / TUN / 虚拟机虚拟网卡（如 Clash/Mihomo、Tailscale、WireGuard、Hyper-V、WSL、VMware 等）隔离过滤，避免广播与 IP 污染。
  - **同局域网单广播策略（默认开启，可切换）**：同局域网物理网卡在线时默认暂停重复蓝牙接收广播，手机端只显示单个设备入口并优先走 5684 高速通道；断开局域网或取消勾选后自动恢复蓝牙接收。
  - **跨网 / 无局域网自动回退**：发送时若局域网未发现在线设备，自动回退至 BLE 握手 + Wi-Fi Direct Legacy SoftAP 通道；无局域网时接收端同样自动通过 BLE + SoftAP 接收。
- **Windows Service 后台常驻与按需设置窗口**：
  - 安装为 `FenxiangService`（`LocalSystem`、`Automatic` 开机自启），后台持续监听并默认自动接收全部入站文件批次。
  - 双击 `fenxiang.exe` 按需打开「Fenxiang 后台服务设置」窗口（支持导入/提取密钥、更改保存位置、修改设备名称、打开接收文件夹、手动选择文件发送、安装/启停后台服务、切换同局域网单广播策略、**一键清理服务日志**），关闭窗口即退出 UI 进程，后台服务保持运行。
- **资源管理器右键免 UAC 发送**：
  - 自动静默注册文件右键菜单 **`发送`**，多选文件在 400 ms 去抖窗口内自动合并为单批次，通过仅绑定 `127.0.0.1` 的回环 IPC 与随机令牌投递给后台服务。
- **Windows 10/11 原生系统通知**：
  - 接收或发送完成后，通过零外部依赖的 WinRT `ToastNotificationManager` 在当前交互桌面会话推送 Windows 原生通知中心 Toast（支持点击直接打开目标文件夹），并在异常环境保留兼容回退。
- **多品牌蓝牙网卡与多版本系统兼容**：
  - 支持 Intel 原生扩展 HCI（`intel_hci`）、标准 AOSP/Google BLE 多广播 HCI 扩展（`0xFD53`/`0xFD54`，`multi_adv_hci`，已在 Intel 与 MediaTek MT7922 实机验收，并兼容支持该扩展的 Realtek / Qualcomm / Broadcom 蓝牙 5.x 网卡），以及标准 WinRT BLE 回退（`winrt_ble`）。
  - 协议协商已适配 HarmonyOS 4.2 与 HarmonyOS NEXT（5.x/6.x）多版本设备互传。
- **零外部依赖**：
  - 整个解决方案（`Fenxiang.Core`、`Fenxiang.Radio`、`Fenxiang.App`、`Fenxiang.Tests`）使用纯 .NET 8 与 Windows 系统 API，`<PackageReference>` 数量为 `0`。

---

## 外部密钥配置文件格式

同局域网 5684 高速通道可独立工作；如需启用**跨网 / 无局域网的 BLE + Wi-Fi Direct 通道**，首次使用前可通过以下**任一方式**在本地导入外部密钥配置文件（仅在本地使用，绝不上传）。

1. **直接拖入官方安装包或解压目录（推荐）**：打开「Fenxiang 后台服务设置」窗口，直接将用户自行下载的官方安装包（`.exe` / `.zip` / `.7z`）或解压后的文件夹**拖入窗口**（或点击 **「从目录提取…」** / 命令行 `fenxiang.exe --import-dir <目录路径>`）。若本机未安装 7-Zip，程序会提示是否通过 Windows 自带 `winget` 自动安装 7-Zip 后继续提取；提取完成后自动生成 `%PROGRAMDATA%\Fenxiang\auth\share.key` 并立即清理临时目录。
2. **直接导入已准备好的 `.key` 文件**：在设置窗口导入包含 `[Nearby]` 下 4 个十六进制字段的 INI 文件：

```ini
[Nearby]
Auth3=<outer-hex-encoded-ascii-hex-of-16-byte-seed>
Seed1=<32-hex-chars-16-bytes>
Seed2=<32-hex-chars-16-bytes>
BaseKey=<32-hex-chars-16-bytes>
```

导入成功后配置会永久保存到 `%PROGRAMDATA%\Fenxiang\auth\share.key`。

---

## 从源码构建与测试

环境要求：Windows 10/11 x64，[.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)。

```powershell
# 1. Release 构建
dotnet build Fenxiang.sln -c Release

# 2. 运行全部单元测试与开源合规静态扫描
dotnet run --project Fenxiang.Tests -c Release --no-build

# 3. 发布轻量单文件版（需系统已安装 .NET 8 Desktop Runtime）
dotnet publish Fenxiang.App\Fenxiang.App.csproj -c Release -r win-x64 --self-contained false `
  -p:PublishSingleFile=true -o dist\win-x64-fdd

# 4. 发布自包含单文件版（开箱即用，无需预装 .NET 运行时）
dotnet publish Fenxiang.App\Fenxiang.App.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o dist\win-x64
```

---

## 已知边界

1. **跨网 / 无局域网回退通道的速率与时长限制**：同局域网下优先走 5684 高速通道，可稳定传输 GB 级大文件；当设备不在同一局域网而回退至 Windows 10/11 标准 WinRT Wi-Fi Direct Legacy SoftAP 时，受系统 SoftAP 速率（约 3–6 MB/s）与对端无账号会话时长限制（约 120 秒）影响，更适合日常文档、照片、视频与中小批次文件（约 350–600 MB 以内），数 GB 级大文件建议在同一局域网下传输。
2. **局域网高速通道前提**：需电脑与手机处于同一物理局域网且路由器未开启 AP 隔离，系统防火墙允许 UDP/TCP `5684` 通信。
3. **Windows Defender SmartScreen 提示**：本地自行编译的未签名 `.exe` 在首次运行时可能触发 SmartScreen 提示，属 Windows 对未签名可执行文件的常规保护行为。

---

## 问题反馈与日志提交

- **4 步日志收集与提交指引**：
  1. 打开「Fenxiang 后台服务设置」窗口，点击 **「清理日志」** 清空历史记录。
  2. 复现一次需要反馈的问题（发送、接收或通知异常等）。
  3. 获取以下两个已脱敏的纯文本日志（可通过 `Win + R` 打开对应目录）：
     - 后台服务与传输主日志（最关键）：`%PROGRAMDATA%\Fenxiang\service.log`（`Win + R` 输入 `%PROGRAMDATA%\Fenxiang`）
     - 界面 / 右键发送 / 桌面通知日志：`%LOCALAPPDATA%\Fenxiang\startup.log`（`Win + R` 输入 `%LOCALAPPDATA%\Fenxiang`）
  4. 前往 GitHub 仓库的 **Issues → New issue → Bug 反馈** 模板上传这两个日志文件，并注明：Fenxiang 版本（窗口标题或 `fenxiang.exe --version`）、Windows 版本、蓝牙网卡型号、手机型号与系统版本，以及传输场景（同局域网 5684 / 跨网 BLE+Wi-Fi Direct）。
- **隐私与安全提示**：
  - 上述两个日志仅记录 UTC 时间戳、事件标签与脱敏统计，不包含密钥、热点口令、蓝牙 MAC 原文、文件名或用户路径，可安全公开提交。
  - **切勿上传** `share.key`、`config.json`、`ipc.json` 或任何私钥/密钥文件。
  - 若发现安全漏洞，请按 [SECURITY.md](SECURITY.md) 通过 GitHub Security Advisories 私密反馈，勿公开提交。

---

## 许可证与代码签名

- 除 `Fenxiang.Core/StarRiver/` 外，本项目自研代码采用 [MIT License](LICENSE) 开源。
- `Fenxiang.Core/StarRiver/` 参考自 [SoulLinkIly/HiShare](https://github.com/SoulLinkIly/HiShare)（`Copyright (c) 2026 LCH`），受 [PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0/) 约束，**仅限个人与开源非商用**；包含该模块的整体仓库与发布产物须遵守非商用限制，详情见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- 代码签名策略与隐私声明见 [SECURITY.md](SECURITY.md)（支持通过 SignPath Foundation 为 GitHub Actions 公开构建产物提供免费开源代码签名）。
