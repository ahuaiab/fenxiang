# Fenxiang

> A lightweight, zero-dependency, pure C# / .NET 8 Windows background service for local near-field wireless file transfer.

**Fenxiang** 是一个面向 Windows 10/11（x64）的纯 C# / .NET 8 开源近场文件互传工具。

---

## 免责与非官方声明 / Disclaimer

- 本项目为**独立开源的协议互操作实现**，与任何硬件厂商、手机厂商或操作系统厂商均无隶属、赞助、授权或背书关系。
- 本仓库**不包含、不分发**任何第三方专有二进制文件、私钥、证书、设备凭据或密钥派生常量。
- 使用者需自行承担合规使用责任，并自行准备所需的外部密钥配置文件。

---

## 核心特性

- **Windows Service 后台常驻**：
  - 安装为 `FenxiangService`（`LocalSystem`、`Automatic` 开机自启），后台持续监听并自动接收文件。
  - 双击 `fenxiang.exe` 按需打开「Fenxiang 后台服务设置」窗口，关闭窗口即退出 UI 进程，后台服务保持运行。
- **资源管理器右键免 UAC 发送**：
  - 自动静默注册文件右键菜单 **`发送`**，通过仅绑定 `127.0.0.1` 的回环 IPC 与每次启动随机生成的令牌将多文件批次投递给后台服务。
- **一次性桌面通知**：
  - 接收或发送完成后，后台服务在当前交互桌面会话中拉起一次性浮窗通知。
- **多品牌蓝牙网卡与多版本系统兼容**：
  - 支持 Intel 原生扩展 HCI（`intel_hci`）、标准 AOSP/Google BLE 多广播 HCI 扩展（`0xFD53`/`0xFD54`，`multi_adv_hci`，已在 Intel 与 MediaTek MT7922 实机验收，并兼容支持该扩展的 Realtek / Qualcomm / Broadcom 蓝牙 5.x 网卡），以及标准 WinRT BLE 回退（`winrt_ble`）。
  - 协议协商已适配 HarmonyOS 4.2 与 HarmonyOS NEXT（5.x/6.x）多版本设备互传。
- **零外部依赖**：
  - 整个解决方案（`Fenxiang.Core`、`Fenxiang.Radio`、`Fenxiang.App`、`Fenxiang.Tests`）使用纯 .NET 8 与 Windows 系统 API，`<PackageReference>` 数量为 `0`。

---

## 外部密钥配置文件格式

本仓库不内置任何专有密钥或派生常量。首次使用前可通过以下**任一方式**导入配置（仅在本地使用，绝不上传）：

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

1. **超大单文件传输速率与超时**：受 Windows 10/11 标准 WinRT Wi-Fi Direct Legacy SoftAP 速率（约 3–6 MB/s）与对端无账号会话时长限制影响，日常文档、照片、视频与多文件批次（120 秒内可完成，约 350–600 MB 以内）可稳定传输；数 GB 级单文件可能因对端超时断链。
2. **Windows Defender SmartScreen 提示**：本地自行编译的未签名 `.exe` 在首次运行时可能触发 SmartScreen 提示，属 Windows 对未签名可执行文件的常规保护行为。

---

## 许可证与代码签名

- 本项目采用 [MIT License](LICENSE) 开源。
- 代码签名策略与隐私声明见 [SECURITY.md](SECURITY.md)（支持通过 SignPath Foundation 为 GitHub Actions 公开构建产物提供免费开源代码签名）。
