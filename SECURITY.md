# Security Policy & Privacy Disclosure

## 1. 漏洞反馈 / Reporting a Vulnerability

如果你在 `Fenxiang` 中发现安全漏洞（例如本地 IPC 越权、路径穿越、服务提权风险或协议解析异常），请不要直接提交公开 Issue，建议通过仓库的 **GitHub Security Advisories**（私密漏洞报告）联系维护者。我们将在确认后尽快修复并发布说明。

## 2. 系统权限说明 / Privileges & Architecture

- **Windows Service (`FenxiangService`, `LocalSystem`)**：
  - 蓝牙低功耗（BLE）底层广播控制与 Wi-Fi Direct 热点托管在 Windows 上需要系统级无线电访问权限。采用单一 `LocalSystem` 后台服务可避免每次文件传输弹出 UAC 提权提示，同时将桌面交互保持在非提权（`asInvoker`）上下文中。
- **本地回环 IPC (`127.0.0.1`)**：
  - 服务仅监听本机回环地址 `127.0.0.1` 的临时端口，并在每次启动时生成高熵随机令牌（写入 `%PROGRAMDATA%\Fenxiang\ipc.json`）。
  - 所有非本机网络接口均不可访问该控制通道；请求必须携带匹配的当前会话令牌，否则立即拒绝。
- **一次性通知进程 (`--notify`)**：
  - 传输完成时，后台服务通过 `WTSQueryUserToken` + `CreateProcessAsUserW` 在当前登录用户会话（非 `SYSTEM`）中启动短暂的桌面浮窗，4.5 秒后自动退出。

## 3. 隐私与数据声明 / Privacy

- **零遥测、零联网上报**：本软件不连接任何远程服务器，不收集或上传任何使用统计、崩溃报告、设备标识或用户文件内容。
- **纯本地存储**：配置、自动生成的本机 RSA 密钥对、用户自行导入的外部 `.key` 文件及运行日志仅保存在本机 `%PROGRAMDATA%\Fenxiang\`（或 `%LOCALAPPDATA%\Fenxiang\`）目录中。
- **日志脱敏**：运行日志不记录密钥材料、无线热点口令、蓝牙 MAC 原文或用户文件名明文。

> **Privacy Policy (SignPath Foundation Compliance)**: This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

## 4. 代码签名策略 / Code Signing Policy

- Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
- **Roles**:
  - **Committers and reviewers**: Repository maintainers listed in GitHub repository settings.
  - **Approvers**: Project owners designated in SignPath organization settings.
- **Build provenance**: All signed release artifacts are built exclusively on GitHub-hosted runners (`windows-latest`) directly from public source commits in this repository via `.github/workflows/release.yml`.
