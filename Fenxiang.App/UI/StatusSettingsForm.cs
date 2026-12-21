using System.Diagnostics;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Fenxiang.App.Service;
using Fenxiang.Core.Auth;
using Fenxiang.Core.Config;
using Fenxiang.Core.Identity;
using Fenxiang.Core.Ipc;
using Fenxiang.Core.Startup;
using Fenxiang.Core.Update;

namespace Fenxiang.App.UI;

internal sealed class StatusSettingsForm : Form
{
    private static readonly Color MutedColor = Color.FromArgb(96, 96, 96);

    private readonly string _dataDir;
    private readonly AppConfigStore _store;
    private readonly AppConfig _config;
    private readonly System.Windows.Forms.Timer _pollTimer;

    private readonly Label _statusValue;
    private readonly Label _keyValue;
    private readonly Label _saveValue;
    private readonly Label _deviceNameValue;
    private readonly Label _fingerprintValue;
    private readonly Label _hint;
    private readonly TextBox _pathInput;
    private readonly Button _serviceButton;
    private readonly Button _checkUpdateButton;
    private readonly CheckBox _singleBroadcastBox;

    private readonly CancellationTokenSource _formCts = new();
    private readonly bool _serviceMode;
    private readonly bool _hasStartupHint;
    private bool _updating;

    private long? _lastReceivedSequence;
    private long? _lastSendEventSequence;

    public StatusSettingsForm(IReadOnlyList<string>? shellSendPaths = null, bool serviceMode = false, string? startupHint = null)
    {
        _serviceMode = serviceMode;
        _hasStartupHint = !string.IsNullOrWhiteSpace(startupHint);

        _dataDir = serviceMode ? SharedDataPaths.DefaultProgramDataDir() : AppConfigStore.DefaultAppDataDir();
        _store = new AppConfigStore(_dataDir);
        _config = _store.Load();

        StartupLog.Write("ui.status-settings.open");

        Text = "Fenxiang " + GetDisplayVersion() + " — 后台服务设置";
        ClientSize = new Size(560, 426);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ShowInTaskbar = true;
        WindowState = FormWindowState.Normal;
        AllowDrop = true;
        Font = new Font("Microsoft YaHei UI", 9F);
        Icon = LoadAppIcon();

        _statusValue = CreateValueLabel(104, 16);
        _keyValue = CreateValueLabel(104, 42);
        _saveValue = CreateValueLabel(104, 68);
        _deviceNameValue = CreateValueLabel(104, 94);
        _fingerprintValue = CreateValueLabel(104, 120);
        _hint = new Label
        {
            Left = 16,
            Top = 302,
            Width = 528,
            Height = 108,
            ForeColor = MutedColor,
            Text = "就绪。",
        };
        if (_hasStartupHint)
            ShowHint(startupHint!);

        _pathInput = new TextBox
        {
            Left = 16,
            Top = 154,
            Width = 240,
            Height = 27,
            PlaceholderText = "拖入 .key、安装包(.exe/.zip/.7z) 或解压目录",
        };

        var browseButton = new Button { Text = "浏览…", Left = 262, Top = 154, Width = 68, Height = 27 };
        var importButton = new Button { Text = "导入", Left = 336, Top = 154, Width = 68, Height = 27 };
        var extractButton = new Button { Text = "从目录提取…", Left = 410, Top = 154, Width = 134, Height = 27 };
        var saveButton = new Button { Text = "更改保存位置…", Left = 16, Top = 192, Width = 126, Height = 30 };
        var nameButton = new Button { Text = "修改设备名…", Left = 150, Top = 192, Width = 126, Height = 30 };
        var openButton = new Button { Text = "打开接收文件夹", Left = 284, Top = 192, Width = 126, Height = 30 };
        var sendButton = new Button { Text = "发送文件…", Left = 418, Top = 192, Width = 124, Height = 30 };
        _serviceButton = new Button
        {
            Left = 16,
            Top = 232,
            Width = 272,
            Height = 34,
            Text = "安装并启动 Windows 后台服务",
        };
        _checkUpdateButton = new Button
        {
            Left = 296,
            Top = 232,
            Width = 116,
            Height = 34,
            Text = "检查更新",
        };
        var clearLogButton = new Button
        {
            Left = 420,
            Top = 232,
            Width = 124,
            Height = 34,
            Text = "清理日志",
        };
        _singleBroadcastBox = new CheckBox
        {
            Left = 16,
            Top = 272,
            Width = 528,
            Height = 22,
            Text = "同局域网仅显示单个广播（关闭重复蓝牙接收，优先 5684 高速通道）",
            Checked = _config.SingleBroadcastPreferLan,
        };

        Controls.AddRange(new Control[]
        {
            CreateCaptionLabel("后台服务", 16, 16),
            _statusValue,
            CreateCaptionLabel("密钥状态", 16, 42),
            _keyValue,
            CreateCaptionLabel("保存位置", 16, 68),
            _saveValue,
            CreateCaptionLabel("设备名称", 16, 94),
            _deviceNameValue,
            CreateCaptionLabel("公钥指纹", 16, 120),
            _fingerprintValue,
            _pathInput,
            browseButton,
            importButton,
            extractButton,
            saveButton,
            nameButton,
            openButton,
            sendButton,
            _serviceButton,
            _checkUpdateButton,
            clearLogButton,
            _singleBroadcastBox,
            _hint,
        });

        _statusValue.Text = "查询中…";
        _keyValue.Text = string.IsNullOrWhiteSpace(_config.Auth3KeyPath) ? "未配置" : "已配置";
        _saveValue.Text = string.IsNullOrWhiteSpace(_config.SaveDirectory) ? "—" : _config.SaveDirectory;
        _deviceNameValue.Text = string.IsNullOrWhiteSpace(_config.DeviceName) ? "—" : _config.DeviceName;
        _fingerprintValue.Text = BuildFingerprint();

        browseButton.Click += (_, _) => BrowseForKey();
        importButton.Click += (_, _) => _ = ImportPathAutoAsync(_pathInput.Text.Trim());
        extractButton.Click += (_, _) => _ = ExtractFromDirectoryAsync();
        saveButton.Click += async (_, _) => await ChangeSaveDirectoryAsync();
        nameButton.Click += async (_, _) => await ChangeDeviceNameAsync();
        openButton.Click += (_, _) => OpenReceiveFolder();
        sendButton.Click += (_, _) => PickAndSendFiles();
        _serviceButton.Click += (_, _) => ToggleService();
        clearLogButton.Click += async (_, _) => await ClearLogAsync();
        _checkUpdateButton.Click += async (_, _) => await CheckForUpdatesAsync(interactive: true);
        _singleBroadcastBox.CheckedChanged += async (_, _) =>
        {
            _config.SingleBroadcastPreferLan = _singleBroadcastBox.Checked;
            _store.Save(_config);
            ShowHint("广播策略已保存，正在重载服务…");
            await ReloadAsync("广播策略已更新。");
        };
        _serviceButton.Text = IsServiceInstalled() ? "卸载 Windows 后台服务" : "安装并启动 Windows 后台服务";

        DragEnter += OnFileDragEnter;
        DragDrop += OnFileDragDrop;

        _pollTimer = new System.Windows.Forms.Timer { Interval = 2000 };
        _pollTimer.Tick += async (_, _) => await RefreshStatusAsync();
        _pollTimer.Start();

        Shown += async (_, _) =>
        {
            await RefreshStatusAsync();
            if (shellSendPaths is { Count: > 0 })
            {
                await EnqueueSendAsync(shellSendPaths);
            }
            if (_serviceMode && !_hasStartupHint)
            {
                CheckServicePathMismatch();
                if (IsDisposed)
                    return;
            }

            _ = CheckForUpdatesAsync(interactive: false);
        };

        FormClosed += (_, _) =>
        {
            _pollTimer.Stop();
            _pollTimer.Dispose();
            _formCts.Cancel();
            _formCts.Dispose();
        };

        TryRun(() => ContextMenuManager.CreateWindows().Apply(true, ExecutablePath));
        TryRun(() => AutoStartManager.CreateWindows().Apply(false, ExecutablePath));
    }

    private static string ExecutablePath => Application.ExecutablePath;

    private static string GetDisplayVersion()
    {
        var info = typeof(StatusSettingsForm).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            var plus = info.IndexOf('+');
            var clean = plus >= 0 ? info[..plus] : info;
            return "v" + clean.TrimStart('v', 'V');
        }

        var v = typeof(StatusSettingsForm).Assembly.GetName().Version;
        return v is null ? "v0.0.0" : $"v{v.Major}.{v.Minor}.{v.Build}";
    }

    private string ServiceIpcPath => SharedDataPaths.IpcPath(_dataDir);

    private static string BuildFingerprint()
    {
        try
        {
            var identity = LocalIdentityStore.LoadOrCreate(SharedDataPaths.KeysDirectory(SharedDataPaths.DefaultProgramDataDir()));
            var spki = identity.PublicSpki;
            if (spki is null || spki.Length == 0)
            {
                return "不可用";
            }

            var hex = Convert.ToHexString(SHA256.HashData(spki));
            var parts = new string[hex.Length / 2];
            for (var i = 0; i < parts.Length; i++)
            {
                parts[i] = hex.Substring(i * 2, 2);
            }

            return string.Join(":", parts);
        }
        catch
        {
            return "不可用";
        }
    }

    private static Icon LoadAppIcon()
    {
        try
        {
            using var stream = typeof(StatusSettingsForm).Assembly.GetManifestResourceStream("Fenxiang.App.Assets.app.ico");
            if (stream is not null)
            {
                return new Icon(stream);
            }
        }
        catch
        {
            // ignore and fall back
        }

        return SystemIcons.Application;
    }

    private static Label CreateCaptionLabel(string text, int x, int y) => new()
    {
        Text = text,
        Left = x,
        Top = y,
        Width = 84,
        Height = 20,
        ForeColor = MutedColor,
        TextAlign = ContentAlignment.MiddleLeft,
    };

    private static Label CreateValueLabel(int x, int y) => new()
    {
        Left = x,
        Top = y,
        Width = 440,
        Height = 20,
        AutoEllipsis = true,
        TextAlign = ContentAlignment.MiddleLeft,
    };

    private void ShowHint(string message)
    {
        _hint.Text = message;
    }

    private void BrowseForKey()
    {
        using var dialog = new OpenFileDialog
        {
            Title = "选择密钥文件或安装包",
            Filter = "支持的文件 (*.key;*.exe;*.zip;*.7z)|*.key;*.exe;*.zip;*.7z|所有文件 (*.*)|*.*",
            AutoUpgradeEnabled = false,
        };

        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            _pathInput.Text = dialog.FileName;
            _ = ImportPathAutoAsync(dialog.FileName);
        }
    }

    private Task ImportPathAutoAsync(string path)
    {
        if (Directory.Exists(path))
            return ExtractFromDirectoryPathAsync(path);

        var ext = Path.GetExtension(path);
        if (string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(ext, ".zip", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(ext, ".7z", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractFromInstallerAsync(path);
        }

        return ImportKeyAsync(path);
    }

    private async Task ImportKeyAsync(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            ShowHint("请先选择 .key 密钥文件。");
            return;
        }

        if (!File.Exists(path) || !string.Equals(Path.GetExtension(path), ".key", StringComparison.OrdinalIgnoreCase))
        {
            ShowHint("请选择有效的 .key 密钥文件。");
            return;
        }

        try
        {
            var destination = AuthKeyLoader.ImportKeyFile(path, _dataDir);
            _config.Auth3KeyPath = destination;
            _store.Save(_config);
            _pathInput.Text = destination;
            ShowHint("密钥导入成功，正在重载服务…");
            await ReloadAsync("密钥导入成功。");
            await RefreshStatusAsync();
        }
        catch (Exception ex)
        {
            ShowHint($"导入密钥失败：{ex.Message}");
        }
    }

    private async Task ExtractFromDirectoryAsync()
    {
        using var dialog = new FolderBrowserDialog
        {
            Description = "选择包含 .key 文件与配套组件的本地目录",
            ShowNewFolderButton = false,
        };

        if (dialog.ShowDialog(this) != DialogResult.OK || string.IsNullOrWhiteSpace(dialog.SelectedPath))
        {
            return;
        }

        await ExtractFromDirectoryPathAsync(dialog.SelectedPath);
    }

    private async Task ExtractFromDirectoryPathAsync(string directoryPath)
    {
        try
        {
            ShowHint("正在从目录提取密钥配置…");
            var destination = await Task.Run(
                () => LocalKeyExtractor.ImportFromDirectory(directoryPath, _dataDir)).ConfigureAwait(true);
            _config.Auth3KeyPath = destination;
            _store.Save(_config);
            _pathInput.Text = destination;
            ShowHint("目录提取成功，正在重载服务…");
            await ReloadAsync("密钥提取并导入成功。");
            await RefreshStatusAsync();
        }
        catch (Exception ex)
        {
            ShowHint($"目录提取失败：{ex.Message}");
        }
    }

    private async Task ExtractFromInstallerAsync(string archivePath, bool allowWingetPrompt = true)
    {
        try
        {
            ShowHint("正在解包安装包并提取密钥配置，请稍候…");
            var destination = await Task.Run(
                () => LocalKeyExtractor.ImportFromArchiveOrInstaller(archivePath, _dataDir)).ConfigureAwait(true);
            _config.Auth3KeyPath = destination;
            _store.Save(_config);
            _pathInput.Text = destination;
            ShowHint("安装包提取成功，正在重载服务…");
            await ReloadAsync("已从安装包完成自动配置。");
            await RefreshStatusAsync();
        }
        catch (ArchiverNotFoundException) when (allowWingetPrompt)
        {
            var answer = MessageBox.Show(
                this,
                "未检测到 7-Zip 解压工具。\n\n是否使用 Windows 自带的 winget 自动安装 7-Zip 并继续配置？\n（点击「否」也可手动解压后直接将文件夹拖入本窗口）",
                "需要安装 7-Zip",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);

            if (answer != DialogResult.Yes)
            {
                ShowHint("已取消自动安装；您可安装 7-Zip 后再拖入，或直接拖入解压文件夹。");
                return;
            }

            ShowHint("正在通过 winget 自动安装 7-Zip，请稍候…");
            var (installed, detail) = await Task.Run(() =>
            {
                var ok = LocalKeyExtractor.TryInstallSevenZipViaWinget(out var msg);
                return (ok, msg);
            }).ConfigureAwait(true);

            if (!installed)
            {
                ShowHint(detail);
                return;
            }

            await ExtractFromInstallerAsync(archivePath, allowWingetPrompt: false);
        }
        catch (Exception ex)
        {
            ShowHint($"安装包提取失败：{ex.Message}");
        }
    }

    private async Task ChangeSaveDirectoryAsync()
    {
        using var dialog = new FolderBrowserDialog
        {
            Description = "选择接收文件的保存目录",
            ShowNewFolderButton = true,
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        _config.SaveDirectory = dialog.SelectedPath;
        _store.Save(_config);
        _saveValue.Text = dialog.SelectedPath;
        ShowHint("保存位置已更新，正在重载服务…");
        await ReloadAsync("保存位置已更新。");
        await RefreshStatusAsync();
    }

    private async Task ChangeDeviceNameAsync()
    {
        var current = string.IsNullOrWhiteSpace(_config.DeviceName) ? Environment.MachineName : _config.DeviceName;
        var input = PromptDeviceName(current);
        if (input is null)
        {
            return;
        }

        _config.DeviceName = AppConfig.SanitizeDeviceName(input);
        _store.Save(_config);
        _deviceNameValue.Text = _config.DeviceName;
        ShowHint("设备名已更新，正在重载服务…");
        await ReloadAsync("设备名已更新。");
        await RefreshStatusAsync();
    }

    private string? PromptDeviceName(string current)
    {
        using var dialog = new Form
        {
            Text = "修改设备名",
            ClientSize = new Size(340, 130),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent,
            ShowInTaskbar = false,
            Font = Font,
        };

        var label = new Label { Text = "设备名称", Left = 16, Top = 18, Width = 300, Height = 20 };
        var textBox = new TextBox { Left = 16, Top = 42, Width = 308, Height = 27, Text = current };
        var okButton = new Button { Text = "确定", DialogResult = DialogResult.OK, Left = 168, Top = 84, Width = 74, Height = 30 };
        var cancelButton = new Button { Text = "取消", DialogResult = DialogResult.Cancel, Left = 250, Top = 84, Width = 74, Height = 30 };

        dialog.Controls.AddRange(new Control[] { label, textBox, okButton, cancelButton });
        dialog.AcceptButton = okButton;
        dialog.CancelButton = cancelButton;

        return dialog.ShowDialog(this) == DialogResult.OK ? textBox.Text.Trim() : null;
    }

    private void OpenReceiveFolder()
    {
        var target = string.IsNullOrWhiteSpace(_config.SaveDirectory) ? _dataDir : _config.SaveDirectory;
        try
        {
            if (!Directory.Exists(target))
            {
                Directory.CreateDirectory(target);
            }

            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{target}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowHint($"打开文件夹失败：{ex.Message}");
        }
    }

    private void PickAndSendFiles()
    {
        using var dialog = new OpenFileDialog
        {
            Title = "选择要发送的文件",
            Multiselect = true,
            AutoUpgradeEnabled = false,
        };

        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            _ = EnqueueSendAsync(dialog.FileNames);
        }
    }

    private void ToggleService()
    {
        var installed = _serviceButton.Text.StartsWith("卸载", StringComparison.Ordinal);
        RunElevated(installed ? "--uninstall-service" : "--install-service");
        ShowHint(installed ? "已请求卸载后台服务…" : "已请求安装后台服务…");
        _serviceButton.Text = installed ? "安装并启动 Windows 后台服务" : "卸载 Windows 后台服务";
    }

    private static void RunElevated(string argument)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = ExecutablePath,
                Arguments = argument,
                UseShellExecute = true,
                Verb = "runas",
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"无法启动提权进程：{ex.Message}", "Fenxiang", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private bool IsServiceInstalled()
    {
        try
        {
            var state = ServiceInstaller.QueryState();
            return state == ServiceState.Running
                || state == ServiceState.StartPending
                || state == ServiceState.Stopped
                || state == ServiceState.StopPending;
        }
        catch
        {
            return false;
        }
    }

    private async Task ClearLogAsync()
    {
        var serviceCleared = false;
        try
        {
            var response = await ServiceIpcClient.TrySendAsync(
                ServiceIpcPath,
                new ServiceIpcRequest { Command = "clear_log" },
                2000,
                CancellationToken.None).ConfigureAwait(true);
            serviceCleared = response is { Ok: true };
        }
        catch
        {
            // Fall back to direct clear when service is not running.
        }

        if (!serviceCleared)
        {
            serviceCleared = StartupLog.Clear(SharedDataPaths.ServiceLogPath(_dataDir));
        }

        // Also clear per-user startup.log if present.
        StartupLog.Clear();

        ShowHint(serviceCleared ? "日志已清理。" : "已清理本机用户日志；后台服务日志需在服务运行时清理。");
    }

    private async Task ReloadAsync(string successMessage)
    {
        try
        {
            var response = await ServiceIpcClient.TrySendAsync(
                ServiceIpcPath,
                new ServiceIpcRequest { Command = "reload" },
                2000,
                CancellationToken.None).ConfigureAwait(true);

            ShowHint(response is { Ok: true } ? successMessage : "已保存；后台服务未能重载，稍后自动生效。");
        }
        catch
        {
            ShowHint("已保存；后台服务当前不可用。");
        }
    }

    private async Task EnqueueSendAsync(IReadOnlyList<string> files)
    {
        if (files.Count == 0)
        {
            return;
        }

        try
        {
            var response = await ServiceIpcClient.TrySendAsync(
                ServiceIpcPath,
                new ServiceIpcRequest { Command = "enqueue_send", Files = files.ToList() },
                8000,
                CancellationToken.None).ConfigureAwait(true);

            ShowHint(response is { Ok: true }
                ? $"已提交 {files.Count} 个文件到发送队列。"
                : $"发送请求失败：{response?.Error ?? "后台服务未响应"}");
        }
        catch (Exception ex)
        {
            ShowHint($"发送请求失败：{ex.Message}");
        }
    }

    private async Task RefreshStatusAsync()
    {
        try
        {
            var response = await ServiceIpcClient.TrySendAsync(
                ServiceIpcPath,
                new ServiceIpcRequest { Command = "status" },
                800,
                CancellationToken.None).ConfigureAwait(true);

            if (response is { Ok: true, Status: { } status })
            {
                _statusValue.Text = status.Running
                    ? (status.Sending ? "运行中（正在发送）" : "运行中")
                    : "已停止";
                _keyValue.Text = status.HasKey ? "已配置" : "未配置";
                _saveValue.Text = string.IsNullOrWhiteSpace(status.SaveDirectory) ? "—" : status.SaveDirectory;
                _deviceNameValue.Text = string.IsNullOrWhiteSpace(status.DeviceName) ? "—" : status.DeviceName;

                if (_lastReceivedSequence is long previousReceived && status.ReceivedSequence > previousReceived)
                {
                    var batchText = status.LastReceivedBatch is { } batch
                        ? $"{batch.FileCount} 个文件"
                        : "新文件";
                    ShowHint($"已自动接收 {batchText}（序号 {status.ReceivedSequence}）");
                }

                if (_lastSendEventSequence is long previousSend && status.SendEventSequence > previousSend)
                {
                    var ev = status.LastSendEvent;
                    ShowHint(ev is null
                        ? "发送状态已更新。"
                        : ev.Ok
                            ? $"发送成功（{ev.SentFiles} 个文件）。"
                            : $"发送失败：{ev.Message}");
                }

                _lastReceivedSequence = status.ReceivedSequence;
                _lastSendEventSequence = status.SendEventSequence;
            }
            else
            {
                _statusValue.Text = "后台服务未响应";
                _keyValue.Text = string.IsNullOrWhiteSpace(_config.Auth3KeyPath) ? "未配置" : "已配置";
                _saveValue.Text = string.IsNullOrWhiteSpace(_config.SaveDirectory) ? "—" : _config.SaveDirectory;
                _deviceNameValue.Text = string.IsNullOrWhiteSpace(_config.DeviceName) ? "—" : _config.DeviceName;
            }
        }
        catch
        {
            _statusValue.Text = "后台服务未响应";
        }

        _serviceButton.Text = IsServiceInstalled() ? "卸载 Windows 后台服务" : "安装并启动 Windows 后台服务";
    }

    private void OnFileDragEnter(object? sender, DragEventArgs e)
    {
        if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true)
        {
            e.Effect = DragDropEffects.Copy;
        }
    }

    private void OnFileDragDrop(object? sender, DragEventArgs e)
    {
        if (e.Data?.GetData(DataFormats.FileDrop) is string[] paths && paths.Length > 0)
        {
            var first = paths[0];
            if (Directory.Exists(first))
            {
                _pathInput.Text = first;
                _ = ExtractFromDirectoryPathAsync(first);
                return;
            }

            var ext = Path.GetExtension(first);
            if (string.Equals(ext, ".key", StringComparison.OrdinalIgnoreCase))
            {
                _pathInput.Text = first;
                _ = ImportKeyAsync(first);
            }
            else if (string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(ext, ".zip", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(ext, ".7z", StringComparison.OrdinalIgnoreCase))
            {
                _pathInput.Text = first;
                _ = ExtractFromInstallerAsync(first);
            }
            else
            {
                ShowHint("请拖入 .key 文件、官方安装包 (.exe/.zip/.7z) 或解压目录。");
            }
        }
    }

    private static void TryRun(Action action)
    {
        try
        {
            action();
        }
        catch
        {
            // best-effort side effects only
        }
    }

    private enum UpdateDialogChoice
    {
        Install,
        Skip,
        Later,
    }

    private static PublishVariant GetPublishVariant()
    {
        foreach (var attribute in typeof(StatusSettingsForm).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (string.Equals(attribute.Key, "PublishVariant", StringComparison.Ordinal))
            {
                return string.Equals(attribute.Value, "standalone", StringComparison.OrdinalIgnoreCase)
                    ? PublishVariant.Standalone
                    : PublishVariant.Fdd;
            }
        }

        return PublishVariant.Fdd;
    }

    private static Version GetCurrentVersion()
    {
        return ReleaseUpdateClient.TryParseSemVer(GetDisplayVersion(), out var version)
            ? version
            : new Version(0, 0, 0);
    }

    private void CheckServicePathMismatch()
    {
        string? servicePath = ServiceInstaller.QueryBinaryPath();
        if (servicePath is null)
            return;

        if (string.Equals(Path.GetFullPath(servicePath), Path.GetFullPath(ExecutablePath), StringComparison.OrdinalIgnoreCase))
            return;

        var result = MessageBox.Show(
            this,
            "检测到后台服务当前运行路径与本程序不同：\n当前服务：" + servicePath + "\n本程序：" + ExecutablePath + "（" + GetDisplayVersion() + "）\n\n是否将后台服务切换到本程序并重启服务？",
            "Fenxiang 后台服务路径不一致",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);

        if (result != DialogResult.Yes)
            return;

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = ExecutablePath,
                Arguments = "--migrate-service --reopen-ui",
                UseShellExecute = true,
                Verb = "runas",
            });
            Close();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // The user cancelled the UAC prompt.
        }
        catch (Exception ex)
        {
            ShowHint("服务迁移请求失败：" + ex.Message);
        }
    }

    private async Task CheckForUpdatesAsync(bool interactive)
    {
        if (_updating || IsDisposed)
            return;

        _updating = true;
        if (interactive)
        {
            _checkUpdateButton.Enabled = false;
            ShowHint("正在检查更新…");
        }

        try
        {
            var result = await ReleaseUpdateClient.CheckLatestAsync(
                GetCurrentVersion(), GetPublishVariant(), ct: _formCts.Token).ConfigureAwait(true);

            if (IsDisposed)
                return;

            if (!string.IsNullOrWhiteSpace(result.ErrorMessage))
            {
                if (interactive)
                    ShowHint(result.ErrorMessage);
                return;
            }

            if (!result.HasUpdate || result.Latest is null)
            {
                if (interactive)
                    ShowHint($"当前已是最新版本（{GetDisplayVersion()}）。");
                return;
            }

            var latest = result.Latest;
            _checkUpdateButton.Text = $"更新 v{latest.Version}";

            if (!interactive &&
                string.Equals(_config.SkippedUpdateVersion, latest.Version.ToString(), StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            var choice = PromptUpdateChoice(latest);
            switch (choice)
            {
                case UpdateDialogChoice.Skip:
                    _config.SkippedUpdateVersion = latest.Version.ToString();
                    _store.Save(_config);
                    ShowHint($"已跳过 v{latest.Version}。");
                    break;

                case UpdateDialogChoice.Install:
                    await DownloadAndInstallUpdateAsync(latest).ConfigureAwait(true);
                    break;
            }
        }
        catch (OperationCanceledException)
        {
            // Quietly ignore.
        }
        catch (Exception ex)
        {
            if (interactive)
                ShowHint("检查更新失败：" + ex.Message);
        }
        finally
        {
            _updating = false;
            if (!IsDisposed)
                _checkUpdateButton.Enabled = true;
        }
    }

    private UpdateDialogChoice PromptUpdateChoice(ReleaseUpdateInfo latest)
    {
        using var dialog = new Form
        {
            Text = "发现新版本",
            ClientSize = new Size(480, 320),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent,
            ShowInTaskbar = false,
            Font = Font,
        };

        var titleLabel = new Label
        {
            Text = $"发现新版本：v{latest.Version}（当前 {GetDisplayVersion()}）",
            Left = 16,
            Top = 16,
            Width = 448,
            Height = 20,
        };
        var subtitleLabel = new Label
        {
            Text = "安装包：" + (GetPublishVariant() == PublishVariant.Standalone ? "自包含版" : "轻量 FDD 版")
                + "  ·  " + latest.AssetName
                + (latest.AssetSizeBytes > 0 ? "  ·  " + (latest.AssetSizeBytes / (1024.0 * 1024.0)).ToString("F2") + " MB" : string.Empty),
            Left = 16,
            Top = 40,
            Width = 448,
            Height = 20,
        };
        var notesBox = new TextBox
        {
            Left = 16,
            Top = 66,
            Width = 448,
            Height = 150,
            ReadOnly = true,
            Multiline = true,
            ScrollBars = ScrollBars.Vertical,
            Text = string.IsNullOrWhiteSpace(latest.ReleaseNotes)
                ? "（无更新说明）"
                : latest.ReleaseNotes.Replace("\r\n", "\n").Replace("\n", "\r\n"),
        };
        var installButton = new Button
        {
            Text = "立即下载并安装",
            DialogResult = DialogResult.OK,
            Left = 16,
            Top = 228,
            Width = 130,
            Height = 34,
        };
        var skipButton = new Button
        {
            Text = "跳过此版本",
            DialogResult = DialogResult.Ignore,
            Left = 156,
            Top = 228,
            Width = 110,
            Height = 34,
        };
        var laterButton = new Button
        {
            Text = "稍后",
            DialogResult = DialogResult.Cancel,
            Left = 276,
            Top = 228,
            Width = 100,
            Height = 34,
        };

        dialog.Controls.AddRange(new Control[] { titleLabel, subtitleLabel, notesBox, installButton, skipButton, laterButton });
        dialog.AcceptButton = installButton;
        dialog.CancelButton = laterButton;

        var dialogResult = dialog.ShowDialog(this);
        return dialogResult switch
        {
            DialogResult.OK => UpdateDialogChoice.Install,
            DialogResult.Ignore => UpdateDialogChoice.Skip,
            _ => UpdateDialogChoice.Later,
        };
    }

    private async Task DownloadAndInstallUpdateAsync(ReleaseUpdateInfo latest)
    {
        if (!IsDisposed)
            _checkUpdateButton.Enabled = false;

        var progress = new Progress<UpdateDownloadProgress>(p =>
        {
            if (IsDisposed)
                return;

            if (p.TotalBytes > 0)
            {
                var percent = (int)(p.BytesReceived * 100 / p.TotalBytes);
                var receivedMb = (p.BytesReceived / (1024.0 * 1024.0)).ToString("F2");
                var totalMb = (p.TotalBytes / (1024.0 * 1024.0)).ToString("F2");
                ShowHint($"正在下载更新… {percent}%（{receivedMb} / {totalMb} MB）");
            }
            else
            {
                var receivedMb = (p.BytesReceived / (1024.0 * 1024.0)).ToString("F2");
                ShowHint($"正在下载更新… {receivedMb} MB");
            }
        });

        try
        {
            var tempDir = Path.Combine(Path.GetTempPath(), "FenxiangUpdate");
            string downloadedPath = await ReleaseUpdateClient.DownloadAndVerifyAsync(
                latest, tempDir, progress, ct: _formCts.Token).ConfigureAwait(true);

            string? servicePath = ServiceInstaller.QueryBinaryPath();
            string targetPath = !string.IsNullOrWhiteSpace(servicePath)
                && !string.IsNullOrWhiteSpace(Path.GetDirectoryName(servicePath))
                ? servicePath
                : ExecutablePath;

            ShowHint("校验通过，正在请求管理员权限并安装更新…");

            Process.Start(new ProcessStartInfo
            {
                FileName = downloadedPath,
                Arguments = $"--apply-update --target \"{targetPath}\" --wait-pid {Environment.ProcessId} --reopen-ui",
                UseShellExecute = true,
                Verb = "runas",
            });
            Close();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            ShowHint("已取消更新授权。");
        }
        catch (OperationCanceledException)
        {
            // Quietly ignore.
        }
        catch (Exception ex)
        {
            ShowHint("下载或安装更新失败：" + ex.Message);
        }
    }
}
