using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;
using Fenxiang.App.Service;
using Fenxiang.App.Services;
using Fenxiang.App.UI;
using Fenxiang.Core.Auth;
using Fenxiang.Core.Config;
using Fenxiang.Core.Ipc;
using Fenxiang.Core.Lan;
using Fenxiang.Core.Startup;
using Fenxiang.Radio;

namespace Fenxiang.App;

/// <summary>
/// Entry point for the single self-contained exe (D-019, D-020, D-021).
///
/// <c>--service</c> runs the Windows service body, <c>--install-service</c> and
/// <c>--uninstall-service</c> manage the <c>FenxiangService</c> SCM
/// entry, and <c>--shell-send</c> delivers Explorer selections over loopback
/// IPC without elevation. With no arguments the native tray shell starts:
/// non-elevated when the background service is available, otherwise through
/// the standalone elevated fallback.
/// <list type="bullet">
/// <item><c>--discover [--auth3 &lt;path&gt;] [--out &lt;jsonPath&gt;] [--scan-timeout-ms &lt;ms&gt;]</c></item>
/// <item><c>--send &lt;file1&gt; [file2 ...] [--auth3 &lt;path&gt;] [--out &lt;jsonPath&gt;] [--accept-timeout-s &lt;s&gt;]</c></item>
/// <item><c>--probe-lan [--seconds &lt;s&gt;]</c></item>
/// </list>
/// </summary>
internal static class Program
{
    private const string MutexName = @"Local\Fenxiang_SingleInstance";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    [STAThread]
    private static int Main(string[] args)
    {
        StartupLog.Write("main_start");

        // The service body must run before any elevation check and without
        // constructing any WinForms object.
        if (HasSwitch(args, "--version"))
        {
            var info = typeof(Program).Assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            Console.WriteLine("v" + (string.IsNullOrWhiteSpace(info) ? "0.0.0" : info.TrimStart('v', 'V')));
            return 0;
        }

        if (HasSwitch(args, "--service"))
            return RunService();

        if (HasSwitch(args, "--install-service"))
            return RunInstallService(args);

        if (HasSwitch(args, "--uninstall-service"))
            return RunUninstallService(args);

        if (HasSwitch(args, "--apply-update"))
            return RunApplyUpdate(args);

        if (HasSwitch(args, "--migrate-service"))
            return RunMigrateService(args);

        if (HasSwitch(args, "--updated"))
        {
            var updatedHint = "已成功更新至 " + GetDisplayVersion() + "。";
            return RunTray(shellSendPaths: null, serviceMode: IsBackgroundServiceAvailable(), startupHint: updatedHint);
        }

        if (HasSwitch(args, "--notify"))
            return RunNotify(args);

        if (HasSwitch(args, "--import-dir"))
            return RunImportDir(args);

        if (HasSwitch(args, "--probe-bt"))
            return RunProbeBt(args);

        if (HasSwitch(args, "--probe-lan"))
            return RunProbeLan(args);

        if (HasSwitch(args, "--probe-p2p-gc"))
            return RunProbeP2pGc(args);

        if (args.Length > 0 &&
            string.Equals(args[0], "--shell-send", StringComparison.Ordinal))
        {
            return RunShellSend(args);
        }

        if (HasSwitch(args, "--auto-setup"))
            return RunAutoSetup(args);

        // Pure asInvoker tray when the background service (or its descriptor)
        // is already available: this path never calls RelaunchElevated and
        // therefore never shows UAC.
        if (args.Length == 0 && IsBackgroundServiceAvailable())
        {
            StartupLog.Write("tray_service_mode");
            return RunTray(shellSendPaths: null, serviceMode: true);
        }

        // First-ever double-click (D-022): one UAC elevation installs and
        // starts the background service, migrates existing data, silently
        // enables the Explorer context menu from the tray, and lands in the
        // tray with no further clicks. An already-elevated launch skips UAC
        // and performs the same setup inline.
        if (args.Length == 0)
        {
            if (!IsAdministrator())
            {
                StartupLog.Write("relaunch_auto_setup");
                return RelaunchElevated(new[] { "--auto-setup" });
            }

            return RunAutoSetup(Array.Empty<string>());
        }

        // The automation CLI needs the Intel driver privilege. A plain
        // double-click never reaches this point because it is handled above.
        if (!IsAdministrator())
        {
            StartupLog.Write("relaunch_elevated");
            return RelaunchElevated(args);
        }

        if (args.Length > 0)
        {
            try
            {
                return RunCliAsync(args).GetAwaiter().GetResult();
            }
            catch (RadioException rex)
            {
                // Machine-readable only: no address, SSID, passphrase, key or
                // path is ever written here.
                Console.Error.WriteLine(
                    "error: RadioException (" + rex.Reason
                    + ", win32=" + rex.NativeErrorCode + ")");
                return 1;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("error: " + ex.GetType().Name);
                return 1;
            }
        }

        return RunTray(shellSendPaths: null, serviceMode: false);
    }

    private static bool HasSwitch(string[] args, string value)
        => args.Length > 0 && string.Equals(args[0], value, StringComparison.Ordinal);

    private static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static string ExecutablePath
        => Environment.ProcessPath ?? Application.ExecutablePath;

    private static int RelaunchElevated(string[] args)
    {
        try
        {
            var arguments = string.Join(" ", args.Select(
                static arg => "\"" + arg.Replace("\"", "\\\"") + "\""));
            Process.Start(new ProcessStartInfo
            {
                FileName = ExecutablePath,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
            });
            return 0;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // The user cancelled the UAC prompt.
            return 0;
        }
        catch (Exception)
        {
            return 1;
        }
    }

    // ---- Windows service lifecycle ---------------------------------------

    private static int RunService()
    {
        try
        {
            WindowsServiceHost.Run(static ct => ServiceBackgroundRunner.RunAsync(ct));
            return 0;
        }
        catch (Exception ex)
        {
            // Secret-free only; the host may have failed before the runner
            // could write its own trace.
            WriteServiceLog("service_host_failed:" + ex.GetType().Name);
            return 1;
        }
    }

    private static int RunInstallService(string[] args)
    {
        if (!IsAdministrator())
            return RelaunchElevated(args);

        try
        {
            var dataDir = SharedDataPaths.EnsureCreated();
            SharedDataPaths.MigrateFromUserDataIfNeeded(
                SharedDataPaths.DefaultUserDataDir(), dataDir);
            ServiceInstaller.InstallAndStart(ExecutablePath);
            StartupLog.Write("service_install_ok");
            return 0;
        }
        catch (Exception ex)
        {
            WriteServiceLog("service_install_failed:" + ex.GetType().Name);
            return 1;
        }
    }

    private static int RunUninstallService(string[] args)
    {
        if (!IsAdministrator())
            return RelaunchElevated(args);

        try
        {
            ServiceInstaller.StopAndUninstall();
            StartupLog.Write("service_uninstall_ok");
            return 0;
        }
        catch (Exception ex)
        {
            WriteServiceLog("service_uninstall_failed:" + ex.GetType().Name);
            return 1;
        }
    }

    private static int RunApplyUpdate(string[] args)
    {
        string? target = null;
        var waitPid = 0;
        var reopenUi = false;

        for (var i = 1; i < args.Length; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "--target":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("missing value for --target");
                        return 2;
                    }

                    target = args[++i];
                    break;

                case "--wait-pid":
                    if (i + 1 >= args.Length ||
                        !int.TryParse(
                            args[i + 1],
                            NumberStyles.Integer,
                            CultureInfo.InvariantCulture,
                            out waitPid))
                    {
                        Console.Error.WriteLine("invalid --wait-pid");
                        return 2;
                    }

                    i++;
                    break;

                case "--reopen-ui":
                    reopenUi = true;
                    break;

                default:
                    if (arg.StartsWith("--", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine("unknown option: " + arg);
                        return 2;
                    }

                    break;
            }
        }

        if (!IsAdministrator())
            return RelaunchElevated(args);

        try
        {
            if (string.IsNullOrWhiteSpace(target))
            {
                Console.Error.WriteLine("usage: --apply-update --target <path> [--wait-pid <pid>] [--reopen-ui]");
                return 1;
            }

            target = Path.GetFullPath(target);
            if (string.Equals(target, Path.GetFullPath(ExecutablePath), StringComparison.OrdinalIgnoreCase))
            {
                MessageBox.Show(
                    "更新目标不能是当前正在运行的程序。",
                    "Fenxiang 更新",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                return 1;
            }

            if (waitPid > 0)
            {
                try
                {
                    using var oldProc = Process.GetProcessById(waitPid);
                    oldProc.WaitForExit(5000);
                }
                catch (ArgumentException)
                {
                    // The old UI process has already exited.
                }
                catch (InvalidOperationException)
                {
                    // The old UI process has already exited.
                }
            }

            bool wasInstalled = false;
            try
            {
                wasInstalled = ServiceInstaller.QueryState() != ServiceState.NotInstalled;
            }
            catch
            {
                // A restricted SCM query means we cannot tell; assume not installed.
            }

            if (wasInstalled)
            {
                ServiceInstaller.StopIfRunning();
                Thread.Sleep(500);
            }

            var targetDir = Path.GetDirectoryName(target);
            if (!string.IsNullOrEmpty(targetDir))
                Directory.CreateDirectory(targetDir);

            var stagedPath = target + ".new.tmp";
            var backupPath = target + ".bak";

            var attempt = 0;
            while (true)
            {
                attempt++;
                try
                {
                    File.Copy(ExecutablePath, stagedPath, overwrite: true);

                    if (File.Exists(target))
                    {
                        if (File.Exists(backupPath))
                            File.Delete(backupPath);
                        File.Move(target, backupPath, overwrite: true);
                    }

                    File.Move(stagedPath, target, overwrite: true);
                    break;
                }
                catch
                {
                    try
                    {
                        if (File.Exists(backupPath))
                            File.Move(backupPath, target, overwrite: true);
                    }
                    catch
                    {
                        // Rollback is best effort.
                    }

                    try
                    {
                        if (File.Exists(stagedPath))
                            File.Delete(stagedPath);
                    }
                    catch
                    {
                    }

                    if (attempt >= 15)
                        throw;

                    Thread.Sleep(300);
                }
            }

            try
            {
                if (File.Exists(backupPath))
                    File.Delete(backupPath);
            }
            catch
            {
            }

            if (wasInstalled)
                ServiceInstaller.InstallAndStart(target, restartIfRunning: true);

            try
            {
                ContextMenuManager.CreateWindows().Apply(true, target);
            }
            catch
            {
            }

            WriteServiceLog("update_applied_ok");

            if (reopenUi)
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = target,
                    Arguments = "--updated",
                    UseShellExecute = true,
                });
            }

            return 0;
        }
        catch (Exception ex)
        {
            WriteServiceLog("update_apply_failed:" + ex.GetType().Name);
            MessageBox.Show(
                "更新安装失败：" + ex.Message,
                "Fenxiang 更新",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
            return 1;
        }
    }

    private static int RunMigrateService(string[] args)
    {
        var reopenUi = false;
        for (var i = 1; i < args.Length; i++)
        {
            if (string.Equals(args[i], "--reopen-ui", StringComparison.Ordinal))
                reopenUi = true;
        }

        if (!IsAdministrator())
            return RelaunchElevated(args);

        try
        {
            ServiceInstaller.InstallAndStart(ExecutablePath, restartIfRunning: true);

            try
            {
                ContextMenuManager.CreateWindows().Apply(true, ExecutablePath);
            }
            catch
            {
            }

            WriteServiceLog("service_migrate_ok");

            if (reopenUi)
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = ExecutablePath,
                    Arguments = "--updated",
                    UseShellExecute = true,
                });
            }

            return 0;
        }
        catch (Exception ex)
        {
            WriteServiceLog("service_migrate_failed:" + ex.GetType().Name);
            MessageBox.Show(
                "服务迁移失败：" + ex.Message,
                "Fenxiang",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
            return 1;
        }
    }

    private static string GetDisplayVersion()
    {
        var info = typeof(Program).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            var plus = info.IndexOf('+');
            return "v" + (plus >= 0 ? info[..plus] : info).TrimStart('v', 'V');
        }

        var version = typeof(Program).Assembly.GetName().Version;
        return version is not null
            ? $"v{version.Major}.{version.Minor}.{version.Build}"
            : "v0.0.0";
    }

    private static void TryCleanupUpdateTempDirectory()
    {
        try
        {
            var tempDir = Path.Combine(Path.GetTempPath(), "FenxiangUpdate");
            if (!Directory.Exists(tempDir))
                return;

            var currentExe = Path.GetFullPath(ExecutablePath);
            foreach (var file in Directory.EnumerateFiles(tempDir))
            {
                try
                {
                    if (string.Equals(Path.GetFullPath(file), currentExe, StringComparison.OrdinalIgnoreCase))
                        continue;

                    File.Delete(file);
                }
                catch
                {
                    // A locked or missing file must not abort the tray startup.
                }
            }
        }
        catch
        {
            // Best effort only.
        }
    }

    /// <summary>
    /// One-shot Session-0 -> Session-1 desktop toast (D-023): shows <c>--title</c>,
    /// <c>--body</c> and an optional <c>--open</c> target from the current user's
    /// interactive session, then exits. No tray icon and no resident UI process.
    /// </summary>
    private static int RunProbeBt(string[] args)
    {
        if (!IsAdministrator())
            return RelaunchElevated(args);

        var report = BluetoothVendorProbe.RunReadOnlyProbe();
        try
        {
            var dataDir = SharedDataPaths.DefaultProgramDataDir();
            Directory.CreateDirectory(dataDir);
            File.WriteAllText(Path.Combine(dataDir, "probe-bt.txt"), report);
        }
        catch
        {
            // Best effort.
        }

        Console.WriteLine(report);
        if (!HasSwitch(args, "--quiet"))
        {
            MessageBox.Show(
                report + "\n(已同步保存到 C:\\ProgramData\\Fenxiang\\probe-bt.txt)",
                "Fenxiang 蓝牙只读探测结果",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }

        return 0;
    }

    /// <summary>
    /// Read-only LAN discovery probe: enumerates the physical IPv4 interfaces,
    /// announces this machine over CoAP for a bounded number of seconds, and
    /// prints every peer as it is discovered. No elevation is required.
    /// </summary>
    private static int RunProbeLan(string[] args)
    {
        var seconds = 12;
        for (var i = 0; i + 1 < args.Length; i++)
        {
            if (string.Equals(args[i], "--seconds", StringComparison.Ordinal) &&
                int.TryParse(
                    args[i + 1],
                    NumberStyles.Integer,
                    CultureInfo.InvariantCulture,
                    out var parsed) &&
                parsed is > 0 and <= 600)
            {
                seconds = parsed;
            }
        }

        var interfaces = LanSubnetEnumerator.GetPhysicalLanInterfaces();
        var deviceName = ResolveProbeLanDeviceName();
        var deviceId = "probe-" + Guid.NewGuid().ToString("N")[..12];

        Console.WriteLine("LAN CoAP probe");
        Console.WriteLine("  device id  : " + deviceId);
        Console.WriteLine("  device name: " + MaskForProbe(deviceName));
        Console.WriteLine("  interfaces : " + interfaces.Count);
        foreach (var networkInterface in interfaces)
        {
            Console.WriteLine(
                "    " + networkInterface.Name +
                " | " + networkInterface.LocalAddress +
                " | mask " + networkInterface.SubnetMask +
                " | broadcast " + networkInterface.BroadcastAddress);
        }

        using var service = new LanCoapDiscoveryService(deviceId, deviceName);
        var sync = new object();
        var reported = new HashSet<string>(StringComparer.Ordinal);
        var observed = new List<LanDiscoveredPeer>();
        var startError = string.Empty;

        service.PeersChanged += (_, _) =>
        {
            List<LanDiscoveredPeer> fresh;
            lock (sync)
            {
                fresh = service.GetPeersSnapshot()
                    .Where(peer => reported.Add(peer.DeviceId))
                    .ToList();
                observed.AddRange(fresh);
            }

            foreach (var peer in fresh)
                Console.WriteLine(FormatProbeLanPeer(peer));
        };

        try
        {
            service.Start();
            Console.WriteLine($"  probing for {seconds}s ...");
        }
        catch (Exception ex)
        {
            startError = ex.GetType().Name + ": " + ex.Message;
            Console.WriteLine("  start failed: " + startError);
        }

        if (startError.Length == 0)
            Thread.Sleep(TimeSpan.FromSeconds(seconds));

        service.Stop();

        List<LanDiscoveredPeer> peers;
        lock (sync)
        {
            foreach (var peer in service.GetPeersSnapshot())
            {
                if (!reported.Add(peer.DeviceId))
                    continue;

                observed.Add(peer);
                Console.WriteLine(FormatProbeLanPeer(peer));
            }

            peers = observed.OrderByDescending(peer => peer.LastSeenUtc).ToList();
        }

        var report = new StringBuilder();
        report.AppendLine("Fenxiang LAN CoAP probe");
        report.AppendLine("generated_utc: " + DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
        report.AppendLine("duration_seconds: " + seconds);
        report.AppendLine("device_id: " + deviceId);
        report.AppendLine("device_name: " + MaskForProbe(deviceName));
        if (startError.Length > 0)
            report.AppendLine("error: " + startError);

        report.AppendLine("interfaces: " + interfaces.Count);
        foreach (var networkInterface in interfaces)
        {
            report.AppendLine(
                "  " + networkInterface.Name +
                " ip=" + networkInterface.LocalAddress +
                " mask=" + networkInterface.SubnetMask +
                " broadcast=" + networkInterface.BroadcastAddress);
        }

        report.AppendLine("peers: " + peers.Count);
        foreach (var peer in peers)
        {
            report.AppendLine(
                "  name=" + MaskForProbe(peer.DeviceName) +
                " type=" + peer.DeviceType +
                " ip=" + peer.WlanIp +
                " port=" + peer.Port +
                " capability=" + peer.CapabilityBits +
                " last_seen_utc=" + peer.LastSeenUtc.ToString("O", CultureInfo.InvariantCulture));
        }

        Console.WriteLine();
        Console.Write(report.ToString());

        try
        {
            var dataDir = SharedDataPaths.DefaultProgramDataDir();
            Directory.CreateDirectory(dataDir);
            var reportPath = Path.Combine(dataDir, "probe-lan.txt");
            File.WriteAllText(reportPath, report.ToString());
            Console.WriteLine("report saved: " + reportPath);
        }
        catch
        {
            // Best effort only; an inaccessible ProgramData must not fail the probe.
        }

        return 0;
    }

    private static int RunProbeP2pGc(string[] args)
    {
        var mode = "send";
        var variant = 0;
        var seconds = 30;
        string? auth3Path = null;

        try
        {
            for (var i = 1; i < args.Length; i++)
            {
                var arg = args[i];
                switch (arg)
                {
                    case "--mode":
                        if (i + 1 >= args.Length)
                        {
                            Console.Error.WriteLine("missing value for --mode");
                            return 2;
                        }

                        mode = args[++i];
                        if (!string.Equals(mode, "send", StringComparison.Ordinal) &&
                            !string.Equals(mode, "recv", StringComparison.Ordinal))
                        {
                            Console.Error.WriteLine("invalid --mode (expected send or recv)");
                            return 2;
                        }

                        break;

                    case "--variant":
                        if (i + 1 >= args.Length ||
                            !int.TryParse(
                                args[i + 1],
                                NumberStyles.Integer,
                                CultureInfo.InvariantCulture,
                                out variant) ||
                            variant is < 0 or > 7)
                        {
                            Console.Error.WriteLine("invalid --variant (expected 0..7)");
                            return 2;
                        }

                        i++;
                        break;

                    case "--seconds":
                        if (i + 1 >= args.Length ||
                            !int.TryParse(
                                args[i + 1],
                                NumberStyles.Integer,
                                CultureInfo.InvariantCulture,
                                out seconds) ||
                            seconds is < 5 or > 120)
                        {
                            Console.Error.WriteLine("invalid --seconds (expected 5..120)");
                            return 2;
                        }

                        i++;
                        break;

                    case "--auth3":
                        if (i + 1 >= args.Length)
                        {
                            Console.Error.WriteLine("missing value for --auth3");
                            return 2;
                        }

                        auth3Path = args[++i];
                        break;

                    default:
                        if (arg.StartsWith("--", StringComparison.Ordinal))
                        {
                            Console.Error.WriteLine("unknown option: " + arg);
                            return 2;
                        }

                        break;
                }
            }

            var programDataDir = SharedDataPaths.DefaultProgramDataDir();
            var sharedConfig = new AppConfigStore(programDataDir).Load();
            AppConfig config;
            string? dataDir;

            if (!string.IsNullOrWhiteSpace(sharedConfig.Auth3KeyPath) &&
                File.Exists(sharedConfig.Auth3KeyPath))
            {
                config = sharedConfig;
                dataDir = programDataDir;
            }
            else
            {
                var userConfig = new AppConfigStore().Load();
                if (!string.IsNullOrWhiteSpace(userConfig.Auth3KeyPath) &&
                    File.Exists(userConfig.Auth3KeyPath))
                {
                    config = userConfig;
                    dataDir = null;
                }
                else
                {
                    config = sharedConfig;
                    dataDir = Directory.Exists(
                        SharedDataPaths.KeysDirectory(programDataDir))
                        ? programDataDir
                        : null;
                }
            }

            if (!string.IsNullOrWhiteSpace(auth3Path))
            {
                if (!File.Exists(auth3Path))
                {
                    Console.Error.WriteLine("auth3 key file not found");
                    return 2;
                }

                config.Auth3KeyPath = auth3Path;
            }

            if (string.IsNullOrWhiteSpace(config.Auth3KeyPath) ||
                !File.Exists(config.Auth3KeyPath))
            {
                Console.Error.WriteLine("missing Auth3 key file (use --auth3 <path>)");
                return 2;
            }

            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, eventArgs) =>
            {
                eventArgs.Cancel = true;
                cts.Cancel();
            };

            return P2pGcProbe.RunAsync(
                    config,
                    dataDir,
                    mode,
                    variant,
                    seconds,
                    Console.Out,
                    cts.Token)
                .GetAwaiter()
                .GetResult();
        }
        catch (OperationCanceledException)
        {
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("probe_err: " + ex.GetType().Name + ": " + ex.Message);
            return 1;
        }
    }

    private static string ResolveProbeLanDeviceName()
    {
        try
        {
            var config = new AppConfigStore(SharedDataPaths.DefaultProgramDataDir()).Load();
            if (!string.IsNullOrWhiteSpace(config.DeviceName))
                return AppConfig.SanitizeDeviceName(config.DeviceName);
        }
        catch
        {
            // Fall back to the machine name.
        }

        return Environment.MachineName;
    }

    private static string FormatProbeLanPeer(LanDiscoveredPeer peer)
        => "  + name=" + MaskForProbe(peer.DeviceName) +
           " type=" + peer.DeviceType +
           " ip=" + peer.WlanIp +
           " port=" + peer.Port +
           " capability=" + peer.CapabilityBits;

    /// <summary>
    /// Keeps a short recognizable prefix/suffix and masks the middle so probe
    /// output can be shared without exposing a full device name.
    /// </summary>
    private static string MaskForProbe(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "(unknown)";

        var cleaned = new StringBuilder(value.Length);
        foreach (var ch in value.Trim())
        {
            if (!char.IsControl(ch))
                cleaned.Append(ch);
        }

        var text = cleaned.ToString();
        if (text.Length == 0)
            return "(unknown)";
        if (text.Length <= 4)
            return text[..1] + "***";

        return text[..2] + "***" + text[^2..];
    }

    private static int RunImportDir(string[] args)
    {
        string? directoryPath = null;
        string? dataDir = null;
        for (var i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], "--import-dir", StringComparison.Ordinal) && i + 1 < args.Length)
            {
                directoryPath = args[++i];
            }
            else if (string.Equals(args[i], "--data-dir", StringComparison.Ordinal) && i + 1 < args.Length)
            {
                dataDir = args[++i];
            }
        }

        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            Console.Error.WriteLine("usage: fenxiang --import-dir <directoryPath> [--data-dir <appDataDir>]");
            return 1;
        }

        try
        {
            var resolvedDataDir = string.IsNullOrWhiteSpace(dataDir)
                ? SharedDataPaths.DefaultProgramDataDir()
                : Path.GetFullPath(dataDir);
            Directory.CreateDirectory(resolvedDataDir);

            var destination = LocalKeyExtractor.ImportFromDirectory(directoryPath, resolvedDataDir);
            var store = new AppConfigStore(resolvedDataDir);
            var config = store.Load();
            config.Auth3KeyPath = destination;
            store.Save(config);

            // Best-effort notify running background service if IPC is active.
            try
            {
                var ipcPath = SharedDataPaths.IpcPath(resolvedDataDir);
                ServiceIpcClient.TrySendAsync(
                        ipcPath,
                        new ServiceIpcRequest { Command = "reload" },
                        2000,
                        CancellationToken.None)
                    .GetAwaiter()
                    .GetResult();
            }
            catch
            {
                // Service may not be running yet; saved config will be loaded on next start.
            }

            Console.WriteLine(destination);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"import-dir failed: {ex.Message}");
            return 1;
        }
    }

    private static int RunNotify(string[] args)
    {
        static string GetOption(string[] values, string name)
        {
            for (var i = 0; i < values.Length - 1; i++)
            {
                if (string.Equals(values[i], name, StringComparison.Ordinal))
                    return values[i + 1];
            }

            return string.Empty;
        }

        var title = GetOption(args, "--title");
        var body = GetOption(args, "--body");
        var openDir = GetOption(args, "--open");

        if (string.IsNullOrEmpty(title) && string.IsNullOrEmpty(body))
            return 0;

        Application.SetHighDpiMode(HighDpiMode.SystemAware);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        Icon? appIcon = null;
        try
        {
            try
            {
                using var stream = typeof(Program).Assembly
                    .GetManifestResourceStream("Fenxiang.App.Assets.app.ico");
                if (stream is not null)
                    appIcon = new Icon(stream);
            }
            catch
            {
                appIcon = null;
            }

            // Clone the shared system icon so the finally block can dispose
            // every icon this process owns without touching the static one.
            appIcon ??= (Icon)SystemIcons.Application.Clone();

            using var context = new ApplicationContext();
            using var icon = new NotifyIcon
            {
                Icon = appIcon,
                Text = "Fenxiang",
                Visible = true,
            };
            using var closeTimer = new System.Windows.Forms.Timer { Interval = 6500 };

            var closed = 0;
            void CloseNotification()
            {
                if (Interlocked.Exchange(ref closed, 1) != 0)
                    return;

                try
                {
                    closeTimer.Stop();
                    icon.Visible = false;
                    icon.Dispose();
                }
                finally
                {
                    Application.ExitThread();
                }
            }

            icon.BalloonTipClicked += (_, _) =>
            {
                try
                {
                    if (!string.IsNullOrWhiteSpace(openDir) &&
                        (Directory.Exists(openDir) || File.Exists(openDir)))
                    {
                        Process.Start(new ProcessStartInfo
                        {
                            FileName = openDir,
                            UseShellExecute = true,
                        });
                    }
                }
                catch
                {
                    // Opening the target is best effort; the balloon still closes.
                }
                finally
                {
                    CloseNotification();
                }
            };
            icon.BalloonTipClosed += (_, _) => CloseNotification();
            closeTimer.Tick += (_, _) => CloseNotification();
            closeTimer.Start();

            icon.ShowBalloonTip(
                5000,
                string.IsNullOrWhiteSpace(title) ? "Fenxiang" : title,
                body,
                ToolTipIcon.Info);

            Application.Run(context);
        }
        catch
        {
            // If the tray balloon path cannot start, keep the existing custom
            // popup as a best-effort fallback instead of failing silently.
            using var popup = new ToastPopupForm(title, body, openDir);
            Application.Run(popup);
        }
        finally
        {
            appIcon?.Dispose();
        }

        return 0;
    }

    /// <summary>
    /// D-022 zero-extra-click first-run path. Runs elevated (directly when the
    /// launcher is already administrator, otherwise through the single
    /// <c>--auto-setup</c> UAC relaunch): creates/migrates the shared data,
    /// installs and starts the auto-start <c>FenxiangService</c>, waits
    /// briefly for it to answer, then enters the tray. A failed service
    /// install/start falls back to the standalone tray instead of aborting.
    /// </summary>
    private static int RunAutoSetup(string[] args)
    {
        if (!IsAdministrator())
            return RelaunchElevated(args);

        try
        {
            var dataDir = SharedDataPaths.EnsureCreated();
            SharedDataPaths.MigrateFromUserDataIfNeeded(
                SharedDataPaths.DefaultUserDataDir(), dataDir);
        }
        catch (Exception ex)
        {
            WriteServiceLog("auto_setup_migrate_failed:" + ex.GetType().Name);
        }

        var serviceReady = false;
        try
        {
            ServiceInstaller.InstallAndStart(ExecutablePath);

            // Give the SCM/service host a brief moment to bind its loopback
            // IPC. 1500 ms is enough on a normal machine and still keeps the
            // first-run transition snappy.
            var deadline = Environment.TickCount64 + 1500;
            while (true)
            {
                if (IsBackgroundServiceAvailable())
                {
                    serviceReady = true;
                    break;
                }

                if (Environment.TickCount64 >= deadline)
                    break;

                Thread.Sleep(150);
            }
        }
        catch (Exception ex)
        {
            WriteServiceLog("auto_setup_service_failed:" + ex.GetType().Name);
        }

        if (!serviceReady)
            serviceReady = IsBackgroundServiceAvailable();

        StartupLog.Write(serviceReady
            ? "auto_setup_service_ready"
            : "auto_setup_standalone_fallback");
        return RunTray(shellSendPaths: null, serviceMode: serviceReady);
    }

    private static bool IsBackgroundServiceAvailable()
    {
        try
        {
            ServiceState state = ServiceInstaller.QueryState();
            if (state is ServiceState.Running or ServiceState.StartPending)
                return true;
        }
        catch
        {
            // A restricted SCM query falls through to the descriptor probe.
        }

        try
        {
            var response = ServiceIpcClient.TrySendAsync(
                    SharedDataPaths.IpcPath(SharedDataPaths.DefaultProgramDataDir()),
                    new ServiceIpcRequest { Command = "status" },
                    500,
                    CancellationToken.None)
                .GetAwaiter()
                .GetResult();
            return response?.Ok == true;
        }
        catch
        {
            return false;
        }
    }

    private static void WriteServiceLog(string eventTag)
    {
        try
        {
            var path = SharedDataPaths.ServiceLogPath(
                SharedDataPaths.DefaultProgramDataDir());
            var directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);

            var line = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture)
                       + " " + eventTag + Environment.NewLine;
            File.AppendAllText(path, line);
        }
        catch
        {
            // Diagnostics must never mask the original failure.
        }
    }

    /// <summary>
    /// Explorer context-menu entry: first try the running service over loopback
    /// IPC (zero UAC), then the standalone tray pipe, and only then fall back to
    /// an elevated tray launch.
    /// </summary>
    private static int RunShellSend(string[] args)
    {
        List<string> paths = args
            .Skip(1)
            .Where(static arg => arg.Length > 0 &&
                                 !arg.StartsWith("--", StringComparison.Ordinal))
            .ToList();
        if (paths.Count == 0)
            return 2;

        var serviceResponse = ServiceIpcClient.TrySendAsync(
                SharedDataPaths.IpcPath(SharedDataPaths.DefaultProgramDataDir()),
                new ServiceIpcRequest
                {
                    Command = "enqueue_send",
                    Files = paths,
                },
                800,
                CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        if (serviceResponse?.Ok == true)
        {
            StartupLog.Write("shell_send_service_ok");
            return 0;
        }

        if (ShellSendPipe.TryDeliver(paths, 800))
            return 0;

        StartupLog.Write("shell_send_pipe_fallback");
        if (!IsAdministrator())
            return RelaunchElevated(args);

        return RunTray(paths);
    }

    private static int RunTray(
        IReadOnlyList<string>? shellSendPaths, bool serviceMode = false, string? startupHint = null)
    {
        TryCleanupUpdateTempDirectory();

        Mutex? mutex = null;
        var createdNew = true;
        try
        {
            mutex = new Mutex(true, MutexName, out createdNew);
        }
        catch (UnauthorizedAccessException)
        {
            // A restricted desktop cannot create the local mutex; starting the
            // tray is still preferable to failing closed here.
            createdNew = true;
        }
        catch (IOException)
        {
            createdNew = true;
        }

        if (!createdNew)
        {
            mutex?.Dispose();
            if (shellSendPaths is not null)
            {
                // The tray may still be finishing its pipe startup.
                _ = ShellSendPipe.TryDeliver(shellSendPaths, 2000);
                return 0;
            }

            MessageBox.Show(
                "Fenxiang 已在运行。",
                "Fenxiang",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return 0;
        }

        Application.SetHighDpiMode(HighDpiMode.SystemAware);
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += OnThreadException;
        AppDomain.CurrentDomain.UnhandledException += OnUnhandledException;
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        using var mainForm = new StatusSettingsForm(shellSendPaths, serviceMode, startupHint);
        Application.Run(mainForm);
        GC.KeepAlive(mutex);
        mutex?.Dispose();
        return 0;
    }

    private static void OnThreadException(
        object? sender, ThreadExceptionEventArgs e)
    {
        StartupLog.Write("unhandled:" + e.Exception.GetType().Name);
    }

    private static void OnUnhandledException(
        object? sender, UnhandledExceptionEventArgs e)
    {
        var name = e.ExceptionObject is Exception exception
            ? exception.GetType().Name
            : "unknown";
        StartupLog.Write("unhandled:" + name);
    }

    // ---- CLI -------------------------------------------------------------

    private static async Task<int> RunCliAsync(string[] args)
    {
        var command = args[0];
        if (!string.Equals(command, "--discover", StringComparison.Ordinal) &&
            !string.Equals(command, "--send", StringComparison.Ordinal))
        {
            Console.Error.WriteLine(
                "usage: --discover [options] | --send <file...> [options]");
            return 2;
        }

        var store = new AppConfigStore();
        AppConfig config = store.Load();
        string? outPath = null;
        string? auth3Path = null;
        var scanTimeoutMs = 8000;
        var acceptTimeoutSeconds = 0;
        var files = new List<string>();

        for (var index = 1; index < args.Length; index++)
        {
            var arg = args[index];
            switch (arg)
            {
                case "--auth3":
                    if (index + 1 >= args.Length)
                        return 2;
                    auth3Path = args[++index];
                    break;
                case "--out":
                    if (index + 1 >= args.Length)
                        return 2;
                    outPath = args[++index];
                    break;
                case "--scan-timeout-ms":
                    if (index + 1 >= args.Length ||
                        !int.TryParse(args[index + 1], out scanTimeoutMs) ||
                        scanTimeoutMs <= 0)
                    {
                        return 2;
                    }

                    index++;
                    break;
                case "--accept-timeout-s":
                    if (index + 1 >= args.Length ||
                        !int.TryParse(args[index + 1], out acceptTimeoutSeconds) ||
                        acceptTimeoutSeconds < 0)
                    {
                        return 2;
                    }

                    index++;
                    break;
                default:
                    if (arg.StartsWith("--", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine("unknown option: " + arg);
                        return 2;
                    }

                    files.Add(arg);
                    break;
            }
        }

        if (!string.IsNullOrWhiteSpace(auth3Path))
        {
            if (!File.Exists(auth3Path))
            {
                Console.Error.WriteLine("auth3 key file not found");
                return 2;
            }

            config.Auth3KeyPath = auth3Path;
        }

        if (string.IsNullOrWhiteSpace(config.Auth3KeyPath) ||
            !File.Exists(config.Auth3KeyPath))
        {
            Console.Error.WriteLine("missing Auth3 key file (use --auth3 <path>)");
            return 2;
        }

        if (string.Equals(command, "--discover", StringComparison.Ordinal))
        {
            var engine = new ShareSendEngine();
            IReadOnlyList<Fenxiang.Radio.DiscoveredShareDevice> devices =
                await engine
                    .DiscoverAsync(
                        config,
                        TimeSpan.FromMilliseconds(scanTimeoutMs),
                        CancellationToken.None)
                    .ConfigureAwait(false);
            var payload = new
            {
                targetCount = devices.Count(
                    static device => device.HasFe35),
                devices = devices.Select(static device => new
                {
                    summaryHex = device.SummaryHex,
                    deviceName = device.DeviceName,
                    hasFe35 = device.HasFe35,
                    bestRssiDbm = device.BestRssiDbm,
                    seenCount = device.SeenCount,
                }).ToList(),
            };
            return WriteJson(payload, outPath) ? 0 : 1;
        }

        if (files.Count == 0)
        {
            Console.Error.WriteLine("--send requires at least one file");
            return 2;
        }

        using var cts = new CancellationTokenSource();
        if (acceptTimeoutSeconds > 0)
            cts.CancelAfter(TimeSpan.FromSeconds(acceptTimeoutSeconds));

        var sender = new ShareSendEngine();
        SendResult result = await sender
            .SendFilesAsync(
                config,
                files,
                explicitTarget: null,
                onStatus: status => Console.WriteLine(status),
                cts.Token)
            .ConfigureAwait(false);

        var sendPayload = new
        {
            ok = result.Ok,
            targetSummaryHex = result.TargetSummaryHex,
            fileCount = result.FileCount,
            totalBytes = result.TotalBytes,
            dfilePercent100 = result.DfilePercent100,
            stage = result.Stage,
            errorCode = result.ErrorCode,
        };
        return WriteJson(sendPayload, outPath) && result.Ok ? 0 : 1;
    }

    private static bool WriteJson<T>(T payload, string? outPath)
    {
        var json = JsonSerializer.Serialize(payload, JsonOptions);
        if (string.IsNullOrWhiteSpace(outPath))
        {
            Console.WriteLine(json);
            return true;
        }

        try
        {
            var fullPath = Path.GetFullPath(outPath);
            var directory = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);
            File.WriteAllText(fullPath, json);
            Console.WriteLine(fullPath);
            return true;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("output failed: " + ex.GetType().Name);
            return false;
        }
    }
}
