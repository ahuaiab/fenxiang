using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Security.Principal;
using System.Text.Json;
using System.Windows.Forms;
using Fenxiang.App.Service;
using Fenxiang.App.Services;
using Fenxiang.App.UI;
using Fenxiang.Core.Auth;
using Fenxiang.Core.Config;
using Fenxiang.Core.Ipc;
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

        if (HasSwitch(args, "--notify"))
            return RunNotify(args);

        if (HasSwitch(args, "--import-dir"))
            return RunImportDir(args);

        if (HasSwitch(args, "--probe-bt"))
            return RunProbeBt(args);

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
        using var popup = new ToastPopupForm(title, body, openDir);
        Application.Run(popup);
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
        IReadOnlyList<string>? shellSendPaths, bool serviceMode = false)
    {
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
        using var mainForm = new StatusSettingsForm(shellSendPaths, serviceMode);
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
