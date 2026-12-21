using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Fenxiang.App.Service;

/// <summary>Coarse service state exposed by <see cref="ServiceInstaller.QueryState"/>.</summary>
public enum ServiceState
{
    /// <summary>The service key does not exist in the SCM database.</summary>
    NotInstalled = 0,

    /// <summary>Installed but not running.</summary>
    Stopped = 1,

    /// <summary>Fully running.</summary>
    Running = 2,

    /// <summary>A start is in progress.</summary>
    StartPending = 3,

    /// <summary>A stop is in progress.</summary>
    StopPending = 4,
}

/// <summary>
/// Installs, starts, stops and removes <c>FenxiangService</c> using only
/// <c>advapi32.dll</c> SCM APIs. No external NuGet package (for example
/// <c>System.ServiceProcess.ServiceController</c>) is referenced.
///
/// The installer must run elevated (LocalSystem account, auto-start,
/// <c>SERVICE_WIN32_OWN_PROCESS</c>); <see cref="QueryState"/> is deliberately
/// read-only and works with <c>SC_MANAGER_CONNECT</c> +
/// <c>SERVICE_QUERY_STATUS</c> from a standard user.
/// </summary>
public static class ServiceInstaller
{
    /// <summary>Service key name registered with the SCM.</summary>
    public const string ServiceName = "FenxiangService";

    /// <summary>Localized display name shown by the Services console.</summary>
    public const string DisplayName = "Fenxiang Background Service";

    /// <summary>Account the service runs under.</summary>
    public const string AccountName = "LocalSystem";

    /// <summary>Command-line switch that starts the process in service mode.</summary>
    public const string ServiceArgument = "--service";

    private const uint ScManagerConnect = 0x0001;
    private const uint ScManagerCreateService = 0x0002;

    private const uint ServiceQueryStatus = 0x0004;
    private const uint ServiceChangeConfig = 0x0002;
    private const uint ServiceStart = 0x0010;
    private const uint ServiceStop = 0x0020;

    private const uint ServiceQueryConfig = 0x0001;

    private const uint ServiceWin32OwnProcess = 0x00000010;
    private const uint ServiceAutoStart = 0x00000002;
    private const uint ServiceErrorNormal = 0x00000001;

    private const uint ServiceControlStop = 0x00000001;

    private const uint ServiceStopped = 0x00000001;
    private const uint ServiceStartPending = 0x00000002;
    private const uint ServiceStopPending = 0x00000003;
    private const uint ServiceRunning = 0x00000004;
    private const uint ServiceContinuePending = 0x00000005;
    private const uint ServicePausePending = 0x00000006;
    private const uint ServicePaused = 0x00000007;

    private const uint ScStatusProcessInfo = 0;

    private const int ErrorServiceAlreadyRunning = 1056;
    private const int ErrorServiceDoesNotExist = 1060;
    private const int ErrorServiceCannotAcceptControl = 1061;
    private const int ErrorServiceNotActive = 1062;
    private const int ErrorServiceMarkedForDelete = 1072;

    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Creates or updates <c>FenxiangService</c> so it runs the supplied
    /// exe as <c>"&lt;exePath&gt;" --service</c>, then starts it when it is not
    /// already running. Existing services are reconfigured in place.
    /// </summary>
    /// <exception cref="FileNotFoundException">The exe path does not exist.</exception>
    /// <exception cref="Win32Exception">The SCM rejected the operation (for example, not elevated).</exception>
    public static void InstallAndStart(string exePath, bool restartIfRunning = false)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows services are only available on Windows.");

        var executablePath = NormalizeExecutablePath(exePath);
        var binaryPath = "\"" + executablePath + "\" " + ServiceArgument;

        using var scm = OpenScm(ScManagerConnect | ScManagerCreateService);

        var existing = OpenServiceW(
            scm.Value,
            ServiceName,
            ServiceChangeConfig | ServiceStart | ServiceStop | ServiceQueryStatus | ServiceQueryConfig);

        ServiceHandle service;
        if (existing == IntPtr.Zero)
        {
            var openError = Marshal.GetLastWin32Error();
            if (openError != ErrorServiceDoesNotExist)
            {
                throw new Win32Exception(
                    openError,
                    "Unable to open service '" + ServiceName + "'.");
            }

            var created = CreateServiceW(
                scm.Value,
                ServiceName,
                DisplayName,
                ServiceChangeConfig | ServiceStart | ServiceQueryStatus,
                ServiceWin32OwnProcess,
                ServiceAutoStart,
                ServiceErrorNormal,
                binaryPath,
                null,
                IntPtr.Zero,
                null,
                AccountName,
                null);

            if (created == IntPtr.Zero)
            {
                throw new Win32Exception(
                    Marshal.GetLastWin32Error(),
                    "Unable to create service '" + ServiceName + "'.");
            }

            service = new ServiceHandle(created);
        }
        else
        {
            service = new ServiceHandle(existing);

            string? existingPath = QueryBinaryPath(service.Value);
            bool pathChanged = !string.IsNullOrWhiteSpace(existingPath)
                && !string.Equals(existingPath, executablePath, StringComparison.OrdinalIgnoreCase);

            if (restartIfRunning || pathChanged)
            {
                StopAndWait(service.Value, StopTimeout);
            }

            if (!ChangeServiceConfigW(
                    service.Value,
                    ServiceWin32OwnProcess,
                    ServiceAutoStart,
                    ServiceErrorNormal,
                    binaryPath,
                    null,
                    IntPtr.Zero,
                    null,
                    AccountName,
                    null,
                    DisplayName))
            {
                throw new Win32Exception(
                    Marshal.GetLastWin32Error(),
                    "Unable to update service '" + ServiceName + "'.");
            }
        }

        _ = EnsureFirewallRules(executablePath);

        using (service)
        {
            if (!StartServiceW(service.Value, 0, IntPtr.Zero))
            {
                var startError = Marshal.GetLastWin32Error();
                if (startError != ErrorServiceAlreadyRunning)
                {
                    throw new Win32Exception(
                        startError,
                        "Unable to start service '" + ServiceName + "'.");
                }
            }
        }
    }

    /// <summary>
    /// Sends <c>SERVICE_CONTROL_STOP</c> (when needed), waits up to ten seconds
    /// for <c>SERVICE_STOPPED</c>, and then calls <c>DeleteService</c>. A
    /// missing service is treated as already uninstalled.
    /// </summary>
    /// <exception cref="TimeoutException">The service did not stop within ten seconds.</exception>
    /// <exception cref="Win32Exception">The SCM rejected the operation (for example, not elevated).</exception>
    public static void StopAndUninstall()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows services are only available on Windows.");

        using var scm = OpenScm(ScManagerConnect);

        var raw = OpenServiceW(scm.Value, ServiceName, ServiceStop | ServiceQueryStatus);
        if (raw == IntPtr.Zero)
        {
            var openError = Marshal.GetLastWin32Error();
            if (openError == ErrorServiceDoesNotExist)
                return;

            throw new Win32Exception(
                openError,
                "Unable to open service '" + ServiceName + "' for removal.");
        }

        using var service = new ServiceHandle(raw);

        StopAndWait(service.Value, StopTimeout);

        if (!DeleteService(service.Value))
        {
            var deleteError = Marshal.GetLastWin32Error();
            if (deleteError != ErrorServiceMarkedForDelete &&
                deleteError != ErrorServiceDoesNotExist)
            {
                throw new Win32Exception(
                    deleteError,
                    "Unable to delete service '" + ServiceName + "'.");
            }
        }

        RemoveFirewallRules();
    }

    private const string FirewallRuleName = "Fenxiang";
    private const string LanFirewallRuleName = "Fenxiang LAN 5684";

    public static bool EnsureFirewallRules(string executablePath)
    {
        if (!OperatingSystem.IsWindows()
            || string.IsNullOrWhiteSpace(executablePath)
            || !File.Exists(executablePath))
        {
            return false;
        }

        RemoveFirewallRules();
        bool addTcpApp = RunNetsh($"advfirewall firewall add rule name=\"{FirewallRuleName}\" dir=in action=allow program=\"{executablePath}\" enable=yes profile=any protocol=TCP");
        bool addUdpApp = RunNetsh($"advfirewall firewall add rule name=\"{FirewallRuleName}\" dir=in action=allow program=\"{executablePath}\" enable=yes profile=any protocol=UDP");
        bool addUdp5684 = RunNetsh($"advfirewall firewall add rule name=\"{LanFirewallRuleName}\" dir=in action=allow enable=yes profile=any protocol=UDP localport=5684");
        bool addTcp5684 = RunNetsh($"advfirewall firewall add rule name=\"{LanFirewallRuleName}\" dir=in action=allow enable=yes profile=any protocol=TCP localport=5684");
        return addTcpApp && addUdpApp && addUdp5684 && addTcp5684;
    }

    private static void RemoveFirewallRules()
    {
        RunNetsh($"advfirewall firewall delete rule name=\"{FirewallRuleName}\"");
        RunNetsh($"advfirewall firewall delete rule name=\"{LanFirewallRuleName}\"");
    }

    private static bool RunNetsh(string arguments)
    {
        try
        {
            var netshPath = Path.Combine(Environment.SystemDirectory, "netsh.exe");
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = netshPath,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            return process is not null && process.WaitForExit(5000) && process.ExitCode == 0;
        }
        catch
        {
            // Best effort: never block service installation/removal if firewall service is disabled.
            return false;
        }
    }

    /// <summary>
    /// Read-only service state query. Uses only <c>SC_MANAGER_CONNECT</c> and
    /// <c>SERVICE_QUERY_STATUS</c>, so it succeeds without elevation; a missing
    /// service returns <see cref="ServiceState.NotInstalled"/> instead of throwing.
    /// </summary>
    public static ServiceState QueryState()
    {
        if (!OperatingSystem.IsWindows())
            return ServiceState.NotInstalled;

        using var scm = OpenScm(ScManagerConnect);

        var raw = OpenServiceW(scm.Value, ServiceName, ServiceQueryStatus);
        if (raw == IntPtr.Zero)
        {
            var openError = Marshal.GetLastWin32Error();
            if (openError == ErrorServiceDoesNotExist)
                return ServiceState.NotInstalled;

            throw new Win32Exception(
                openError,
                "Unable to query service '" + ServiceName + "'.");
        }

        using var service = new ServiceHandle(raw);
        var status = QueryStatus(service.Value);

        return status.CurrentState switch
        {
            ServiceStopped => ServiceState.Stopped,
            ServiceStartPending => ServiceState.StartPending,
            ServiceStopPending => ServiceState.StopPending,
            ServiceRunning => ServiceState.Running,
            ServiceContinuePending => ServiceState.StartPending,
            ServicePausePending => ServiceState.StopPending,
            ServicePaused => ServiceState.Stopped,
            _ => ServiceState.Stopped,
        };
    }

    /// <summary>
    /// Reads the configured binary path of <c>FenxiangService</c> and returns
    /// its executable portion. Returns <c>null</c> on non-Windows, when the
    /// service is not installed, or when the SCM query fails.
    /// </summary>
    public static string? QueryBinaryPath()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        try
        {
            using var scm = OpenScm(ScManagerConnect);

            var raw = OpenServiceW(scm.Value, ServiceName, ServiceQueryConfig);
            if (raw == IntPtr.Zero)
            {
                var openError = Marshal.GetLastWin32Error();
                if (openError == ErrorServiceDoesNotExist)
                    return null;

                throw new Win32Exception(
                    openError,
                    "Unable to query service '" + ServiceName + "'.");
            }

            using var service = new ServiceHandle(raw);
            return QueryBinaryPath(service.Value);
        }
        catch
        {
            return null;
        }
    }

    private static string? QueryBinaryPath(IntPtr service)
    {
        uint needed = 0;
        _ = QueryServiceConfigW(service, IntPtr.Zero, 0, out needed);

        var buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!QueryServiceConfigW(service, buffer, needed, out _))
            {
                throw new Win32Exception(
                    Marshal.GetLastWin32Error(),
                    "QueryServiceConfigW failed for service '" + ServiceName + "'.");
            }

            var cfg = Marshal.PtrToStructure<QueryServiceConfigStruct>(buffer);
            return ParseExecutablePathFromBinaryPath(Marshal.PtrToStringUni(cfg.BinaryPathName));
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>
    /// Sends <c>SERVICE_CONTROL_STOP</c> to <c>FenxiangService</c> when it is
    /// running; a missing service is treated as already stopped.
    /// </summary>
    public static void StopIfRunning()
    {
        if (!OperatingSystem.IsWindows())
            return;

        using var scm = OpenScm(ScManagerConnect);

        var raw = OpenServiceW(scm.Value, ServiceName, ServiceStop | ServiceQueryStatus);
        if (raw == IntPtr.Zero)
        {
            var openError = Marshal.GetLastWin32Error();
            if (openError == ErrorServiceDoesNotExist)
                return;

            throw new Win32Exception(
                openError,
                "Unable to open service '" + ServiceName + "' to stop.");
        }

        using var service = new ServiceHandle(raw);
        StopAndWait(service.Value, StopTimeout);
    }

    /// <summary>
    /// Extracts the executable path from a service binary path string. A quoted
    /// path returns the content of the first pair of double quotes; an unquoted
    /// path returns the first whitespace-delimited token. Empty, blank or
    /// <c>""</c> inputs return <c>null</c>.
    /// </summary>
    internal static string? ParseExecutablePathFromBinaryPath(string? binaryPathName)
    {
        if (string.IsNullOrWhiteSpace(binaryPathName))
            return null;

        var trimmed = binaryPathName.TrimStart();
        string candidate;
        if (trimmed.StartsWith("\""))
        {
            var end = trimmed.IndexOf('\"', 1);
            candidate = end < 0 ? trimmed.Substring(1) : trimmed.Substring(1, end - 1);
        }
        else
        {
            var space = trimmed.IndexOfAny(new[] { ' ', '\t' });
            candidate = space < 0 ? trimmed : trimmed.Substring(0, space);
        }

        if (string.IsNullOrEmpty(candidate) || candidate == "\"\"")
            return null;

        try
        {
            return Path.GetFullPath(candidate);
        }
        catch
        {
            return candidate;
        }
    }

    private static void StopAndWait(IntPtr service, TimeSpan timeout)
    {
        var status = QueryStatus(service);
        if (status.CurrentState == ServiceStopped)
            return;

        var stopwatch = Stopwatch.StartNew();
        var controlSent = false;

        while (stopwatch.Elapsed < timeout)
        {
            status = QueryStatus(service);
            if (status.CurrentState == ServiceStopped)
                return;

            if (!controlSent && status.CurrentState != ServiceStopPending)
            {
                if (ControlService(service, ServiceControlStop, out _))
                {
                    controlSent = true;
                }
                else
                {
                    var controlError = Marshal.GetLastWin32Error();
                    if (controlError == ErrorServiceNotActive)
                        return; // Raced with a normal stop; already inactive.

                    if (controlError != ErrorServiceCannotAcceptControl)
                    {
                        throw new Win32Exception(
                            controlError,
                            "Unable to stop service '" + ServiceName + "'.");
                    }

                    // START_PENDING: the SCM does not accept a stop yet. Retry
                    // on the next poll until the ten-second budget expires.
                }
            }

            Thread.Sleep(100);
        }

        throw new TimeoutException(
            "Service '" + ServiceName + "' did not stop within "
            + timeout.TotalSeconds.ToString("0", System.Globalization.CultureInfo.InvariantCulture)
            + " seconds.");
    }

    private static ServiceStatusProcess QueryStatus(IntPtr service)
    {
        var size = Marshal.SizeOf<ServiceStatusProcess>();
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!QueryServiceStatusEx(
                    service,
                    ScStatusProcessInfo,
                    buffer,
                    (uint)size,
                    out _))
            {
                throw new Win32Exception(
                    Marshal.GetLastWin32Error(),
                    "QueryServiceStatusEx failed for service '" + ServiceName + "'.");
            }

            return Marshal.PtrToStructure<ServiceStatusProcess>(buffer);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static ServiceHandle OpenScm(uint access)
    {
        var handle = OpenSCManagerW(null, null, access);
        if (handle == IntPtr.Zero)
        {
            throw new Win32Exception(
                Marshal.GetLastWin32Error(),
                "OpenSCManagerW failed; administrator rights are required for service installation.");
        }

        return new ServiceHandle(handle);
    }

    private static string NormalizeExecutablePath(string exePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(exePath);

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(exePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException("The service executable path is not valid.", nameof(exePath), ex);
        }

        if (!File.Exists(fullPath))
            throw new FileNotFoundException("The service executable was not found.", fullPath);

        return fullPath;
    }

    private sealed class ServiceHandle : IDisposable
    {
        public ServiceHandle(IntPtr value)
            => Value = value;

        public IntPtr Value { get; }

        public void Dispose()
        {
            if (Value != IntPtr.Zero)
                _ = CloseServiceHandle(Value);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct QueryServiceConfigStruct
    {
        public uint ServiceType;
        public uint StartType;
        public uint ErrorControl;
        public IntPtr BinaryPathName;
        public IntPtr LoadOrderGroup;
        public uint TagId;
        public IntPtr Dependencies;
        public IntPtr ServiceStartName;
        public IntPtr DisplayName;
    }

    [DllImport(
        "advapi32.dll",
        EntryPoint = "OpenSCManagerW",
        CharSet = CharSet.Unicode,
        ExactSpelling = true,
        SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(
        string? machineName,
        string? databaseName,
        uint desiredAccess);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "CreateServiceW",
        CharSet = CharSet.Unicode,
        ExactSpelling = true,
        SetLastError = true)]
    private static extern IntPtr CreateServiceW(
        IntPtr scManager,
        string serviceName,
        string displayName,
        uint desiredAccess,
        uint serviceType,
        uint startType,
        uint errorControl,
        string binaryPathName,
        string? loadOrderGroup,
        IntPtr tagId,
        string? dependencies,
        string? serviceStartName,
        string? password);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "OpenServiceW",
        CharSet = CharSet.Unicode,
        ExactSpelling = true,
        SetLastError = true)]
    private static extern IntPtr OpenServiceW(
        IntPtr scManager,
        string serviceName,
        uint desiredAccess);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "ChangeServiceConfigW",
        CharSet = CharSet.Unicode,
        ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfigW(
        IntPtr service,
        uint serviceType,
        uint startType,
        uint errorControl,
        string? binaryPathName,
        string? loadOrderGroup,
        IntPtr tagId,
        string? dependencies,
        string? serviceStartName,
        string? password,
        string? displayName);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "StartServiceW",
        CharSet = CharSet.Unicode,
        ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceW(
        IntPtr service,
        uint argumentCount,
        IntPtr arguments);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "ControlService",
        ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ControlService(
        IntPtr service,
        uint control,
        out ServiceStatus status);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "DeleteService",
        ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteService(IntPtr service);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "QueryServiceStatusEx",
        ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        IntPtr service,
        uint infoLevel,
        IntPtr buffer,
        uint bufferSize,
        out uint bytesNeeded);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "QueryServiceConfigW",
        CharSet = CharSet.Unicode,
        ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfigW(
        IntPtr service,
        IntPtr buffer,
        uint bufferSize,
        out uint bytesNeeded);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "CloseServiceHandle",
        ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr service);
}
