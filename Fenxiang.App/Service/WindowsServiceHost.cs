using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Fenxiang.App.Service;

/// <summary>
/// Native Windows Service host built on three <c>advapi32.dll</c> entry points
/// only (<c>StartServiceCtrlDispatcherW</c>,
/// <c>RegisterServiceCtrlHandlerExW</c>, <c>SetServiceStatus</c>). No external
/// NuGet package (in particular no <c>Microsoft.Extensions.Hosting.WindowsServices</c>)
/// is involved, so the product stays a single self-contained exe.
///
/// Lifecycle:
/// <list type="number">
/// <item>SCM invokes <c>ServiceMain</c>; the host registers
/// <c>HandlerEx</c> and reports <c>SERVICE_START_PENDING</c>.</item>
/// <item>The host reports <c>SERVICE_RUNNING</c> and invokes the supplied
/// asynchronous loop with a <see cref="CancellationToken"/>.</item>
/// <item><c>SERVICE_CONTROL_STOP</c>/<c>SERVICE_CONTROL_SHUTDOWN</c> reports
/// <c>SERVICE_STOP_PENDING</c>, cancels the token, and the loop is awaited.
/// <c>SERVICE_STOPPED</c> is reported once the loop completes.</item>
/// </list>
///
/// The loop must honor cancellation; the host never abandons it silently.
/// </summary>
public sealed class WindowsServiceHost
{
    /// <summary>Service key name registered with the SCM.</summary>
    public const string ServiceName = ServiceInstaller.ServiceName;

    private const uint ServiceWin32OwnProcess = 0x00000010;

    private const uint ServiceStopped = 0x00000001;
    private const uint ServiceStartPending = 0x00000002;
    private const uint ServiceStopPending = 0x00000003;
    private const uint ServiceRunning = 0x00000004;

    private const uint ServiceAcceptStop = 0x00000001;
    private const uint ServiceAcceptShutdown = 0x00000004;

    private const uint ServiceControlStop = 0x00000001;
    private const uint ServiceControlInterrogate = 0x00000004;
    private const uint ServiceControlShutdown = 0x00000005;

    private const uint NoError = 0;
    private const uint ErrorCallNotImplemented = 120;
    private const uint ErrorServiceSpecificError = 1066;

    private const uint StartPendingWaitHintMs = 5_000;
    private const uint StopPendingWaitHintMs = 10_000;

    private readonly Func<CancellationToken, Task> _mainLoop;
    private readonly ServiceMainCallback _serviceMainCallback;
    private readonly HandlerExCallback _handlerExCallback;
    private readonly object _stateLock = new();

    private IntPtr _statusHandle;
    private CancellationTokenSource? _cancellation;
    private uint _currentState = ServiceStopped;
    private uint _checkpoint;
    private uint _win32ExitCode;
    private uint _serviceSpecificExitCode;
    private bool _stopRequested;

    /// <param name="mainLoop">
    /// Asynchronous service body. It is invoked once after
    /// <c>SERVICE_RUNNING</c> is reported and must return when
    /// <see cref="CancellationToken"/> is canceled.
    /// </param>
    public WindowsServiceHost(Func<CancellationToken, Task> mainLoop)
    {
        _mainLoop = mainLoop ?? throw new ArgumentNullException(nameof(mainLoop));

        // Keep the delegates alive for as long as the host is alive; the SCM
        // calls the unmanaged function pointers for the whole service lifetime.
        _serviceMainCallback = ServiceMain;
        _handlerExCallback = HandleControl;
    }

    /// <summary>One-shot convenience wrapper around <see cref="Run"/>.</summary>
    public static void Run(Func<CancellationToken, Task> mainLoop)
        => new WindowsServiceHost(mainLoop).Run();

    /// <summary>
    /// Blocks on <c>StartServiceCtrlDispatcherW</c> until the SCM stops the
    /// service. Throws <see cref="Win32Exception"/> when the process was not
    /// started by the SCM (for example, launched from a console).
    /// </summary>
    public void Run()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows services are only available on Windows.");

        var entrySize = Marshal.SizeOf<ServiceTableEntry>();
        var serviceName = Marshal.StringToHGlobalUni(ServiceName);
        var dispatchTable = Marshal.AllocHGlobal(entrySize * 2);
        try
        {
            var first = new ServiceTableEntry
            {
                ServiceName = serviceName,
                ServiceProc = Marshal.GetFunctionPointerForDelegate(_serviceMainCallback),
            };
            Marshal.StructureToPtr(first, dispatchTable, fDeleteOld: false);
            Marshal.StructureToPtr(
                default(ServiceTableEntry),
                IntPtr.Add(dispatchTable, entrySize),
                fDeleteOld: false);

            if (!StartServiceCtrlDispatcherW(dispatchTable))
            {
                var error = Marshal.GetLastWin32Error();
                throw new Win32Exception(
                    error,
                    "StartServiceCtrlDispatcherW failed; the process was not started by the Windows Service Control Manager.");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(dispatchTable);
            Marshal.FreeHGlobal(serviceName);
        }
    }

    private void ServiceMain(int argc, IntPtr argv)
    {
        _ = argc;
        _ = argv;

        CancellationTokenSource? cancellation = null;
        try
        {
            cancellation = new CancellationTokenSource();
            lock (_stateLock)
            {
                _cancellation = cancellation;
            }

            var statusHandle = RegisterServiceCtrlHandlerExW(
                ServiceName,
                _handlerExCallback,
                IntPtr.Zero);
            if (statusHandle == IntPtr.Zero)
                return; // No status channel: the SCM will surface the start failure.

            lock (_stateLock)
            {
                _statusHandle = statusHandle;
                _currentState = ServiceStartPending;
                _checkpoint = 1;
                ReportStatusLocked(ServiceStartPending, controlsAccepted: 0, checkpoint: 1, waitHint: StartPendingWaitHintMs);
            }

            var runLoop = false;
            lock (_stateLock)
            {
                if (!_stopRequested)
                {
                    _currentState = ServiceRunning;
                    _checkpoint = 0;
                    runLoop = true;
                    ReportStatusLocked(
                        ServiceRunning,
                        ServiceAcceptStop | ServiceAcceptShutdown,
                        checkpoint: 0,
                        waitHint: 0);
                }
            }

            if (runLoop)
            {
                try
                {
                    var loop = _mainLoop(cancellation.Token) ?? Task.CompletedTask;
                    loop.GetAwaiter().GetResult();
                }
                catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
                {
                    // Normal graceful stop.
                }
                catch (Exception)
                {
                    // Never leak exception details or crash the service process.
                    _win32ExitCode = ErrorServiceSpecificError;
                    _serviceSpecificExitCode = 1;
                }
            }
        }
        catch (Exception)
        {
            _win32ExitCode = ErrorServiceSpecificError;
            _serviceSpecificExitCode = 1;
        }
        finally
        {
            lock (_stateLock)
            {
                if (_statusHandle != IntPtr.Zero)
                {
                    _currentState = ServiceStopped;
                    _checkpoint = 0;
                    ReportStatusLocked(ServiceStopped, controlsAccepted: 0, checkpoint: 0, waitHint: 0);
                    _statusHandle = IntPtr.Zero;
                }
            }

            cancellation?.Dispose();
        }
    }

    private uint HandleControl(uint control, uint eventType, IntPtr eventData, IntPtr context)
    {
        _ = eventType;
        _ = eventData;
        _ = context;

        switch (control)
        {
            case ServiceControlStop:
            case ServiceControlShutdown:
            {
                CancellationTokenSource? cancellation;
                lock (_stateLock)
                {
                    if (_stopRequested || _currentState == ServiceStopped)
                        return NoError;

                    _stopRequested = true;
                    _currentState = ServiceStopPending;
                    _checkpoint = Math.Max(_checkpoint, 1) + 1;
                    ReportStatusLocked(
                        ServiceStopPending,
                        controlsAccepted: 0,
                        checkpoint: _checkpoint,
                        waitHint: StopPendingWaitHintMs);
                    cancellation = _cancellation;
                }

                try
                {
                    cancellation?.Cancel();
                }
                catch (ObjectDisposedException)
                {
                    // The loop already finished and disposed the token source.
                }

                return NoError;
            }

            case ServiceControlInterrogate:
            {
                lock (_stateLock)
                {
                    var accepted = _currentState == ServiceRunning
                        ? ServiceAcceptStop | ServiceAcceptShutdown
                        : 0;
                    ReportStatusLocked(_currentState, accepted, _checkpoint, waitHint: 0);
                }

                return NoError;
            }

            default:
                return ErrorCallNotImplemented;
        }
    }

    private void ReportStatusLocked(
        uint state,
        uint controlsAccepted,
        uint checkpoint,
        uint waitHint)
    {
        if (_statusHandle == IntPtr.Zero)
            return;

        var status = new ServiceStatus
        {
            ServiceType = ServiceWin32OwnProcess,
            CurrentState = state,
            ControlsAccepted = controlsAccepted,
            Win32ExitCode = _win32ExitCode,
            ServiceSpecificExitCode = _serviceSpecificExitCode,
            CheckPoint = checkpoint,
            WaitHint = waitHint,
        };

        _ = SetServiceStatus(_statusHandle, ref status);
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void ServiceMainCallback(int argumentCount, IntPtr argumentVector);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint HandlerExCallback(
        uint control,
        uint eventType,
        IntPtr eventData,
        IntPtr context);

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceTableEntry
    {
        public IntPtr ServiceName;
        public IntPtr ServiceProc;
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

    [DllImport(
        "advapi32.dll",
        EntryPoint = "StartServiceCtrlDispatcherW",
        CharSet = CharSet.Unicode,
        ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcherW(IntPtr serviceStartTable);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "RegisterServiceCtrlHandlerExW",
        CharSet = CharSet.Unicode,
        ExactSpelling = true,
        SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(
        string serviceName,
        HandlerExCallback handler,
        IntPtr context);

    [DllImport(
        "advapi32.dll",
        EntryPoint = "SetServiceStatus",
        ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(IntPtr statusHandle, ref ServiceStatus status);
}