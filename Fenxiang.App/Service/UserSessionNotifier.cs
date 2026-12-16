using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace Fenxiang.App.Service;

/// <summary>
/// Best-effort bridge that shows a desktop toast from a session-0 Windows Service by
/// launching the interactive user's copy of the app inside that user's own session.
/// Every failure is swallowed so the service is never disrupted or blocked.
/// </summary>
internal static class UserSessionNotifier
{
    private const uint InvalidSessionId = 0xFFFFFFFF;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint CreateNoWindow = 0x08000000;
    private const uint ProcessQueryInformation = 0x0400;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;
    private const int StartfUseShowWindow = 0x00000001;
    private const short SwShowNoActivate = 4;
    private const int TokenElevationType = 18;
    private const int TokenLinkedToken = 19;
    private const int TokenElevationTypeFull = 2;
    private const uint MaximumAllowed = 0x02000000;
    private const int SecurityIdentification = 2;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;
    private const int WtsUserName = 5;
    private const int WtsDomainName = 7;
    private const int TaskActionExec = 0;
    private const int TaskCreateOrUpdate = 6;
    private const int TaskInstancesParallel = 0;
    private const int TaskLogonInteractiveToken = 3;
    private const int TaskRunLevelLua = 0;
    private const string NotifyTaskName = "Fenxiang_Notify";

    private static readonly object TaskSchedulerGate = new();

    public static void TryNotify(string title, string body, string? openDirectory = null)
    {
        try
        {
            _ = Task.Run(() => TryNotifyCore(title, body, openDirectory));
        }
        catch
        {
            // Fire-and-forget: never let a notification problem reach the Windows Service.
        }
    }

    private static void TryNotifyCore(string title, string body, string? openDirectory)
    {
        IntPtr userToken = IntPtr.Zero;
        IntPtr launchToken = IntPtr.Zero;
        IntPtr environmentBlock = IntPtr.Zero;
        PROCESS_INFORMATION processInformation = default;

        try
        {
            string exePath = Environment.ProcessPath
                ?? Process.GetCurrentProcess().MainModule?.FileName
                ?? string.Empty;
            string? workDir = Path.GetDirectoryName(exePath);

            var notifyArgsBuilder = new StringBuilder();
            notifyArgsBuilder.Append("--notify --title \"").Append(EscapeArgument(title)).Append('"');
            notifyArgsBuilder.Append(" --body \"").Append(EscapeArgument(body)).Append('"');
            if (!string.IsNullOrEmpty(openDirectory))
            {
                notifyArgsBuilder.Append(" --open \"").Append(EscapeArgument(openDirectory)).Append('"');
            }

            string notifyArgs = notifyArgsBuilder.ToString();

            // Task Scheduler starts the process inside the interactive user's real
            // logon session, which gives WinRT ToastNotificationManager the full
            // user context it needs. Only fall back to CreateProcessAsUserW when
            // no scheduled task could be launched.
            if (TryLaunchViaTaskScheduler(exePath, notifyArgs, workDir))
            {
                return;
            }

            uint sessionId = WTSGetActiveConsoleSessionId();
            if (sessionId == InvalidSessionId)
            {
                StartupLog.Write("notify_no_session");
                return;
            }

            // Prefer the interactive desktop shell's own primary token, which
            // exactly matches Explorer's user and integrity context. Only fall
            // back to WTSQueryUserToken when no explorer token is obtainable.
            if (!TryGetShellToken(sessionId, out userToken) || userToken == IntPtr.Zero)
            {
                userToken = IntPtr.Zero;
                if (!WTSQueryUserToken(sessionId, out userToken) || userToken == IntPtr.Zero)
                {
                    StartupLog.Write("notify_token_err:" + Marshal.GetLastWin32Error());
                    return;
                }
            }

            launchToken = ResolveInteractiveToken(userToken);

            if (!CreateEnvironmentBlock(out environmentBlock, launchToken, false))
            {
                environmentBlock = IntPtr.Zero;
                StartupLog.Write("notify_env_err:" + Marshal.GetLastWin32Error());
                return;
            }

            var commandLine = new StringBuilder();
            commandLine.Append('"').Append(exePath).Append('"');
            commandLine.Append(' ').Append(notifyArgs);

            var startupInfo = new STARTUPINFO
            {
                cb = Marshal.SizeOf<STARTUPINFO>(),
                lpDesktop = "winsta0\\default",
                dwFlags = StartfUseShowWindow,
                wShowWindow = SwShowNoActivate
            };

            bool created = CreateProcessAsUserW(
                launchToken,
                null,
                commandLine,
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                CreateUnicodeEnvironment | CreateNoWindow,
                environmentBlock,
                workDir,
                ref startupInfo,
                out processInformation);

            if (!created)
            {
                StartupLog.Write("notify_spawn_err:" + Marshal.GetLastWin32Error());
                return;
            }

            StartupLog.Write("notify_spawn_ok");
        }
        catch (Exception ex)
        {
            StartupLog.Write("notify_ex:" + ex.GetType().Name);
        }
        finally
        {
            if (processInformation.hProcess != IntPtr.Zero)
            {
                CloseHandle(processInformation.hProcess);
            }

            if (processInformation.hThread != IntPtr.Zero)
            {
                CloseHandle(processInformation.hThread);
            }

            if (launchToken != IntPtr.Zero && launchToken != userToken)
            {
                CloseHandle(launchToken);
            }

            if (userToken != IntPtr.Zero)
            {
                CloseHandle(userToken);
            }

            if (environmentBlock != IntPtr.Zero)
            {
                DestroyEnvironmentBlock(environmentBlock);
            }
        }
    }

    /// <summary>
    /// Registers a per-launch scheduled task for the active console user and runs
    /// it. Task Scheduler starts the process through the user's interactive logon
    /// token, so WinRT toast APIs see the same session and user as Explorer.
    /// Returns <c>false</c> (after logging) on any failure so the caller can fall
    /// back to <c>CreateProcessAsUserW</c>.
    /// </summary>
    private static bool TryLaunchViaTaskScheduler(string exePath, string notifyArgs, string? workDir)
    {
        if (string.IsNullOrEmpty(exePath))
        {
            StartupLog.Write("notify_sched_err:NoExecutablePath");
            return false;
        }

        uint sessionId = WTSGetActiveConsoleSessionId();
        if (sessionId == InvalidSessionId
            || !TryGetInteractiveUserName(sessionId, out string interactiveUser))
        {
            StartupLog.Write("notify_sched_err:NoInteractiveUser");
            return false;
        }

        // Notifications can be raised concurrently. Serialize only the short
        // register-and-run sequence; the launched processes themselves still run
        // in parallel thanks to TASK_INSTANCES_PARALLEL.
        lock (TaskSchedulerGate)
        {
            object? serviceObject = null;
            object? rootFolderObject = null;
            object? taskDefinitionObject = null;
            object? registeredTaskObject = null;

            try
            {
                var serviceType = Type.GetTypeFromProgID("Schedule.Service");
                if (serviceType is null)
                {
                    StartupLog.Write("notify_sched_err:ServiceTypeUnavailable");
                    return false;
                }

                serviceObject = Activator.CreateInstance(serviceType);
                if (serviceObject is null)
                {
                    StartupLog.Write("notify_sched_err:ServiceActivationFailed");
                    return false;
                }

                dynamic service = serviceObject;
                service.Connect();

                rootFolderObject = service.GetFolder("\\");
                if (rootFolderObject is null)
                {
                    StartupLog.Write("notify_sched_err:RootFolderUnavailable");
                    return false;
                }

                dynamic rootFolder = rootFolderObject;
                taskDefinitionObject = service.NewTask(0);
                if (taskDefinitionObject is null)
                {
                    StartupLog.Write("notify_sched_err:TaskDefinitionUnavailable");
                    return false;
                }

                dynamic taskDefinition = taskDefinitionObject;
                taskDefinition.RegistrationInfo.Description = "Fenxiang notification launcher";
                taskDefinition.Principal.UserId = interactiveUser;
                taskDefinition.Principal.LogonType = TaskLogonInteractiveToken;
                taskDefinition.Principal.RunLevel = TaskRunLevelLua;

                taskDefinition.Settings.Enabled = true;
                taskDefinition.Settings.Hidden = true;
                taskDefinition.Settings.DisallowStartIfOnBatteries = false;
                taskDefinition.Settings.StopIfGoingOnBatteries = false;
                taskDefinition.Settings.MultipleInstances = TaskInstancesParallel;
                taskDefinition.Settings.ExecutionTimeLimit = "PT1M";

                dynamic action = taskDefinition.Actions.Create(TaskActionExec);
                action.Path = exePath;
                action.Arguments = notifyArgs;
                if (!string.IsNullOrEmpty(workDir))
                {
                    action.WorkingDirectory = workDir;
                }

                registeredTaskObject = rootFolder.RegisterTaskDefinition(
                    NotifyTaskName,
                    taskDefinition,
                    TaskCreateOrUpdate,
                    null,
                    null,
                    TaskLogonInteractiveToken,
                    null);
                if (registeredTaskObject is null)
                {
                    StartupLog.Write("notify_sched_err:RegistrationFailed");
                    return false;
                }

                dynamic registeredTask = registeredTaskObject;
                registeredTask.Run(null);

                StartupLog.Write("notify_sched_ok");
                return true;
            }
            catch (Exception ex)
            {
                StartupLog.Write("notify_sched_err:" + ex.GetType().Name);
                return false;
            }
            finally
            {
                ReleaseComObject(registeredTaskObject);
                ReleaseComObject(taskDefinitionObject);
                ReleaseComObject(rootFolderObject);
                ReleaseComObject(serviceObject);
            }
        }
    }

    private static bool TryGetInteractiveUserName(uint sessionId, out string interactiveUser)
    {
        interactiveUser = string.Empty;

        string? userName = QuerySessionString(sessionId, WtsUserName);
        if (string.IsNullOrEmpty(userName))
        {
            return false;
        }

        string? domainName = QuerySessionString(sessionId, WtsDomainName);
        interactiveUser = string.IsNullOrEmpty(domainName)
            ? userName
            : domainName + "\\" + userName;
        return true;
    }

    private static string? QuerySessionString(uint sessionId, int infoClass)
    {
        IntPtr buffer = IntPtr.Zero;
        try
        {
            if (!WTSQuerySessionInformationW(
                    IntPtr.Zero,
                    sessionId,
                    infoClass,
                    out buffer,
                    out uint bytesReturned)
                || buffer == IntPtr.Zero)
            {
                return null;
            }

            int charCount = (int)(bytesReturned / sizeof(char));
            if (charCount <= 0)
            {
                return string.Empty;
            }

            return Marshal.PtrToStringUni(buffer, charCount)?.TrimEnd('\0');
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                WTSFreeMemory(buffer);
            }
        }
    }

    private static void ReleaseComObject(object? comObject)
    {
        if (comObject is null)
        {
            return;
        }

        try
        {
            if (Marshal.IsComObject(comObject))
            {
                _ = Marshal.ReleaseComObject(comObject);
            }
        }
        catch
        {
            // Releasing a COM wrapper is best effort and must never mask the
            // original notification failure.
        }
    }

    /// <summary>
    /// Finds the <c>explorer</c> process that runs in the requested session and
    /// duplicates its primary token, yielding the same interactive token that the
    /// desktop shell uses. Returns <c>false</c> when no such token can be obtained.
    /// </summary>
    private static bool TryGetShellToken(uint sessionId, out IntPtr primaryToken)
    {
        primaryToken = IntPtr.Zero;

        Process[] processes;
        try
        {
            processes = Process.GetProcessesByName("explorer");
        }
        catch
        {
            return false;
        }

        foreach (var process in processes)
        {
            IntPtr processHandle = IntPtr.Zero;
            IntPtr processToken = IntPtr.Zero;
            try
            {
                if (process.SessionId != (int)sessionId)
                    continue;

                processHandle = OpenProcess(ProcessQueryInformation, false, process.Id);
                if (processHandle == IntPtr.Zero)
                    continue;

                if (!OpenProcessToken(processHandle, TokenDuplicate | TokenQuery, out processToken)
                    || processToken == IntPtr.Zero)
                {
                    continue;
                }

                if (DuplicateTokenEx(
                        processToken,
                        MaximumAllowed,
                        IntPtr.Zero,
                        SecurityImpersonation,
                        TokenPrimary,
                        out var duplicated)
                    && duplicated != IntPtr.Zero)
                {
                    primaryToken = duplicated;
                    return true;
                }
            }
            catch
            {
                // Try the next explorer instance.
            }
            finally
            {
                if (processToken != IntPtr.Zero)
                    CloseHandle(processToken);
                if (processHandle != IntPtr.Zero)
                    CloseHandle(processHandle);
                process.Dispose();
            }
        }

        return false;
    }

    /// <summary>
    /// Prefers the non-elevated (Medium Integrity) interactive desktop token
    /// when <c>WTSQueryUserToken</c> returns a full administrator token so
    /// WinRT <c>ToastNotificationManager</c> runs at the same integrity level
    /// as Explorer.
    /// </summary>
    private static IntPtr ResolveInteractiveToken(IntPtr userToken)
    {
        IntPtr linkedToken = IntPtr.Zero;
        try
        {
            var elevationBuf = Marshal.AllocHGlobal(sizeof(int));
            try
            {
                if (GetTokenInformation(userToken, TokenElevationType, elevationBuf, sizeof(int), out _))
                {
                    var elevationType = Marshal.ReadInt32(elevationBuf);
                    if (elevationType == TokenElevationTypeFull)
                    {
                        var linkedSize = IntPtr.Size;
                        var linkedBuf = Marshal.AllocHGlobal(linkedSize);
                        try
                        {
                            if (GetTokenInformation(userToken, TokenLinkedToken, linkedBuf, linkedSize, out _))
                            {
                                linkedToken = Marshal.ReadIntPtr(linkedBuf);
                            }
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(linkedBuf);
                        }
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(elevationBuf);
            }

            var source = linkedToken != IntPtr.Zero ? linkedToken : userToken;
            if (DuplicateTokenEx(
                    source,
                    MaximumAllowed,
                    IntPtr.Zero,
                    SecurityIdentification,
                    TokenPrimary,
                    out var primaryToken)
                && primaryToken != IntPtr.Zero)
            {
                return primaryToken;
            }
        }
        catch
        {
            // Fall back to the original token.
        }
        finally
        {
            if (linkedToken != IntPtr.Zero)
                CloseHandle(linkedToken);
        }

        return userToken;
    }

    private static string EscapeArgument(string value)
    {
        var escaped = value.Replace("\"", "\\\"");
        if (escaped.EndsWith('\\'))
        {
            escaped += "\\";
        }

        return escaped;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        int dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(
        IntPtr processHandle,
        uint desiredAccess,
        out IntPtr tokenHandle);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQuerySessionInformationW(
        IntPtr hServer,
        uint sessionId,
        int wtsInfoClass,
        out IntPtr ppBuffer,
        out uint pBytesReturned);

    [DllImport("wtsapi32.dll", ExactSpelling = true)]
    private static extern void WTSFreeMemory(IntPtr pMemory);

    [DllImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateEnvironmentBlock(
        out IntPtr lpEnvironment,
        IntPtr hToken,
        [MarshalAs(UnmanagedType.Bool)] bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        IntPtr tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        int tokenInformationLength,
        out int returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        int impersonationLevel,
        int tokenType,
        out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessAsUserW(
        IntPtr hToken,
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);
}
