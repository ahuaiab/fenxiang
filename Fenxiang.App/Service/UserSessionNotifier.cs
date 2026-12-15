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
    private const int StartfUseShowWindow = 0x00000001;
    private const short SwShowNoActivate = 4;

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
        IntPtr environmentBlock = IntPtr.Zero;
        PROCESS_INFORMATION processInformation = default;

        try
        {
            uint sessionId = WTSGetActiveConsoleSessionId();
            if (sessionId == InvalidSessionId)
            {
                StartupLog.Write("notify_no_session");
                return;
            }

            if (!WTSQueryUserToken(sessionId, out userToken) || userToken == IntPtr.Zero)
            {
                StartupLog.Write("notify_token_err:" + Marshal.GetLastWin32Error());
                return;
            }

            if (!CreateEnvironmentBlock(out environmentBlock, userToken, false))
            {
                environmentBlock = IntPtr.Zero;
                StartupLog.Write("notify_env_err:" + Marshal.GetLastWin32Error());
                return;
            }

            string exePath = Environment.ProcessPath
                ?? Process.GetCurrentProcess().MainModule?.FileName
                ?? string.Empty;

            var commandLine = new StringBuilder();
            commandLine.Append('"').Append(exePath).Append('"');
            commandLine.Append(" --notify");
            commandLine.Append(" --title \"").Append(EscapeArgument(title)).Append('"');
            commandLine.Append(" --body \"").Append(EscapeArgument(body)).Append('"');
            if (!string.IsNullOrEmpty(openDirectory))
            {
                commandLine.Append(" --open \"").Append(EscapeArgument(openDirectory)).Append('"');
            }

            var startupInfo = new STARTUPINFO
            {
                cb = Marshal.SizeOf<STARTUPINFO>(),
                lpDesktop = "winsta0\\default",
                dwFlags = StartfUseShowWindow,
                wShowWindow = SwShowNoActivate
            };

            bool created = CreateProcessAsUserW(
                userToken,
                null,
                commandLine,
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                CreateUnicodeEnvironment,
                environmentBlock,
                null,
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

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateEnvironmentBlock(
        out IntPtr lpEnvironment,
        IntPtr hToken,
        [MarshalAs(UnmanagedType.Bool)] bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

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
