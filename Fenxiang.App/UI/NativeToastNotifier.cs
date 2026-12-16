using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Microsoft.Win32;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace Fenxiang.App.UI;

/// <summary>
/// Displays native Windows 10/11 Action Center toast notifications via WinRT
/// <see cref="ToastNotificationManager"/> with zero external NuGet packages.
///
/// Registers an unpackaged <c>AppUserModelId</c> (machine-wide under
/// <c>HKLM</c> when called from the background service, and per-user under
/// <c>HKCU</c> best-effort) and uses protocol activation (<c>file:///...</c>)
/// so clicking the toast or its action button opens the target folder directly
/// in Explorer without needing a resident process or COM activator.
/// </summary>
internal static class NativeToastNotifier
{
    public const string AppUserModelId = "Fenxiang.App";
    private const string AppDisplayName = "Fenxiang";

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int SetCurrentProcessExplicitAppUserModelID(string appId);

    /// <summary>
    /// Best-effort machine-wide registration called by <c>FenxiangService</c>
    /// (LocalSystem) on startup so every interactive desktop session can show
    /// native toasts without needing write access to HKCU from a spawned helper.
    /// </summary>
    public static void EnsureMachineAumidRegistered(string sharedDataDir)
    {
        try
        {
            var iconPath = EnsureToastIconPath(sharedDataDir);
            using var key = Registry.LocalMachine.CreateSubKey(
                @"Software\Classes\AppUserModelId\" + AppUserModelId,
                writable: true);
            if (key is null)
                return;

            key.SetValue("DisplayName", AppDisplayName, RegistryValueKind.String);
            key.SetValue("IconBackgroundColor", "FF1F1F1F", RegistryValueKind.String);
            if (!string.IsNullOrEmpty(iconPath) && File.Exists(iconPath))
            {
                key.SetValue("IconUri", iconPath, RegistryValueKind.String);
            }
        }
        catch
        {
            // Best effort.
        }
    }

    public static bool TryShow(string title, string body, string? openDirectory = null)
    {
        try
        {
            try
            {
                _ = SetCurrentProcessExplicitAppUserModelID(AppUserModelId);
            }
            catch
            {
                // Best effort.
            }

            try
            {
                var localDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "Fenxiang");
                var iconPath = EnsureToastIconPath(localDir);
                EnsureUserAumidRegistered(iconPath);
            }
            catch
            {
                // Machine-wide HKLM registration may already exist; continue.
            }

            var xmlText = BuildToastXml(title, body, openDirectory);
            var doc = new XmlDocument();
            doc.LoadXml(xmlText);

            var toast = new ToastNotification(doc)
            {
                ExpirationTime = DateTimeOffset.Now.AddMinutes(5),
            };

            var notifier = ToastNotificationManager.CreateToastNotifier(AppUserModelId);
            notifier.Show(toast);
            StartupLog.Write("native_toast_ok");
            AppendToastLog("native_toast_ok");
            return true;
        }
        catch (Exception ex)
        {
            StartupLog.Write($"native_toast_err:{ex.GetType().Name}:0x{ex.HResult:X8}");
            AppendToastLog($"native_toast_err:{ex.GetType().Name}:0x{ex.HResult:X8}");
            return false;
        }
    }

    /// <summary>
    /// Best-effort, non-sensitive diagnostics: appends a single status line to
    /// <c>%TEMP%\fenxiang-toast.log</c> so toast failures can be verified without
    /// touching the service log. Never throws.
    /// </summary>
    private static void AppendToastLog(string message)
    {
        try
        {
            var line = DateTimeOffset.Now.ToString("o") + " " + message + Environment.NewLine;
            File.AppendAllText(Path.Combine(Path.GetTempPath(), "fenxiang-toast.log"), line);
        }
        catch
        {
            // Diagnostics must never affect the caller.
        }
    }

    internal static string BuildToastXml(string title, string body, string? openDirectory)
    {
        var safeTitle = EscapeXml(string.IsNullOrWhiteSpace(title) ? AppDisplayName : title);
        var safeBody = EscapeXml(body ?? string.Empty);

        string? folderUri = null;
        if (!string.IsNullOrWhiteSpace(openDirectory))
        {
            try
            {
                var fullPath = Path.GetFullPath(openDirectory);
                if (Directory.Exists(fullPath) || File.Exists(fullPath))
                {
                    folderUri = new Uri(fullPath).AbsoluteUri;
                }
            }
            catch
            {
                folderUri = null;
            }
        }

        var sb = new StringBuilder(512);
        if (!string.IsNullOrEmpty(folderUri))
        {
            var safeUri = EscapeXml(folderUri);
            sb.Append("<toast activationType=\"protocol\" launch=\"").Append(safeUri).Append("\">");
        }
        else
        {
            sb.Append("<toast>");
        }

        sb.Append("<visual><binding template=\"ToastGeneric\">");
        sb.Append("<text>").Append(safeTitle).Append("</text>");
        if (!string.IsNullOrEmpty(safeBody))
        {
            sb.Append("<text>").Append(safeBody).Append("</text>");
        }

        sb.Append("</binding></visual>");

        if (!string.IsNullOrEmpty(folderUri))
        {
            var safeUri = EscapeXml(folderUri);
            sb.Append("<actions>");
            sb.Append("<action content=\"打开文件夹\" activationType=\"protocol\" arguments=\"")
                .Append(safeUri)
                .Append("\" />");
            sb.Append("</actions>");
        }

        sb.Append("</toast>");
        return sb.ToString();
    }

    private static void EnsureUserAumidRegistered(string? iconPath)
    {
        using var key = Registry.CurrentUser.CreateSubKey(
            @"Software\Classes\AppUserModelId\" + AppUserModelId,
            writable: true);
        if (key is null)
            return;

        key.SetValue("DisplayName", AppDisplayName, RegistryValueKind.String);
        key.SetValue("IconBackgroundColor", "FF1F1F1F", RegistryValueKind.String);
        if (!string.IsNullOrEmpty(iconPath) && File.Exists(iconPath))
        {
            key.SetValue("IconUri", iconPath, RegistryValueKind.String);
        }
    }

    private static string? EnsureToastIconPath(string targetDir)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(targetDir))
                return null;
            Directory.CreateDirectory(targetDir);
            var pngPath = Path.Combine(targetDir, "toast-icon.png");
            if (File.Exists(pngPath) && new FileInfo(pngPath).Length > 0)
                return pngPath;

            var assembly = Assembly.GetExecutingAssembly();
            using var stream = assembly.GetManifestResourceStream("Fenxiang.App.Assets.app.ico");
            if (stream is null)
                return null;

            using var icon = new Icon(stream, new Size(64, 64));
            using var bitmap = icon.ToBitmap();
            bitmap.Save(pngPath, ImageFormat.Png);
            return pngPath;
        }
        catch
        {
            return null;
        }
    }

    private static string EscapeXml(string value)
        => SecurityElement.Escape(value) ?? string.Empty;
}
