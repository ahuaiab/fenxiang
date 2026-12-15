using System.Globalization;

namespace Fenxiang.App;

/// <summary>
/// Writes a minimal, secret-free trace to
/// <c>%LOCALAPPDATA%\Fenxiang\startup.log</c> by default.
///
/// <see cref="UseLogPath"/> redirects the trace to another file (for the
/// Windows service, <c>%PROGRAMDATA%\Fenxiang\service.log</c>) so the
/// radio engine's <c>rx_*</c>/<c>tx_*</c> tags share one log with the service
/// runner.
///
/// Only a UTC timestamp and a fixed event tag are written. The log never
/// contains a file path, Bluetooth address, Auth3 value, key material or
/// credential.
/// </summary>
internal static class StartupLog
{
    private const long MaxLogBytes = 2 * 1024 * 1024;
    private static readonly object Sync = new();
    private static string? _overridePath;

    public static void UseLogPath(string path) => _overridePath = path;

    private static string ResolvePath(string? explicitPath = null)
    {
        var target = !string.IsNullOrEmpty(explicitPath) ? explicitPath : _overridePath;
        if (!string.IsNullOrEmpty(target))
        {
            var parent = Path.GetDirectoryName(target);
            if (!string.IsNullOrEmpty(parent))
                Directory.CreateDirectory(parent);
            return target;
        }

        var directory = Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData),
            "Fenxiang");
        Directory.CreateDirectory(directory);
        return Path.Combine(directory, "startup.log");
    }

    public static bool Clear(string? explicitPath = null)
    {
        try
        {
            var path = ResolvePath(explicitPath);
            lock (Sync)
            {
                if (File.Exists(path))
                    File.WriteAllText(path, string.Empty);
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    public static void Write(string eventTag)
    {
        try
        {
            var path = ResolvePath();
            var line = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture)
                       + " " + eventTag + Environment.NewLine;
            lock (Sync)
            {
                if (File.Exists(path) && new FileInfo(path).Length > MaxLogBytes)
                    File.WriteAllText(path, string.Empty);
                File.AppendAllText(path, line);
            }
        }
        catch
        {
            // Diagnostics must never take the application down.
        }
    }
}