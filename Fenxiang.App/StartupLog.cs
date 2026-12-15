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
    private static readonly object Sync = new();
    private static string? _overridePath;

    public static void UseLogPath(string path) => _overridePath = path;

    public static void Write(string eventTag)
    {
        try
        {
            string? overridePath = _overridePath;
            string path;
            if (!string.IsNullOrEmpty(overridePath))
            {
                var parent = Path.GetDirectoryName(overridePath);
                if (!string.IsNullOrEmpty(parent))
                    Directory.CreateDirectory(parent);
                path = overridePath;
            }
            else
            {
                var directory = Path.Combine(
                    Environment.GetFolderPath(
                        Environment.SpecialFolder.LocalApplicationData),
                    "Fenxiang");
                Directory.CreateDirectory(directory);
                path = Path.Combine(directory, "startup.log");
            }

            var line = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture)
                       + " " + eventTag + Environment.NewLine;
            lock (Sync)
            {
                File.AppendAllText(path, line);
            }
        }
        catch
        {
            // Diagnostics must never take the application down.
        }
    }
}