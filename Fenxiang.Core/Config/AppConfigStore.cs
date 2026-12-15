using System.Text.Json;

namespace Fenxiang.Core.Config;

/// <summary>
/// Persists <see cref="AppConfig"/> to <c>&lt;appDataDir&gt;/config.json</c>.
///
/// Writes are atomic (write a sibling temp file, then
/// <see cref="File.Move(string, string, bool)"/> with overwrite). A missing or
/// corrupt file falls back safely to a fresh default configuration rather than
/// throwing, so a damaged config can never block startup.
/// </summary>
public sealed class AppConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    /// <summary>The injected (or default) application data directory.</summary>
    public string AppDataDir { get; }

    /// <summary>Full path of the JSON configuration file.</summary>
    public string ConfigPath { get; }

    /// <param name="appDataDir">
    /// Override for tests. Defaults to <see cref="DefaultAppDataDir"/>.
    /// </param>
    public AppConfigStore(string? appDataDir = null)
    {
        AppDataDir = string.IsNullOrWhiteSpace(appDataDir) ? DefaultAppDataDir() : appDataDir!;
        ConfigPath = Path.Combine(AppDataDir, "config.json");
    }

    /// <summary>Default application data directory: <c>%LOCALAPPDATA%\Fenxiang</c>.</summary>
    public static string DefaultAppDataDir()
        => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Fenxiang");

    /// <summary>
    /// Loads the configuration. Returns a fresh default configuration when the
    /// file is absent, empty, malformed, or otherwise unreadable.
    /// </summary>
    public AppConfig Load()
    {
        try
        {
            if (!File.Exists(ConfigPath))
                return new AppConfig();

            var json = File.ReadAllText(ConfigPath);
            if (string.IsNullOrWhiteSpace(json))
                return new AppConfig();

            var loaded = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions);
            return Normalize(loaded ?? new AppConfig());
        }
        catch (Exception ex) when (ex is JsonException or IOException
                                       or UnauthorizedAccessException or ArgumentException
                                       or NotSupportedException)
        {
            return new AppConfig();
        }
    }

    /// <summary>
    /// Persists the configuration atomically. Parent directories are created as
    /// needed. The supplied instance is normalized in place before writing.
    /// </summary>
    public void Save(AppConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        Directory.CreateDirectory(AppDataDir);
        var normalized = Normalize(config);
        var json = JsonSerializer.Serialize(normalized, JsonOptions);

        var temp = ConfigPath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllText(temp, json);
            File.Move(temp, ConfigPath, overwrite: true);
        }
        finally
        {
            TryDelete(temp);
        }
    }

    private static AppConfig Normalize(AppConfig config)
    {
        if (string.IsNullOrWhiteSpace(config.SaveDirectory))
            config.SaveDirectory = AppConfig.DefaultSaveDirectory();

        if (string.IsNullOrWhiteSpace(config.DeviceName))
            config.DeviceName = AppConfig.DefaultDeviceName();
        else
            config.DeviceName = AppConfig.SanitizeDeviceName(config.DeviceName);

        if (string.IsNullOrWhiteSpace(config.PeerPolicy))
            config.PeerPolicy = AppConfig.OpenPeerPolicy;

        // Auth3KeyPath intentionally left as-is (null when the user has not imported a key).
        return config;
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // Best effort; a stale temp file must not fail the save.
        }
    }
}
