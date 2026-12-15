using Microsoft.Win32;

namespace Fenxiang.Core.Startup;

/// <summary>
/// Abstraction over an OS auto-start registry/mechanism so the logic can be
/// tested with an in-memory fake.
/// </summary>
public interface IAutoStartStore
{
    /// <summary>Returns <c>true</c> if an auto-start entry exists for <paramref name="appName"/>.</summary>
    bool IsEnabled(string appName);

    /// <summary>Creates or overwrites the auto-start entry pointing at <paramref name="executablePath"/>.</summary>
    void Enable(string appName, string executablePath);

    /// <summary>Removes the auto-start entry if present. Idempotent.</summary>
    void Disable(string appName);
}

/// <summary>
/// <see cref="IAutoStartStore"/> backed by
/// <c>HKCU\Software\Microsoft\Windows\CurrentVersion\Run</c>. The value name is
/// the application name; the stored command is the quoted executable path.
/// All registry access is guarded by <see cref="OperatingSystem.IsWindows"/>.
/// </summary>
public sealed class WindowsRegistryAutoStartStore : IAutoStartStore
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public bool IsEnabled(string appName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appName);
        if (!OperatingSystem.IsWindows())
            return false;

        using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
        var value = key?.GetValue(appName);
        return value is string text && text.Length > 0;
    }

    public void Enable(string appName, string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appName);
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Auto-start registry is only available on Windows.");

        using var key = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true)
            ?? throw new InvalidOperationException("Unable to open the HKCU Run registry key.");

        var quoted = "\"" + executablePath + "\"";
        key.SetValue(appName, quoted, RegistryValueKind.String);
    }

    public void Disable(string appName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appName);
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Auto-start registry is only available on Windows.");

        using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
        if (key?.GetValue(appName) is not null)
            key.DeleteValue(appName, throwOnMissingValue: false);
    }
}

/// <summary>
/// High-level auto-start facade for the fixed application name
/// <c>"Fenxiang"</c>. All operations are idempotent.
/// </summary>
public sealed class AutoStartManager
{
    /// <summary>Registry value name / application identifier used for auto-start.</summary>
    public const string AppName = "Fenxiang";

    private readonly IAutoStartStore _store;

    public AutoStartManager(IAutoStartStore store)
        => _store = store ?? throw new ArgumentNullException(nameof(store));

    /// <summary>Creates a manager backed by the real Windows registry.</summary>
    public static AutoStartManager CreateWindows() => new(new WindowsRegistryAutoStartStore());

    /// <summary>Gets whether auto-start is currently enabled.</summary>
    public bool IsEnabled() => _store.IsEnabled(AppName);

    /// <summary>Enables auto-start for the given executable path.</summary>
    public void Enable(string executablePath) => _store.Enable(AppName, executablePath);

    /// <summary>Disables auto-start.</summary>
    public void Disable() => _store.Disable(AppName);

    /// <summary>Reconciles the stored state with the desired <paramref name="enabled"/> flag.</summary>
    public void Apply(bool enabled, string executablePath)
    {
        if (enabled)
            Enable(executablePath);
        else
            Disable();
    }
}
