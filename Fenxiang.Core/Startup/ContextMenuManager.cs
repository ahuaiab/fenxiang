using Microsoft.Win32;

namespace Fenxiang.Core.Startup;

/// <summary>
/// Abstraction over the per-user Explorer context-menu registry so the logic can
/// be tested with an in-memory fake.
/// </summary>
public interface IContextMenuStore
{
    /// <summary>True when <paramref name="subKey"/> exists.</summary>
    bool SubKeyExists(string subKey);

    /// <summary>Reads a value; <paramref name="valueName"/> null means the default value.</summary>
    string? GetValue(string subKey, string? valueName);

    /// <summary>Creates the subkey tree and writes one string value.</summary>
    void SetValue(string subKey, string? valueName, string value);

    /// <summary>Deletes the whole subkey tree. Idempotent.</summary>
    void DeleteSubKeyTree(string subKey);
}

/// <summary>
/// <see cref="IContextMenuStore"/> backed by
/// <c>HKCU\Software\Classes\*\shell\FenxiangSend</c>. The wildcard makes the
/// entry appear for files of every type. All access is guarded by
/// <see cref="System.OperatingSystem.IsWindows"/>.
/// </summary>
public sealed class WindowsRegistryContextMenuStore : IContextMenuStore
{
    public bool SubKeyExists(string subKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subKey);
        if (!System.OperatingSystem.IsWindows())
            return false;

        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(subKey, writable: false);
        return key is not null;
    }

    public string? GetValue(string subKey, string? valueName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subKey);
        if (!System.OperatingSystem.IsWindows())
            return null;

        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(subKey, writable: false);
        return key?.GetValue(valueName) as string;
    }

    public void SetValue(string subKey, string? valueName, string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subKey);
        ArgumentNullException.ThrowIfNull(value);
        if (!System.OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Explorer context-menu registration is only available on Windows.");
        }

        using RegistryKey key = Registry.CurrentUser.CreateSubKey(subKey, writable: true)
            ?? throw new InvalidOperationException(
                "Unable to open the HKCU Classes shell registry key.");
        key.SetValue(valueName, value, RegistryValueKind.String);
    }

    public void DeleteSubKeyTree(string subKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subKey);
        if (!System.OperatingSystem.IsWindows())
            return;

        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false);
        }
        catch (UnauthorizedAccessException)
        {
            throw;
        }
        catch
        {
            // Best effort cleanup; a locked key must not break the UI.
        }
    }
}

/// <summary>
/// Registers the "发送" Explorer context menu for the current user.
/// The menu invokes <c>&lt;exe&gt; --shell-send "%1"</c> and uses the executable's
/// embedded blue/white share icon. All operations are idempotent.
/// </summary>
public sealed class ContextMenuManager
{
    /// <summary>Menu key path under <c>HKCU</c>.</summary>
    public const string MenuKeyPath = @"Software\Classes\*\shell\FenxiangSend";

    /// <summary>Command subkey path under <c>HKCU</c>.</summary>
    public const string CommandKeyPath = MenuKeyPath + @"\command";

    /// <summary>Display text shown in Explorer.</summary>
    public const string MenuText = "发送";

    private readonly IContextMenuStore _store;

    public ContextMenuManager(IContextMenuStore store)
        => _store = store ?? throw new ArgumentNullException(nameof(store));

    /// <summary>Creates a manager backed by the real current-user registry.</summary>
    public static ContextMenuManager CreateWindows()
        => new(new WindowsRegistryContextMenuStore());

    /// <summary>Gets whether the menu is registered with a non-empty label.</summary>
    public bool IsEnabled()
        => _store.SubKeyExists(MenuKeyPath)
           && !string.IsNullOrWhiteSpace(_store.GetValue(MenuKeyPath, null));

    /// <summary>
    /// Creates or refreshes the context menu so it points at
    /// <paramref name="executablePath"/> and its embedded icon.
    /// </summary>
    public void Enable(string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        var quoted = "\"" + executablePath + "\"";

        _store.SetValue(MenuKeyPath, null, MenuText);
        _store.SetValue(MenuKeyPath, "Icon", quoted + ",0");
        _store.SetValue(CommandKeyPath, null, quoted + " --shell-send \"%1\"");
    }

    /// <summary>Removes the menu. Idempotent.</summary>
    public void Disable() => _store.DeleteSubKeyTree(MenuKeyPath);

    /// <summary>Reconciles the stored registration with the desired flag.</summary>
    public void Apply(bool enabled, string executablePath)
    {
        if (enabled)
            Enable(executablePath);
        else
            Disable();
    }
}
