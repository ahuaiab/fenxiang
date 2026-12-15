using Fenxiang.Core.Startup;

namespace Fenxiang.Tests;

/// <summary>In-memory <see cref="IAutoStartStore"/> used to verify manager logic without touching the registry.</summary>
internal sealed class InMemoryAutoStartStore : IAutoStartStore
{
    public Dictionary<string, string> Entries { get; } = new(StringComparer.Ordinal);

    public bool IsEnabled(string appName) => Entries.ContainsKey(appName);

    public void Enable(string appName, string executablePath)
    {
        Entries[appName] = "\"" + executablePath + "\"";
    }

    public void Disable(string appName) => Entries.Remove(appName);
}

internal sealed class AutoStartManagerTests
{
    [Test]
    public static void AutoStart_EnableDisable_IsIdempotent()
    {
        var store = new InMemoryAutoStartStore();
        var manager = new AutoStartManager(store);

        Check.False(manager.IsEnabled(), "initially disabled");

        manager.Enable(@"C:\Apps\Fenxiang.exe");
        manager.Enable(@"C:\Apps\Fenxiang.exe");

        Check.True(manager.IsEnabled(), "enabled after Enable");
        Check.Equal(1, store.Entries.Count, "Enable must not create duplicate entries");
        Check.Equal(
            "\"C:\\Apps\\Fenxiang.exe\"",
            store.Entries[AutoStartManager.AppName],
            "stored command must be the quoted path");

        manager.Disable();
        manager.Disable();

        Check.False(manager.IsEnabled(), "disabled after Disable");
        Check.Equal(0, store.Entries.Count, "Disable must be idempotent");
    }

    [Test]
    public static void AutoStart_Apply_ReconcilesDesiredState()
    {
        var store = new InMemoryAutoStartStore();
        var manager = new AutoStartManager(store);

        manager.Apply(enabled: true, @"C:\Apps\Fenxiang.exe");
        Check.True(manager.IsEnabled(), "Apply(true) enables");

        manager.Apply(enabled: false, @"C:\Apps\Fenxiang.exe");
        Check.False(manager.IsEnabled(), "Apply(false) disables");
    }

    [Test]
    public static void AutoStart_UsesFixedAppName()
    {
        var store = new InMemoryAutoStartStore();
        var manager = new AutoStartManager(store);

        manager.Enable(@"C:\Apps\Fenxiang.exe");

        Check.True(store.Entries.ContainsKey("Fenxiang"), "registry value name must be Fenxiang");
    }

    [Test]
    public static void AutoStart_WindowsStore_UnknownNameIsDisabled()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var store = new WindowsRegistryAutoStartStore();
        var probe = "Fenxiang_Test_" + Guid.NewGuid().ToString("N");
        Check.False(store.IsEnabled(probe), "unknown auto-start name must report disabled");
    }
}
