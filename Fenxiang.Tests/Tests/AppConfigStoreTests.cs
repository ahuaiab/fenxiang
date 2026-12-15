using System.Text;
using Fenxiang.Core.Config;

namespace Fenxiang.Tests;

internal sealed class AppConfigStoreTests
{
    [Test]
    public static void AppConfig_Defaults_AreSafe()
    {
        var config = new AppConfig();

        Check.Equal(
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                "Downloads",
                "Fenxiang"),
            config.SaveDirectory,
            "default SaveDirectory");

        Check.False(string.IsNullOrWhiteSpace(config.DeviceName), "default DeviceName must be non-empty");
        Check.True(
            Encoding.UTF8.GetByteCount(config.DeviceName) <= AppConfig.MaxDeviceNameUtf8Bytes,
            $"default DeviceName must be <= {AppConfig.MaxDeviceNameUtf8Bytes} UTF-8 bytes");

        Check.False(config.AutoStart, "default AutoStart must be false");
        Check.Null(config.Auth3KeyPath, "default Auth3KeyPath must be null");
        Check.Equal(AppConfig.OpenPeerPolicy, config.PeerPolicy, "default PeerPolicy");
        Check.True(config.AutoAcceptInbound, "default AutoAcceptInbound must be true");
    }

    [Test]
    public static void AppConfig_SanitizeDeviceName_RemovesControlAndLimitsBytes()
    {
        var raw = "  He\tllo\r\n  Wor" + new string('x', 100) + "  ";
        var sanitized = AppConfig.SanitizeDeviceName(raw);

        Check.False(string.IsNullOrEmpty(sanitized), "sanitized name must not be empty");
        Check.True(
            Encoding.UTF8.GetByteCount(sanitized) <= AppConfig.MaxDeviceNameUtf8Bytes,
            "sanitized name must respect the byte limit");
        Check.False(sanitized.Contains('\t'), "control characters removed");
        Check.False(sanitized.Contains('\r'), "control characters removed");
        Check.False(sanitized.Contains('\n'), "control characters removed");

        // Multi-byte truncation must land on a character boundary (valid UTF-8 round-trip).
        var cjk = AppConfig.SanitizeDeviceName(new string('汉', 50), maxUtf8Bytes: 10);
        Check.True(Encoding.UTF8.GetByteCount(cjk) <= 10, "CJK sanitized name must respect byte limit");
        Check.Equal(cjk, Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(cjk)), "CJK name must be valid UTF-8");

        Check.Equal("Fenxiang", AppConfig.SanitizeDeviceName("   "), "blank name falls back");
        Check.Equal("Fenxiang", AppConfig.SanitizeDeviceName(null), "null name falls back");
    }

    [Test]
    public static void AppConfigStore_MissingFile_ReturnsDefaults()
    {
        using var temp = new TempDir();
        var store = new AppConfigStore(temp.Path);

        var config = store.Load();

        Check.Equal(AppConfig.DefaultSaveDirectory(), config.SaveDirectory, "missing file -> default SaveDirectory");
        Check.False(config.AutoStart, "missing file -> AutoStart false");
        Check.Null(config.Auth3KeyPath, "missing file -> Auth3KeyPath null");
    }

    [Test]
    public static void AppConfigStore_RoundTrip_PreservesValues()
    {
        using var temp = new TempDir();
        var store = new AppConfigStore(temp.Path);

        var original = new AppConfig
        {
            SaveDirectory = temp.Combine("Saved"),
            DeviceName = "TestDevice",
            AutoStart = true,
            Auth3KeyPath = Path.Combine("example", "share.key"),
            PeerPolicy = "pinned",
            AutoAcceptInbound = false,
        };
        store.Save(original);

        Check.True(File.Exists(store.ConfigPath), "config.json must exist after Save");

        var reloaded = new AppConfigStore(temp.Path).Load();
        Check.Equal(original.SaveDirectory, reloaded.SaveDirectory, "SaveDirectory round-trips");
        Check.Equal(original.DeviceName, reloaded.DeviceName, "DeviceName round-trips");
        Check.True(reloaded.AutoStart, "AutoStart round-trips");
        Check.Equal(original.Auth3KeyPath, reloaded.Auth3KeyPath, "Auth3KeyPath round-trips");
        Check.Equal(original.PeerPolicy, reloaded.PeerPolicy, "PeerPolicy round-trips");
        Check.False(reloaded.AutoAcceptInbound, "AutoAcceptInbound round-trips");
    }

    [Test]
    public static void AppConfigStore_CorruptJson_FallsBackToDefaults()
    {
        using var temp = new TempDir();
        var store = new AppConfigStore(temp.Path);
        Directory.CreateDirectory(temp.Path);
        File.WriteAllText(store.ConfigPath, "{ this is not valid json ]");

        var config = store.Load();

        Check.Equal(AppConfig.DefaultSaveDirectory(), config.SaveDirectory, "corrupt json -> default SaveDirectory");
        Check.False(config.AutoStart, "corrupt json -> AutoStart false");
        Check.True(config.AutoAcceptInbound, "corrupt json -> AutoAcceptInbound default true");
    }

    [Test]
    public static void AppConfigStore_Save_IsAtomic_NoTempLeftBehind()
    {
        using var temp = new TempDir();
        var store = new AppConfigStore(temp.Path);
        store.Save(new AppConfig { DeviceName = "Atomic" });

        var leftovers = Directory.GetFiles(temp.Path, "*.tmp-*");
        Check.Equal(0, leftovers.Length, "no temp files must remain after Save");
        Check.True(File.Exists(store.ConfigPath), "config.json present");
    }

    [Test]
    public static void AppConfigStore_DefaultAppDataDir_UnderLocalAppData()
    {
        var dir = AppConfigStore.DefaultAppDataDir();
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        Check.True(dir.StartsWith(local, StringComparison.OrdinalIgnoreCase), "default app data under LOCALAPPDATA");
        Check.True(dir.EndsWith("Fenxiang", StringComparison.Ordinal), "default app data suffix");
    }
}
