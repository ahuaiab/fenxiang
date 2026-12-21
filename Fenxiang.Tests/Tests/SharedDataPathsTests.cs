using Fenxiang.App.Service;
using Fenxiang.Core.Config;

namespace Fenxiang.Tests;

/// <summary>
/// Slice C-6a: shared <c>%PROGRAMDATA%</c> layout migration and read-only SCM
/// state inspection. All paths are rooted in <see cref="TempDir"/>; no real
/// ProgramData directory, user profile or installed service is touched.
/// </summary>
internal sealed class SharedDataPathsTests
{
    [Test]
    public static void SharedDataPaths_Migrate_CopiesConfigAuthAndKeys()
    {
        using var temp = new TempDir();
        var user = temp.Combine("user");
        var program = temp.Combine("program");

        Directory.CreateDirectory(Path.Combine(user, "auth"));
        Directory.CreateDirectory(Path.Combine(user, "keys", "nested"));
        File.WriteAllText(Path.Combine(user, "config.json"), "user-config");
        File.WriteAllText(Path.Combine(user, "auth", "share.key"), "user-key");
        File.WriteAllText(Path.Combine(user, "keys", "device-private.pkcs8.der"), "user-private");
        File.WriteAllText(Path.Combine(user, "keys", "nested", "extra.txt"), "user-extra");

        var result = SharedDataPaths.MigrateFromUserDataIfNeeded(user, program);

        Check.Equal(Path.Combine(temp.Path, "program"), result.ProgramDataDir, "migration returns normalized root");
        Check.Equal(4, result.CopiedCount, "config + auth key + two keys files must be copied");
        Check.Equal(0, result.SkippedCount, "nothing existed in an empty destination");

        Check.Equal("user-config", File.ReadAllText(Path.Combine(program, "config.json")), "config.json copied");
        Check.Equal(
            "user-key",
            File.ReadAllText(Path.Combine(program, "auth", "share.key")),
            "auth\\share.key copied");
        Check.Equal(
            "user-private",
            File.ReadAllText(Path.Combine(program, "keys", "device-private.pkcs8.der")),
            "keys\\device-private.pkcs8.der copied");
        Check.Equal(
            "user-extra",
            File.ReadAllText(Path.Combine(program, "keys", "nested", "extra.txt")),
            "keys\\ nested files copied with structure");
        Check.True(Directory.Exists(Path.Combine(program, "keys")), "keys directory exists");
    }

    [Test]
    public static void SharedDataPaths_Migrate_DoesNotOverwriteExistingDestinationFiles()
    {
        using var temp = new TempDir();
        var user = temp.Combine("user");
        var program = temp.Combine("program");

        Directory.CreateDirectory(Path.Combine(user, "auth"));
        Directory.CreateDirectory(Path.Combine(user, "keys"));
        Directory.CreateDirectory(Path.Combine(program, "auth"));
        Directory.CreateDirectory(Path.Combine(program, "keys"));

        File.WriteAllText(Path.Combine(user, "config.json"), "source-config");
        File.WriteAllText(Path.Combine(user, "auth", "share.key"), "source-key");
        File.WriteAllText(Path.Combine(user, "keys", "device-private.pkcs8.der"), "source-private");
        File.WriteAllText(Path.Combine(user, "keys", "new-public.spki.der"), "source-new");

        File.WriteAllText(Path.Combine(program, "config.json"), "installed-config");
        File.WriteAllText(Path.Combine(program, "auth", "share.key"), "installed-key");
        File.WriteAllText(Path.Combine(program, "keys", "device-private.pkcs8.der"), "installed-private");

        var result = SharedDataPaths.MigrateFromUserDataIfNeeded(user, program);

        Check.Equal(1, result.CopiedCount, "only the missing keys file is copied");
        Check.Equal(3, result.SkippedCount, "existing config/auth/private key are left alone");
        Check.Equal(
            "installed-config",
            File.ReadAllText(Path.Combine(program, "config.json")),
            "config.json must never be overwritten");
        Check.Equal(
            "installed-key",
            File.ReadAllText(Path.Combine(program, "auth", "share.key")),
            "share.key must never be overwritten");
        Check.Equal(
            "installed-private",
            File.ReadAllText(Path.Combine(program, "keys", "device-private.pkcs8.der")),
            "existing device key must never be overwritten");
        Check.Equal(
            "source-new",
            File.ReadAllText(Path.Combine(program, "keys", "new-public.spki.der")),
            "missing keys file is copied");
    }

    [Test]
    public static void SharedDataPaths_Migrate_RejectsUnsafePaths()
    {
        using var temp = new TempDir();
        var user = temp.Combine("user");
        Directory.CreateDirectory(user);

        Check.Throws<ArgumentException>(
            () => SharedDataPaths.MigrateFromUserDataIfNeeded("relative-user", temp.Combine("program")),
            "relative user data directory is rejected");

        Check.Throws<ArgumentException>(
            () => SharedDataPaths.MigrateFromUserDataIfNeeded(user, "relative-program"),
            "relative shared data directory is rejected");

        var volumeRoot = Path.GetPathRoot(Path.GetFullPath(temp.Path));
        Check.NotNull(volumeRoot, "test temp path must have a volume root");
        Check.Throws<ArgumentException>(
            () => SharedDataPaths.MigrateFromUserDataIfNeeded(user, volumeRoot!),
            "a volume root is not a valid shared data directory");

        Check.Throws<ArgumentException>(
            () => SharedDataPaths.MigrateFromUserDataIfNeeded(user, user),
            "identical source and destination are rejected");

        Check.Throws<ArgumentException>(
            () => SharedDataPaths.MigrateFromUserDataIfNeeded(user, Path.Combine(user, "nested")),
            "a destination nested inside the source is rejected");
    }

    [Test]
    public static void SharedDataPaths_Migrate_NormalizesTraversalSegments()
    {
        using var temp = new TempDir();
        var user = temp.Combine("user");
        Directory.CreateDirectory(user);
        File.WriteAllText(Path.Combine(user, "config.json"), "normalized");

        var program = temp.Combine("program", "..", "program");
        var result = SharedDataPaths.MigrateFromUserDataIfNeeded(temp.Combine("user", ".", string.Empty), program);

        Check.Equal(Path.Combine(temp.Path, "program"), result.ProgramDataDir, "traversal segments are normalized");
        Check.True(
            File.Exists(Path.Combine(temp.Path, "program", "config.json")),
            "config lands in the normalized destination");
        Check.False(
            File.Exists(Path.Combine(temp.Path, "config.json")),
            "migration must not escape to the parent directory");
    }

    [Test]
    public static void SharedDataPaths_MissingSource_CreatesEmptySharedLayout()
    {
        using var temp = new TempDir();
        var user = temp.Combine("missing-user");
        var program = temp.Combine("program");

        var result = SharedDataPaths.MigrateFromUserDataIfNeeded(user, program);

        Check.Equal(0, result.CopiedCount, "no source files -> nothing copied");
        Check.Equal(0, result.SkippedCount, "no destination files -> nothing skipped");
        Check.True(Directory.Exists(program), "shared root is created");
        Check.True(Directory.Exists(Path.Combine(program, "auth")), "auth directory is created");
        Check.True(Directory.Exists(Path.Combine(program, "keys")), "keys directory is created");
    }

    [Test]
    public static void SharedDataPaths_EnsureCreated_ExposesUnifiedLayout()
    {
        using var temp = new TempDir();
        var root = temp.Combine("shared");

        var created = SharedDataPaths.EnsureCreated(root);

        Check.Equal(Path.GetFullPath(root), created, "EnsureCreated returns the normalized root");
        Check.Equal(Path.Combine(created, "config.json"), SharedDataPaths.ConfigPath(created), "config path");
        Check.Equal(Path.Combine(created, "auth"), SharedDataPaths.AuthDirectory(created), "auth directory");
        Check.Equal(
            Path.Combine(created, "auth", "share.key"),
            SharedDataPaths.AuthKeyPath(created),
            "auth key path");
        Check.Equal(Path.Combine(created, "keys"), SharedDataPaths.KeysDirectory(created), "keys directory");
        Check.Equal(Path.Combine(created, "ipc.json"), SharedDataPaths.IpcPath(created), "ipc path");
        Check.Equal(
            Path.Combine(created, "service.log"),
            SharedDataPaths.ServiceLogPath(created),
            "service log path");

        var defaultProgramData = SharedDataPaths.DefaultProgramDataDir();
        var commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Check.True(
            defaultProgramData.StartsWith(commonAppData, StringComparison.OrdinalIgnoreCase),
            "default shared root lives under CommonApplicationData");
        Check.True(
            defaultProgramData.EndsWith(SharedDataPaths.DirectoryName, StringComparison.Ordinal),
            "default shared root suffix");
    }

    [Test]
    public static void ServiceInstaller_QueryState_UninstalledReadOnlyQueryDoesNotThrow()
    {
        var first = ServiceInstaller.QueryState();
        var second = ServiceInstaller.QueryState();

        Check.True(
            Enum.IsDefined(typeof(ServiceState), first),
            "QueryState must return a defined service state");
        Check.Equal(first, second, "read-only state query is stable");

        Check.Equal("FenxiangService", ServiceInstaller.ServiceName, "service key name");
        Check.Equal(
            "Fenxiang Background Service",
            ServiceInstaller.DisplayName,
            "service display name");
        Check.Equal("LocalSystem", ServiceInstaller.AccountName, "service account");
        Check.Equal("--service", ServiceInstaller.ServiceArgument, "service command-line switch");

        if (first == ServiceState.NotInstalled)
        {
            Check.Equal(
                ServiceState.NotInstalled,
                first,
                "a machine without the service must report NotInstalled without throwing");
        }
    }

    [Test]
    public static void ServiceInstaller_InstallAndStart_RejectsMissingExecutable()
    {
        using var temp = new TempDir();

        Check.Throws<FileNotFoundException>(
            () => ServiceInstaller.InstallAndStart(temp.Combine("missing.exe")),
            "a missing exe is rejected before touching the SCM");
    }

    [Test]
    public static void ServiceInstaller_EnsureFirewallRules_MissingPath_ReturnsFalseWithoutThrowing()
    {
        using var temp = new TempDir();

        Check.False(
            ServiceInstaller.EnsureFirewallRules(""),
            "an empty path must be rejected without touching the real firewall");
        Check.False(
            ServiceInstaller.EnsureFirewallRules(null!),
            "a null path must be rejected without touching the real firewall");
        Check.False(
            ServiceInstaller.EnsureFirewallRules("   "),
            "a whitespace path must be rejected without touching the real firewall");
        Check.False(
            ServiceInstaller.EnsureFirewallRules(temp.Combine("missing.exe")),
            "a missing exe must be rejected without touching the real firewall");
    }

    [Test]
    public static void ServiceInstaller_ParseExecutablePathFromBinaryPath_HandlesQuotedUnquotedAndEmpty()
    {
        Check.Equal(
            Path.GetFullPath(@"C:\Program Files\Fenxiang\fenxiang.exe"),
            ServiceInstaller.ParseExecutablePathFromBinaryPath(@"""C:\Program Files\Fenxiang\fenxiang.exe"" --service"),
            "quoted binary path with spaces yields the quoted executable path");

        Check.Equal(
            Path.GetFullPath(@"D:\Apps\Fenxiang\fenxiang.exe"),
            ServiceInstaller.ParseExecutablePathFromBinaryPath(@"D:\Apps\Fenxiang\fenxiang.exe --service"),
            "unquoted binary path yields the first whitespace-delimited token");

        Check.Null(ServiceInstaller.ParseExecutablePathFromBinaryPath(null), "null binary path returns null");
        Check.Null(ServiceInstaller.ParseExecutablePathFromBinaryPath(string.Empty), "empty binary path returns null");
        Check.Null(ServiceInstaller.ParseExecutablePathFromBinaryPath("   "), "whitespace-only binary path returns null");
    }
}
