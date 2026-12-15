using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Fenxiang.Core.Config;

/// <summary>
/// Single source of truth for the shared on-disk locations used by the
/// <c>LocalSystem</c> background service and the per-user tray.
///
/// Everything lives under <c>%PROGRAMDATA%\Fenxiang</c>:
/// <list type="bullet">
/// <item><c>config.json</c></item>
/// <item><c>auth\share.key</c></item>
/// <item><c>keys\</c> (persistent RSA-3072 device identity)</item>
/// <item><c>ipc.json</c> (loopback IPC endpoint/token)</item>
/// <item><c>service.log</c></item>
/// </list>
///
/// The user-scoped <c>%LOCALAPPDATA%\Fenxiang</c> layout is only a
/// migration source; new writes go to the shared root so both modes agree.
/// No secret is embedded here and no path is machine-specific.
/// </summary>
public static class SharedDataPaths
{
    /// <summary>Directory name used below <c>%PROGRAMDATA%</c> and <c>%LOCALAPPDATA%</c>.</summary>
    public const string DirectoryName = "Fenxiang";

    /// <summary>Shared configuration file name.</summary>
    public const string ConfigFileName = "config.json";

    /// <summary>Sub-directory holding the imported Auth3 key.</summary>
    public const string AuthDirectoryName = "auth";

    /// <summary>Imported <c>share.key</c> file name.</summary>
    public const string AuthKeyFileName = "share.key";

    /// <summary>Sub-directory holding the persistent device identity.</summary>
    public const string KeysDirectoryName = "keys";

    /// <summary>Loopback IPC descriptor exposed to the un-elevated shell-send client.</summary>
    public const string IpcFileName = "ipc.json";

    /// <summary>Service-mode diagnostics log.</summary>
    public const string ServiceLogFileName = "service.log";

    /// <summary>Default shared data directory: <c>%PROGRAMDATA%\Fenxiang</c>.</summary>
    public static string DefaultProgramDataDir()
        => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            DirectoryName);

    /// <summary>Legacy per-user data directory: <c>%LOCALAPPDATA%\Fenxiang</c>.</summary>
    public static string DefaultUserDataDir()
        => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            DirectoryName);

    /// <summary>Full path of the shared <c>config.json</c>.</summary>
    public static string ConfigPath(string programDataDir)
        => Path.Combine(NormalizeDirectory(programDataDir, nameof(programDataDir)), ConfigFileName);

    /// <summary>Full path of the shared <c>auth</c> directory.</summary>
    public static string AuthDirectory(string programDataDir)
        => Path.Combine(NormalizeDirectory(programDataDir, nameof(programDataDir)), AuthDirectoryName);

    /// <summary>Full path of the shared <c>auth\share.key</c>.</summary>
    public static string AuthKeyPath(string programDataDir)
        => Path.Combine(AuthDirectory(programDataDir), AuthKeyFileName);

    /// <summary>Full path of the shared <c>keys</c> directory.</summary>
    public static string KeysDirectory(string programDataDir)
        => Path.Combine(NormalizeDirectory(programDataDir, nameof(programDataDir)), KeysDirectoryName);

    /// <summary>Full path of the shared <c>ipc.json</c>.</summary>
    public static string IpcPath(string programDataDir)
        => Path.Combine(NormalizeDirectory(programDataDir, nameof(programDataDir)), IpcFileName);

    /// <summary>Full path of the shared <c>service.log</c>.</summary>
    public static string ServiceLogPath(string programDataDir)
        => Path.Combine(NormalizeDirectory(programDataDir, nameof(programDataDir)), ServiceLogFileName);

    /// <summary>
    /// Creates the shared root and the <c>auth</c>/<c>keys</c> sub-directories,
    /// then applies the shared access rules. Returns the normalized root path.
    /// </summary>
    public static string EnsureCreated(string? programDataDir = null)
    {
        var root = programDataDir is null
            ? NormalizeDirectory(DefaultProgramDataDir(), nameof(programDataDir))
            : NormalizeDirectory(programDataDir, nameof(programDataDir));

        Directory.CreateDirectory(root);
        Directory.CreateDirectory(Path.Combine(root, AuthDirectoryName));
        Directory.CreateDirectory(Path.Combine(root, KeysDirectoryName));
        ApplySharedAccess(root);
        return root;
    }

    /// <summary>
    /// Grants the invoking user and the built-in <c>Users</c> group the access
    /// they need on the shared root: read/execute plus traversal on the root
    /// (inherited), and modify on <c>config.json</c>, <c>auth\</c> and the
    /// imported <c>share.key</c>. The device <c>keys\</c> material stays
    /// read-only to ordinary users. No-op on non-Windows platforms.
    ///
    /// Returns <c>true</c> when every access rule was applied. A restricted host
    /// (for example a security sandbox that denies <c>WRITE_DAC</c>) reports
    /// <c>false</c> instead of aborting: the directory layout and the service
    /// itself must stay usable, and the elevated <c>LocalSystem</c> service is
    /// the component that normally has the rights to apply the rules.
    /// </summary>
    public static bool EnsureSharedAccess(string programDataDir)
    {
        var root = NormalizeDirectory(programDataDir, nameof(programDataDir));
        return ApplySharedAccess(root);
    }

    /// <summary>
    /// Copies the user's previously imported <c>config.json</c>,
    /// <c>auth\share.key</c> and <c>keys\</c> tree into
    /// <paramref name="programDataDir"/>. Existing destination files are never
    /// overwritten. Returns the files copied and the files left untouched.
    /// </summary>
    /// <param name="userAppDataDir">Legacy <c>%LOCALAPPDATA%\Fenxiang</c> directory.</param>
    /// <param name="programDataDir">Shared <c>%PROGRAMDATA%\Fenxiang</c> directory.</param>
    /// <exception cref="ArgumentException">
    /// A path is blank, relative, a volume root, or the two roots overlap.
    /// </exception>
    public static SharedDataMigrationResult MigrateFromUserDataIfNeeded(
        string userAppDataDir,
        string programDataDir)
    {
        var sourceRoot = NormalizeDirectory(userAppDataDir, nameof(userAppDataDir));
        var targetRoot = NormalizeDirectory(programDataDir, nameof(programDataDir));

        // The migration is a one-way copy between two independent roots. Refuse
        // overlapping roots so a recursive keys copy can never walk into its own
        // destination (or silently copy a file onto itself).
        if (IsSameOrDescendant(targetRoot, sourceRoot) ||
            IsSameOrDescendant(sourceRoot, targetRoot))
        {
            throw new ArgumentException(
                "The user data directory and the shared data directory must be separate, non-overlapping paths.",
                nameof(programDataDir));
        }

        EnsureCreated(targetRoot);

        var copied = new List<string>();
        var skipped = new List<string>();

        CopyFileIfMissing(
            Path.Combine(sourceRoot, ConfigFileName),
            Path.Combine(targetRoot, ConfigFileName),
            copied,
            skipped);

        CopyFileIfMissing(
            Path.Combine(sourceRoot, AuthDirectoryName, AuthKeyFileName),
            Path.Combine(targetRoot, AuthDirectoryName, AuthKeyFileName),
            copied,
            skipped);

        var sourceKeys = Path.Combine(sourceRoot, KeysDirectoryName);
        var targetKeys = Path.Combine(targetRoot, KeysDirectoryName);
        Directory.CreateDirectory(targetKeys);
        if (Directory.Exists(sourceKeys))
        {
            CopyDirectoryContents(
                sourceKeys,
                targetKeys,
                sourceKeys,
                targetKeys,
                copied,
                skipped);
        }

        // Re-apply after the copy so the freshly migrated config/key also get
        // the explicit modify rules (root read/execute is inherited).
        ApplySharedAccess(targetRoot);

        return new SharedDataMigrationResult(targetRoot, copied, skipped);
    }

    private static void CopyFileIfMissing(
        string source,
        string destination,
        List<string> copied,
        List<string> skipped)
    {
        if (!File.Exists(source))
            return;

        if (File.Exists(destination))
        {
            skipped.Add(destination);
            return;
        }

        var directory = Path.GetDirectoryName(destination);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        try
        {
            File.Copy(source, destination, overwrite: false);
            MakeWritable(destination);
            copied.Add(destination);
        }
        catch (IOException) when (File.Exists(destination))
        {
            // Another writer won the race; leaving its file untouched is the
            // required no-overwrite behavior.
            skipped.Add(destination);
        }
    }

    private static void CopyDirectoryContents(
        string sourceDir,
        string targetDir,
        string sourceRoot,
        string targetRoot,
        List<string> copied,
        List<string> skipped)
    {
        foreach (var entry in Directory.EnumerateFileSystemEntries(sourceDir))
        {
            var attributes = File.GetAttributes(entry);

            // Never follow a junction/symlink: it could escape the source root
            // or form a cycle.
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                continue;

            var destination = Path.Combine(targetDir, Path.GetFileName(entry));
            EnsureContained(destination, targetRoot);

            if ((attributes & FileAttributes.Directory) != 0)
            {
                Directory.CreateDirectory(destination);
                CopyDirectoryContents(
                    entry,
                    destination,
                    sourceRoot,
                    targetRoot,
                    copied,
                    skipped);
            }
            else
            {
                // Keep the containment check honest for unusual file names too.
                _ = Path.GetRelativePath(sourceRoot, entry);
                CopyFileIfMissing(entry, destination, copied, skipped);
            }
        }
    }

    private static void EnsureContained(string candidate, string root)
    {
        var full = Path.GetFullPath(candidate);
        if (!IsSameOrDescendant(full, root))
        {
            throw new IOException(
                "Refusing to migrate a file outside the shared data directory.");
        }
    }

    private static void MakeWritable(string path)
    {
        if (!OperatingSystem.IsWindows())
            return;

        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReadOnly) != 0)
                File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The ACL is still applied below; a read-only source attribute must
            // not abort the migration.
        }
    }

    private static bool ApplySharedAccess(string root)
    {
        if (!OperatingSystem.IsWindows())
            return true;

        var currentUser = GetCurrentUserSid();
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var applied = true;

        applied &= TryApplyDirectoryRule(
            root,
            FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            currentUser,
            users);

        var authDirectory = Path.Combine(root, AuthDirectoryName);
        if (Directory.Exists(authDirectory))
        {
            applied &= TryApplyDirectoryRule(
                authDirectory,
                FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                currentUser,
                users);
        }

        var configPath = Path.Combine(root, ConfigFileName);
        if (File.Exists(configPath))
            applied &= TryApplyFileRule(configPath, FileSystemRights.Modify, currentUser, users);

        var authKeyPath = Path.Combine(authDirectory, AuthKeyFileName);
        if (File.Exists(authKeyPath))
            applied &= TryApplyFileRule(authKeyPath, FileSystemRights.Modify, currentUser, users);

        return applied;
    }

    private static SecurityIdentifier? GetCurrentUserSid()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidOperationException)
        {
            return null;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool TryApplyDirectoryRule(
        string path,
        FileSystemRights rights,
        InheritanceFlags inheritance,
        SecurityIdentifier? currentUser,
        SecurityIdentifier users)
    {
        try
        {
            var info = new DirectoryInfo(path);
            var security = info.GetAccessControl();
            AddRule(security, currentUser, rights, inheritance, Path.GetFullPath(path));
            AddRule(security, users, rights, inheritance, Path.GetFullPath(path));
            info.SetAccessControl(security);
            return true;
        }
        catch (Exception ex) when (IsAccessControlFailure(ex))
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool TryApplyFileRule(
        string path,
        FileSystemRights rights,
        SecurityIdentifier? currentUser,
        SecurityIdentifier users)
    {
        try
        {
            var info = new FileInfo(path);
            var security = info.GetAccessControl();
            AddRule(security, currentUser, rights, InheritanceFlags.None, Path.GetFullPath(path));
            AddRule(security, users, rights, InheritanceFlags.None, Path.GetFullPath(path));
            info.SetAccessControl(security);
            return true;
        }
        catch (Exception ex) when (IsAccessControlFailure(ex))
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static void AddRule(
        FileSystemSecurity security,
        SecurityIdentifier? sid,
        FileSystemRights rights,
        InheritanceFlags inheritance,
        string path)
    {
        if (sid is null)
            return;

        var rule = new FileSystemAccessRule(
            sid,
            rights,
            inheritance,
            PropagationFlags.None,
            AccessControlType.Allow);

        // Idempotent: remove the exact rule before adding it so repeated
        // installs do not grow the ACL.
        security.RemoveAccessRuleSpecific(rule);
        security.AddAccessRule(rule);
    }

    private static bool IsAccessControlFailure(Exception ex)
        => ex is UnauthorizedAccessException
            or IOException
            or InvalidOperationException
            or PlatformNotSupportedException
            or PrivilegeNotHeldException;

    private static string NormalizeDirectory(string path, string parameterName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path, parameterName);

        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException(
                "The path must be fully qualified.",
                parameterName);
        }

        string full;
        try
        {
            full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException("The path is not a valid directory path.", parameterName, ex);
        }

        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root) ||
            string.Equals(
                full,
                Path.TrimEndingDirectorySeparator(root),
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "The path must name a directory below a volume root.",
                parameterName);
        }

        return full;
    }

    private static bool IsSameOrDescendant(string candidate, string root)
    {
        var normalizedCandidate = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidate));
        var normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));

        if (string.Equals(normalizedCandidate, normalizedRoot, StringComparison.OrdinalIgnoreCase))
            return true;

        var prefix = normalizedRoot + Path.DirectorySeparatorChar;
        return normalizedCandidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>Result of <see cref="SharedDataPaths.MigrateFromUserDataIfNeeded"/>.</summary>
public sealed class SharedDataMigrationResult
{
    internal SharedDataMigrationResult(
        string programDataDir,
        IReadOnlyList<string> copiedFiles,
        IReadOnlyList<string> skippedFiles)
    {
        ProgramDataDir = programDataDir;
        CopiedFiles = copiedFiles;
        SkippedFiles = skippedFiles;
    }

    /// <summary>The normalized shared data directory that was populated.</summary>
    public string ProgramDataDir { get; }

    /// <summary>Full destination paths that were copied.</summary>
    public IReadOnlyList<string> CopiedFiles { get; }

    /// <summary>Full destination paths that already existed and were left untouched.</summary>
    public IReadOnlyList<string> SkippedFiles { get; }

    /// <summary>Number of files copied.</summary>
    public int CopiedCount => CopiedFiles.Count;

    /// <summary>Number of pre-existing destination files left untouched.</summary>
    public int SkippedCount => SkippedFiles.Count;
}