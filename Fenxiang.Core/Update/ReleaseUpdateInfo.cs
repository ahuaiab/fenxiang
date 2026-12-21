namespace Fenxiang.Core.Update;

/// <summary>Packaging variant of the Windows release asset.</summary>
public enum PublishVariant { Fdd, Standalone }

/// <summary>
/// A parsed, trusted, non-draft, non-prerelease GitHub release that is a
/// candidate for an automatic update.
/// </summary>
public sealed record ReleaseUpdateInfo(
    Version Version,
    string TagName,
    string ReleaseName,
    string ReleaseNotes,
    string HtmlUrl,
    string AssetName,
    string AssetDownloadUrl,
    string? ChecksumsDownloadUrl,
    long AssetSizeBytes);

/// <summary>The outcome of an automatic update check.</summary>
public sealed record UpdateCheckResult(
    bool HasUpdate,
    Version CurrentVersion,
    ReleaseUpdateInfo? Latest,
    string? ErrorMessage);

/// <summary>Progress of a streaming release-asset download.</summary>
public sealed record UpdateDownloadProgress(long BytesReceived, long TotalBytes);
