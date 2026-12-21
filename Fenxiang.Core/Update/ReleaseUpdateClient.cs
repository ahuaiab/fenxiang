using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;

namespace Fenxiang.Core.Update;

/// <summary>
/// BCL-only GitHub release update client. Resolves the latest non-draft,
/// non-prerelease release of the Fenxiang repository, verifies the trusted
/// Windows asset and downloads it behind an atomic .part file.
/// </summary>
public static class ReleaseUpdateClient
{
    public const string DefaultLatestReleaseApiUrl = "https://api.github.com/repos/ahuaiab/fenxiang/releases/latest";

    /// <summary>
    /// Parses a semantic version tag (e.g. <c>v0.3.3</c>, <c>0.10.0+abc123</c>,
    /// <c>1.2.3-rc.1</c>) into a normalized three-segment <see cref="Version"/>.
    /// </summary>
    public static bool TryParseSemVer(string? raw, out Version version)
    {
        version = new Version(0, 0, 0);
        if (raw is null)
            return false;

        var span = raw.Trim();
        if (span.Length > 0 && (span[0] == 'v' || span[0] == 'V'))
            span = span.Substring(1);

        // Drop the first pre-release (+) or build-metadata (-) suffix.
        var cut = -1;
        var plus = span.IndexOf('+');
        var minus = span.IndexOf('-');
        if (plus >= 0)
            cut = plus;
        if (minus >= 0 && (cut < 0 || minus < cut))
            cut = minus;
        if (cut >= 0)
            span = span.Substring(0, cut);

        if (!Version.TryParse(span, out var parsed))
            return false;

        if (parsed.Major < 0 || parsed.Minor < 0)
            return false;

        version = new Version(parsed.Major, parsed.Minor, Math.Max(0, parsed.Build));
        return true;
    }

    /// <summary>
    /// Determines whether a download URL is served over HTTPS from one of the
    /// trusted GitHub release asset hosts (the Fenxiang repository path is
    /// required for the plain <c>github.com</c> host).
    /// </summary>
    public static bool IsTrustedDownloadUrl(string? url)
    {
        if (url is null)
            return false;

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return false;

        if (!string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
            return false;

        var host = uri.Host;
        if (host.Equals("github.com", StringComparison.OrdinalIgnoreCase))
            return uri.AbsolutePath.StartsWith("/ahuaiab/fenxiang/", StringComparison.OrdinalIgnoreCase);

        return host.Equals("objects.githubusercontent.com", StringComparison.OrdinalIgnoreCase)
            || host.Equals("release-assets.githubusercontent.com", StringComparison.OrdinalIgnoreCase)
            || host.Equals("github-releases.githubusercontent.com", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Parses the GitHub <c>releases/latest</c> JSON payload and selects the
    /// Windows asset matching <paramref name="preferredVariant"/> (falling back
    /// to the first <c>.exe</c> asset). Returns <c>null</c> for drafts,
    /// pre-releases, untrusted assets or malformed JSON.
    /// </summary>
    public static ReleaseUpdateInfo? ParseLatestReleaseJson(string json, PublishVariant preferredVariant)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json);
        }
        catch (JsonException)
        {
            return null;
        }

        using (document)
        {
            var root = document.RootElement;

            if (root.TryGetProperty("draft", out var draft) && draft.ValueKind == JsonValueKind.True)
                return null;
            if (root.TryGetProperty("prerelease", out var prerelease) && prerelease.ValueKind == JsonValueKind.True)
                return null;

            if (!root.TryGetProperty("tag_name", out var tag) || tag.ValueKind != JsonValueKind.String)
                return null;

            var tagName = tag.GetString() ?? string.Empty;
            if (!TryParseSemVer(tagName, out var version))
                return null;

            var releaseName = tagName;
            if (root.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String)
            {
                var name = nameEl.GetString() ?? string.Empty;
                if (name.Length > 0)
                    releaseName = name;
            }

            var body = root.TryGetProperty("body", out var bodyEl) && bodyEl.ValueKind == JsonValueKind.String
                ? (bodyEl.GetString() ?? string.Empty)
                : string.Empty;

            var htmlUrl = root.TryGetProperty("html_url", out var htmlEl) && htmlEl.ValueKind == JsonValueKind.String
                ? (htmlEl.GetString() ?? string.Empty)
                : string.Empty;

            string? checksumsUrl = null;
            ReleaseUpdateInfo? preferred = null;
            ReleaseUpdateInfo? fallback = null;

            if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assets.EnumerateArray())
                {
                    if (!asset.TryGetProperty("name", out var assetNameEl) || assetNameEl.ValueKind != JsonValueKind.String)
                        continue;
                    var assetName = assetNameEl.GetString() ?? string.Empty;
                    if (assetName.Length == 0)
                        continue;

                    if (!asset.TryGetProperty("browser_download_url", out var assetUrlEl) || assetUrlEl.ValueKind != JsonValueKind.String)
                        continue;
                    var assetUrl = assetUrlEl.GetString() ?? string.Empty;
                    if (assetUrl.Length == 0)
                        continue;

                    if (assetName.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                        checksumsUrl = assetUrl;

                    var isPreferred = preferredVariant == PublishVariant.Fdd
                        ? assetName.EndsWith("-win-x64-fdd.exe", StringComparison.OrdinalIgnoreCase)
                        : assetName.EndsWith("-win-x64-standalone.exe", StringComparison.OrdinalIgnoreCase);

                    if (isPreferred && preferred is null)
                    {
                        preferred = new ReleaseUpdateInfo(
                            version, tagName, releaseName, body, htmlUrl, assetName, assetUrl, null, 0);
                    }
                    else if (fallback is null && assetName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        fallback = new ReleaseUpdateInfo(
                            version, tagName, releaseName, body, htmlUrl, assetName, assetUrl, null, 0);
                    }
                }
            }

            var chosen = preferred ?? fallback;
            if (chosen is null)
                return null;

            if (!IsTrustedDownloadUrl(chosen.AssetDownloadUrl))
                return null;

            if (checksumsUrl is not null && !IsTrustedDownloadUrl(checksumsUrl))
                return null;

            return new ReleaseUpdateInfo(
                version,
                tagName,
                releaseName,
                body,
                htmlUrl,
                chosen.AssetName,
                chosen.AssetDownloadUrl,
                checksumsUrl,
                0);
        }
    }

    /// <summary>
    /// Locates the expected SHA-256 hex digest for <paramref name="assetName"/>
    /// in a <c>SHA256SUMS.txt</c> style listing. Supports both the standard
    /// <c>&lt;hash&gt;  &lt;file&gt;</c> and the binary <c>&lt;hash&gt; *&lt;file&gt;</c>
    /// formats, and matches the file name only after stripping any directory
    /// prefix.
    /// </summary>
    public static bool TryFindExpectedSha256(string checksumsText, string assetName, out string sha256Hex)
    {
        sha256Hex = string.Empty;
        var target = Path.GetFileName(assetName);

        foreach (var rawLine in checksumsText.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line[0] == '#')
                continue;

            var hashStart = 0;
            while (hashStart < line.Length && char.IsWhiteSpace(line[hashStart]))
                hashStart++;

            var hashEnd = hashStart;
            while (hashEnd < line.Length && !char.IsWhiteSpace(line[hashEnd]))
                hashEnd++;

            var hash = line.Substring(hashStart, hashEnd - hashStart);

            var fileStart = hashEnd;
            while (fileStart < line.Length && char.IsWhiteSpace(line[fileStart]))
                fileStart++;

            var filePart = fileStart < line.Length ? line.Substring(fileStart) : string.Empty;
            if (hash.Length == 0 || filePart.Length == 0)
                continue;

            if (filePart.StartsWith("*"))
                filePart = filePart.Substring(1);

            var fileInLine = Path.GetFileName(filePart);
            if (fileInLine is null || !fileInLine.Equals(target, StringComparison.OrdinalIgnoreCase))
                continue;

            if (hash.Length != 64 || !IsHex64(hash))
                continue;

            sha256Hex = hash.ToUpperInvariant();
            return true;
        }

        return false;
    }

    /// <summary>Computes the uppercase hex SHA-256 digest of a file.</summary>
    public static string ComputeFileSha256Hex(string filePath)
    {
        using var stream = File.OpenRead(filePath);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    /// <summary>
    /// Queries the GitHub releases API for the latest non-draft, non-prerelease
    /// release and reports whether it is newer than <paramref name="currentVersion"/>.
    /// </summary>
    public static async Task<UpdateCheckResult> CheckLatestAsync(
        Version currentVersion,
        PublishVariant preferredVariant,
        HttpClient? httpClient = null,
        string? apiUrl = null,
        CancellationToken ct = default)
    {
        var normalized = NormalizeVersion(currentVersion);

        HttpClient? ownedClient = null;
        try
        {
            var client = httpClient ?? (ownedClient = new HttpClient { Timeout = TimeSpan.FromSeconds(12) });

            using var request = new HttpRequestMessage(HttpMethod.Get, apiUrl ?? DefaultLatestReleaseApiUrl);
            request.Headers.UserAgent.Add(new ProductInfoHeaderValue("Fenxiang", normalized.ToString()));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));

            using var response = await client.SendAsync(request, ct).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();

            var json = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

            var latest = ParseLatestReleaseJson(json, preferredVariant);
            if (latest is null)
                return new UpdateCheckResult(false, normalized, null, "未找到可用的正式发布版本。");

            return new UpdateCheckResult(latest.Version > normalized, normalized, latest, null);
        }
        catch (OperationCanceledException)
        {
            if (ct.IsCancellationRequested)
                throw;
            return new UpdateCheckResult(false, normalized, null, "更新检查超时，请稍后重试。");
        }
        catch (HttpRequestException)
        {
            return new UpdateCheckResult(false, normalized, null, "无法连接到更新服务器，请检查网络后重试。");
        }
        catch (JsonException)
        {
            return new UpdateCheckResult(false, normalized, null, "更新服务器返回了无法解析的响应。");
        }
        finally
        {
            ownedClient?.Dispose();
        }
    }

    /// <summary>
    /// Streams the release asset to <paramref name="destinationDirectory"/>,
    /// verifies the MZ header, announced size and published SHA-256 checksum,
    /// then atomically moves the completed <c>.part</c> file into place.
    /// </summary>
    public static async Task<string> DownloadAndVerifyAsync(
        ReleaseUpdateInfo release,
        string destinationDirectory,
        IProgress<UpdateDownloadProgress>? progress = null,
        HttpClient? httpClient = null,
        CancellationToken ct = default)
    {
        if (!IsTrustedDownloadUrl(release.AssetDownloadUrl))
            throw new InvalidDataException("the release asset download url is not trusted.");

        if (string.IsNullOrEmpty(release.AssetName))
            throw new InvalidDataException("the release asset name must be a single file name.");

        var safeName = Path.GetFileName(release.AssetName);
        if (safeName is null || !string.Equals(safeName, release.AssetName, StringComparison.Ordinal))
            throw new InvalidDataException("the release asset name must be a single file name.");

        Directory.CreateDirectory(destinationDirectory);
        var finalPath = Path.Combine(destinationDirectory, safeName);
        var partPath = finalPath + ".part";

        HttpClient? ownedClient = null;
        try
        {
            var client = httpClient ?? (ownedClient = new HttpClient { Timeout = TimeSpan.FromMinutes(5) });

            using var request = new HttpRequestMessage(HttpMethod.Get, release.AssetDownloadUrl);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();

            var totalBytes = response.Content.Headers.ContentLength ?? 0;

            {
                await using var contentStream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using var fileStream = new FileStream(
                    partPath,
                    FileMode.Create,
                    FileAccess.Write,
                    FileShare.None,
                    81920,
                    FileOptions.Asynchronous);

                var buffer = new byte[81920];
                long totalRead = 0;
                int bytesRead;
                while ((bytesRead = await contentStream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    await fileStream.WriteAsync(buffer.AsMemory(0, bytesRead), ct).ConfigureAwait(false);
                    totalRead += bytesRead;
                    progress?.Report(new UpdateDownloadProgress(totalRead, totalBytes));
                }
            }

            var downloadedLength = new FileInfo(partPath).Length;
            if (downloadedLength < 2)
                throw new InvalidDataException("the downloaded asset is too small to be a PE image.");

            byte[] header = new byte[2];
            using (var headerStream = File.OpenRead(partPath))
                headerStream.ReadExactly(header);
            if (header[0] != 0x4D || header[1] != 0x5A)
                throw new InvalidDataException("the downloaded asset is missing the MZ header.");

            if (release.AssetSizeBytes > 0 && downloadedLength != release.AssetSizeBytes)
                throw new InvalidDataException("the downloaded asset size does not match the announced size.");

            if (!string.IsNullOrWhiteSpace(release.ChecksumsDownloadUrl))
            {
                if (!IsTrustedDownloadUrl(release.ChecksumsDownloadUrl))
                    throw new InvalidDataException("the checksums download url is not trusted.");

                string checksumsText;
                using (var checksumsRequest = new HttpRequestMessage(HttpMethod.Get, release.ChecksumsDownloadUrl))
                using (var checksumsResponse = await client.SendAsync(checksumsRequest, ct).ConfigureAwait(false))
                {
                    checksumsResponse.EnsureSuccessStatusCode();
                    checksumsText = await checksumsResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                }

                if (!TryFindExpectedSha256(checksumsText, release.AssetName, out var expectedSha))
                    throw new InvalidDataException("no SHA256 entry was found for the downloaded asset.");

                var actualSha = ComputeFileSha256Hex(partPath);
                if (!string.Equals(actualSha, expectedSha, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("the downloaded asset SHA256 does not match the published checksum.");
            }

            File.Move(partPath, finalPath, overwrite: true);
            return finalPath;
        }
        catch
        {
            if (File.Exists(partPath))
                File.Delete(partPath);
            throw;
        }
        finally
        {
            ownedClient?.Dispose();
        }
    }

    private static Version NormalizeVersion(Version version)
    {
        if (version is null)
            return new Version(0, 0, 0);
        return new Version(version.Major, version.Minor, Math.Max(0, version.Build));
    }

    private static bool IsHex64(string value)
    {
        foreach (var c in value)
        {
            var isHex = (c >= '0' && c <= '9')
                        || (c >= 'a' && c <= 'f')
                        || (c >= 'A' && c <= 'F');
            if (!isHex)
                return false;
        }
        return true;
    }
}
