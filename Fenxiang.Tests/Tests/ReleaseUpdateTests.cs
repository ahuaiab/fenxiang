using System.Text;
using Fenxiang.Core.Update;

namespace Fenxiang.Tests;

internal sealed class ReleaseUpdateTests
{
    [Test]
    public static void TryParseSemVer_AcceptsNormalizedAndPrereleaseForms()
    {
        Check.True(ReleaseUpdateClient.TryParseSemVer("v0.3.2", out var v1), "v0.3.2 must parse");
        Check.Equal(new Version(0, 3, 2), v1, "v0.3.2 must normalize to 0.3.2");

        Check.True(ReleaseUpdateClient.TryParseSemVer("0.3.2.0", out var v2), "0.3.2.0 must parse");
        Check.Equal(new Version(0, 3, 2), v2, "0.3.2.0 must normalize to 0.3.2");

        Check.True(ReleaseUpdateClient.TryParseSemVer("0.10.0+abc123", out var v3), "0.10.0+abc123 must parse");
        Check.Equal(new Version(0, 10, 0), v3, "0.10.0+abc123 must normalize to 0.10.0");

        Check.True(ReleaseUpdateClient.TryParseSemVer("1.2.3-rc.1", out var v4), "1.2.3-rc.1 must parse");
        Check.Equal(new Version(1, 2, 3), v4, "1.2.3-rc.1 must normalize to 1.2.3");

        Check.False(ReleaseUpdateClient.TryParseSemVer("", out var e1), "empty string must fail");
        Check.Equal(new Version(0, 0, 0), e1, "failed parse must yield 0.0.0");

        Check.False(ReleaseUpdateClient.TryParseSemVer("abc", out var e2), "abc must fail");
        Check.False(ReleaseUpdateClient.TryParseSemVer(null, out var e3), "null must fail");
    }

    [Test]
    public static void TryParseSemVer_VersionComparisonRespectsNumericOrdering()
    {
        Check.True(ReleaseUpdateClient.TryParseSemVer("0.10.0", out var a), "0.10.0 must parse");
        Check.True(ReleaseUpdateClient.TryParseSemVer("0.3.9", out var b), "0.3.9 must parse");
        Check.True(a > b, "0.10.0 must be greater than 0.3.9");
    }

    [Test]
    public static void IsTrustedDownloadUrl_AllowsApprovedGitHubHosts()
    {
        Check.True(
            ReleaseUpdateClient.IsTrustedDownloadUrl(
                "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe"),
            "github.com Fenxiang release download must be trusted");

        Check.True(
            ReleaseUpdateClient.IsTrustedDownloadUrl(
                "https://objects.githubusercontent.com/github-production-release-asset-2e65be/Fenxiang.exe"),
            "objects.githubusercontent.com must be trusted");

        Check.True(
            ReleaseUpdateClient.IsTrustedDownloadUrl(
                "https://release-assets.githubusercontent.com/asset/Fenxiang.exe"),
            "release-assets.githubusercontent.com must be trusted");

        Check.True(
            ReleaseUpdateClient.IsTrustedDownloadUrl(
                "https://github-releases.githubusercontent.com/asset/Fenxiang.exe"),
            "github-releases.githubusercontent.com must be trusted");
    }

    [Test]
    public static void IsTrustedDownloadUrl_RejectsUntrustedOrInsecureUrls()
    {
        Check.False(
            ReleaseUpdateClient.IsTrustedDownloadUrl("http://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang.exe"),
            "plain http must be rejected");

        Check.False(
            ReleaseUpdateClient.IsTrustedDownloadUrl("https://github.com/other/repo/releases/download/v0.3.3/Fenxiang.exe"),
            "other repositories must be rejected");

        Check.False(
            ReleaseUpdateClient.IsTrustedDownloadUrl("https://evil.example.com/Fenxiang.exe"),
            "untrusted hosts must be rejected");

        Check.False(
            ReleaseUpdateClient.IsTrustedDownloadUrl("not a url"),
            "relative text must be rejected");

        Check.False(
            ReleaseUpdateClient.IsTrustedDownloadUrl(null),
            "null must be rejected");
    }

    [Test]
    public static void ParseLatestReleaseJson_PrefersFddVariant()
    {
        var json = ReleaseJson(assets: new[]
        {
            ("SHA256SUMS.txt", "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/SHA256SUMS.txt"),
            ("Fenxiang-0.3.3-win-x64-standalone.exe", "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-standalone.exe"),
            ("Fenxiang-0.3.3-win-x64-fdd.exe", "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe"),
        });

        var result = ReleaseUpdateClient.ParseLatestReleaseJson(json, PublishVariant.Fdd);
        Check.NotNull(result, "FDD parse must return a result");
        Check.Equal("Fenxiang-0.3.3-win-x64-fdd.exe", result!.AssetName, "FDD variant must select the fdd asset");
        Check.Equal(new Version(0, 3, 3), result!.Version, "FDD parse must carry the tag version");
        Check.Equal(
            "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/SHA256SUMS.txt",
            result!.ChecksumsDownloadUrl,
            "FDD parse must capture the checksums url");
    }

    [Test]
    public static void ParseLatestReleaseJson_PrefersStandaloneVariant()
    {
        var json = ReleaseJson(assets: new[]
        {
            ("SHA256SUMS.txt", "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/SHA256SUMS.txt"),
            ("Fenxiang-0.3.3-win-x64-fdd.exe", "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe"),
            ("Fenxiang-0.3.3-win-x64-standalone.exe", "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-standalone.exe"),
        });

        var result = ReleaseUpdateClient.ParseLatestReleaseJson(json, PublishVariant.Standalone);
        Check.NotNull(result, "Standalone parse must return a result");
        Check.Equal("Fenxiang-0.3.3-win-x64-standalone.exe", result!.AssetName, "Standalone variant must select the standalone asset");
    }

    [Test]
    public static void ParseLatestReleaseJson_MissingPreferred_FallsBackToFirstExe()
    {
        var json = ReleaseJson(assets: new[]
        {
            ("SHA256SUMS.txt", "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/SHA256SUMS.txt"),
            ("Fenxiang-0.3.3-win-x64-standalone.exe", "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-standalone.exe"),
        });

        var result = ReleaseUpdateClient.ParseLatestReleaseJson(json, PublishVariant.Fdd);
        Check.NotNull(result, "fallback parse must return a result");
        Check.Equal("Fenxiang-0.3.3-win-x64-standalone.exe", result!.AssetName, "missing preferred variant falls back to the .exe asset");
    }

    [Test]
    public static void ParseLatestReleaseJson_DraftRelease_ReturnsNull()
    {
        var json = ReleaseJson(draft: true, assets: new[]
        {
            ("Fenxiang-0.3.3-win-x64-fdd.exe", "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe"),
        });

        Check.Null(ReleaseUpdateClient.ParseLatestReleaseJson(json, PublishVariant.Fdd), "draft release must be ignored");
    }

    [Test]
    public static void ParseLatestReleaseJson_PrereleaseRelease_ReturnsNull()
    {
        var json = ReleaseJson(prerelease: true, assets: new[]
        {
            ("Fenxiang-0.3.3-win-x64-fdd.exe", "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe"),
        });

        Check.Null(ReleaseUpdateClient.ParseLatestReleaseJson(json, PublishVariant.Fdd), "prerelease must be ignored");
    }

    [Test]
    public static void ParseLatestReleaseJson_UntrustedDomain_ReturnsNull()
    {
        var json = ReleaseJson(assets: new[]
        {
            ("Fenxiang-0.3.3-win-x64-fdd.exe", "https://evil.example.com/Fenxiang-0.3.3-win-x64-fdd.exe"),
        });

        Check.Null(ReleaseUpdateClient.ParseLatestReleaseJson(json, PublishVariant.Fdd), "untrusted asset domain must yield null");
    }

    [Test]
    public static void TryFindExpectedSha256_ParsesStandardDoubleSpaceFormat()
    {
        var name = "Fenxiang-0.3.3-win-x64-fdd.exe";
        var line = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff  " + name + "\n";

        Check.True(ReleaseUpdateClient.TryFindExpectedSha256(line, name, out var sha), "standard double-space format must match");
        Check.Equal("00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF", sha, "standard format hash must be returned uppercase");
    }

    [Test]
    public static void TryFindExpectedSha256_ParsesBinaryStarFormat()
    {
        var name = "Fenxiang-0.3.3-win-x64-fdd.exe";
        var line = "112233445566778899aabbccddeeff00112233445566778899aabbccddeeff11  *" + name + "\n";

        Check.True(ReleaseUpdateClient.TryFindExpectedSha256(line, name, out var sha), "binary star format must match");
        Check.Equal("112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF11", sha, "binary format hash must be returned uppercase");
    }

    [Test]
    public static void TryFindExpectedSha256_MatchesFileNameWithPathPrefix()
    {
        var name = "Fenxiang-0.3.3-win-x64-fdd.exe";
        var line = "2233445566778899aabbccddeeff00112233445566778899aabbccddeeff2233  releases/download/v0.3.3/" + name + "\n";

        Check.True(ReleaseUpdateClient.TryFindExpectedSha256(line, name, out var sha), "path-prefixed file name must match");
        Check.Equal("2233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF2233", sha, "path-prefixed hash must be returned uppercase");
    }

    [Test]
    public static void TryFindExpectedSha256_RejectsIllegalHashLengths()
    {
        var name = "Fenxiang-0.3.3-win-x64-fdd.exe";
        var tooShort = new string('a', 63) + "  " + name + "\n";
        var tooLong = new string('a', 65) + "  " + name + "\n";

        Check.False(ReleaseUpdateClient.TryFindExpectedSha256(tooShort, name, out _), "63-char hash must be rejected");
        Check.False(ReleaseUpdateClient.TryFindExpectedSha256(tooLong, name, out _), "65-char hash must be rejected");
    }

    [Test]
    public static void TryFindExpectedSha256_MissingEntry_ReturnsFalse()
    {
        var name = "Fenxiang-0.3.3-win-x64-fdd.exe";
        var line = "33445566778899aabbccddeeff00112233445566778899aabbccddeeff3344  SomeOtherAsset.exe\n";

        Check.False(ReleaseUpdateClient.TryFindExpectedSha256(line, name, out _), "missing entry must return false");
    }

    private static string ReleaseJson(
        string tagName = "v0.3.3",
        string? name = null,
        string? body = null,
        string? htmlUrl = null,
        bool draft = false,
        bool prerelease = false,
        params (string Name, string Url)[] assets)
    {
        var builder = new StringBuilder();
        builder.Append('{');
        builder.Append("\"tag_name\": \"").Append(tagName).Append("\",");
        builder.Append("\"name\": ").Append(JsonString(name)).Append(',');
        builder.Append("\"body\": ").Append(JsonString(body)).Append(',');
        builder.Append("\"html_url\": ").Append(JsonString(htmlUrl)).Append(',');
        builder.Append("\"draft\": ").Append(draft ? "true" : "false").Append(',');
        builder.Append("\"prerelease\": ").Append(prerelease ? "true" : "false").Append(',');
        builder.Append("\"assets\": [");
        for (var i = 0; i < assets.Length; i++)
        {
            if (i > 0)
                builder.Append(',');
            builder.Append("{\"name\": \"").Append(assets[i].Name).Append("\", \"browser_download_url\": \"").Append(assets[i].Url).Append("\"}");
        }
        builder.Append("]}");
        return builder.ToString();
    }

    private static string JsonString(string? value)
        => value is null ? "null" : "\"" + value + "\"";
}
