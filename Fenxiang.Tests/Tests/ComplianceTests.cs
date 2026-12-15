using System.Text.RegularExpressions;

namespace Fenxiang.Tests;

/// <summary>
/// Static open-source compliance scan over every <c>.cs</c>/<c>.csproj</c> file
/// under <c>src/Fenxiang</c>.
///
/// The scan is purely structural and contains no real hardware digest, BLE
/// address, key path, vendor credential or user-specific path. Every pattern is
/// assembled at runtime from generic fragments so this checker never matches
/// its own text.
/// </summary>
internal sealed class ComplianceTests
{
    [Test]
    public static void Compliance_NoRealTable3KeyPathOrHardwareDigest()
    {
        var srcRoot = LocateSourceRoot();

        // Structural fragments only. "PackageReference" is split so this file
        // cannot match the rule it enforces.
        var packageReference = "<" + "PackageReference";

        var extractedKeyPath = new Regex(
            "extracted[\\\\/]+table3\\.key", RegexOptions.IgnoreCase);
        var staticResearchPath = new Regex(
            "pc" + "\\-advertisement" + "\\-candidate",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        var absoluteWindowsUserPath = new Regex(
            "[A-Za-z]:[\\\\/]+Users[\\\\/]", RegexOptions.IgnoreCase);
        var colonMac = new Regex(
            "(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}(?![0-9A-Fa-f])",
            RegexOptions.CultureInvariant);
        var wfdSsid = new Regex(
            "DIRECT-[0-9A-Fa-f]{6,}", RegexOptions.CultureInvariant);
        var literalAuth3 = new Regex(
            @"Auth3\s*=\s*[0-9A-Fa-f]{32,}");

        // Reconstructed via concatenation so this checker file never contains
        // the contiguous private-key marker it forbids.
        var privateKeyMarkers = new[]
        {
            "BEGIN " + "PRIVATE KEY",
            "BEGIN RSA " + "PRIVATE KEY",
            "BEGIN EC " + "PRIVATE KEY",
            "BEGIN OPENSSH " + "PRIVATE KEY",
        };

        var files = EnumerateSourceFiles(srcRoot);
        Check.True(files.Count > 0, "compliance scan must find source files under src/Fenxiang");

        var violations = new List<string>();

        foreach (var file in files)
        {
            string text;
            try
            {
                text = File.ReadAllText(file);
            }
            catch (Exception ex)
            {
                violations.Add($"{file}: unreadable ({ex.GetType().Name})");
                continue;
            }

            void Flag(string reason)
                => violations.Add($"{Relative(srcRoot, file)}: {reason}");

            if (text.Contains(packageReference, StringComparison.OrdinalIgnoreCase))
                Flag("contains a PackageReference element");
            if (extractedKeyPath.IsMatch(text))
                Flag("contains a static extracted table3.key research path");
            if (staticResearchPath.IsMatch(text))
                Flag("contains a static BLE advertisement research path");
            if (absoluteWindowsUserPath.IsMatch(text))
                Flag("contains an absolute Windows user path");
            if (colonMac.IsMatch(text))
                Flag("contains a six-group colon MAC address literal");
            if (wfdSsid.IsMatch(text))
                Flag("contains a WFD DIRECT- SSID literal");
            if (literalAuth3.IsMatch(text))
                Flag("contains a literal 16-byte Auth3 seed");
            foreach (var marker in privateKeyMarkers)
            {
                if (text.Contains(marker, StringComparison.Ordinal))
                {
                    Flag("contains a private-key marker");
                    break;
                }
            }
        }

        if (violations.Count > 0)
        {
            throw new TestFailureException(
                "open-source compliance violations:\n  - " + string.Join("\n  - ", violations));
        }

        Console.WriteLine($"        scanned {files.Count} source/config file(s) — clean");
    }

    [Test]
    public static void Compliance_NoExternalNuGetPackages()
    {
        var srcRoot = LocateSourceRoot();
        var projectFiles = EnumerateSourceFiles(srcRoot)
            .Where(p => p.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase))
            .ToList();

        Check.True(projectFiles.Count >= 2, "expected at least the Core and Tests project files");

        var packageReference = "<" + "PackageReference";
        var offenders = new List<string>();
        foreach (var project in projectFiles)
        {
            var text = File.ReadAllText(project);
            if (text.Contains(packageReference, StringComparison.OrdinalIgnoreCase))
                offenders.Add(Relative(srcRoot, project));
        }

        if (offenders.Count > 0)
            throw new TestFailureException(
                "zero-NuGet policy violated by PackageReference in:\n  - " + string.Join("\n  - ", offenders));
    }

    private static List<string> EnumerateSourceFiles(string srcRoot)
        => Directory.EnumerateFiles(srcRoot, "*", SearchOption.AllDirectories)
            .Where(IsSourceOrConfig)
            .Where(path => !IsBuildOutput(path))
            .OrderBy(path => path, StringComparer.Ordinal)
            .ToList();

    private static bool IsSourceOrConfig(string path)
        => path.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)
           || path.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase);

    private static bool IsBuildOutput(string path)
    {
        var sep = Path.DirectorySeparatorChar;
        var normalized = path.Replace(Path.AltDirectorySeparatorChar, sep);
        return normalized.Contains(sep + "bin" + sep, StringComparison.OrdinalIgnoreCase)
               || normalized.Contains(sep + "obj" + sep, StringComparison.OrdinalIgnoreCase);
    }

    private static string Relative(string root, string path)
        => Path.GetRelativePath(root, path);

    private static string LocateSourceRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "Fenxiang.sln")))
                return directory.FullName;

            var candidate = Path.Combine(directory.FullName, "src", "fenxiang");
            if (Directory.Exists(candidate))
                return candidate;

            directory = directory.Parent;
        }

        throw new TestFailureException(
            "could not locate Fenxiang.sln starting from " + AppContext.BaseDirectory);
    }
}