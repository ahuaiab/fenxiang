using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using Fenxiang.Core.Config;

namespace Fenxiang.Core.Auth;

/// <summary>
/// Thrown when unpacking an installer archive requires an external archiver
/// (such as 7-Zip) that is not currently installed on the machine.
/// </summary>
public sealed class ArchiverNotFoundException : InvalidOperationException
{
    public ArchiverNotFoundException(string message) : base(message) { }
}

/// <summary>
/// Extracts the four near-field derivation blocks (<c>Auth3</c>, <c>Seed1</c>,
/// <c>Seed2</c>, <c>BaseKey</c>) from a user-selected local directory (D-025,
/// plan B).
///
/// <para>
/// The extraction is purely structural: it validates the PE64 header, parses the
/// section table, and then <b>scans bytes</b> for
/// <list type="bullet">
/// <item>the 24-character Base64 <c>BaseKey</c> literal in <c>.rdata</c>,</item>
/// <item>the 32-character upper-case hex <c>Seed1</c>/<c>Seed2</c> literals in
/// <c>.data</c>, and</item>
/// <item>the x64 RIP-relative <c>0F 10 05 &lt;disp32&gt;</c> loads in
/// <c>.text</c> that decide which seed is loaded first.</item>
/// </list>
/// </para>
///
/// No vendor constant, fixed file offset, hard-coded key value or external
/// package is embedded here: everything is discovered from the bytes the user
/// points the tool at, and the synthetic test fixture is built in memory.
/// </summary>
public static class LocalKeyExtractor
{
    /// <summary>Required key block length in bytes.</summary>
    private const int KeyLength = AuthKeyBundle.KeyLength;

    /// <summary>File-name stem (without extension) of the companion native component.</summary>
    private const string CompanionComponentStem = "Nearby";

    /// <summary>Standard key-file sub-directory name.</summary>
    private const string AuthDirectoryName = "auth";

    /// <summary>Standard key-file name.</summary>
    private const string AuthKeyFileName = "share.key";

    /// <summary>
    /// Extracts <c>Seed1</c>, <c>Seed2</c> and <c>BaseKey</c> from an in-memory
    /// PE64 image.
    /// </summary>
    /// <exception cref="FormatException">
    /// The image is not a PE64 file, a required section is missing, the
    /// <c>BaseKey</c> literal is not unique, or the seed load order cannot be
    /// determined.
    /// </exception>
    public static (byte[] Seed1, byte[] Seed2, byte[] BaseKey) ExtractDerivationFromPe64(
        ReadOnlySpan<byte> peBytes)
    {
        var sections = ParseSections(peBytes);
        var text = FindSection(sections, ".text");
        var rdata = FindSection(sections, ".rdata");
        var data = FindSection(sections, ".data");

        var baseKey = ExtractBaseKey(peBytes, rdata);
        var candidates = ExtractSeedCandidates(peBytes, data);
        var (seed1, seed2) = OrderSeeds(peBytes, text, candidates);
        return (seed1, seed2, baseKey);
    }

    /// <summary>
    /// Reads <c>Auth3</c> from the <c>[Nearby]</c> section of
    /// <paramref name="keyFilePath"/> and combines it with the derivation blocks
    /// extracted from <paramref name="nearbyDllPath"/>.
    /// </summary>
    /// <exception cref="FormatException">Either input cannot be parsed.</exception>
    public static AuthKeyBundle ExtractFromFiles(string keyFilePath, string nearbyDllPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(nearbyDllPath);

        string text;
        try
        {
            text = File.ReadAllText(keyFilePath, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new FormatException("Cannot read the key file.", ex);
        }

        var auth3 = ParseAuth3(text);
        var (seed1, seed2, baseKey) =
            ExtractDerivationFromPe64(File.ReadAllBytes(nearbyDllPath));
        return new AuthKeyBundle(auth3, seed1, seed2, baseKey);
    }

    /// <summary>
    /// Recursively (depth &#8804; 4) locates a parseable <c>.key</c> file and the
    /// companion native component, then returns the combined bundle.
    /// </summary>
    /// <exception cref="FormatException">The directory does not yield a bundle.</exception>
    public static AuthKeyBundle ExtractFromDirectory(string directoryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directoryPath);

        if (!Directory.Exists(directoryPath))
            throw new FormatException("The selected directory does not exist.");

        var files = EnumerateFilesBounded(directoryPath, maxDepth: 4);

        var components = files
            .Where(static path =>
                string.Equals(Path.GetExtension(path), ".dll", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(
                    Path.GetFileNameWithoutExtension(path),
                    CompanionComponentStem,
                    StringComparison.OrdinalIgnoreCase))
            .OrderBy(static path => path, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (components.Count == 0)
            throw new FormatException(
                "No companion native component (" + CompanionComponentStem + ".dll) found in the directory.");

        var keyFiles = files
            .Where(static path =>
                string.Equals(Path.GetExtension(path), ".key", StringComparison.OrdinalIgnoreCase))
            .Where(IsParseableKeyFile)
            .OrderBy(static path => path, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (keyFiles.Count == 0)
            throw new FormatException(
                "No .key file with a parseable [Nearby] Auth3 value found in the directory.");

        FormatException? lastError = null;
        foreach (var component in components)
        {
            foreach (var keyFile in keyFiles)
            {
                try
                {
                    return ExtractFromFiles(keyFile, component);
                }
                catch (FormatException ex)
                {
                    lastError = ex;
                }
            }
        }

        throw new FormatException(
            "Could not extract a key bundle from the selected directory.", lastError);
    }

    /// <summary>
    /// Atomically writes <paramref name="bundle"/> to
    /// <c>&lt;appDataDir&gt;\auth\share.key</c>, then re-reads it with
    /// <see cref="AuthKeyLoader.LoadKeyBundle"/> to prove the round trip.
    /// </summary>
    /// <returns>The full path of the written key file.</returns>
    /// <exception cref="FormatException">The written file fails to re-validate.</exception>
    public static string WriteKeyBundleFile(AuthKeyBundle bundle, string? appDataDir = null)
    {
        ArgumentNullException.ThrowIfNull(bundle);

        var directory = string.IsNullOrWhiteSpace(appDataDir)
            ? SharedDataPaths.DefaultProgramDataDir()
            : appDataDir!;
        var authDir = Path.Combine(directory, AuthDirectoryName);
        Directory.CreateDirectory(authDir);

        var target = Path.Combine(authDir, AuthKeyFileName);

        var builder = new StringBuilder();
        builder.Append("[Nearby]").Append("\r\n");
        builder.Append("Auth3=").Append(EncodeAuth3Envelope(bundle.Auth3)).Append("\r\n");
        builder.Append("Seed1=").Append(Convert.ToHexString(bundle.Seed1)).Append("\r\n");
        builder.Append("Seed2=").Append(Convert.ToHexString(bundle.Seed2)).Append("\r\n");
        builder.Append("BaseKey=").Append(Convert.ToHexString(bundle.BaseKey)).Append("\r\n");

        var temp = target + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllText(temp, builder.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(temp, target, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temp))
                    File.Delete(temp);
            }
            catch
            {
                // Best effort; a stale temp file must not fail the write.
            }
        }

        // Read-back validation: the caller is only handed a path that the
        // standard loader can consume.
        _ = AuthKeyLoader.LoadKeyBundle(target);
        return Path.GetFullPath(target);
    }

    /// <summary>Combines <see cref="ExtractFromDirectory"/> and <see cref="WriteKeyBundleFile"/>.</summary>
    /// <returns>The full path of the written key file.</returns>
    public static string ImportFromDirectory(string directoryPath, string? appDataDir = null)
    {
        var bundle = ExtractFromDirectory(directoryPath);
        return WriteKeyBundleFile(bundle, appDataDir);
    }

    /// <summary>
    /// Extracts key material from an installer or archive (<c>.exe</c>, <c>.zip</c>,
    /// <c>.7z</c>) into a temporary folder, imports it into
    /// <c>&lt;appDataDir&gt;\auth\share.key</c>, and deletes the temporary folder.
    /// </summary>
    public static string ImportFromArchiveOrInstaller(string archivePath, string? appDataDir = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archivePath);
        if (!File.Exists(archivePath))
            throw new FormatException("所选安装包或压缩包不存在。");

        var ext = Path.GetExtension(archivePath);
        var tempDir = Path.Combine(
            Path.GetTempPath(),
            "fenxiang-extract-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            if (string.Equals(ext, ".zip", StringComparison.OrdinalIgnoreCase))
            {
                ZipFile.ExtractToDirectory(archivePath, tempDir, overwriteFiles: true);
            }
            else
            {
                ExtractWithInstalledArchiver(archivePath, tempDir, ext);
            }

            return ImportFromDirectory(tempDir, appDataDir);
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                    Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
                // Best effort cleanup of temporary extraction directory.
            }
        }
    }

    private static void ExtractWithInstalledArchiver(string archivePath, string tempDir, string ext)
    {
        var componentPattern = "*" + CompanionComponentStem + ".dll";

        // 1) 7-Zip (fast targeted extraction: only *.key and companion DLL).
        var sevenZip = FindExecutable(
            "7z.exe",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "7-Zip", "7z.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "7-Zip", "7z.exe"));
        if (sevenZip is not null)
        {
            if (RunArchiver(sevenZip, $"e -y -r \"-o{tempDir}\" \"{archivePath}\" *.key {componentPattern}"))
                return;
            // Fallback to full extract in case of nested SFX archive layout.
            if (RunArchiver(sevenZip, $"x -y \"-o{tempDir}\" \"{archivePath}\""))
                return;
        }

        // 2) Bandizip CLI.
        var bandizip = FindExecutable(
            "bz.exe",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Bandizip", "bz.exe"));
        if (bandizip is not null &&
            RunArchiver(bandizip, $"x -y \"-o:{tempDir}\" \"{archivePath}\""))
        {
            return;
        }

        // 3) WinRAR.
        var winrar = FindExecutable(
            "WinRAR.exe",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WinRAR", "WinRAR.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "WinRAR", "WinRAR.exe"));
        if (winrar is not null &&
            RunArchiver(winrar, $"e -y \"{archivePath}\" *.key {componentPattern} \"{tempDir}\\\""))
        {
            return;
        }

        // 4) Windows 11 built-in tar.exe (supports .7z on Windows 11 23H2+).
        if (string.Equals(ext, ".7z", StringComparison.OrdinalIgnoreCase))
        {
            var tar = Path.Combine(Environment.SystemDirectory, "tar.exe");
            if (File.Exists(tar) && RunArchiver(tar, $"-xf \"{archivePath}\" -C \"{tempDir}\""))
                return;
        }

        throw new ArchiverNotFoundException(
            "未检测到 7-Zip 等解压工具，请先安装 7-Zip 后再拖入安装包，或手动解压后直接将文件夹拖入本窗口。");
    }

    /// <summary>
    /// Attempts to install 7-Zip silently using Windows' built-in <c>winget</c>
    /// CLI so non-technical users can unpack installer packages with one click.
    /// </summary>
    public static bool TryInstallSevenZipViaWinget(out string detail)
    {
        var winget = FindExecutable("winget.exe");
        if (winget is null)
        {
            detail = "当前系统未安装 winget，请前往 7-zip.org 手动下载安装 7-Zip。";
            return false;
        }

        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = winget,
                Arguments = "install -e --id 7zip.7zip --accept-package-agreements --accept-source-agreements --silent",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            if (proc is null)
            {
                detail = "无法启动 winget 进程。";
                return false;
            }

            if (!proc.WaitForExit(180_000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                detail = "winget 安装 7-Zip 超时，请检查网络或手动安装 7-Zip。";
                return false;
            }

            var sevenZip = FindExecutable(
                "7z.exe",
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "7-Zip", "7z.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "7-Zip", "7z.exe"));
            if (sevenZip is not null)
            {
                detail = "7-Zip 安装完成。";
                return true;
            }

            detail = $"winget 退出码 {proc.ExitCode}，未检测到 7z.exe，请手动安装 7-Zip。";
            return false;
        }
        catch (Exception ex)
        {
            detail = "自动安装 7-Zip 失败：" + ex.Message;
            return false;
        }
    }

    private static string? FindExecutable(string fileName, params string[] knownPaths)
    {
        foreach (var candidate in knownPaths)
        {
            if (!string.IsNullOrWhiteSpace(candidate) && File.Exists(candidate))
                return candidate;
        }

        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(pathEnv))
        {
            foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                try
                {
                    var full = Path.Combine(dir.Trim(), fileName);
                    if (File.Exists(full))
                        return full;
                }
                catch
                {
                    // Ignore malformed PATH entries.
                }
            }
        }

        return null;
    }

    private static bool RunArchiver(string exePath, string arguments)
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            if (proc is null)
                return false;
            if (!proc.WaitForExit(120_000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return false;
            }

            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    // ---- PE64 parsing ----------------------------------------------------

    private readonly struct SectionInfo
    {
        public SectionInfo(string name, uint virtualAddress, uint virtualSize, uint pointerToRawData, uint sizeOfRawData)
        {
            Name = name;
            VirtualAddress = virtualAddress;
            VirtualSize = virtualSize;
            PointerToRawData = pointerToRawData;
            SizeOfRawData = sizeOfRawData;
        }

        public string Name { get; }

        public uint VirtualAddress { get; }

        public uint VirtualSize { get; }

        public uint PointerToRawData { get; }

        public uint SizeOfRawData { get; }
    }

    private static List<SectionInfo> ParseSections(ReadOnlySpan<byte> pe)
    {
        // DOS header: 'MZ' and a valid e_lfanew pointer.
        if (pe.Length < 0x40 || pe[0] != (byte)'M' || pe[1] != (byte)'Z')
            throw new FormatException("Not a PE image (missing MZ header).");

        var peOffset = BinaryPrimitives.ReadInt32LittleEndian(pe.Slice(0x3C, 4));
        if (peOffset < 0 || peOffset + 4 + 20 > pe.Length)
            throw new FormatException("Invalid PE header offset.");

        // PE signature: "PE\0\0".
        if (pe[peOffset] != (byte)'P' ||
            pe[peOffset + 1] != (byte)'E' ||
            pe[peOffset + 2] != 0 ||
            pe[peOffset + 3] != 0)
        {
            throw new FormatException("Not a PE image (missing PE signature).");
        }

        var coffOffset = peOffset + 4;
        var numberOfSections = BinaryPrimitives.ReadUInt16LittleEndian(pe.Slice(coffOffset + 2, 2));
        var sizeOfOptionalHeader = BinaryPrimitives.ReadUInt16LittleEndian(pe.Slice(coffOffset + 16, 2));

        var optionalOffset = coffOffset + 20;
        if (optionalOffset + 2 > pe.Length)
            throw new FormatException("Truncated optional header.");

        var magic = BinaryPrimitives.ReadUInt16LittleEndian(pe.Slice(optionalOffset, 2));
        if (magic != 0x20B)
            throw new FormatException("Not a PE32+ (PE64) image.");

        var sectionTableOffset = optionalOffset + sizeOfOptionalHeader;
        if (numberOfSections == 0)
            throw new FormatException("PE image has no sections.");

        var sections = new List<SectionInfo>(numberOfSections);
        for (var index = 0; index < numberOfSections; index++)
        {
            var offset = sectionTableOffset + (index * 40);
            if (offset + 40 > pe.Length)
                throw new FormatException("Truncated section table.");

            var nameBytes = pe.Slice(offset, 8);
            var length = 0;
            while (length < 8 && nameBytes[length] != 0)
                length++;
            var name = Encoding.ASCII.GetString(nameBytes[..length]);

            var virtualSize = BinaryPrimitives.ReadUInt32LittleEndian(pe.Slice(offset + 8, 4));
            var virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(pe.Slice(offset + 12, 4));
            var sizeOfRawData = BinaryPrimitives.ReadUInt32LittleEndian(pe.Slice(offset + 16, 4));
            var pointerToRawData = BinaryPrimitives.ReadUInt32LittleEndian(pe.Slice(offset + 20, 4));

            sections.Add(new SectionInfo(
                name, virtualAddress, virtualSize, pointerToRawData, sizeOfRawData));
        }

        return sections;
    }

    private static SectionInfo FindSection(List<SectionInfo> sections, string name)
    {
        foreach (var section in sections)
        {
            if (string.Equals(section.Name, name, StringComparison.Ordinal))
                return section;
        }

        throw new FormatException("Required PE section " + name + " not found.");
    }

    private static bool TryGetRawData(SectionInfo section, ReadOnlySpan<byte> pe, out ReadOnlySpan<byte> raw)
    {
        raw = default;
        if (section.SizeOfRawData == 0 || section.PointerToRawData >= pe.Length)
            return false;

        var end = (long)section.PointerToRawData + section.SizeOfRawData;
        if (end > pe.Length)
            end = pe.Length;

        var start = (int)section.PointerToRawData;
        var count = (int)(end - start);
        if (count <= 0)
            return false;

        raw = pe.Slice(start, count);
        return true;
    }

    // ---- BaseKey (unique Base64 literal in .rdata) -----------------------

    private static byte[] ExtractBaseKey(ReadOnlySpan<byte> pe, SectionInfo rdata)
    {
        if (!TryGetRawData(rdata, pe, out var raw))
            throw new FormatException("The .rdata section has no raw data.");

        var hits = new List<byte[]>();
        for (var index = 0; index + 24 <= raw.Length; index++)
        {
            // NUL boundary before the literal (or the start of the section).
            if (index != 0 && raw[index - 1] != 0)
                continue;

            var after = index + 24;
            if (after >= raw.Length || raw[after] != 0)
                continue;

            var isBase64 = true;
            for (var offset = 0; offset < 22; offset++)
            {
                if (!IsBase64Char(raw[index + offset]))
                {
                    isBase64 = false;
                    break;
                }
            }

            if (!isBase64)
                continue;

            if (raw[index + 22] != (byte)'=' || raw[index + 23] != (byte)'=')
                continue;

            byte[] decoded;
            try
            {
                decoded = Convert.FromBase64String(Encoding.ASCII.GetString(raw.Slice(index, 24)));
            }
            catch (FormatException)
            {
                continue;
            }

            if (decoded.Length != KeyLength || IsAllZero(decoded))
                continue;

            hits.Add(decoded);
            index += 23;
        }

        if (hits.Count != 1)
            throw new FormatException(
                "Expected exactly one Base64 BaseKey literal in .rdata, found " + hits.Count + ".");

        return hits[0];
    }

    private static bool IsBase64Char(byte value)
        => (value >= (byte)'A' && value <= (byte)'Z')
           || (value >= (byte)'a' && value <= (byte)'z')
           || (value >= (byte)'0' && value <= (byte)'9')
           || value == (byte)'+'
           || value == (byte)'/';

    // ---- Seed candidates (upper-case hex literals in .data) --------------

    private static List<(uint Rva, byte[] Bytes)> ExtractSeedCandidates(
        ReadOnlySpan<byte> pe, SectionInfo data)
    {
        if (!TryGetRawData(data, pe, out var raw))
            throw new FormatException("The .data section has no raw data.");

        var candidates = new List<(uint Rva, byte[] Bytes)>();
        for (var index = 0; index + 32 <= raw.Length; index++)
        {
            if (index != 0 && raw[index - 1] != 0)
                continue;

            var after = index + 32;
            if (after >= raw.Length || raw[after] != 0)
                continue;

            var isHex = true;
            for (var offset = 0; offset < 32; offset++)
            {
                var value = raw[index + offset];
                if (!((value >= (byte)'0' && value <= (byte)'9') ||
                      (value >= (byte)'A' && value <= (byte)'F')))
                {
                    isHex = false;
                    break;
                }
            }

            if (!isHex)
                continue;

            var bytes = Convert.FromHexString(Encoding.ASCII.GetString(raw.Slice(index, 32)));
            var rva = data.VirtualAddress + (uint)index;
            candidates.Add((rva, bytes));
            index += 31;
        }

        return candidates;
    }

    // ---- Seed order (RIP-relative loads in .text) ------------------------

    private static (byte[] Seed1, byte[] Seed2) OrderSeeds(
        ReadOnlySpan<byte> pe,
        SectionInfo text,
        List<(uint Rva, byte[] Bytes)> candidates)
    {
        if (candidates.Count < 2)
            throw new FormatException("Fewer than two 32-character seed candidates were found in .data.");

        if (!TryGetRawData(text, pe, out var raw))
            throw new FormatException("The .text section has no raw data.");

        // Earliest instruction position per candidate.
        var positionByCandidate = new Dictionary<int, int>();
        for (var index = 0; index + 7 <= raw.Length; index++)
        {
            if (raw[index] != 0x0F || raw[index + 1] != 0x10 || raw[index + 2] != 0x05)
                continue;

            var displacement = BinaryPrimitives.ReadInt32LittleEndian(raw.Slice(index + 3, 4));
            var instructionRva = text.VirtualAddress + (uint)index;
            var target = (long)instructionRva + 7 + displacement;
            if (target < 0 || target > uint.MaxValue)
                continue;

            var targetRva = (uint)target;
            for (var candidateIndex = 0; candidateIndex < candidates.Count; candidateIndex++)
            {
                if (candidates[candidateIndex].Rva != targetRva)
                    continue;

                if (!positionByCandidate.TryGetValue(candidateIndex, out var existing) || index < existing)
                    positionByCandidate[candidateIndex] = index;
                break;
            }
        }

        var ordered = positionByCandidate
            .OrderBy(static pair => pair.Value)
            .Select(static pair => (Index: pair.Key, Position: pair.Value))
            .ToList();

        for (var index = 1; index < ordered.Count; index++)
        {
            var first = ordered[index - 1];
            var second = ordered[index];
            var delta = second.Position - first.Position;
            if (delta > 0 && delta <= 256 && first.Index != second.Index)
            {
                return (candidates[first.Index].Bytes, candidates[second.Index].Bytes);
            }
        }

        throw new FormatException(
            "Could not determine the Seed1/Seed2 load order from the .text section.");
    }

    // ---- INI / Auth3 helpers --------------------------------------------

    private static byte[] ParseAuth3(string text)
    {
        var value = ReadIniValue(text, "Nearby", "Auth3");
        if (value is null)
            throw new FormatException("The key file is missing a [Nearby] Auth3 value.");

        byte[] seed;
        try
        {
            // Outer hex -> ASCII hex text -> inner hex -> 16-byte seed.
            var asciiHex = Encoding.ASCII.GetString(Convert.FromHexString(value.Trim()));
            seed = Convert.FromHexString(asciiHex);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            throw new FormatException("Auth3 must be an outer hex string that decodes to a hex seed.", ex);
        }

        if (seed.Length != KeyLength)
            throw new FormatException("Auth3 must decode to exactly " + KeyLength + " bytes.");
        if (IsAllZero(seed))
            throw new FormatException("Auth3 must not be all zero.");

        return seed;
    }

    private static string EncodeAuth3Envelope(byte[] auth3)
    {
        var innerHex = Convert.ToHexString(auth3);
        return Convert.ToHexString(Encoding.ASCII.GetBytes(innerHex));
    }

    private static bool IsParseableKeyFile(string path)
    {
        try
        {
            var text = File.ReadAllText(path, Encoding.UTF8);
            var value = ReadIniValue(text, "Nearby", "Auth3");
            return value is not null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string? ReadIniValue(string text, string section, string key)
    {
        if (!string.IsNullOrEmpty(text) && text[0] == '\uFEFF')
            text = text[1..];

        string? currentSection = null;
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r').Trim();
            if (line.Length == 0)
                continue;
            if (line[0] == '#' || line[0] == ';')
                continue;

            if (line[0] == '[' && line[^1] == ']')
            {
                currentSection = line[1..^1].Trim();
                continue;
            }

            if (!string.Equals(currentSection, section, StringComparison.Ordinal))
                continue;

            var delimiter = line.IndexOfAny(new[] { '=', ':' });
            if (delimiter <= 0)
                continue;

            var name = line[..delimiter].Trim();
            if (!string.Equals(name, key, StringComparison.OrdinalIgnoreCase))
                continue;

            return line[(delimiter + 1)..].Trim();
        }

        return null;
    }

    // ---- Directory walk --------------------------------------------------

    private static List<string> EnumerateFilesBounded(string root, int maxDepth)
    {
        var results = new List<string>();
        Recurse(Path.GetFullPath(root), 0);
        return results;

        void Recurse(string directory, int depth)
        {
            string[] entries;
            try
            {
                entries = Directory.GetFileSystemEntries(directory);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return;
            }

            var subdirectories = new List<string>();
            foreach (var entry in entries)
            {
                FileAttributes attributes;
                try
                {
                    attributes = File.GetAttributes(entry);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                // Never follow a junction/symlink.
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                    continue;

                if ((attributes & FileAttributes.Directory) != 0)
                {
                    if (depth < maxDepth)
                        subdirectories.Add(entry);
                }
                else
                {
                    results.Add(entry);
                }
            }

            foreach (var subdirectory in subdirectories)
                Recurse(subdirectory, depth + 1);
        }
    }

    private static bool IsAllZero(ReadOnlySpan<byte> value)
    {
        foreach (var item in value)
        {
            if (item != 0)
                return false;
        }

        return true;
    }
}
