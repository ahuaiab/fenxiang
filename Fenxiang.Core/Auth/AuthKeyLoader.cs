using System.Security.Cryptography;
using System.Text;

namespace Fenxiang.Core.Auth;

/// <summary>
/// Loads an external key file and derives the near-field discovery summary.
///
/// The file is a small INI document whose <c>[Nearby]</c> section supplies all
/// four key blocks (<c>Auth3</c>, <c>Seed1</c>, <c>Seed2</c>, <c>BaseKey</c>).
/// Nothing is embedded in the source tree: the loader only ever consumes values
/// the user has placed in their own external key file.
///
/// <para>
/// <c>Auth3</c> keeps the strict original envelope: an outer hexadecimal string
/// that decodes to ASCII text, which is itself a hexadecimal string that decodes
/// to the 16-byte non-zero seed. <c>Seed1</c>, <c>Seed2</c> and <c>BaseKey</c>
/// are plain 32-character hexadecimal (16-byte) values.
/// </para>
/// </summary>
public static class AuthKeyLoader
{
    /// <summary>Required key block length in bytes.</summary>
    public const int KeyLength = AuthKeyBundle.KeyLength;

    private const string InvalidKeyFileMessage =
        "The external key file must contain a [Nearby] section with valid Auth3, Seed1, Seed2 and BaseKey values";

    private const string InvalidAuth3Message =
        "Auth3 must be an outer hex string that decodes to a 32-character hex seed";

    /// <summary>
    /// Parses an INI key file and returns a fully validated <see cref="AuthKeyBundle"/>.
    /// </summary>
    /// <exception cref="FormatException">
    /// The file cannot be read, a value is missing, or a value is not a valid seed.
    /// No hard-coded fallback is ever used.
    /// </exception>
    public static AuthKeyBundle LoadKeyBundle(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string text;
        try
        {
            text = File.ReadAllText(path, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new FormatException(InvalidKeyFileMessage, ex);
        }

        var auth3 = ParseAuth3(ReadIniValue(text, "Nearby", "Auth3"));
        var seed1 = ParseSeed(ReadIniValue(text, "Nearby", "Seed1"), "Seed1");
        var seed2 = ParseSeed(ReadIniValue(text, "Nearby", "Seed2"), "Seed2");
        var baseKey = ParseSeed(ReadIniValue(text, "Nearby", "BaseKey"), "BaseKey");

        return new AuthKeyBundle(auth3, seed1, seed2, baseKey);
    }

    /// <summary>
    /// Derives the AES key and IV used to build the six-byte discovery summary.
    /// </summary>
    /// <param name="keys">The validated key bundle.</param>
    /// <param name="senderKey">8 or 16 byte sender key.</param>
    public static (byte[] Key, byte[] Iv) DeriveStream(
        AuthKeyBundle keys, ReadOnlySpan<byte> senderKey)
    {
        ArgumentNullException.ThrowIfNull(keys);

        if (senderKey.Length != 8 && senderKey.Length != 16)
            throw new ArgumentException(
                "Sender key must contain 8 or 16 bytes", nameof(senderKey));

        Span<byte> mixed = stackalloc byte[KeyLength];
        for (var i = 0; i < KeyLength; i++)
            mixed[i] = (byte)(keys.Seed1[(i + 3) % 16] ^ keys.Seed2[i]);

        // Move mixed[11:16] before mixed[0:11] before mixing in the Auth3 seed.
        Span<byte> rotated = stackalloc byte[KeyLength];
        mixed[11..KeyLength].CopyTo(rotated[..5]);
        mixed[..11].CopyTo(rotated[5..]);

        Span<byte> root = stackalloc byte[KeyLength];
        for (var i = 0; i < KeyLength; i++)
            root[i] = (byte)(rotated[i] ^ keys.Auth3[i]);

        Span<byte> digest = stackalloc byte[32];
        HMACSHA256.HashData(root, senderKey, digest);

        return (digest[..16].ToArray(), digest[16..32].ToArray());
    }

    /// <summary>Derives the AES key/IV using the bundle's default <see cref="AuthKeyBundle.BaseKey"/>.</summary>
    public static (byte[] Key, byte[] Iv) DeriveStream(AuthKeyBundle keys)
        => DeriveStream(keys, keys.BaseKey);

    /// <summary>
    /// Reproduces the six-byte discovery summary by XOR-ing the six MAC bytes
    /// with the AES-ECB mask of the derived IV. This is a wire-format value, not
    /// a trust credential.
    /// </summary>
    public static byte[] TransformSummary(ReadOnlySpan<byte> mac6, AuthKeyBundle keys)
    {
        if (mac6.Length != 6)
            throw new ArgumentException(
                "Summary input must contain exactly six MAC bytes", nameof(mac6));

        var (key, iv) = DeriveStream(keys);

        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.Key = key;
        var mask = aes.EncryptEcb(iv, PaddingMode.None); // 16 bytes

        var summary = new byte[6];
        for (var i = 0; i < 6; i++)
            summary[i] = (byte)(mac6[i] ^ mask[i]);
        return summary;
    }

    /// <summary>
    /// Validates <paramref name="sourcePath"/> via <see cref="LoadKeyBundle(string)"/>
    /// and then atomically copies it to <c>&lt;appDataDir&gt;/auth/share.key</c>,
    /// returning the target path.
    /// </summary>
    /// <exception cref="FormatException">If the source file is not a valid key file.</exception>
    public static string ImportKeyFile(string sourcePath, string? appDataDir = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);

        LoadKeyBundle(sourcePath); // validate before copying anything

        var dir = string.IsNullOrWhiteSpace(appDataDir) ? DefaultAppDataDir() : appDataDir!;
        var authDir = Path.Combine(dir, "auth");
        Directory.CreateDirectory(authDir);

        var target = Path.Combine(authDir, "share.key");

        // The user may pick the already-imported file itself. Re-copying onto
        // the same path is unnecessary and can fail on some Windows setups.
        if (string.Equals(
                Path.GetFullPath(sourcePath),
                Path.GetFullPath(target),
                StringComparison.OrdinalIgnoreCase))
        {
            return Path.GetFullPath(target);
        }

        var temp = target + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            File.Copy(sourcePath, temp, overwrite: true);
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
                // Best effort.
            }
        }

        return target;
    }

    /// <summary>Default application data directory: <c>%LOCALAPPDATA%\Fenxiang</c>.</summary>
    public static string DefaultAppDataDir()
        => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Fenxiang");

    private static byte[] ParseAuth3(string? value)
    {
        if (value is null)
            throw new FormatException(InvalidAuth3Message);

        try
        {
            // Outer hex -> ASCII text -> inner hex -> seed bytes.
            var asciiHex = Encoding.ASCII.GetString(Convert.FromHexString(value));
            var seed = Convert.FromHexString(asciiHex);
            return seed;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            throw new FormatException(InvalidAuth3Message, ex);
        }
    }

    private static byte[] ParseSeed(string? value, string name)
    {
        if (value is null)
            throw new FormatException(
                "Missing required [" + name + "] value in the external key file");

        byte[] seed;
        try
        {
            seed = Convert.FromHexString(value);
        }
        catch (FormatException ex)
        {
            throw new FormatException(
                "[" + name + "] must be a 32-character hexadecimal value", ex);
        }

        if (seed.Length != KeyLength)
            throw new FormatException(
                "[" + name + "] must decode to exactly " + KeyLength + " bytes");

        return seed;
    }

    /// <summary>
    /// Minimal INI reader: section names are case-sensitive, option names are
    /// case-insensitive, <c>=</c>/<c>:</c> delimit, full-line <c>#</c>/<c>;</c>
    /// comments are ignored, and a leading UTF-8 BOM is stripped.
    /// </summary>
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
}
