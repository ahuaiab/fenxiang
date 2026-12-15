using System.Security.Cryptography;

namespace Fenxiang.Core.Identity;

/// <summary>
/// Manages the persistent RSA-3072 device identity stored under
/// <c>&lt;appDataDir&gt;/keys/</c>.
///
/// On first run it generates an RSA-3072 key pair and atomically writes:
/// <list type="bullet">
/// <item><c>device-private.pkcs8.der</c> (PKCS#8 DER)</item>
/// <item><c>device-public.spki.der</c> (SubjectPublicKeyInfo DER)</item>
/// </list>
/// On subsequent runs it loads and verifies that the stored private and public
/// keys match. The private key bytes are never logged, formatted, or exposed in
/// diagnostics.
/// </summary>
public sealed class LocalIdentityStore
{
    /// <summary>Required RSA key size for the device identity.</summary>
    public const int KeySizeBits = 3072;

    private const string PrivateFileName = "device-private.pkcs8.der";
    private const string PublicFileName = "device-public.spki.der";

    private readonly byte[] _privatePkcs8;
    private readonly byte[] _publicSpki;
    private readonly string _publicKeySha256Hex;

    /// <summary>The (injected or default) application data directory.</summary>
    public string AppDataDir { get; }

    /// <summary>The <c>keys</c> sub-directory holding the identity material.</summary>
    public string KeysDir { get; }

    /// <summary>Full path of the PKCS#8 private key file.</summary>
    public string PrivatePath { get; }

    /// <summary>Full path of the SPKI public key file.</summary>
    public string PublicPath { get; }

    private LocalIdentityStore(string appDataDir, byte[] privatePkcs8, byte[] publicSpki)
    {
        AppDataDir = appDataDir;
        KeysDir = Path.Combine(appDataDir, "keys");
        PrivatePath = Path.Combine(KeysDir, PrivateFileName);
        PublicPath = Path.Combine(KeysDir, PublicFileName);
        _privatePkcs8 = privatePkcs8;
        _publicSpki = publicSpki;
        _publicKeySha256Hex = Convert.ToHexString(SHA256.HashData(publicSpki)).ToLowerInvariant();
    }

    /// <summary>PKCS#8 DER private key bytes. Callers must not log this value.</summary>
    public byte[] PrivatePkcs8 => (byte[])_privatePkcs8.Clone();

    /// <summary>SubjectPublicKeyInfo DER public key bytes.</summary>
    public byte[] PublicSpki => (byte[])_publicSpki.Clone();

    /// <summary>Lower-case hex SHA-256 of <see cref="PublicSpki"/> (64 characters).</summary>
    public string PublicKeySha256Hex => _publicKeySha256Hex;

    /// <summary>Default application data directory: <c>%LOCALAPPDATA%\Fenxiang</c>.</summary>
    public static string DefaultAppDataDir()
        => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Fenxiang");

    /// <summary>
    /// Loads the persistent identity, generating and persisting a fresh RSA-3072
    /// pair on first run. Throws <see cref="CryptographicException"/> if a stored
    /// pair exists but is invalid or mismatched.
    /// </summary>
    public static LocalIdentityStore LoadOrCreate(string? appDataDir = null)
    {
        var dir = string.IsNullOrWhiteSpace(appDataDir) ? DefaultAppDataDir() : appDataDir!;
        var keysDir = Path.Combine(dir, "keys");
        var privatePath = Path.Combine(keysDir, PrivateFileName);
        var publicPath = Path.Combine(keysDir, PublicFileName);
        Directory.CreateDirectory(keysDir);

        var hasPrivate = File.Exists(privatePath);
        var hasPublic = File.Exists(publicPath);

        if (hasPrivate && hasPublic)
        {
            var existingPrivate = File.ReadAllBytes(privatePath);
            var existingPublic = File.ReadAllBytes(publicPath);
            ValidatePair(existingPrivate, existingPublic);
            return new LocalIdentityStore(dir, existingPrivate, existingPublic);
        }

        // Missing one or both halves: (re)generate a complete pair. A stale
        // single file is overwritten by the atomic writes below.
        using var rsa = RSA.Create(KeySizeBits);
        var newPrivate = rsa.ExportPkcs8PrivateKey();
        var newPublic = rsa.ExportSubjectPublicKeyInfo();

        // Self-check before persisting anything.
        ValidatePair(newPrivate, newPublic);

        WriteAtomic(privatePath, newPrivate);
        WriteAtomic(publicPath, newPublic);
        return new LocalIdentityStore(dir, newPrivate, newPublic);
    }

    private static void ValidatePair(byte[] privatePkcs8, byte[] publicSpki)
    {
        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(privatePkcs8, out _);
        if (rsa.KeySize != KeySizeBits)
            throw new CryptographicException($"Stored RSA key is {rsa.KeySize} bits, expected {KeySizeBits}.");

        var derivedPublic = rsa.ExportSubjectPublicKeyInfo();
        if (!CryptographicOperations.FixedTimeEquals(derivedPublic, publicSpki))
            throw new CryptographicException("Stored private and public device keys do not match.");
    }

    private static void WriteAtomic(string path, byte[] content)
    {
        var temp = path + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllBytes(temp, content);
            File.Move(temp, path, overwrite: true);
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
    }

    /// <summary>Safe representation: exposes only the key directory and public fingerprint.</summary>
    public override string ToString()
        => $"LocalIdentityStore(keysDir={KeysDir}, publicKeySha256={_publicKeySha256Hex})";
}
