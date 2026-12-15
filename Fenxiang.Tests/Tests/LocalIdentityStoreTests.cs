using System.Security.Cryptography;
using Fenxiang.Core.Identity;

namespace Fenxiang.Tests;

internal sealed class LocalIdentityStoreTests
{
    [Test]
    public static void Identity_FirstRun_GeneratesRsa3072AndPersists()
    {
        using var temp = new TempDir();

        var identity = LocalIdentityStore.LoadOrCreate(temp.Path);

        Check.True(File.Exists(identity.PrivatePath), "private key file must be created");
        Check.True(File.Exists(identity.PublicPath), "public key file must be created");
        Check.True(identity.PrivatePkcs8.Length > 0, "private key bytes non-empty");
        Check.True(identity.PublicSpki.Length > 0, "public key bytes non-empty");

        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(identity.PrivatePkcs8, out _);
        Check.Equal(3072, rsa.KeySize, "generated key must be RSA-3072");

        Check.Equal(64, identity.PublicKeySha256Hex.Length, "SHA-256 hex must be 64 chars");
        Check.Equal(identity.PublicKeySha256Hex, identity.PublicKeySha256Hex.ToLowerInvariant(), "hex must be lowercase");
        Check.Equal(
            Convert.ToHexString(SHA256.HashData(identity.PublicSpki)).ToLowerInvariant(),
            identity.PublicKeySha256Hex,
            "PublicKeySha256Hex must be SHA-256 of the SPKI");
    }

    [Test]
    public static void Identity_SecondLoad_IsConsistentAndMatchesPair()
    {
        using var temp = new TempDir();

        var first = LocalIdentityStore.LoadOrCreate(temp.Path);
        var second = LocalIdentityStore.LoadOrCreate(temp.Path);

        Check.BytesEqual(first.PrivatePkcs8, second.PrivatePkcs8, "private key stable across reload");
        Check.BytesEqual(first.PublicSpki, second.PublicSpki, "public key stable across reload");
        Check.Equal(first.PublicKeySha256Hex, second.PublicKeySha256Hex, "fingerprint stable across reload");

        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(first.PrivatePkcs8, out _);
        var derived = rsa.ExportSubjectPublicKeyInfo();
        Check.BytesEqual(first.PublicSpki, derived, "stored public key matches private key");
    }

    [Test]
    public static void Identity_ToString_DoesNotLeakPrivateBytes()
    {
        using var temp = new TempDir();
        var identity = LocalIdentityStore.LoadOrCreate(temp.Path);

        var text = identity.ToString();
        var privateHex = Convert.ToHexString(identity.PrivatePkcs8);
        Check.False(text.Contains(privateHex, StringComparison.OrdinalIgnoreCase), "ToString must not contain private bytes");
        Check.True(text.Contains(identity.PublicKeySha256Hex, StringComparison.Ordinal), "ToString exposes public fingerprint");
    }
}
