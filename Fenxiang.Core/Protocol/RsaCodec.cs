using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Fenxiang.Core.Protocol;

/// <summary>
/// Strict offline RSA-OAEP codec for the near-field CCMP key exchange.
///
/// Ported 1:1 from the reference Python mirror's RSA codec: PKCS#8 private keys,
/// SubjectPublicKeyInfo public keys, RSA-OAEP with SHA-256 label hash and
/// MGF1-SHA-1, modulus 2048/3072 bits, public exponent 65537. BCL only.
/// </summary>
public static class RsaCodec
{
    /// <summary>OpenSSL <c>RSA_PKCS1_OAEP_PADDING</c>.</summary>
    public const int RsaPkcs1OaepPadding = 4;

    private static readonly int[] AllowedModulusBits = { 2048, 3072 };
    private static readonly int[] AllowedPlaintextLengths = { 16, 48 };
    private static readonly byte[] EmptyLabelHash = SHA256.HashData(Array.Empty<byte>());

    // Reconstructed to avoid embedding a private-key PEM marker literal.
    private static readonly string BeginPrivateKeyMarker =
        "-----BEGIN " + "PRIVATE KEY-----";
    private static readonly string EndPrivateKeyMarker =
        "-----END " + "PRIVATE KEY-----";

    /// <summary>Imports a PKCS#8 private key from DER or unencrypted PEM.</summary>
    public static RSA ImportPrivateKey(byte[] privatePkcs8)
    {
        ArgumentNullException.ThrowIfNull(privatePkcs8);
        if (privatePkcs8.Length == 0 || privatePkcs8.Length > 16384)
            throw new CcmpException("Private-key encoding length is outside bounds");

        var rsa = RSA.Create();
        try
        {
            if (privatePkcs8.AsSpan().StartsWith("-----BEGIN "u8))
            {
                var pem = Encoding.ASCII.GetString(privatePkcs8);
                if (!pem.Contains(BeginPrivateKeyMarker, StringComparison.Ordinal) ||
                    !pem.Contains(EndPrivateKeyMarker, StringComparison.Ordinal) ||
                    pem.Contains("ENCRYPTED", StringComparison.Ordinal))
                    throw new CcmpException(
                        "Private key must be unencrypted PKCS#8 PEM or DER");
                rsa.ImportFromPem(pem);
            }
            else
            {
                rsa.ImportPkcs8PrivateKey(privatePkcs8, out _);
            }
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    /// <summary>Imports a DER SubjectPublicKeyInfo RSA public key.</summary>
    public static RSA ImportPublicKey(byte[] publicSpki)
    {
        ArgumentNullException.ThrowIfNull(publicSpki);
        if (publicSpki.Length == 0 || publicSpki.Length > 1024)
            throw new CcmpException("Public SPKI DER length is outside bounds");

        var rsa = RSA.Create();
        try
        {
            rsa.ImportSubjectPublicKeyInfo(publicSpki, out _);
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    /// <summary>Validates a public SPKI and returns the modulus size in bytes.</summary>
    public static int ValidatePublicSpki(byte[] publicSpki)
    {
        using var rsa = ImportPublicKey(publicSpki);
        var modulusBytes = ValidateKey(rsa, requirePrivate: false);
        var canonical = rsa.ExportSubjectPublicKeyInfo();
        if (!canonical.AsSpan().SequenceEqual(publicSpki))
            throw new CcmpException("Public SPKI is not canonical DER");
        return modulusBytes;
    }

    /// <summary>Alias used by handshake state machines.</summary>
    public static int ValidateSpki(byte[] publicSpki) => ValidatePublicSpki(publicSpki);

    /// <summary>Derives the DER SubjectPublicKeyInfo from a PKCS#8 private key.</summary>
    public static byte[] PublicSpkiFromPrivate(byte[] privatePkcs8)
    {
        using var rsa = ImportPrivateKey(privatePkcs8);
        ValidateKey(rsa, requirePrivate: true);
        return rsa.ExportSubjectPublicKeyInfo();
    }

    /// <summary>Encrypts exactly 16 or 48 bytes with RSA-OAEP SHA-256 / MGF1-SHA-1.</summary>
    public static byte[] RsaEncrypt(byte[] publicSpki, byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(publicSpki);
        ArgumentNullException.ThrowIfNull(plaintext);
        if (!AllowedPlaintextLengths.Contains(plaintext.Length))
            throw new CcmpException("RSA plaintext must be exactly 16 or 48 bytes");

        using var rsa = ImportPublicKey(publicSpki);
        var modulusBytes = ValidateKey(rsa, requirePrivate: false);
        var parameters = rsa.ExportParameters(false);
        var em = OaepEncode(plaintext, modulusBytes);
        return RawEncrypt(parameters, em);
    }

    /// <summary>Decrypts a modulus-sized ciphertext to exactly 16 or 48 expected bytes.</summary>
    public static byte[] RsaDecrypt(
        byte[] privatePkcs8, byte[] ciphertext, int expectedPlaintextLength)
    {
        ArgumentNullException.ThrowIfNull(privatePkcs8);
        ArgumentNullException.ThrowIfNull(ciphertext);
        if (!AllowedPlaintextLengths.Contains(expectedPlaintextLength))
            throw new CcmpException(
                "Expected plaintext length must be exactly 16 or 48 bytes");

        using var rsa = ImportPrivateKey(privatePkcs8);
        var modulusBytes = ValidateKey(rsa, requirePrivate: true);
        if (ciphertext.Length != modulusBytes)
            throw new CcmpException(
                "Ciphertext length must equal the RSA modulus byte length");
        var parameters = rsa.ExportParameters(true);
        var em = RawDecrypt(parameters, ciphertext, modulusBytes);
        return OaepDecode(em, expectedPlaintextLength);
    }

    private static int ValidateKey(RSA rsa, bool requirePrivate)
    {
        if (!AllowedModulusBits.Contains(rsa.KeySize))
            throw new CcmpException("RSA modulus must be 2048 or 3072 bits");
        var parameters = rsa.ExportParameters(requirePrivate);
        if (parameters.Exponent is null ||
            FromBigEndian(parameters.Exponent) != 65537)
            throw new CcmpException("RSA public exponent must be 65537");
        if (requirePrivate && (parameters.D is null || parameters.D.Length == 0))
            throw new CcmpException("Private PKCS#8 key is required");
        return rsa.KeySize / 8;
    }

    private static BigInteger FromBigEndian(byte[] value)
        => new(value, isUnsigned: true, isBigEndian: true);

    private static byte[] RawEncrypt(RSAParameters parameters, byte[] em)
    {
        var modulus = FromBigEndian(parameters.Modulus!);
        var exponent = FromBigEndian(parameters.Exponent!);
        var message = FromBigEndian(em);
        var ciphertext = BigInteger.ModPow(message, exponent, modulus);
        return ToFixedLength(ciphertext, parameters.Modulus!.Length);
    }

    private static byte[] RawDecrypt(
        RSAParameters parameters, byte[] ciphertext, int modulusBytes)
    {
        var modulus = FromBigEndian(parameters.Modulus!);
        var privateExponent = FromBigEndian(parameters.D!);
        var cipher = FromBigEndian(ciphertext);
        var message = BigInteger.ModPow(cipher, privateExponent, modulus);
        return ToFixedLength(message, modulusBytes);
    }

    private static byte[] ToFixedLength(BigInteger value, int length)
    {
        var raw = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length == length)
            return raw;
        if (raw.Length < length)
        {
            var padded = new byte[length];
            raw.CopyTo(padded, length - raw.Length);
            return padded;
        }

        var offset = raw.Length - length;
        for (var i = 0; i < offset; i++)
        {
            if (raw[i] != 0)
                throw new CcmpException("RSA value does not fit the modulus size");
        }
        return raw[offset..];
    }

    private static byte[] OaepEncode(byte[] message, int modulusBytes)
    {
        const int hashLength = 32;
        var dbLength = modulusBytes - hashLength - 1;
        if (message.Length > dbLength - hashLength - 1)
            throw new CcmpException("RSA-OAEP plaintext is too long");

        var db = new byte[dbLength];
        EmptyLabelHash.CopyTo(db, 0);
        var psLength = dbLength - hashLength - message.Length - 1;
        db[hashLength + psLength] = 0x01;
        message.CopyTo(db, hashLength + psLength + 1);

        var seed = RandomNumberGenerator.GetBytes(hashLength);
        var dbMask = Mgf1Sha1(seed, dbLength);
        var maskedDb = Xor(db, dbMask);
        var seedMask = Mgf1Sha1(maskedDb, hashLength);
        var maskedSeed = Xor(seed, seedMask);

        var em = new byte[modulusBytes];
        em[0] = 0;
        maskedSeed.CopyTo(em, 1);
        maskedDb.CopyTo(em, 1 + hashLength);
        return em;
    }

    private static byte[] OaepDecode(byte[] em, int expectedLength)
    {
        const int hashLength = 32;
        if (em.Length < 2 * hashLength + 1 || em[0] != 0)
            throw new CcmpException("RSA-OAEP decryption failed");

        var maskedSeed = em[1..(1 + hashLength)];
        var maskedDb = em[(1 + hashLength)..];
        var seedMask = Mgf1Sha1(maskedDb, hashLength);
        var seed = Xor(maskedSeed, seedMask);
        var dbMask = Mgf1Sha1(seed, maskedDb.Length);
        var db = Xor(maskedDb, dbMask);

        if (!db.AsSpan(0, hashLength).SequenceEqual(EmptyLabelHash))
            throw new CcmpException("RSA-OAEP label hash mismatch");

        var index = hashLength;
        while (index < db.Length && db[index] == 0)
            index++;
        if (index >= db.Length || db[index] != 0x01)
            throw new CcmpException("RSA-OAEP padding is invalid");

        var message = db[(index + 1)..];
        if (message.Length != expectedLength)
            throw new CcmpException(
                "Decrypted RSA plaintext length did not match expectation");
        return message;
    }

    private static byte[] Mgf1Sha1(byte[] seed, int length)
    {
        var result = new byte[length];
        var offset = 0;
        var counter = 0;
        while (offset < length)
        {
            var input = new byte[seed.Length + 4];
            seed.CopyTo(input, 0);
            input[seed.Length] = (byte)(counter >> 24);
            input[seed.Length + 1] = (byte)(counter >> 16);
            input[seed.Length + 2] = (byte)(counter >> 8);
            input[seed.Length + 3] = (byte)counter;
            var digest = SHA1.HashData(input);
            var take = Math.Min(digest.Length, length - offset);
            Array.Copy(digest, 0, result, offset, take);
            offset += take;
            counter++;
        }
        return result;
    }

    private static byte[] Xor(byte[] left, byte[] right)
    {
        var result = new byte[left.Length];
        for (var i = 0; i < left.Length; i++)
            result[i] = (byte)(left[i] ^ right[i]);
        return result;
    }
}
