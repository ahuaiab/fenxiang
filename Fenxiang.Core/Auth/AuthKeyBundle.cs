namespace Fenxiang.Core.Auth;

/// <summary>
/// Immutable bundle of the four externally supplied key material blocks used by
/// the near-field derivation:
/// <list type="bullet">
/// <item><see cref="Auth3"/> - the 16-byte Auth3 seed,</item>
/// <item><see cref="Seed1"/> - the 16-byte first mixing seed,</item>
/// <item><see cref="Seed2"/> - the 16-byte second mixing seed,</item>
/// <item><see cref="BaseKey"/> - the 16-byte default sender key.</item>
/// </list>
///
/// No value here is embedded in the source tree: every block is supplied by the
/// user's external key file (see <see cref="AuthKeyLoader"/>) or by a synthetic
/// test fixture. Construction validates that all four blocks are present,
/// exactly <see cref="KeyLength"/> bytes long, and not all zero.
/// </summary>
public sealed class AuthKeyBundle
{
    /// <summary>Required length in bytes for every key block.</summary>
    public const int KeyLength = 16;

    /// <summary>The 16-byte Auth3 seed.</summary>
    public byte[] Auth3 { get; }

    /// <summary>The 16-byte first mixing seed.</summary>
    public byte[] Seed1 { get; }

    /// <summary>The 16-byte second mixing seed.</summary>
    public byte[] Seed2 { get; }

    /// <summary>The 16-byte default sender key.</summary>
    public byte[] BaseKey { get; }

    /// <summary>
    /// Creates a validated bundle. Each array is defensively copied so later
    /// caller mutations cannot change a live derivation instance.
    /// </summary>
    /// <exception cref="ArgumentNullException">A block is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// A block is not <see cref="KeyLength"/> bytes, or is entirely zero.
    /// </exception>
    public AuthKeyBundle(byte[] auth3, byte[] seed1, byte[] seed2, byte[] baseKey)
    {
        Auth3 = Validate(auth3, nameof(auth3));
        Seed1 = Validate(seed1, nameof(seed1));
        Seed2 = Validate(seed2, nameof(seed2));
        BaseKey = Validate(baseKey, nameof(baseKey));
    }

    private static byte[] Validate(byte[]? value, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(value, parameterName);

        if (value.Length != KeyLength)
            throw new ArgumentException(
                parameterName + " must contain exactly " + KeyLength + " bytes",
                parameterName);

        var anyNonZero = false;
        foreach (var b in value)
        {
            if (b != 0)
            {
                anyNonZero = true;
                break;
            }
        }

        if (!anyNonZero)
            throw new ArgumentException(
                parameterName + " must not be all zero", parameterName);

        return (byte[])value.Clone();
    }
}
