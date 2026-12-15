using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using Fenxiang.Core.Auth;

namespace Fenxiang.Core.Protocol;

/// <summary>
/// Strict offline initiator-side CCMP/RSA handshake state machine.
///
/// Phases: initial -> version -> version_sent -> peer_public ->
/// peer_public_sent -> peer_cipher -> challenge_sent -> keys_negotiated. A pin
/// mismatch or a mismatched/replayed challenge moves the instance to failed.
/// This is not authentication: Authenticated, IdentityBound and Paired are
/// always false.
/// </summary>
public sealed class SendHandshake
{
    private static readonly byte[] LegacyVersionOffer = { 1, 2, 3, 4, 5 };
    private static readonly byte[] VersionOfferV4 = { 4 };
    private static readonly HashSet<char> UpperHex =
        new("0123456789ABCDEF".ToCharArray());

    private readonly byte[] _privatePkcs8;
    private readonly byte[] _publicSpki;
    private readonly AuthKeyBundle _keys;
    private readonly byte[] _localSummary6;
    private readonly string? _expectedPeerPublicSha256;
    private readonly int _localModulusBytes;
    private readonly HashSet<string> _spentContextSha256 = new();

    private string _phase = "initial";
    private byte[]? _peerPublicSpki;
    private int? _peerModulusBytes;
    private string? _peerPublicSha256;
    private bool? _expectedPublicMatching;
    private byte[]? _challenge16;
    private byte[]? _context32;
    private bool _challengeMatches;

    /// <param name="allowUnpinnedPeer">
    /// Defaults to <see langword="true"/>: accept a valid peer SPKI and expose
    /// its SHA-256 fingerprint without pinning. When a pin is supplied it takes
    /// precedence and a mismatch fails closed.
    /// </param>
    public SendHandshake(
        byte[] privatePkcs8,
        byte[] publicSpki,
        AuthKeyBundle keys,
        byte[] localSummary6,
        bool allowUnpinnedPeer = true,
        string? expectedPeerPublicSha256 = null)
    {
        ArgumentNullException.ThrowIfNull(privatePkcs8);
        ArgumentNullException.ThrowIfNull(publicSpki);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(localSummary6);
        if (localSummary6.Length != 6)
            throw new ArgumentException("Local summary must contain six bytes", nameof(localSummary6));

        if (expectedPeerPublicSha256 is not null)
        {
            if (expectedPeerPublicSha256.Length != 64 ||
                expectedPeerPublicSha256.Any(c => !Uri.IsHexDigit(c)))
                throw new ArgumentException(
                    "Expected peer public key must be a SHA256 hex digest",
                    nameof(expectedPeerPublicSha256));
            _expectedPeerPublicSha256 = expectedPeerPublicSha256.ToLowerInvariant();
        }
        else if (!allowUnpinnedPeer)
        {
            throw new ArgumentException(
                "A registered peer SPKI SHA256 pin is required",
                nameof(expectedPeerPublicSha256));
        }

        var derivedPublic = RsaCodec.PublicSpkiFromPrivate(privatePkcs8);
        if (!derivedPublic.AsSpan().SequenceEqual(publicSpki))
            throw new ArgumentException(
                "Published public key does not match the supplied private key",
                nameof(publicSpki));

        _privatePkcs8 = (byte[])privatePkcs8.Clone();
        _publicSpki = (byte[])publicSpki.Clone();
        _keys = keys;
        _localSummary6 = (byte[])localSummary6.Clone();
        _localModulusBytes = RsaCodec.ValidatePublicSpki(publicSpki);
        ResetExchange();
    }

    public string Phase => _phase;

    public bool Authenticated => false;

    public bool IdentityBound => false;

    public bool Paired => false;

    /// <summary>RAM-only negotiated 32-byte context; never log or persist.</summary>
    public byte[]? Context32 => _context32 is null ? null : (byte[])_context32.Clone();

    public string? PeerPublicSha256 => _peerPublicSha256;

    public bool? ExpectedPublicMatching => _expectedPublicMatching;

    public bool ChallengeMatches => _challengeMatches;

    private void ResetExchange()
    {
        _phase = "initial";
        _peerPublicSpki = null;
        _peerModulusBytes = null;
        _peerPublicSha256 = null;
        _expectedPublicMatching = null;
        _challenge16 = null;
        _context32 = null;
        _challengeMatches = false;
    }

    /// <summary>Encodes the captured initial 1/3/5 query (plaintext header 0).</summary>
    public byte[] InitialQuery()
    {
        if (_phase == "failed")
            throw new UnsupportedControlExchangeException(
                "Handshake session already failed; construct a new exchange");
        ResetExchange();

        var summaryHex = Convert.ToHexString(_localSummary6);
        var summary = Encoding.ASCII.GetBytes(summaryHex + "\0");
        var items = new[]
        {
            new CcmpFrame(1, new byte[] { 0x05 }),
            new CcmpFrame(3, summary),
            new CcmpFrame(5, new byte[] { 0x02 }),
        };
        return WrapPlain(items);
    }

    /// <summary>Encodes the type-11 version offer; default five-byte list.</summary>
    public byte[] VersionOffer(byte[]? offer = null)
    {
        RequirePhase("version", "Version offer");
        offer ??= LegacyVersionOffer;
        if (!offer.AsSpan().SequenceEqual(LegacyVersionOffer) &&
            !offer.AsSpan().SequenceEqual(VersionOfferV4))
            throw new ArgumentException("Unsupported version offer payload", nameof(offer));

        var wire = WrapPlain(new[] { new CcmpFrame(11, offer) });
        _phase = "version_sent";
        return wire;
    }

    /// <summary>Encodes the local SPKI message (plaintext header 0).</summary>
    public byte[] LocalPublicKeyMessage()
    {
        RequirePhase("peer_public", "Local SPKI message");
        var wire = WrapPlain(new[] { new CcmpFrame(9, _publicSpki) });
        _phase = "peer_public_sent";
        return wire;
    }

    /// <summary>Encrypts a fresh 16-byte challenge with the pinned peer SPKI.</summary>
    public byte[] ChallengeMessage()
    {
        RequirePhase("peer_cipher", "Challenge message");
        if (_peerPublicSpki is null || _peerModulusBytes is null)
            throw new UnsupportedControlExchangeException("Peer public key is missing");

        var challenge = RandomNumberGenerator.GetBytes(16);
        var ciphertext = RsaCodec.RsaEncrypt(_peerPublicSpki, challenge);
        if (ciphertext.Length != _peerModulusBytes)
            throw new CryptographicException(
                "Peer RSA ciphertext length did not match its modulus");

        var wire = WrapPlain(new[] { new CcmpFrame(13, ciphertext) });
        _challenge16 = challenge;
        _challengeMatches = false;
        _phase = "challenge_sent";
        return wire;
    }

    /// <summary>Consumes the mode-1 initial 2/4/6 reply.</summary>
    public InitialResponse ConsumeInitialResponse(byte[] packet)
    {
        RequirePhase("initial", "Initial response");
        var incoming = ModeOneRecords(packet, "Initial response");
        if (incoming.Count != 3 ||
            incoming[0].Type != 2 || incoming[1].Type != 4 || incoming[2].Type != 6)
            throw new UnsupportedControlExchangeException(
                "Initial response must contain records 2/4/6 in request order");

        var version = incoming[0];
        var summary = incoming[1];
        var encryption = incoming[2];
        if (version.Body.AsSpan().SequenceEqual(new byte[] { 0x04 }) &&
            encryption.Body.AsSpan().SequenceEqual(new byte[] { 0x00 }))
        {
            var peerSummary = ParseSummaryText(summary.Body, "Initial response type-4");
            _phase = "version";
            return new InitialResponse(4, peerSummary, 0, incoming);
        }
        if (version.Body.AsSpan().SequenceEqual(new byte[] { 0x05 }) &&
            encryption.Body.AsSpan().SequenceEqual(new byte[] { 0x02 }) &&
            summary.Body.Length == 13 && summary.Body[^1] == 0x00)
        {
            var peerSummary = ParseSummaryText(
                summary.Body[..12], "Initial response type-4");
            _phase = "version";
            return new InitialResponse(5, peerSummary, 2, incoming);
        }

        throw new UnsupportedControlExchangeException(
            "Only the captured initial type-2 value 04/00 or Mate 80 05/02 is supported");
    }

    /// <summary>Consumes the mode-1 type-12 version reply.</summary>
    public VersionResponse ConsumeVersionResponse(byte[] packet)
    {
        RequirePhase("version_sent", "Version response");
        var incoming = ModeOneRecords(packet, "Version response");
        int version;
        if (incoming.Count == 1 && incoming[0].Type == 12)
        {
            var body = incoming[0].Body;
            if (body.AsSpan().SequenceEqual(new byte[] { 0x04 }))
                version = 4;
            else if (body.AsSpan().SequenceEqual(new byte[] { 0x05 }))
                version = 5;
            else if (body.AsSpan().SequenceEqual(LegacyVersionOffer))
                version = 5;
            else
                throw new UnsupportedControlExchangeException(
                    "Only the captured type-12 version value 04/05 or the "
                    + "Mate 80 five-byte version offer is supported");
        }
        else
        {
            throw new UnsupportedControlExchangeException(
                "Only the captured type-12 version value 04/05 or the "
                + "Mate 80 five-byte version offer is supported");
        }

        _phase = "peer_public";
        return new VersionResponse(version, incoming);
    }

    /// <summary>Consumes the peer type-10 SPKI and validates any supplied pin.</summary>
    public PeerPublicKey ConsumePeerPublic(byte[] packet)
    {
        RequirePhase("peer_public_sent", "Peer public key");
        var incoming = ModeOneRecords(packet, "Peer public key");
        if (incoming.Count != 1 || incoming[0].Type != 10)
            throw new UnsupportedControlExchangeException(
                "Expected exactly one type-10 peer SPKI");

        var peerPublic = incoming[0].Body;
        var modulusBytes = RsaCodec.ValidatePublicSpki(peerPublic);
        var digest = Convert.ToHexString(SHA256.HashData(peerPublic)).ToLowerInvariant();
        _peerPublicSha256 = digest;

        bool matches;
        if (_expectedPeerPublicSha256 is null)
        {
            matches = false;
            _expectedPublicMatching = false;
        }
        else
        {
            matches = FixedTimeEquals(digest, _expectedPeerPublicSha256);
            _expectedPublicMatching = matches;
            if (!matches)
                Fail("Peer public key does not match the registered SHA256 pin");
        }

        _peerPublicSpki = (byte[])peerPublic.Clone();
        _peerModulusBytes = modulusBytes;
        _phase = "peer_cipher";
        return new PeerPublicKey(digest, (byte[])peerPublic.Clone(), modulusBytes, matches);
    }

    /// <summary>Validates type-14: RSA decrypt, context32/challenge, replay check.</summary>
    public NegotiatedKeys ConsumeChallengeResponse(byte[] packet)
    {
        RequirePhase("challenge_sent", "Challenge response");
        var incoming = ModeOneRecords(packet, "Challenge response");
        if (incoming.Count != 1 || incoming[0].Type != 14)
            throw new UnsupportedControlExchangeException(
                "Expected exactly one type-14 peer ciphertext");

        var ciphertext = incoming[0].Body;
        if (ciphertext.Length != _localModulusBytes)
            Fail("Peer type-14 ciphertext length must equal the local RSA modulus size");
        if (_challenge16 is null)
            Fail("Issued challenge is missing");

        byte[] plaintext48;
        try
        {
            plaintext48 = RsaCodec.RsaDecrypt(_privatePkcs8, ciphertext, 48);
        }
        catch (Exception ex)
        {
            Fail($"Peer type-14 decryption failed: {ex.Message}");
            throw; // unreachable; keeps definite assignment
        }
        if (plaintext48.Length != 48)
            Fail("Peer type-14 plaintext must contain 48 bytes");

        var context32 = plaintext48[..32];
        var returnedChallenge = plaintext48[32..];
        if (!CryptographicOperations.FixedTimeEquals(returnedChallenge, _challenge16))
            Fail("Peer type-14 challenge does not match the issued challenge");

        var digest = Convert.ToHexString(SHA256.HashData(context32)).ToLowerInvariant();
        if (_spentContextSha256.Contains(digest))
            Fail("Peer reused a context from an earlier exchange");
        _spentContextSha256.Add(digest);

        _context32 = context32;
        _challenge16 = null;
        _challengeMatches = true;
        _phase = "keys_negotiated";
        return new NegotiatedKeys("keys_negotiated", 32, true, false);
    }

    private void RequirePhase(string allowed, string action)
    {
        if (_phase == "failed")
            throw new UnsupportedControlExchangeException(
                "Handshake session already failed; construct a new exchange");
        if (_phase != allowed)
            throw new UnsupportedControlExchangeException(
                $"{action} is not allowed in handshake phase {_phase}");
    }

    [DoesNotReturn]
    private void Fail(string reason)
    {
        _phase = "failed";
        _context32 = null;
        _challenge16 = null;
        _peerPublicSpki = null;
        _peerModulusBytes = null;
        _challengeMatches = false;
        throw new UnsupportedControlExchangeException(reason);
    }

    private static byte[] WrapPlain(IEnumerable<CcmpFrame> items)
    {
        var body = ControlCrypto.JoinFrames(items);
        return CcmpCodec.EncodeControlFrame(
            new CcmpControlFrame(0, new CcmpFrame(0, Array.Empty<byte>()), body));
    }

    private IReadOnlyList<CcmpFrame> ModeOneRecords(byte[] packet, string name)
    {
        var frame = CcmpCodec.DecodeControlFrame(packet);
        if (frame.Header != 0)
            throw new UnsupportedControlExchangeException(
                $"{name} must use the captured header-0 envelope");
        if (frame.Metadata.Type != 1)
            throw new UnsupportedControlExchangeException(
                $"{name} must use the captured mode-1 encryption metadata");

        byte[] plain;
        try
        {
            plain = ControlCrypto.DecryptControlPayload(frame, _keys);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                $"Malformed {name} mode-1 payload", ex);
        }

        try
        {
            return ControlCrypto.DecodeRecords(plain);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                $"Malformed {name} TLV records", ex);
        }
    }

    private static byte[] ParseSummaryText(byte[] payload, string name)
    {
        if (payload.Length != 12)
            throw new UnsupportedControlExchangeException(
                $"{name} must contain twelve uppercase hex digits");
        string text;
        try
        {
            text = Encoding.ASCII.GetString(payload);
        }
        catch (Exception ex)
        {
            throw new UnsupportedControlExchangeException($"{name} is not ASCII", ex);
        }
        if (text.Any(c => !UpperHex.Contains(c)))
            throw new UnsupportedControlExchangeException(
                $"{name} must be uppercase hexadecimal");
        return Convert.FromHexString(text);
    }

    private static bool FixedTimeEquals(string left, string right)
        => CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(left), Encoding.ASCII.GetBytes(right));
}

/// <summary>Validated mode-1 reply to the initiator 1/3/5 query; not authentication.</summary>
public sealed record InitialResponse(
    int PeerVersion,
    byte[] PeerSummary6,
    int PeerEncryption,
    IReadOnlyList<CcmpFrame> Records)
{
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;
}

/// <summary>Validated mode-1 reply to the version-11 offer; not authentication.</summary>
public sealed record VersionResponse(int Version, IReadOnlyList<CcmpFrame> Records)
{
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;
}

/// <summary>Validated type-10 SPKI compared with any registered pin; not authentication.</summary>
public sealed record PeerPublicKey(
    string Sha256,
    byte[] SpkiDer,
    int ModulusBytes,
    bool ExpectedPublicMatches)
{
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;
}

/// <summary>Facts after type-14 validation; carries no context/challenge bytes.</summary>
public sealed record NegotiatedKeys(
    string Phase,
    int ContextBytes,
    bool ChallengeMatches,
    bool ContextReplayed)
{
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;
}
