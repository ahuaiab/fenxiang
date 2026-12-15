using System.Security.Cryptography;
using System.Text;
using Fenxiang.Core.Auth;

namespace Fenxiang.Core.Protocol;

/// <summary>
/// Strict offline receiver-side CCMP/RSA handshake state machine.
///
/// Open mode accepts a valid peer SPKI and exposes its SHA-256, the peer's
/// six-byte summary, and the negotiated 32-byte context. Authenticated,
/// IdentityBound and Paired are always false: negotiating RSA-wrapped random
/// material is not proof of completed peer authentication.
/// </summary>
public sealed class ReceiveHandshake
{
    private static readonly byte[] LegacyVersionOffer = { 1, 2, 3, 4, 5 };
    private static readonly int[][] AllowedInitialKinds =
    {
        new[] { 1, 3, 5 },
        new[] { 1, 3, 5, 16 },
        new[] { 1, 3, 5, 18 },
        new[] { 1, 3, 5, 16, 18 },
    };
    private static readonly HashSet<char> UpperHex =
        new("0123456789ABCDEF".ToCharArray());

    private readonly byte[] _privatePkcs8;
    private readonly byte[] _publicSpki;
    private readonly AuthKeyBundle _keys;
    private readonly byte[] _localSummary6;
    private readonly string? _expectedPeerPublicSha256;
    private readonly int _localModulusBytes;

    private string _phase = "initial";
    private byte[]? _peerPublicSpki;
    private int? _peerModulusBytes;
    private byte[]? _context32;
    private string? _peerPublicSha256;
    private bool? _expectedPublicMatching;
    private byte[]? _peerSummary6;

    /// <param name="allowUnpinnedPeer">
    /// Defaults to <see langword="true"/> (open mode): accept a valid peer SPKI
    /// and expose its fingerprint. When a pin is supplied it takes precedence
    /// and a mismatch fails closed.
    /// </param>
    public ReceiveHandshake(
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

    public string? PeerPublicSha256 => _peerPublicSha256;

    public byte[]? PeerSummary6 => _peerSummary6 is null ? null : (byte[])_peerSummary6.Clone();

    /// <summary>RAM-only negotiated 32-byte context; never log or persist.</summary>
    public byte[]? Context32 => _context32 is null ? null : (byte[])_context32.Clone();

    public bool? ExpectedPublicMatching => _expectedPublicMatching;

    private void ResetExchange()
    {
        _phase = "initial";
        _peerPublicSpki = null;
        _peerModulusBytes = null;
        _context32 = null;
        _peerPublicSha256 = null;
        _expectedPublicMatching = null;
        _peerSummary6 = null;
    }

    /// <summary>Builds the one response allowed by the current phase.</summary>
    public byte[] Respond(byte[] packet, byte[] sender8)
    {
        ArgumentNullException.ThrowIfNull(packet);
        ArgumentNullException.ThrowIfNull(sender8);
        if (sender8.Length != 8)
            throw new ArgumentException("Mode-1 sender must contain eight bytes", nameof(sender8));

        var request = CcmpCodec.DecodeControlFrame(packet);
        if (_phase != "initial" && request.Header == 0 &&
            request.Metadata.Type == 0 && request.Metadata.Body.Length == 0)
        {
            var incoming = ControlCrypto.DecodeRecords(request.Payload);
            var kinds = incoming.Select(r => r.Type).ToHashSet();
            if (kinds.IsSupersetOf(new[] { 1, 3, 5 }))
            {
                // A new first query must never inherit an old key/context.
                ResetExchange();
            }
        }

        if (_phase == "initial")
        {
            var incoming = PlainRecords(request, "Initial query");
            var kinds = incoming.Select(r => r.Type).ToArray();
            if (!AllowedInitialKinds.Any(allowed => allowed.SequenceEqual(kinds)))
                throw new UnsupportedControlExchangeException(
                    "Initial query record order is unsupported");

            var summary = incoming.FirstOrDefault(r => r.Type == 3);
            if (summary is not null)
                _peerSummary6 = ParseSummaryText(summary.Body);

            var response = ControlCrypto.BuildInitialResponse(
                request, _localSummary6, _keys, sender8);
            _phase = "version";
            return response;
        }

        if (_phase == "version")
        {
            var incoming = PlainRecords(request, "Version offer");
            if (incoming.Count != 1 || incoming[0].Type != 11 ||
                !incoming[0].Body.AsSpan().SequenceEqual(LegacyVersionOffer))
                throw new UnsupportedControlExchangeException(
                    "Only the captured version offer is implemented");
            var response = ControlCrypto.BuildSupportedVersionResponse(
                request, _keys, sender8);
            _phase = "peer_public";
            return response;
        }

        if (_phase == "peer_public")
        {
            var incoming = PlainRecords(request, "Peer public key");
            if (incoming.Count != 1 || incoming[0].Type != 9)
                throw new UnsupportedControlExchangeException(
                    "Expected one peer type-9 SPKI");

            var peerPublic = incoming[0].Body;
            var peerModulusBytes = RsaCodec.ValidatePublicSpki(peerPublic);
            var publicHash = Convert.ToHexString(
                SHA256.HashData(peerPublic)).ToLowerInvariant();
            _peerPublicSha256 = publicHash;
            _expectedPublicMatching = _expectedPeerPublicSha256 is null
                ? null
                : FixedTimeEquals(publicHash, _expectedPeerPublicSha256);
            if (_expectedPublicMatching is false)
                Fail("Peer public key does not match expected SHA256");

            var responsePlain = CcmpCodec.EncodeFrame(
                new CcmpFrame(10, _publicSpki));
            var response = ControlCrypto.EncodeModeOneControl(
                responsePlain, _keys, sender8, headerValue: 0);
            _peerPublicSpki = (byte[])peerPublic.Clone();
            _peerModulusBytes = peerModulusBytes;
            _phase = "peer_cipher";
            return response;
        }

        if (_phase == "peer_cipher")
        {
            var incoming = PlainRecords(request, "Peer encrypted challenge");
            if (incoming.Count != 1 || incoming[0].Type != 13)
                throw new UnsupportedControlExchangeException(
                    "Expected one peer type-13 ciphertext");

            var ciphertext = incoming[0].Body;
            if (ciphertext.Length != _localModulusBytes)
                throw new UnsupportedControlExchangeException(
                    "Peer type-13 ciphertext length must equal the local RSA modulus size");

            var challenge16 = RsaCodec.RsaDecrypt(_privatePkcs8, ciphertext, 16);
            var context32 = RandomNumberGenerator.GetBytes(32);
            if (_peerPublicSpki is null || _peerModulusBytes is null)
                throw new CryptographicException("Peer public key state is missing");

            var plain48 = new byte[48];
            context32.CopyTo(plain48, 0);
            challenge16.CopyTo(plain48, 32);
            var encrypted48 = RsaCodec.RsaEncrypt(_peerPublicSpki, plain48);
            if (encrypted48.Length != _peerModulusBytes)
                throw new CryptographicException(
                    "Peer RSA ciphertext length did not match its modulus");

            var responsePlain = CcmpCodec.EncodeFrame(
                new CcmpFrame(14, encrypted48));
            var response = ControlCrypto.EncodeModeOneControl(
                responsePlain, _keys, sender8, headerValue: 0);
            _context32 = context32;
            _phase = "keys_negotiated";
            return response;
        }

        throw new UnsupportedControlExchangeException(
            "No further handshake messages are implemented");
    }

    /// <summary>Decodes a control payload using the negotiated mode-1/2 context.</summary>
    public byte[] DecodePayload(byte[] packet)
    {
        ArgumentNullException.ThrowIfNull(packet);
        var frame = CcmpCodec.DecodeControlFrame(packet);
        return ControlCrypto.DecryptControlPayload(frame, _keys, _context32);
    }

    private static IReadOnlyList<CcmpFrame> PlainRecords(
        CcmpControlFrame packet, string name)
    {
        if (packet.Header != 0 ||
            packet.Metadata.Type != 0 || packet.Metadata.Body.Length != 0)
            throw new UnsupportedControlExchangeException(
                $"{name} must use the captured plaintext envelope");
        try
        {
            return ControlCrypto.DecodeRecords(packet.Payload);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                $"Malformed {name} TLV records", ex);
        }
    }

    private static byte[]? ParseSummaryText(byte[] payload)
    {
        if (payload.Length == 13 && payload[^1] == 0x00)
            payload = payload[..12];
        if (payload.Length != 12)
            return null;
        var text = Encoding.ASCII.GetString(payload);
        if (text.Any(c => !UpperHex.Contains(c)))
            return null;
        return Convert.FromHexString(text);
    }

    private static bool FixedTimeEquals(string left, string right)
        => CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(left), Encoding.ASCII.GetBytes(right));

    private void Fail(string reason)
    {
        _phase = "failed";
        _context32 = null;
        _peerPublicSpki = null;
        _peerModulusBytes = null;
        _peerPublicSha256 = null;
        throw new UnsupportedControlExchangeException(reason);
    }
}
