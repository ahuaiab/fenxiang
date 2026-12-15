using System.Security.Cryptography;
using Fenxiang.Core.Auth;
using Fenxiang.Core.Protocol;

namespace Fenxiang.Tests;

internal sealed class HandshakeTests
{
    // Synthetic 16-byte key blocks only; no real vendor seed is used.
    private static readonly AuthKeyBundle TestAuthKeys = new(
        Convert.FromHexString("0102030405060708090a0b0c0d0e0f10"),
        Convert.FromHexString("1112131415161718191a1b1c1d1e1f20"),
        Convert.FromHexString("2122232425262728292a2b2c2d2e2f30"),
        Convert.FromHexString("3132333435363738393a3b3c3d3e3f40"));
    private static readonly byte[] InitiatorSummary =
        Convert.FromHexString("010203040506");
    private static readonly byte[] ResponderSummary =
        Convert.FromHexString("0a0b0c0d0e0f");

    private static byte[] Sender8() => RandomNumberGenerator.GetBytes(8);

    private static class Keys
    {
        internal static readonly Lazy<(byte[] Priv, byte[] Pub, string Sha)> Initiator =
            new(Create);
        internal static readonly Lazy<(byte[] Priv, byte[] Pub, string Sha)> Responder =
            new(Create);

        private static (byte[] Priv, byte[] Pub, string Sha) Create()
        {
            using var rsa = RSA.Create(3072);
            var priv = rsa.ExportPkcs8PrivateKey();
            var pub = rsa.ExportSubjectPublicKeyInfo();
            var sha = Convert.ToHexString(SHA256.HashData(pub)).ToLowerInvariant();
            return (priv, pub, sha);
        }
    }

    [Test]
    public static void Handshake_FourStep_DerivesSameContext32()
    {
        var initiator = Keys.Initiator.Value;
        var responder = Keys.Responder.Value;
        var send = new SendHandshake(
            initiator.Priv, initiator.Pub, TestAuthKeys, InitiatorSummary);
        var receive = new ReceiveHandshake(
            responder.Priv, responder.Pub, TestAuthKeys, ResponderSummary);

        // Step 1: initial 1/3/5 query and mode-1 reply.
        var initial = send.InitialQuery();
        var initialResponse = receive.Respond(initial, Sender8());
        var consumedInitial = send.ConsumeInitialResponse(initialResponse);
        Check.Equal(4, consumedInitial.PeerVersion, "initial peer version");
        Check.BytesEqual(ResponderSummary, consumedInitial.PeerSummary6,
            "initial reply carries the responder summary");

        // Step 2: version offer and version 4 reply.
        var offer = send.VersionOffer();
        var versionResponse = receive.Respond(offer, Sender8());
        var consumedVersion = send.ConsumeVersionResponse(versionResponse);
        Check.Equal(4, consumedVersion.Version, "negotiated version");

        // Step 3: local SPKI and peer SPKI.
        var localPublic = send.LocalPublicKeyMessage();
        var peerPublicResponse = receive.Respond(localPublic, Sender8());
        var peerPublic = send.ConsumePeerPublic(peerPublicResponse);
        Check.Equal(responder.Sha, peerPublic.Sha256,
            "send side peer public SHA-256");
        Check.Equal(initiator.Sha, receive.PeerPublicSha256,
            "receive side peer public SHA-256");
        Check.BytesEqual(InitiatorSummary, receive.PeerSummary6!,
            "receive side exposes the initiator summary");

        // Step 4: challenge and RSA-wrapped context32/challenge response.
        var challenge = send.ChallengeMessage();
        var challengeResponse = receive.Respond(challenge, Sender8());
        var negotiated = send.ConsumeChallengeResponse(challengeResponse);

        Check.Equal("keys_negotiated", send.Phase, "send phase");
        Check.Equal("keys_negotiated", receive.Phase, "receive phase");
        Check.Equal(32, negotiated.ContextBytes, "negotiated context length");
        Check.Equal(32, send.Context32!.Length, "send context32 length");
        Check.Equal(32, receive.Context32!.Length, "receive context32 length");
        Check.BytesEqual(send.Context32, receive.Context32,
            "both sides derive byte-identical context32");
        Check.True(send.ChallengeMatches, "challenge matched");
        Check.False(send.Authenticated, "send is not authentication");
        Check.False(receive.Authenticated, "receive is not authentication");
        Check.False(send.IdentityBound, "send is not identity bound");
        Check.False(receive.Paired, "receive is not paired");
    }

    [Test]
    public static void Handshake_WrongPin_FailsClosed()
    {
        var initiator = Keys.Initiator.Value;
        var responder = Keys.Responder.Value;
        var wrongPin = new string('0', 64);

        var send = new SendHandshake(
            initiator.Priv, initiator.Pub, TestAuthKeys, InitiatorSummary,
            expectedPeerPublicSha256: wrongPin);
        var receive = new ReceiveHandshake(
            responder.Priv, responder.Pub, TestAuthKeys, ResponderSummary);

        var initialResponse = receive.Respond(send.InitialQuery(), Sender8());
        send.ConsumeInitialResponse(initialResponse);
        var versionResponse = receive.Respond(send.VersionOffer(), Sender8());
        send.ConsumeVersionResponse(versionResponse);

        var peerPublicResponse = receive.Respond(
            send.LocalPublicKeyMessage(), Sender8());
        Check.Throws<UnsupportedControlExchangeException>(
            () => send.ConsumePeerPublic(peerPublicResponse),
            "wrong send-side pin must fail closed");
        Check.Equal("failed", send.Phase, "send phase after pin mismatch");
        Check.Null(send.Context32, "failed send must drop context32");
        Check.Throws<UnsupportedControlExchangeException>(
            () => send.ChallengeMessage(),
            "failed send rejects later messages");

        var pinnedReceive = new ReceiveHandshake(
            responder.Priv, responder.Pub, TestAuthKeys, ResponderSummary,
            expectedPeerPublicSha256: wrongPin);
        var send2 = new SendHandshake(
            initiator.Priv, initiator.Pub, TestAuthKeys, InitiatorSummary);
        var initialResponse2 = pinnedReceive.Respond(send2.InitialQuery(), Sender8());
        send2.ConsumeInitialResponse(initialResponse2);
        var versionResponse2 = pinnedReceive.Respond(send2.VersionOffer(), Sender8());
        send2.ConsumeVersionResponse(versionResponse2);
        Check.Throws<UnsupportedControlExchangeException>(
            () => pinnedReceive.Respond(send2.LocalPublicKeyMessage(), Sender8()),
            "wrong receive-side pin must fail closed");
        Check.Equal("failed", pinnedReceive.Phase,
            "receive phase after pin mismatch");
    }

    [Test]
    public static void Handshake_TamperedChallenge_FailsClosed()
    {
        var initiator = Keys.Initiator.Value;
        var responder = Keys.Responder.Value;
        var send = new SendHandshake(
            initiator.Priv, initiator.Pub, TestAuthKeys, InitiatorSummary);
        var receive = new ReceiveHandshake(
            responder.Priv, responder.Pub, TestAuthKeys, ResponderSummary);

        var initialResponse = receive.Respond(send.InitialQuery(), Sender8());
        send.ConsumeInitialResponse(initialResponse);
        var versionResponse = receive.Respond(send.VersionOffer(), Sender8());
        send.ConsumeVersionResponse(versionResponse);
        var peerPublicResponse = receive.Respond(
            send.LocalPublicKeyMessage(), Sender8());
        send.ConsumePeerPublic(peerPublicResponse);

        var challenge = send.ChallengeMessage();
        receive.Respond(challenge, Sender8()); // valid reply, intentionally replaced

        // A validly re-encoded type-14 frame carrying random context/challenge.
        var fake48 = RandomNumberGenerator.GetBytes(48);
        var ciphertext = RsaCodec.RsaEncrypt(initiator.Pub, fake48);
        var plain = CcmpCodec.EncodeFrame(new CcmpFrame(14, ciphertext));
        var tampered = ControlCrypto.EncodeModeOneControl(
            plain, TestAuthKeys, Sender8(), headerValue: 0);

        Check.Throws<UnsupportedControlExchangeException>(
            () => send.ConsumeChallengeResponse(tampered),
            "tampered challenge must fail closed");
        Check.Equal("failed", send.Phase, "send phase after challenge mismatch");
        Check.Null(send.Context32, "failed send must drop context32");
        Check.False(send.ChallengeMatches, "challenge must not match");
    }
}
