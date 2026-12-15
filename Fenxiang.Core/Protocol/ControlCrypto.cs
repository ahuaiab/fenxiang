using System.Security.Cryptography;

namespace Fenxiang.Core.Protocol;

/// <summary>
/// Verified initial/version CCMP replies and mode-1/mode-2 payload codecs.
///
/// Implements the documented control-payload wire format. Mode-1 uses the
/// 16-byte Auth3 seed plus an 8-byte sender key; mode-2 uses the negotiated
/// 32-byte context and a 16-byte seed. Both run AES-CFB128 (full 16-byte block
/// feedback). This is not authentication.
/// </summary>
public static class ControlCrypto
{
    private static readonly byte[] VersionOffer = { 1, 2, 3, 4, 5 };

    /// <summary>
    /// AES-CFB128 with 128-bit full-block feedback, matching
    /// <c>control.aes_cfb128</c>. The key is 16 or 32 bytes and the IV is 16.
    /// </summary>
    public static byte[] AesCfb128(byte[] data, byte[] key, byte[] iv, bool decrypt)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(iv);
        if (key.Length != 16 && key.Length != 32)
            throw new ArgumentException("AES-CFB128 requires a 16- or 32-byte key", nameof(key));
        if (iv.Length != 16)
            throw new ArgumentException("AES-CFB128 requires a 16-byte IV", nameof(iv));
        if (data.Length >= 1024)
            throw new ArgumentException("Control payload exceeds the local 1023-byte limit", nameof(data));

        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.Key = key;

        var feedback = (byte[])iv.Clone();
        var result = new byte[data.Length];
        for (var offset = 0; offset < data.Length; offset += 16)
        {
            var count = Math.Min(16, data.Length - offset);
            var mask = aes.EncryptEcb(feedback, PaddingMode.None);
            for (var i = 0; i < count; i++)
                result[offset + i] = (byte)(data[offset + i] ^ mask[i]);

            Array.Clear(feedback);
            if (decrypt)
                Array.Copy(data, offset, feedback, 0, count);
            else
                Array.Copy(result, offset, feedback, 0, count);
        }

        return result;
    }

    /// <summary>Decodes the inner TLV records of a control payload.</summary>
    public static IReadOnlyList<CcmpFrame> DecodeRecords(byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var decoder = new CcmpCodec.FrameDecoder(maxPayload: 1023, maxFrames: 64);
        var result = decoder.Feed(payload);
        decoder.Finish();
        return result;
    }

    /// <summary>Decodes plaintext, mode-1, or negotiated mode-2 control payload.</summary>
    public static byte[] DecryptControlPayload(
        CcmpControlFrame packet, Auth.AuthKeyBundle keys, byte[]? context32 = null)
    {
        ArgumentNullException.ThrowIfNull(packet);
        ArgumentNullException.ThrowIfNull(packet.Metadata);
        ArgumentNullException.ThrowIfNull(packet.Metadata.Body);
        ArgumentNullException.ThrowIfNull(packet.Payload);
        ArgumentNullException.ThrowIfNull(keys);

        if (packet.Metadata.Type == 0 && packet.Metadata.Body.Length == 0)
            return packet.Payload;

        if (packet.Metadata.Type == 2)
        {
            if (context32 is null || context32.Length != 32)
                throw new UnsupportedControlExchangeException(
                    "Mode 2 requires a negotiated 32-byte context");

            IReadOnlyList<CcmpFrame> metadata;
            try
            {
                metadata = DecodeRecords(packet.Metadata.Body);
            }
            catch (CcmpException ex)
            {
                throw new UnsupportedControlExchangeException(
                    "Malformed mode-2 sender metadata", ex);
            }

            if (metadata.Count != 1 || metadata[0].Type != 1 || metadata[0].Body.Length != 16)
                throw new UnsupportedControlExchangeException(
                    "Mode 2 requires one inner type-1 16-byte seed");

            var seed16 = metadata[0].Body;
            var key = HMACSHA256.HashData(seed16.AsSpan(0, 8), context32);
            return AesCfb128(packet.Payload, key, seed16, decrypt: true);
        }

        if (packet.Metadata.Type != 1)
            throw new UnsupportedControlExchangeException(
                "Only plaintext and verified AES modes 1 and 2 are supported");

        IReadOnlyList<CcmpFrame> records;
        try
        {
            records = DecodeRecords(packet.Metadata.Body);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed mode-1 sender metadata", ex);
        }

        if (records.Count != 1 || records[0].Type != 1 || records[0].Body.Length != 8)
            throw new UnsupportedControlExchangeException("Unsupported mode-1 sender metadata");

        var (modeKey, modeIv) = Auth.AuthKeyLoader.DeriveStream(keys, records[0].Body);
        return AesCfb128(packet.Payload, modeKey, modeIv, decrypt: true);
    }

    /// <summary>Encodes mode-1: Auth3 plus an 8-byte sender key.</summary>
    public static byte[] EncodeModeOneControl(
        byte[] plain, Auth.AuthKeyBundle keys, byte[] sender8, int headerValue = 0)
    {
        ArgumentNullException.ThrowIfNull(plain);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(sender8);
        if (sender8.Length != 8)
            throw new ArgumentException("Mode-1 sender must contain eight bytes", nameof(sender8));

        var (key, iv) = Auth.AuthKeyLoader.DeriveStream(keys, sender8);
        var encrypted = AesCfb128(plain, key, iv, decrypt: false);
        var metadata = new CcmpFrame(1, CcmpCodec.EncodeFrame(new CcmpFrame(1, sender8)));
        return CcmpCodec.EncodeControlFrame(
            new CcmpControlFrame(headerValue, metadata, encrypted));
    }

    /// <summary>Encodes mode-2: 32-byte context plus a fresh 16-byte seed.</summary>
    public static byte[] EncodeModeTwoControl(
        byte[] plain, byte[] context32, byte[] seed16, int headerValue = 0)
    {
        ArgumentNullException.ThrowIfNull(plain);
        ArgumentNullException.ThrowIfNull(context32);
        ArgumentNullException.ThrowIfNull(seed16);
        if (context32.Length != 32 || seed16.Length != 16)
            throw new ArgumentException("Mode 2 requires a 32-byte context and a 16-byte seed");
        if (plain.Length == 0)
            throw new ArgumentException("Native Mode2 encrypt helper rejects empty plaintext", nameof(plain));

        var key = HMACSHA256.HashData(seed16.AsSpan(0, 8), context32);
        var ciphertext = AesCfb128(plain, key, seed16, decrypt: false);
        var metadata = new CcmpFrame(2, CcmpCodec.EncodeFrame(new CcmpFrame(1, seed16)));
        return CcmpCodec.EncodeControlFrame(
            new CcmpControlFrame(headerValue, metadata, ciphertext));
    }

    /// <summary>
    /// Builds the captured initial 1/3/5 query reply. The caller supplies the
    /// local six-byte summary and a fresh sender8 for each live message.
    /// </summary>
    public static byte[] BuildInitialResponse(
        CcmpControlFrame request, byte[] localSummary6, Auth.AuthKeyBundle keys, byte[] sender8)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(localSummary6);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(sender8);
        if (request.Header != 0 ||
            request.Metadata.Type != 0 || request.Metadata.Body.Length != 0)
            throw new UnsupportedControlExchangeException(
                "Initial request must use verified plaintext metadata");
        if (localSummary6.Length != 6)
            throw new ArgumentException("Summary must contain six bytes", nameof(localSummary6));
        if (sender8.Length != 8)
            throw new ArgumentException("Sender must contain eight bytes", nameof(sender8));

        var incoming = DecodeRecords(request.Payload);
        var required = incoming.Where(r => r.Type is 1 or 3 or 5).Select(r => r.Type).Order().ToArray();
        if (!required.SequenceEqual(new[] { 1, 3, 5 }) ||
            incoming.Any(r => r.Type is not (1 or 3 or 5 or 16 or 18)))
            throw new UnsupportedControlExchangeException(
                "Only the captured initial 1/3/5 query is implemented");

        var reply = new List<CcmpFrame>();
        foreach (var item in incoming)
        {
            if (item.Type is 1 or 5 && item.Body.Length != 1)
                throw new UnsupportedControlExchangeException("Unexpected scalar query length");
            if (item.Type == 1)
            {
                reply.Add(new CcmpFrame(2, new byte[] { 0x04 }));
            }
            else if (item.Type == 3)
            {
                if (item.Body.Length == 0 || item.Body.Length > 64)
                    throw new UnsupportedControlExchangeException(
                        "Unexpected peer-summary query length");
                var summaryHex = Convert.ToHexString(localSummary6);
                reply.Add(new CcmpFrame(4, System.Text.Encoding.ASCII.GetBytes(summaryHex)));
            }
            else if (item.Type == 5)
            {
                reply.Add(new CcmpFrame(6, new byte[] { 0x00 }));
            }
            // Types 16/18 fall through the recovered Windows dispatchers.
        }

        var plain = JoinFrames(reply);
        return EncodeModeOneControl(plain, keys, sender8, headerValue: 0);
    }

    /// <summary>Builds the captured type-12 version reply, selecting version 4.</summary>
    public static byte[] BuildSupportedVersionResponse(
        CcmpControlFrame request, Auth.AuthKeyBundle keys, byte[] sender8)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(keys);
        if (request.Header != 0 ||
            request.Metadata.Type != 0 || request.Metadata.Body.Length != 0)
            throw new UnsupportedControlExchangeException(
                "Version offer must use the captured plaintext envelope");
        if (DecodeRecords(request.Payload) is var records &&
            (records.Count != 1 || records[0].Type != 11 ||
             !records[0].Body.AsSpan().SequenceEqual(VersionOffer)))
            throw new UnsupportedControlExchangeException(
                "Only the captured version offer is implemented");

        var plain = CcmpCodec.EncodeFrame(new CcmpFrame(12, new byte[] { 0x04 }));
        return EncodeModeOneControl(plain, keys, sender8, headerValue: 0);
    }

    /// <summary>Concatenates complete encoded frames.</summary>
    public static byte[] JoinFrames(IEnumerable<CcmpFrame> frames)
    {
        ArgumentNullException.ThrowIfNull(frames);
        using var stream = new MemoryStream();
        foreach (var frame in frames)
        {
            var encoded = CcmpCodec.EncodeFrame(frame);
            stream.Write(encoded);
        }
        return stream.ToArray();
    }
}

/// <summary>A control exchange shape that this codec refuses.</summary>
public sealed class UnsupportedControlExchangeException : CcmpException
{
    public UnsupportedControlExchangeException(string message) : base(message)
    {
    }

    public UnsupportedControlExchangeException(string message, Exception inner)
        : base(message, inner)
    {
    }
}
