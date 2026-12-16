// Native HarmonyOS 5/6/7 & iPad StarRiver (5684) Cryptographic & Wire Primitives
// Protocol reference: SoulLinkIly/HiShare (PolyForm Noncommercial License 1.0.0)
// Required Notice: Copyright (c) 2026 LCH (https://github.com/SoulLinkIly/HiShare)

using System.Buffers;
using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Fenxiang.Core.StarRiver;

public enum DFileCipher
{
    Clear = 0,
    Aes128Gcm = 1,
    ChaCha20Poly1305 = 2,
}

public enum StarRiverPeerKind
{
    Harmony = 0,
    Apple = 1,
}

public sealed class StarRiverIdentity : IDisposable
{
    public RSA Rsa { get; }
    public byte[] PublicDer { get; }
    public string IdentityV2 { get; }
    public string DeviceHashHex { get; }
    public byte[] DeviceHashBytes { get; }
    public string NodeId { get; }
    public string DeviceHashSha256Hex { get; }

    private static readonly byte[] MetaPrefixMask =
    [
        0x3b, 0x34, 0x1e, 0x28, 0x35, 0x2a, 0x7a, 0x17, 0x1f, 0x0e,
        0x1b, 0x05, 0x14, 0x15, 0x1e, 0x1f, 0x05, 0x13, 0x1e, 0x5a,
    ];

    private StarRiverIdentity(RSA rsa)
    {
        Rsa = rsa;
        PublicDer = rsa.ExportSubjectPublicKeyInfo();
        byte[] fp = HMACSHA256.HashData(PublicDer.AsSpan(0, 16), PublicDer);
        IdentityV2 = Convert.ToHexString(fp.AsSpan(0, 6));
        DeviceHashHex = Convert.ToHexString(fp.AsSpan(0, 8));
        DeviceHashBytes = Encoding.ASCII.GetBytes(DeviceHashHex);

        byte[] nodeMsg = new byte[MetaPrefixMask.Length + PublicDer.Length];
        for (int i = 0; i < MetaPrefixMask.Length; i++)
            nodeMsg[i] = (byte)(MetaPrefixMask[i] ^ 0x5a);
        Buffer.BlockCopy(PublicDer, 0, nodeMsg, MetaPrefixMask.Length, PublicDer.Length);
        NodeId = Convert.ToHexString(HMACSHA256.HashData(PublicDer.AsSpan(0, 16), nodeMsg)).ToLowerInvariant();
        DeviceHashSha256Hex = Convert.ToHexString(SHA256.HashData(DeviceHashBytes)).ToLowerInvariant();
    }

    public static StarRiverIdentity LoadOrCreate(string pemPath)
    {
        try
        {
            if (File.Exists(pemPath))
            {
                string pem = File.ReadAllText(pemPath, Encoding.UTF8);
                var rsa = RSA.Create();
                rsa.ImportFromPem(pem);
                if (rsa.KeySize == 2048)
                    return new StarRiverIdentity(rsa);
                rsa.Dispose();
            }
        }
        catch
        {
            try
            {
                if (File.Exists(pemPath))
                    File.Move(pemPath, pemPath + ".bad", overwrite: true);
            }
            catch { }
        }

        var fresh = RSA.Create(2048);
        try
        {
            string? dir = Path.GetDirectoryName(pemPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string pem = fresh.ExportPkcs8PrivateKeyPem();
            string tmp = pemPath + ".tmp";
            File.WriteAllText(tmp, pem, new UTF8Encoding(false));
            File.Move(tmp, pemPath, overwrite: true);
        }
        catch { }

        return new StarRiverIdentity(fresh);
    }

    public void Dispose() => Rsa.Dispose();
}

public static class StarRiverCrypto
{
    public const uint FrameMagicWord = 0xBABE_FACE;
    public const int FrameHeaderSize = 24;
    public const int FrameMaxPayload = 65536;
    public const int FrameMaxEnvelope = 16 * 1024 * 1024;
    public const uint EnvelopeModule = 9;
    public const uint ChannelModule = 21;
    public const ulong VarintMax = (1UL << 28) - 1;

    public const uint CipherClear = 0x1;
    public const uint CipherChaCha = 0x2;
    public const uint CipherAes = 0x4;
    public const uint OurCipherCaps = CipherClear | CipherChaCha | CipherAes;

    public const int DFrameOverhead = 50;
    public const int DFileMaxContent = ushort.MaxValue - DFrameOverhead; // 65485

    public static readonly byte[] DFileAad = Encoding.ASCII.GetBytes(new string('A', 64));

    // =========================================================================
    // Varint & TLV (StarRiver convention: bit 7 = 0x80 marks the FINAL byte!)
    // =========================================================================

    public static byte[] VarintEncode(ulong value)
    {
        if (value > VarintMax) throw new ArgumentOutOfRangeException(nameof(value));
        var list = new List<byte>(4);
        ulong v = value;
        while (v >= 128)
        {
            list.Add((byte)(v & 0x7F));
            v >>= 7;
        }
        list.Add((byte)(v | 0x80));
        return list.ToArray();
    }

    public static ulong VarintDecode(ReadOnlySpan<byte> data, ref int offset)
    {
        ulong acc = 0;
        int shift = 0;
        while (shift < 28)
        {
            if (offset >= data.Length) throw new InvalidDataException("Truncated varint");
            byte b = data[offset++];
            acc |= (ulong)(b & 0x7F) << shift;
            if ((b & 0x80) != 0) return acc;
            shift += 7;
        }
        throw new InvalidDataException("Malformed varint");
    }

    public static byte[] TlvEncode(ulong tag, ReadOnlySpan<byte> value)
    {
        byte[] t = VarintEncode(tag);
        byte[] l = VarintEncode((ulong)value.Length);
        byte[] outBuf = new byte[t.Length + l.Length + value.Length];
        t.CopyTo(outBuf, 0);
        l.CopyTo(outBuf, t.Length);
        value.CopyTo(outBuf.AsSpan(t.Length + l.Length));
        return outBuf;
    }

    public static List<(ulong Tag, byte[] Value)> TlvList(ReadOnlySpan<byte> data, int maxItems = 64)
    {
        var items = new List<(ulong, byte[])>();
        int off = 0;
        while (off < data.Length)
        {
            if (items.Count >= maxItems) throw new InvalidDataException("Too many TLV entries");
            ulong tag = VarintDecode(data, ref off);
            int len = checked((int)VarintDecode(data, ref off));
            if (len < 0 || off + len > data.Length) throw new InvalidDataException("Truncated TLV value");
            items.Add((tag, data.Slice(off, len).ToArray()));
            off += len;
        }
        return items;
    }

    public static byte[]? TlvGet(ReadOnlySpan<byte> data, ulong tag)
    {
        foreach (var (t, v) in TlvList(data))
            if (t == tag) return v;
        return null;
    }

    public static byte[] RequireTlv(ReadOnlySpan<byte> data, ulong expectedTag)
    {
        int off = 0;
        ulong tag = VarintDecode(data, ref off);
        int len = checked((int)VarintDecode(data, ref off));
        if (tag != expectedTag || off + len != data.Length)
            throw new InvalidDataException($"Expected TLV tag {expectedTag}, got {tag} (len={len}, rem={data.Length - off})");
        return data.Slice(off, len).ToArray();
    }

    // =========================================================================
    // 24-Byte Outer Frame (0xBABEFACE LE)
    // =========================================================================

    public static byte[] FrameEncode(uint module, ulong sequence, uint flags, ReadOnlySpan<byte> payload, bool lenient = false)
    {
        int limit = lenient ? FrameMaxEnvelope : FrameMaxPayload;
        if (payload.Length > limit) throw new ArgumentOutOfRangeException(nameof(payload));
        byte[] outBuf = new byte[FrameHeaderSize + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(0, 4), FrameMagicWord);
        BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(4, 4), module);
        BinaryPrimitives.WriteUInt64LittleEndian(outBuf.AsSpan(8, 8), sequence);
        BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(16, 4), flags);
        BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(20, 4), (uint)payload.Length);
        payload.CopyTo(outBuf.AsSpan(FrameHeaderSize));
        return outBuf;
    }

    public static (uint Magic, uint Module, ulong Sequence, uint Flags, uint Len) FrameDecode(ReadOnlySpan<byte> data)
    {
        if (data.Length < FrameHeaderSize) throw new InvalidDataException("Truncated frame header");
        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(0, 4));
        if (magic != FrameMagicWord) throw new InvalidDataException($"Bad frame magic 0x{magic:X8}");
        uint module = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(4, 4));
        ulong seq = BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(8, 8));
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(16, 4));
        uint len = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(20, 4));
        if (len > FrameMaxPayload && module != EnvelopeModule)
            throw new InvalidDataException($"Oversized frame {len} on module {module}");
        if (len > FrameMaxEnvelope)
            throw new InvalidDataException($"Frame {len} exceeds envelope ceiling");
        return (magic, module, seq, flags, len);
    }

    // =========================================================================
    // AES-GCM (12-byte native hardware + 16-byte NIST SP 800-38D GHASH J0)
    // =========================================================================

    public static byte[] Aes256GcmEncrypt12(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> plain, ReadOnlySpan<byte> aad = default)
    {
        byte[] ct = new byte[plain.Length + 16];
        using var gcm = new AesGcm(key32, 16);
        gcm.Encrypt(nonce12, plain, ct.AsSpan(0, plain.Length), ct.AsSpan(plain.Length, 16), aad);
        return ct;
    }

    public static byte[] Aes256GcmDecrypt12(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> aad = default)
    {
        if (sealedData.Length < 16) throw new CryptographicException("Truncated GCM ciphertext");
        int ptLen = sealedData.Length - 16;
        byte[] pt = new byte[ptLen];
        using var gcm = new AesGcm(key32, 16);
        gcm.Decrypt(nonce12, sealedData.Slice(0, ptLen), sealedData.Slice(ptLen, 16), pt, aad);
        return pt;
    }

    public static byte[] Aes128GcmEncryptAad(ReadOnlySpan<byte> keyAtLeast16, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> plain, ReadOnlySpan<byte> aad)
    {
        byte[] ct = new byte[plain.Length + 16];
        using var gcm = new AesGcm(keyAtLeast16.Slice(0, 16), 16);
        gcm.Encrypt(nonce12, plain, ct.AsSpan(0, plain.Length), ct.AsSpan(plain.Length, 16), aad);
        return ct;
    }

    public static byte[] Aes128GcmDecryptAad(ReadOnlySpan<byte> keyAtLeast16, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> aad)
    {
        if (sealedData.Length < 16) throw new CryptographicException("Truncated AES-128-GCM ciphertext");
        int ptLen = sealedData.Length - 16;
        byte[] pt = new byte[ptLen];
        using var gcm = new AesGcm(keyAtLeast16.Slice(0, 16), 16);
        gcm.Decrypt(nonce12, sealedData.Slice(0, ptLen), sealedData.Slice(ptLen, 16), pt, aad);
        return pt;
    }

    /// <summary>
    /// NIST SP 800-38D AES-256-GCM with 16-byte (128-bit) IV.
    /// J0 = GHASH_H(IV || 0^64 || [128]_64), C = GCTR_K(inc32(J0), P), T = GCTR_K(J0, GHASH_H(C || len)).
    /// </summary>
    public static byte[] Aes256GcmEncrypt16(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce16, ReadOnlySpan<byte> plain)
    {
        if (key32.Length != 32 || nonce16.Length != 16) throw new ArgumentException("Invalid AES-256-GCM(16) key/nonce length");
        using var aes = Aes.Create();
        aes.Key = key32.ToArray();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;

        byte[] zero = new byte[16];
        byte[] h = aes.EncryptEcb(zero, PaddingMode.None);

        // Compute J0 = GHASH_H(nonce16 || 0^64 || 128_be64)
        Span<byte> j0 = stackalloc byte[16];
        j0.Clear();
        GhashBlock(h, j0, nonce16);
        Span<byte> lenBlock = stackalloc byte[16];
        lenBlock.Clear();
        BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), 128UL);
        GhashBlock(h, j0, lenBlock);

        // Encrypt plaintext with GCTR(inc32(J0))
        byte[] outBuf = new byte[plain.Length + 16];
        Span<byte> ctr = stackalloc byte[16];
        j0.CopyTo(ctr);
        Inc32(ctr);
        Gctr(aes, ctr, plain, outBuf.AsSpan(0, plain.Length));

        // Compute GHASH over ciphertext (AAD is empty)
        Span<byte> s = stackalloc byte[16];
        s.Clear();
        GhashData(h, s, outBuf.AsSpan(0, plain.Length));
        lenBlock.Clear();
        BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)plain.Length * 8UL);
        GhashBlock(h, s, lenBlock);

        // Tag = S XOR AES_K(J0)
        byte[] eJ0 = aes.EncryptEcb(j0, PaddingMode.None);
        for (int i = 0; i < 16; i++)
            outBuf[plain.Length + i] = (byte)(s[i] ^ eJ0[i]);

        return outBuf;
    }

    public static byte[] Aes256GcmDecrypt16(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce16, ReadOnlySpan<byte> sealedData)
    {
        if (key32.Length != 32 || nonce16.Length != 16) throw new ArgumentException("Invalid AES-256-GCM(16) key/nonce length");
        if (sealedData.Length < 16) throw new CryptographicException("Truncated AES-256-GCM(16) ciphertext");

        int ctLen = sealedData.Length - 16;
        ReadOnlySpan<byte> ct = sealedData.Slice(0, ctLen);
        ReadOnlySpan<byte> tag = sealedData.Slice(ctLen, 16);

        using var aes = Aes.Create();
        aes.Key = key32.ToArray();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;

        byte[] zero = new byte[16];
        byte[] h = aes.EncryptEcb(zero, PaddingMode.None);

        Span<byte> j0 = stackalloc byte[16];
        j0.Clear();
        GhashBlock(h, j0, nonce16);
        Span<byte> lenBlock = stackalloc byte[16];
        lenBlock.Clear();
        BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), 128UL);
        GhashBlock(h, j0, lenBlock);

        // Verify Tag first (constant-time)
        Span<byte> s = stackalloc byte[16];
        s.Clear();
        GhashData(h, s, ct);
        lenBlock.Clear();
        BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)ctLen * 8UL);
        GhashBlock(h, s, lenBlock);

        byte[] eJ0 = aes.EncryptEcb(j0, PaddingMode.None);
        Span<byte> expectedTag = stackalloc byte[16];
        for (int i = 0; i < 16; i++) expectedTag[i] = (byte)(s[i] ^ eJ0[i]);

        if (!CryptographicOperations.FixedTimeEquals(expectedTag, tag))
            throw new CryptographicException("AES-256-GCM(16) authentication tag mismatch");

        byte[] pt = new byte[ctLen];
        Span<byte> ctr = stackalloc byte[16];
        j0.CopyTo(ctr);
        Inc32(ctr);
        Gctr(aes, ctr, ct, pt);
        return pt;
    }

    private static void Inc32(Span<byte> block16)
    {
        uint v = BinaryPrimitives.ReadUInt32BigEndian(block16.Slice(12, 4));
        BinaryPrimitives.WriteUInt32BigEndian(block16.Slice(12, 4), v + 1);
    }

    private static void Gctr(Aes aes, Span<byte> ctr, ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<byte> keystream = stackalloc byte[16];
        int pos = 0;
        while (pos < input.Length)
        {
            aes.EncryptEcb(ctr, keystream, PaddingMode.None);
            Inc32(ctr);
            int take = Math.Min(16, input.Length - pos);
            for (int i = 0; i < take; i++)
                output[pos + i] = (byte)(input[pos + i] ^ keystream[i]);
            pos += take;
        }
    }

    private static void GhashData(ReadOnlySpan<byte> h, Span<byte> acc, ReadOnlySpan<byte> data)
    {
        int pos = 0;
        while (pos + 16 <= data.Length)
        {
            GhashBlock(h, acc, data.Slice(pos, 16));
            pos += 16;
        }
        if (pos < data.Length)
        {
            Span<byte> padded = stackalloc byte[16];
            padded.Clear();
            data.Slice(pos).CopyTo(padded);
            GhashBlock(h, acc, padded);
        }
    }

    private static void GhashBlock(ReadOnlySpan<byte> h, Span<byte> acc, ReadOnlySpan<byte> block16)
    {
        for (int i = 0; i < 16; i++) acc[i] ^= block16[i];
        Gf128Mul(acc, h);
    }

    private static void Gf128Mul(Span<byte> x, ReadOnlySpan<byte> y)
    {
        ulong vh = BinaryPrimitives.ReadUInt64BigEndian(y.Slice(0, 8));
        ulong vl = BinaryPrimitives.ReadUInt64BigEndian(y.Slice(8, 8));
        ulong zh = 0, zl = 0;

        for (int i = 0; i < 16; i++)
        {
            byte xb = x[i];
            for (int bit = 7; bit >= 0; bit--)
            {
                if (((xb >> bit) & 1) != 0)
                {
                    zh ^= vh;
                    zl ^= vl;
                }
                bool lsb = (vl & 1UL) != 0;
                vl = (vl >> 1) | (vh << 63);
                vh >>= 1;
                if (lsb) vh ^= 0xE100_0000_0000_0000UL;
            }
        }
        BinaryPrimitives.WriteUInt64BigEndian(x.Slice(0, 8), zh);
        BinaryPrimitives.WriteUInt64BigEndian(x.Slice(8, 8), zl);
    }

    // =========================================================================
    // RFC 8439 ChaCha20-Poly1305 (for iPad / Apple StarRiver peers)
    // =========================================================================

    public static byte[] ChaCha20Poly1305Encrypt(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plain)
    {
        if (key32.Length != 32 || nonce12.Length != 12) throw new ArgumentException("Invalid ChaCha20-Poly1305 key/nonce");
        Span<byte> polyKeyBlock = stackalloc byte[64];
        ChaCha20Block(key32, 0, nonce12, polyKeyBlock);

        byte[] outBuf = new byte[plain.Length + 16];
        ChaCha20Xor(key32, 1, nonce12, plain, outBuf.AsSpan(0, plain.Length));

        Span<byte> tag = outBuf.AsSpan(plain.Length, 16);
        ComputePoly1305AeadTag(polyKeyBlock.Slice(0, 32), aad, outBuf.AsSpan(0, plain.Length), tag);
        return outBuf;
    }

    public static byte[] ChaCha20Poly1305Decrypt(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> sealedData)
    {
        if (key32.Length != 32 || nonce12.Length != 12) throw new ArgumentException("Invalid ChaCha20-Poly1305 key/nonce");
        if (sealedData.Length < 16) throw new CryptographicException("Truncated ChaCha20-Poly1305 ciphertext");

        int ctLen = sealedData.Length - 16;
        ReadOnlySpan<byte> ct = sealedData.Slice(0, ctLen);
        ReadOnlySpan<byte> tag = sealedData.Slice(ctLen, 16);

        Span<byte> polyKeyBlock = stackalloc byte[64];
        ChaCha20Block(key32, 0, nonce12, polyKeyBlock);

        Span<byte> expected = stackalloc byte[16];
        ComputePoly1305AeadTag(polyKeyBlock.Slice(0, 32), aad, ct, expected);
        if (!CryptographicOperations.FixedTimeEquals(expected, tag))
            throw new CryptographicException("ChaCha20-Poly1305 tag mismatch");

        byte[] pt = new byte[ctLen];
        ChaCha20Xor(key32, 1, nonce12, ct, pt);
        return pt;
    }

    private static void QuarterRound(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        a += b; d ^= a; d = BitOperations.RotateLeft(d, 16);
        c += d; b ^= c; b = BitOperations.RotateLeft(b, 12);
        a += b; d ^= a; d = BitOperations.RotateLeft(d, 8);
        c += d; b ^= c; b = BitOperations.RotateLeft(b, 7);
    }

    private static void ChaCha20Block(ReadOnlySpan<byte> key32, uint counter, ReadOnlySpan<byte> nonce12, Span<byte> out64)
    {
        Span<uint> st = stackalloc uint[16];
        st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) st[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(i * 4, 4));
        st[12] = counter;
        st[13] = BinaryPrimitives.ReadUInt32LittleEndian(nonce12.Slice(0, 4));
        st[14] = BinaryPrimitives.ReadUInt32LittleEndian(nonce12.Slice(4, 4));
        st[15] = BinaryPrimitives.ReadUInt32LittleEndian(nonce12.Slice(8, 4));

        Span<uint> w = stackalloc uint[16];
        st.CopyTo(w);
        for (int i = 0; i < 10; i++)
        {
            QuarterRound(ref w[0], ref w[4], ref w[8], ref w[12]);
            QuarterRound(ref w[1], ref w[5], ref w[9], ref w[13]);
            QuarterRound(ref w[2], ref w[6], ref w[10], ref w[14]);
            QuarterRound(ref w[3], ref w[7], ref w[11], ref w[15]);
            QuarterRound(ref w[0], ref w[5], ref w[10], ref w[15]);
            QuarterRound(ref w[1], ref w[6], ref w[11], ref w[12]);
            QuarterRound(ref w[2], ref w[7], ref w[8], ref w[13]);
            QuarterRound(ref w[3], ref w[4], ref w[9], ref w[14]);
        }
        for (int i = 0; i < 16; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(out64.Slice(i * 4, 4), w[i] + st[i]);
    }

    private static void ChaCha20Xor(ReadOnlySpan<byte> key32, uint counter, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<byte> block = stackalloc byte[64];
        int pos = 0;
        while (pos < input.Length)
        {
            ChaCha20Block(key32, counter++, nonce12, block);
            int take = Math.Min(64, input.Length - pos);
            for (int i = 0; i < take; i++)
                output[pos + i] = (byte)(input[pos + i] ^ block[i]);
            pos += take;
        }
    }

    private static readonly BigInteger PolyP = (BigInteger.One << 130) - 5;

    private static void ComputePoly1305AeadTag(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> ct, Span<byte> tag16)
    {
        byte[] rBytes = key32.Slice(0, 16).ToArray();
        rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
        rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
        BigInteger r = new BigInteger(rBytes, isUnsigned: true, isBigEndian: false);
        BigInteger s = new BigInteger(key32.Slice(16, 16), isUnsigned: true, isBigEndian: false);
        BigInteger acc = BigInteger.Zero;

        void FeedPadded(ReadOnlySpan<byte> data)
        {
            Span<byte> buf = stackalloc byte[17];
            int pos = 0;
            while (pos < data.Length)
            {
                int take = Math.Min(16, data.Length - pos);
                buf.Clear();
                data.Slice(pos, take).CopyTo(buf);
                buf[16] = 1; // pad to 16 bytes with 0s (RFC 8439 section 2.8) then 0x01
                acc = ((acc + new BigInteger(buf, isUnsigned: true, isBigEndian: false)) * r) % PolyP;
                pos += take;
            }
        }

        FeedPadded(aad);
        FeedPadded(ct);

        Span<byte> lens = stackalloc byte[17];
        BinaryPrimitives.WriteUInt64LittleEndian(lens.Slice(0, 8), (ulong)aad.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(lens.Slice(8, 8), (ulong)ct.Length);
        lens[16] = 1;
        acc = ((acc + new BigInteger(lens, isUnsigned: true, isBigEndian: false)) * r) % PolyP;

        BigInteger finalVal = acc + s;
        byte[] outRaw = finalVal.ToByteArray(isUnsigned: true, isBigEndian: false);
        tag16.Clear();
        outRaw.AsSpan(0, Math.Min(16, outRaw.Length)).CopyTo(tag16);
    }

    // =========================================================================
    // RSA-OAEP (Hash=SHA-256, MGF1=SHA-256 OR MGF1=SHA-1)
    // =========================================================================

    private static readonly byte[] EmptySha256 = SHA256.HashData(Array.Empty<byte>());

    public static byte[] RsaOaepEncrypt(RSA publicKey, ReadOnlySpan<byte> plain, bool mgfSha1)
    {
        if (!mgfSha1)
            return publicKey.Encrypt(plain.ToArray(), RSAEncryptionPadding.OaepSHA256);

        var p = publicKey.ExportParameters(false);
        int k = p.Modulus!.Length; // 256 for RSA-2048
        int hLen = 32;
        if (plain.Length > k - 2 * hLen - 2) throw new CryptographicException("OAEP plaintext too long");

        int dbLen = k - hLen - 1;
        byte[] db = new byte[dbLen];
        EmptySha256.CopyTo(db, 0);
        int psLen = dbLen - hLen - 1 - plain.Length;
        db[hLen + psLen] = 0x01;
        plain.CopyTo(db.AsSpan(hLen + psLen + 1));

        byte[] seed = RandomNumberGenerator.GetBytes(hLen);
        byte[] dbMask = Mgf1(seed, dbLen, sha1: true);
        for (int i = 0; i < dbLen; i++) db[i] ^= dbMask[i];

        byte[] seedMask = Mgf1(db, hLen, sha1: true);
        for (int i = 0; i < hLen; i++) seed[i] ^= seedMask[i];

        byte[] em = new byte[k];
        em[0] = 0x00;
        seed.CopyTo(em, 1);
        db.CopyTo(em, 1 + hLen);

        BigInteger m = new BigInteger(em, isUnsigned: true, isBigEndian: true);
        BigInteger e = new BigInteger(p.Exponent!, isUnsigned: true, isBigEndian: true);
        BigInteger n = new BigInteger(p.Modulus!, isUnsigned: true, isBigEndian: true);
        BigInteger c = BigInteger.ModPow(m, e, n);
        return ToFixedBigEndian(c, k);
    }

    public static byte[] RsaOaepDecrypt(RSA privateKey, ReadOnlySpan<byte> cipher, bool mgfSha1)
    {
        if (!mgfSha1)
            return privateKey.Decrypt(cipher.ToArray(), RSAEncryptionPadding.OaepSHA256);

        var p = privateKey.ExportParameters(true);
        int k = p.Modulus!.Length;
        int hLen = 32;
        if (cipher.Length != k || k < 2 * hLen + 2)
            throw new CryptographicException("Invalid OAEP ciphertext length");

        BigInteger c = new BigInteger(cipher, isUnsigned: true, isBigEndian: true);
        BigInteger m;
        if (p.P != null && p.Q != null && p.DP != null && p.DQ != null && p.InverseQ != null)
        {
            // Fast CRT decryption (~4x faster than full ModPow)
            BigInteger bp = new BigInteger(p.P, isUnsigned: true, isBigEndian: true);
            BigInteger bq = new BigInteger(p.Q, isUnsigned: true, isBigEndian: true);
            BigInteger bdp = new BigInteger(p.DP, isUnsigned: true, isBigEndian: true);
            BigInteger bdq = new BigInteger(p.DQ, isUnsigned: true, isBigEndian: true);
            BigInteger bqInv = new BigInteger(p.InverseQ, isUnsigned: true, isBigEndian: true);

            BigInteger m1 = BigInteger.ModPow(c % bp, bdp, bp);
            BigInteger m2 = BigInteger.ModPow(c % bq, bdq, bq);
            BigInteger diff = (m1 - m2) % bp;
            if (diff.Sign < 0) diff += bp;
            BigInteger h = (bqInv * diff) % bp;
            m = m2 + h * bq;
        }
        else
        {
            BigInteger d = new BigInteger(p.D!, isUnsigned: true, isBigEndian: true);
            BigInteger n = new BigInteger(p.Modulus!, isUnsigned: true, isBigEndian: true);
            m = BigInteger.ModPow(c, d, n);
        }

        byte[] em = ToFixedBigEndian(m, k);
        if (em[0] != 0x00) throw new CryptographicException("OAEP leading byte non-zero");

        int dbLen = k - hLen - 1;
        byte[] maskedSeed = em.AsSpan(1, hLen).ToArray();
        byte[] maskedDb = em.AsSpan(1 + hLen, dbLen).ToArray();

        byte[] seedMask = Mgf1(maskedDb, hLen, sha1: true);
        for (int i = 0; i < hLen; i++) maskedSeed[i] ^= seedMask[i];

        byte[] dbMask = Mgf1(maskedSeed, dbLen, sha1: true);
        for (int i = 0; i < dbLen; i++) maskedDb[i] ^= dbMask[i];

        if (!CryptographicOperations.FixedTimeEquals(maskedDb.AsSpan(0, hLen), EmptySha256))
            throw new CryptographicException("OAEP lHash mismatch");

        int idx = hLen;
        while (idx < dbLen && maskedDb[idx] == 0x00) idx++;
        if (idx >= dbLen || maskedDb[idx] != 0x01)
            throw new CryptographicException("OAEP delimiter missing");

        return maskedDb.AsSpan(idx + 1).ToArray();
    }

    private static byte[] Mgf1(ReadOnlySpan<byte> seed, int maskLen, bool sha1)
    {
        int hLen = sha1 ? 20 : 32;
        byte[] result = new byte[maskLen];
        byte[] input = new byte[seed.Length + 4];
        seed.CopyTo(input);
        int written = 0;
        uint counter = 0;
        while (written < maskLen)
        {
            BinaryPrimitives.WriteUInt32BigEndian(input.AsSpan(seed.Length, 4), counter++);
            byte[] hash = sha1 ? SHA1.HashData(input) : SHA256.HashData(input);
            int take = Math.Min(hLen, maskLen - written);
            Buffer.BlockCopy(hash, 0, result, written, take);
            written += take;
        }
        return result;
    }

    private static byte[] ToFixedBigEndian(BigInteger value, int length)
    {
        byte[] raw = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length == length) return raw;
        if (raw.Length > length) throw new CryptographicException("Integer exceeds RSA modulus length");
        byte[] padded = new byte[length];
        Buffer.BlockCopy(raw, 0, padded, length - raw.Length, raw.Length);
        return padded;
    }

    // =========================================================================
    // Handshake & Encrypted Envelopes (Module 9 & Module 21)
    // =========================================================================

    public static byte[] SealHandshakeEnvelope(ReadOnlySpan<byte> deviceHash16, ReadOnlySpan<byte> payload, ulong sequence)
    {
        byte[] lenV = VarintEncode((ulong)payload.Length);
        byte[] env = new byte[16 + 4 + lenV.Length + payload.Length];
        deviceHash16.CopyTo(env.AsSpan(0, 16));
        env[16] = 0x81; env[17] = 0xE5; env[18] = 0x80; env[19] = 0x80;
        lenV.CopyTo(env, 20);
        payload.CopyTo(env.AsSpan(20 + lenV.Length));
        return FrameEncode(EnvelopeModule, sequence, 0, env);
    }

    public static byte[] SealRsaEnvelope(ReadOnlySpan<byte> deviceHash16, ReadOnlySpan<byte> rsaCiphertext, ulong sequence)
    {
        byte[] metaRand = RandomNumberGenerator.GetBytes(8);
        byte[] meta = TlvEncode(1, metaRand);
        byte[] metaLenV = VarintEncode((ulong)meta.Length);
        byte[] ctLenV = VarintEncode((ulong)rsaCiphertext.Length);
        using var ms = new MemoryStream(16 + 3 + metaLenV.Length + meta.Length + ctLenV.Length + rsaCiphertext.Length);
        ms.Write(deviceHash16);
        ms.Write([0x81, 0xE5, 0x83]);
        ms.Write(metaLenV);
        ms.Write(meta);
        ms.Write(ctLenV);
        ms.Write(rsaCiphertext);
        return FrameEncode(EnvelopeModule, sequence, 0, ms.ToArray());
    }

    public static byte[] EncryptedEnvelope(ReadOnlySpan<byte> deviceHash16, ReadOnlySpan<byte> sessionKey32, ReadOnlySpan<byte> body)
    {
        byte[] nonce16 = RandomNumberGenerator.GetBytes(16);
        byte[] meta = TlvEncode(1, nonce16);
        byte[] ct = Aes256GcmEncrypt16(sessionKey32, nonce16, body);
        byte[] metaLenV = VarintEncode((ulong)meta.Length);
        byte[] ctLenV = VarintEncode((ulong)ct.Length);
        using var ms = new MemoryStream(16 + 3 + metaLenV.Length + meta.Length + ctLenV.Length + ct.Length);
        ms.Write(deviceHash16);
        ms.Write([0x81, 0xE5, 0x82]);
        ms.Write(metaLenV);
        ms.Write(meta);
        ms.Write(ctLenV);
        ms.Write(ct);
        return ms.ToArray();
    }

    public static byte[] SealEncryptedFrame(ReadOnlySpan<byte> deviceHash16, ReadOnlySpan<byte> sessionKey32, ReadOnlySpan<byte> body, ulong sequence)
    {
        byte[] env = EncryptedEnvelope(deviceHash16, sessionKey32, body);
        return FrameEncode(EnvelopeModule, sequence, 0, env, lenient: true);
    }

    public static byte? EnvelopeMode(ReadOnlySpan<byte> wireFrame)
    {
        if (wireFrame.Length < FrameHeaderSize + 19) return null;
        if (BinaryPrimitives.ReadUInt32LittleEndian(wireFrame.Slice(4, 4)) != EnvelopeModule) return null;
        try
        {
            var payload = wireFrame.Slice(FrameHeaderSize);
            int off = 16;
            ulong magic = VarintDecode(payload, ref off);
            ulong ver = VarintDecode(payload, ref off);
            ulong mode = VarintDecode(payload, ref off);
            if (magic != 1 || ver != 101) return null;
            return (byte)mode;
        }
        catch { return null; }
    }

    public static (byte Mode, byte[] Meta, byte[] Body) OpenEnvelopeWithMeta(ReadOnlySpan<byte> wireFrame)
    {
        if (wireFrame.Length < FrameHeaderSize + 16) throw new InvalidDataException("Truncated envelope");
        uint module = BinaryPrimitives.ReadUInt32LittleEndian(wireFrame.Slice(4, 4));
        if (module != EnvelopeModule) throw new InvalidDataException($"Not module 9 (got {module})");

        var payload = wireFrame.Slice(FrameHeaderSize);
        int off = 16;
        ulong magic = VarintDecode(payload, ref off);
        ulong ver = VarintDecode(payload, ref off);
        ulong mode = VarintDecode(payload, ref off);
        int metaLen = checked((int)VarintDecode(payload, ref off));
        if (magic != 1 || ver != 101) throw new InvalidDataException($"Bad envelope magic/ver ({magic}/{ver})");
        if (off + metaLen > payload.Length) throw new InvalidDataException("Truncated envelope meta");
        byte[] meta = payload.Slice(off, metaLen).ToArray();
        off += metaLen;
        int bodyLen = checked((int)VarintDecode(payload, ref off));
        if (off + bodyLen != payload.Length) throw new InvalidDataException("Envelope body length mismatch");
        return ((byte)mode, meta, payload.Slice(off, bodyLen).ToArray());
    }

    public static byte[] OpenEncryptedChannelFrame(ReadOnlySpan<byte> wireFrame, ReadOnlySpan<byte> sessionKey32)
    {
        var (mode, meta, ct) = OpenEnvelopeWithMeta(wireFrame);
        if (mode != 2) throw new InvalidDataException($"Expected envelope mode 2, got {mode}");
        byte[] nonce = RequireTlv(meta, 1);
        if (nonce.Length == 16) return Aes256GcmDecrypt16(sessionKey32, nonce, ct);
        if (nonce.Length == 12) return Aes256GcmDecrypt12(sessionKey32, nonce, ct);
        throw new InvalidDataException($"Unexpected nonce length {nonce.Length}");
    }

    public static byte[] SealChannelFrame(ReadOnlySpan<byte> sessionKey32, (uint F0, uint F1, ulong F2, uint F3, uint F4) header, ReadOnlySpan<byte> plain, ulong sequence)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] sealedData = Aes256GcmEncrypt12(sessionKey32, nonce, plain);
        int payloadLen = 12 + sealedData.Length;
        byte[] inner = new byte[FrameHeaderSize + payloadLen];
        BinaryPrimitives.WriteUInt32LittleEndian(inner.AsSpan(0, 4), header.F0);
        BinaryPrimitives.WriteUInt32LittleEndian(inner.AsSpan(4, 4), header.F1);
        BinaryPrimitives.WriteUInt64LittleEndian(inner.AsSpan(8, 8), header.F2);
        BinaryPrimitives.WriteUInt32LittleEndian(inner.AsSpan(16, 4), header.F3);
        BinaryPrimitives.WriteUInt32LittleEndian(inner.AsSpan(20, 4), (uint)payloadLen);
        nonce.CopyTo(inner.AsSpan(24, 12));
        sealedData.CopyTo(inner.AsSpan(36));
        return FrameEncode(ChannelModule, sequence, 0, inner);
    }

    public static ((uint F0, uint F1, ulong F2, uint F3, uint F4) Header, byte[] Plain) ParseChannelFrame(ReadOnlySpan<byte> wireFrame, ReadOnlySpan<byte> sessionKey32)
    {
        if (wireFrame.Length < 2 * FrameHeaderSize + 28) throw new InvalidDataException("Truncated channel frame");
        uint outerMod = BinaryPrimitives.ReadUInt32LittleEndian(wireFrame.Slice(4, 4));
        uint outerLen = BinaryPrimitives.ReadUInt32LittleEndian(wireFrame.Slice(20, 4));
        if (outerMod != ChannelModule || outerLen != wireFrame.Length - FrameHeaderSize)
            throw new InvalidDataException("Malformed channel frame outer header");

        var inner = wireFrame.Slice(FrameHeaderSize);
        var hdr = (
            F0: BinaryPrimitives.ReadUInt32LittleEndian(inner.Slice(0, 4)),
            F1: BinaryPrimitives.ReadUInt32LittleEndian(inner.Slice(4, 4)),
            F2: BinaryPrimitives.ReadUInt64LittleEndian(inner.Slice(8, 8)),
            F3: BinaryPrimitives.ReadUInt32LittleEndian(inner.Slice(16, 4)),
            F4: BinaryPrimitives.ReadUInt32LittleEndian(inner.Slice(20, 4))
        );
        if (hdr.F4 != wireFrame.Length - 2 * FrameHeaderSize)
            throw new InvalidDataException("Inner channel frame length mismatch");

        byte[] plain = Aes256GcmDecrypt12(sessionKey32, inner.Slice(24, 12), inner.Slice(36));
        return (hdr, plain);
    }

    public static byte[] BytesFrame(ReadOnlySpan<byte> byteKey32, ReadOnlySpan<byte> plain, uint sequence)
    {
        byte[] nonce = new byte[12];
        BinaryPrimitives.WriteUInt32LittleEndian(nonce.AsSpan(0, 4), sequence);
        RandomNumberGenerator.Fill(nonce.AsSpan(4, 8));
        byte[] sealedData = Aes256GcmEncrypt12(byteKey32, nonce, plain);
        int payloadLen = 12 + sealedData.Length;

        byte[] outBuf = new byte[16 + payloadLen];
        BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(0, 4), FrameMagicWord);
        BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(4, 4), sequence);
        BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(8, 4), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(12, 4), (uint)payloadLen);
        nonce.CopyTo(outBuf.AsSpan(16, 12));
        sealedData.CopyTo(outBuf.AsSpan(28));
        return outBuf;
    }

    // =========================================================================
    // DFile Wire & Crypto Helpers
    // =========================================================================

    public static byte[] AssembleDFilePacket(byte kind, byte flags, ushort session, ushort transaction, ReadOnlySpan<byte> payload)
    {
        byte[] outBuf = new byte[8 + payload.Length];
        outBuf[0] = kind;
        outBuf[1] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(outBuf.AsSpan(2, 2), session);
        BinaryPrimitives.WriteUInt16BigEndian(outBuf.AsSpan(4, 2), transaction);
        BinaryPrimitives.WriteUInt16BigEndian(outBuf.AsSpan(6, 2), (ushort)payload.Length);
        payload.CopyTo(outBuf.AsSpan(8));
        return outBuf;
    }

    public static (byte Kind, byte Flags, ushort Session, ushort Trans, int Size) ParseDFileHeader(ReadOnlySpan<byte> data)
    {
        if (data.Length < 8) throw new InvalidDataException("Truncated DFile header");
        byte kind = data[0];
        if (kind < 1 || kind > 31) throw new InvalidDataException($"Bad DFile kind {kind}");
        return (
            kind,
            data[1],
            BinaryPrimitives.ReadUInt16BigEndian(data.Slice(2, 2)),
            BinaryPrimitives.ReadUInt16BigEndian(data.Slice(4, 2)),
            BinaryPrimitives.ReadUInt16BigEndian(data.Slice(6, 2))
        );
    }

    public static byte[] BuildReceiverSettings(ushort dataFrameSize = 65485, bool encryptHeaders = true)
    {
        byte[] p = new byte[100];
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(0, 2), 1472);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2, 2), 2);
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(4, 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(8, 4), 0);
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(12, 4), 0);
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(16, 4), dataFrameSize);
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(20, 4), encryptHeaders ? 0x100u : 0u);
        p[91] = encryptHeaders ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(92, 4), 0);
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(96, 4), OurCipherCaps);
        return AssembleDFilePacket(8, 0, 0, 0, p);
    }

    public static byte[] BuildSenderSettings(StarRiverPeerKind peerKind, ushort dataFrameSize)
    {
        if (peerKind == StarRiverPeerKind.Apple)
        {
            byte[] p = new byte[103];
            BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(0, 2), 1472);
            BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2, 2), 2);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(4, 4), 1);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(8, 4), 0);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(12, 4), 0x40);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(16, 4), dataFrameSize);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(20, 4), 0x36C);
            Encoding.ASCII.GetBytes("unknown").CopyTo(p.AsSpan(24));
            p[89] = 1;
            p[90] = 0;
            BinaryPrimitives.WriteUInt32LittleEndian(p.AsSpan(91, 4), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(p.AsSpan(95, 4), 10);
            BinaryPrimitives.WriteUInt32LittleEndian(p.AsSpan(99, 4), OurCipherCaps);
            return AssembleDFilePacket(8, 0, 0, 0, p);
        }
        else
        {
            byte[] p = new byte[100];
            BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(0, 2), 1472);
            BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2, 2), 2);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(4, 4), 1);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(8, 4), 0);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(12, 4), 0);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(16, 4), dataFrameSize);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(20, 4), 0x144);
            p[91] = 1;
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(92, 4), 0);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(96, 4), 1);
            return AssembleDFilePacket(8, 0, 0, 0, p);
        }
    }

    public static byte[] BuildCongestFrame()
    {
        byte[] payload =
        [
            0x00, 0x00, 0x01, 0xb0, 0x00, 0x00, 0x01, 0xb0, 0xff, 0xff, 0xff, 0xea,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        return AssembleDFilePacket(11, 0, 0, 0, payload);
    }

    public static uint? SettingsCipherCaps(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 4) return null;
        var t = payload.Slice(payload.Length - 4, 4);
        return payload.Length >= 103
            ? BinaryPrimitives.ReadUInt32LittleEndian(t)
            : BinaryPrimitives.ReadUInt32BigEndian(t);
    }

    public static (DFileCipher Cipher, StarRiverPeerKind PeerKind) NegotiateCipher(uint? peerCaps, StarRiverPeerKind hint, ReadOnlySpan<byte> settingsPayload = default)
    {
        StarRiverPeerKind pk = hint;
        bool encryptHeaders = settingsPayload.Length >= 92
            ? (settingsPayload.Length >= 103 ? settingsPayload[89] != 0 : settingsPayload[91] != 0)
            : true;

        if (peerCaps.HasValue)
        {
            uint c = peerCaps.Value;
            bool hasAes = (c & CipherAes) != 0;
            bool hasChaCha = (c & CipherChaCha) != 0;
            if (hasChaCha) pk = hasAes ? StarRiverPeerKind.Harmony : StarRiverPeerKind.Apple;
            if (!hasAes && hasChaCha) return (DFileCipher.ChaCha20Poly1305, pk);
            if (hasAes) return (DFileCipher.Aes128Gcm, pk);
            if (hasChaCha) return (DFileCipher.ChaCha20Poly1305, pk);
            // HarmonyOS 100-byte settings uses tail=0x00000001 + encrypt_headers=1 for AES-128-GCM!
            if (settingsPayload.Length < 103 && encryptHeaders && (c & 1) != 0)
                return (DFileCipher.Aes128Gcm, pk);
            return (DFileCipher.Clear, pk);
        }
        return (pk == StarRiverPeerKind.Apple ? DFileCipher.ChaCha20Poly1305 : DFileCipher.Aes128Gcm, pk);
    }

    public static ulong DFileTimestamp(StarRiverPeerKind peerKind)
    {
        if (peerKind == StarRiverPeerKind.Apple)
            return (ulong)(Environment.TickCount64 * 1000L);
        return (ulong)(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000L);
    }

    private static byte[] DFileAeadSeal(DFileCipher cipher, ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> plain) => cipher switch
    {
        DFileCipher.Clear => plain.ToArray(),
        DFileCipher.Aes128Gcm => Aes128GcmEncryptAad(key32, nonce12, plain, DFileAad),
        DFileCipher.ChaCha20Poly1305 => ChaCha20Poly1305Encrypt(key32, nonce12, DFileAad, plain),
        _ => throw new NotSupportedException()
    };

    private static byte[] DFileAeadOpen(DFileCipher cipher, ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> sealedData) => cipher switch
    {
        DFileCipher.Clear => sealedData.ToArray(),
        DFileCipher.Aes128Gcm => Aes128GcmDecryptAad(key32, nonce12, sealedData, DFileAad),
        DFileCipher.ChaCha20Poly1305 => ChaCha20Poly1305Decrypt(key32, nonce12, DFileAad, sealedData),
        _ => throw new NotSupportedException()
    };

    public static byte[] DFileSealControl(DFileCipher cipher, StarRiverPeerKind peerKind, ReadOnlySpan<byte> fileKey32, ReadOnlySpan<byte> packet)
    {
        var (kind, flags, sess, trans, size) = ParseDFileHeader(packet);
        if (size != packet.Length - 8) throw new InvalidDataException("Bad DFile packet size");
        if (cipher == DFileCipher.Clear) return packet.ToArray();

        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] plain = new byte[8 + packet.Length];
        BinaryPrimitives.WriteUInt64BigEndian(plain.AsSpan(0, 8), DFileTimestamp(peerKind));
        packet.CopyTo(plain.AsSpan(8));

        byte[] sealedData = DFileAeadSeal(cipher, fileKey32, nonce, plain);
        byte[] body = new byte[sealedData.Length + 12];
        sealedData.CopyTo(body, 0);
        nonce.CopyTo(body, sealedData.Length);
        return AssembleDFilePacket(kind, flags, sess, trans, body);
    }

    public static byte[] DFileOpenControl(DFileCipher cipher, ReadOnlySpan<byte> fileKey32, (byte Kind, byte Flags, ushort Sess, ushort Trans) header, ReadOnlySpan<byte> payload)
    {
        if (cipher == DFileCipher.Clear) return payload.ToArray();
        if (payload.Length < 44) throw new InvalidDataException("Truncated DFile control block");
        int split = payload.Length - 12;
        byte[] plain = DFileAeadOpen(cipher, fileKey32, payload.Slice(split, 12), payload.Slice(0, split));
        if (plain.Length < 16) throw new InvalidDataException("Truncated decrypted DFile control");
        var inner = ParseDFileHeader(plain.AsSpan(8));
        if (inner.Kind != header.Kind || inner.Flags != header.Flags || inner.Session != header.Sess || inner.Trans != header.Trans)
            throw new InvalidDataException("DFile control header mismatch");
        return plain.AsSpan(8).ToArray();
    }

    public static byte[] DFileBuildDataBlock(DFileCipher cipher, ReadOnlySpan<byte> fileKey32, ReadOnlySpan<byte> content, uint sequence, byte flags, ushort fileId, ushort trans)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] plain = new byte[8 + content.Length];
        BinaryPrimitives.WriteUInt16BigEndian(plain.AsSpan(0, 2), fileId);
        BinaryPrimitives.WriteUInt32BigEndian(plain.AsSpan(2, 4), sequence);
        BinaryPrimitives.WriteUInt16BigEndian(plain.AsSpan(6, 2), trans);
        content.CopyTo(plain.AsSpan(8));

        byte[] sealedData = DFileAeadSeal(cipher, fileKey32, nonce, plain);
        byte[] payload = new byte[6 + sealedData.Length + 12];
        BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(0, 2), fileId);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(2, 4), sequence);
        sealedData.CopyTo(payload.AsSpan(6));
        nonce.CopyTo(payload.AsSpan(6 + sealedData.Length));
        return AssembleDFilePacket(4, flags, 0, trans, payload);
    }

    public static (ushort FileId, uint Sequence, byte[] Content) DFileParseChunk(DFileCipher cipher, ReadOnlySpan<byte> fileKey32, ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 6 + 16 + 12) throw new InvalidDataException("Truncated DFile chunk");
        ushort fileId = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(0, 2));
        uint seq = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(2, 4));
        var rest = payload.Slice(6);
        int split = rest.Length - 12;
        byte[] plain = DFileAeadOpen(cipher, fileKey32, rest.Slice(split, 12), rest.Slice(0, split));
        if (plain.Length < 8) throw new InvalidDataException("Truncated decrypted chunk");
        return (fileId, seq, plain.AsSpan(8).ToArray());
    }

    /// <summary>
    /// Zero-allocation DFile data-block decryption: writes the content directly into
    /// <paramref name="destination"/> and reuses an optional caller-supplied <see cref="AesGcm"/>
    /// (and a pooled scratch buffer) for the AES-128-GCM path so no per-packet handles are allocated.
    /// </summary>
    public static (ushort FileId, uint Sequence, int ContentLength) DFileParseChunkInto(
        DFileCipher cipher,
        ReadOnlySpan<byte> fileKey32,
        ReadOnlySpan<byte> payload,
        Span<byte> destination,
        AesGcm? cachedAes128Gcm)
    {
        if (cipher == DFileCipher.Clear)
        {
            if (payload.Length < 6 + 8) throw new InvalidDataException("Truncated DFile chunk");
        }
        else if (payload.Length < 6 + 16 + 12)
        {
            throw new InvalidDataException("Truncated DFile chunk");
        }

        ushort fileId = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(0, 2));
        uint seq = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(2, 4));
        var rest = payload.Slice(6);
        int split = rest.Length - 12;
        if (split < 0) throw new InvalidDataException("Truncated DFile chunk nonce");
        var nonce = rest.Slice(split, 12);
        var sealedData = rest.Slice(0, split);

        if (cipher == DFileCipher.Aes128Gcm)
        {
            if (cachedAes128Gcm != null)
                return DFileParseChunkAes128Into(cachedAes128Gcm, fileId, seq, nonce, sealedData, destination);

            using var tmp = new AesGcm(fileKey32.Slice(0, 16), 16);
            return DFileParseChunkAes128Into(tmp, fileId, seq, nonce, sealedData, destination);
        }

        // Clear / ChaCha20-Poly1305 fallback keeps the original semantics.
        byte[] opened = DFileAeadOpen(cipher, fileKey32, nonce, sealedData);
        if (opened.Length < 8) throw new InvalidDataException("Truncated decrypted chunk");
        int contentLength = opened.Length - 8;
        opened.AsSpan(8, contentLength).CopyTo(destination);
        return (fileId, seq, contentLength);
    }

    private static (ushort FileId, uint Sequence, int ContentLength) DFileParseChunkAes128Into(
        AesGcm gcm,
        ushort fileId,
        uint seq,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> sealedData,
        Span<byte> destination)
    {
        int plainLen = sealedData.Length - 16;
        if (plainLen < 8) throw new InvalidDataException("Truncated decrypted chunk");

        byte[] rented = ArrayPool<byte>.Shared.Rent(plainLen);
        try
        {
            Span<byte> plain = rented.AsSpan(0, plainLen);
            gcm.Decrypt(nonce, sealedData.Slice(0, plainLen), sealedData.Slice(plainLen, 16), plain, DFileAad);
            int contentLength = plainLen - 8;
            plain.Slice(8, contentLength).CopyTo(destination);
            return (fileId, seq, contentLength);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Zero-allocation DFile data-block builder: writes the complete DFile frame (8-byte header +
    /// 6-byte fileId/seq + cipherText/tag + 12-byte nonce) straight into <paramref name="destination"/>
    /// and returns the total frame length. No per-packet arrays or <see cref="AesGcm"/> handles are created.
    /// </summary>
    public static int DFileBuildDataBlockInto(
        DFileCipher cipher,
        ReadOnlySpan<byte> fileKey32,
        ReadOnlySpan<byte> content,
        uint sequence,
        byte flags,
        ushort fileId,
        ushort trans,
        Span<byte> destination,
        AesGcm? cachedAes128Gcm)
    {
        if (cipher == DFileCipher.Aes128Gcm && cachedAes128Gcm != null)
        {
            int plainLen = 8 + content.Length;
            int sealedLen = plainLen + 16;
            int payloadLen = 6 + sealedLen + 12;
            int total = 8 + payloadLen;
            if (destination.Length < total) throw new ArgumentException("destination too small", nameof(destination));

            var dest = destination.Slice(0, total);
            dest[0] = 4; // DFile kind: data block
            dest[1] = flags;
            BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(2, 2), 0); // session
            BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(4, 2), trans);
            BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(6, 2), (ushort)payloadLen);
            BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(8, 2), fileId);
            BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(10, 4), sequence);

            const int SealedOff = 14; // 8-byte header + 6-byte (fileId, seq)
            Span<byte> sealedSpan = dest.Slice(SealedOff, sealedLen);
            Span<byte> cipherText = sealedSpan.Slice(0, plainLen);
            Span<byte> tag = sealedSpan.Slice(plainLen, 16);
            Span<byte> nonce = dest.Slice(SealedOff + sealedLen, 12);
            RandomNumberGenerator.Fill(nonce);

            byte[] rented = ArrayPool<byte>.Shared.Rent(plainLen);
            try
            {
                Span<byte> plain = rented.AsSpan(0, plainLen);
                BinaryPrimitives.WriteUInt16BigEndian(plain.Slice(0, 2), fileId);
                BinaryPrimitives.WriteUInt32BigEndian(plain.Slice(2, 4), sequence);
                BinaryPrimitives.WriteUInt16BigEndian(plain.Slice(6, 2), trans);
                content.CopyTo(plain.Slice(8));
                cachedAes128Gcm.Encrypt(nonce, plain, cipherText, tag, DFileAad);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
            return total;
        }

        byte[] frame = DFileBuildDataBlock(cipher, fileKey32, content, sequence, flags, fileId, trans);
        frame.CopyTo(destination);
        return frame.Length;
    }

    public static List<byte[]> DFileBuildManifestPackets(IReadOnlyList<(ushort Id, ulong Size, string RelPath)> entries, ushort trans)
    {
        const int FrameBudget = 1423;
        ushort count = (ushort)entries.Count;
        var frames = new List<byte[]>();
        var buf = new List<byte>(FrameBudget);
        void ResetBuf() { buf.Clear(); buf.Add((byte)(count >> 8)); buf.Add((byte)(count & 0xFF)); }
        ResetBuf();
        int inFrame = 0;

        foreach (var (id, size, rel) in entries)
        {
            byte[] nameBytes = Encoding.UTF8.GetBytes(rel);
            if (nameBytes.Length == 0 || nameBytes.Length > 255)
                throw new InvalidDataException($"Invalid manifest filename length: {nameBytes.Length}");
            byte[] unit = new byte[12 + nameBytes.Length];
            BinaryPrimitives.WriteUInt16BigEndian(unit.AsSpan(0, 2), id);
            BinaryPrimitives.WriteUInt64BigEndian(unit.AsSpan(2, 8), size);
            BinaryPrimitives.WriteUInt16BigEndian(unit.AsSpan(10, 2), (ushort)nameBytes.Length);
            nameBytes.CopyTo(unit.AsSpan(12));

            if (buf.Count + unit.Length > FrameBudget && inFrame > 0)
            {
                frames.Add(AssembleDFilePacket(1, 0, 0, trans, buf.ToArray()));
                ResetBuf();
                inFrame = 0;
            }
            buf.AddRange(unit);
            inFrame++;
        }
        if (inFrame > 0)
            frames.Add(AssembleDFilePacket(1, 0, 0, trans, buf.ToArray()));
        return frames;
    }

    public static bool RunCryptoSelfTest()
    {
        // 1. Varint roundtrip
        foreach (ulong v in new ulong[] { 0, 1, 127, 128, 255, 16383, 16384, VarintMax })
        {
            byte[] enc = VarintEncode(v);
            int off = 0;
            if (VarintDecode(enc, ref off) != v || off != enc.Length) return false;
        }
        // 2. AES-256-GCM 16-byte nonce roundtrip & tamper detection
        byte[] key32 = Enumerable.Repeat((byte)7, 32).ToArray();
        byte[] nonce16 = Enumerable.Repeat((byte)3, 16).ToArray();
        byte[] sealed16 = Aes256GcmEncrypt16(key32, nonce16, Encoding.UTF8.GetBytes("hello-starriver-16"));
        if (!Aes256GcmDecrypt16(key32, nonce16, sealed16).SequenceEqual(Encoding.UTF8.GetBytes("hello-starriver-16"))) return false;
        sealed16[^1] ^= 0xFF;
        try { Aes256GcmDecrypt16(key32, nonce16, sealed16); return false; } catch (CryptographicException) { }

        // 3. ChaCha20-Poly1305 RFC 8439 roundtrip
        byte[] nonce12 = Enumerable.Repeat((byte)5, 12).ToArray();
        byte[] ccSealed = ChaCha20Poly1305Encrypt(key32, nonce12, DFileAad, Encoding.UTF8.GetBytes("chacha-test-ok"));
        if (!ChaCha20Poly1305Decrypt(key32, nonce12, DFileAad, ccSealed).SequenceEqual(Encoding.UTF8.GetBytes("chacha-test-ok"))) return false;

        // 4. RSA-2048 OAEP both MGF1-SHA256 & MGF1-SHA1
        using var rsa = RSA.Create(2048);
        using var pub = RSA.Create();
        pub.ImportSubjectPublicKeyInfo(rsa.ExportSubjectPublicKeyInfo(), out _);
        byte[] msg = RandomNumberGenerator.GetBytes(48);
        foreach (bool mgfSha1 in new[] { false, true })
        {
            byte[] ct = RsaOaepEncrypt(pub, msg, mgfSha1);
            byte[] pt = RsaOaepDecrypt(rsa, ct, mgfSha1);
            if (!pt.SequenceEqual(msg)) return false;
        }
        return true;
    }
}
