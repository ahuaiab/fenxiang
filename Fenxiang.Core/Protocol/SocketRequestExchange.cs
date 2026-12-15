using System.Security.Cryptography;
using System.Text;
using Fenxiang.Core.Auth;

namespace Fenxiang.Core.Protocol;

/// <summary>
/// Strict initiator-side header-4 kind-3 business-socket codec.
///
/// BuildRequest emits either the live plaintext envelope or the captured Mode-1
/// envelope. ConsumeAck/ConsumeReady validate the mirrored result2/result0
/// replies, including the Mode-2 direct result0 observed on a live peer. The
/// port is never opened here and no reply proves peer identity or
/// authentication.
/// </summary>
public sealed class SocketRequestExchange
{
    /// <summary>EA1 default candidate carried over from the Python reference.</summary>
    public const int Ea1CandidateUnverified = 1;

    private const int Header = 4;
    private const int MaxTag = 64;

    private readonly AuthKeyBundle _keys;
    private readonly int _ea1;
    private readonly Func<byte[]> _sender8Factory;
    private readonly byte[]? _context32;
    private string _phase = "idle";
    private byte[]? _tag;

    /// <param name="context32">
    /// Optional negotiated 32-byte Mode-2 context. Supplying it enables the
    /// direct Mode-2 result0 path; it stays private and is never logged.
    /// </param>
    public SocketRequestExchange(
        AuthKeyBundle keys,
        int ea1 = Ea1CandidateUnverified,
        Func<byte[]>? sender8Factory = null,
        byte[]? context32 = null)
    {
        ArgumentNullException.ThrowIfNull(keys);
        CheckEa1(ea1);
        if (context32 is not null && context32.Length != 32)
            throw new ArgumentException("context32 must contain 32 bytes", nameof(context32));

        _keys = keys;
        _ea1 = ea1;
        _sender8Factory = sender8Factory
                          ?? (static () => RandomNumberGenerator.GetBytes(8));
        _context32 = context32 is null ? null : (byte[])context32.Clone();
    }

    public string Phase => _phase;

    public bool Authenticated => false;

    public bool IdentityBound => false;

    public bool Paired => false;

    /// <summary>Encodes one request; one exchange instance serves one tag.</summary>
    public byte[] BuildRequest(byte[] tag, string mode = "plaintext")
    {
        if (_phase != "idle")
            throw new UnsupportedControlExchangeException(
                "Socket exchange already started; use a new exchange per tag");
        CheckTag(tag);
        if (mode is not ("plaintext" or "mode1"))
            throw new ArgumentException(
                "Unsupported socket request mode", nameof(mode));

        var body = BuildRequestBody(_ea1, tag);
        var plain = CcmpCodec.EncodeFrame(new CcmpFrame(3, body));
        byte[] wire;
        if (mode == "plaintext")
        {
            wire = CcmpCodec.EncodeControlFrame(new CcmpControlFrame(
                Header, new CcmpFrame(0, Array.Empty<byte>()), plain));
        }
        else
        {
            wire = ControlCrypto.EncodeModeOneControl(
                plain, _keys, NextSender8(), Header);
        }

        _tag = (byte[])tag.Clone();
        _phase = "await_ack";
        return wire;
    }

    /// <summary>Consumes the captured plaintext result2 acknowledgment.</summary>
    public SocketAck ConsumeAck(byte[] packet)
    {
        try
        {
            RequirePhase("await_ack", "Socket result2");
            var result = ParseResult(packet, expectedCode: 2);
            if (result.Second != 0 || result.Third != 0 ||
                result.Flag != 0 || result.Sixth != 0)
                throw new UnsupportedControlExchangeException(
                    "Intermediate socket acknowledgment fields are not the captured zeros");

            _phase = "await_ready";
            return new SocketAck(2, result.Protocol, result.Tag);
        }
        catch (ArgumentException)
        {
            _phase = "failed";
            throw;
        }
    }

    /// <summary>
    /// Consumes result0. When a Mode-2 context is configured, the direct
    /// Mode-2 result0 is accepted from <c>await_ack</c> as well.
    /// </summary>
    public SocketReady ConsumeReady(byte[] packet)
    {
        try
        {
            if (_phase == "failed")
                throw new UnsupportedControlExchangeException(
                    "Socket exchange already failed; use a new exchange");
            if (_context32 is null)
            {
                RequirePhase("await_ready", "Socket result0");
            }
            else if (_phase is not ("await_ack" or "await_ready"))
            {
                throw new UnsupportedControlExchangeException(
                    "Socket result0 is not allowed in socket exchange phase " + _phase);
            }

            var result = ParseResult(packet, expectedCode: 0);
            if (result.Tail is null)
            {
                if (result.Second is < 1 or > 65535)
                    throw new UnsupportedControlExchangeException(
                        "Socket result0 port must be 1..65535");
                if (result.Third != 0 || result.Flag != 1 || result.Sixth != 0)
                    throw new UnsupportedControlExchangeException(
                        "Socket result0 fields are not the captured shape");
            }

            _phase = "ready";
            return new SocketReady(0, result.Protocol, result.Tag, result.Second);
        }
        catch (ArgumentException)
        {
            _phase = "failed";
            throw;
        }
    }

    private ResultFields ParseResult(byte[] packet, int expectedCode)
    {
        ArgumentNullException.ThrowIfNull(packet);
        if (_tag is null)
            throw new UnsupportedControlExchangeException(
                "No socket request tag was recorded");

        var frame = CcmpCodec.DecodeControlFrame(packet);
        if (frame.Header != Header)
            throw new UnsupportedControlExchangeException(
                "Socket result must use the captured header-4 envelope");

        if (_context32 is not null && frame.Metadata.Type == 2)
            return ParseModeTwoResult(frame, expectedCode);

        if (frame.Metadata.Type != 0 || frame.Metadata.Body.Length != 0)
            throw new UnsupportedControlExchangeException(
                "Socket result must stay plaintext header-4");

        IReadOnlyList<CcmpFrame> incoming;
        try
        {
            incoming = ControlCrypto.DecodeRecords(frame.Payload);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed socket result TLV records", ex);
        }

        if (incoming.Count != 1 || incoming[0].Type != 4)
            throw new UnsupportedControlExchangeException(
                "Socket result must contain one outer kind-4 record");

        var body = incoming[0].Body;
        var cursor = 0;
        Span<int> values = stackalloc int[5];
        for (var index = 0; index < 5; index++)
            values[index] = TakeEa(body, ref cursor);

        var resultCode = values[0];
        var second = values[1];
        var third = values[2];
        var protocol = values[3];
        var tagSize = values[4];
        if (tagSize is < 1 or > MaxTag || cursor + tagSize > body.Length)
            throw new CcmpException(
                "Socket result tag exceeds its local bound or is truncated");
        var tag = body[cursor..(cursor + tagSize)];
        cursor += tagSize;

        var flag = TakeEa(body, ref cursor);
        var sixth = TakeEa(body, ref cursor);
        if (cursor != body.Length)
            throw new CcmpException(
                "Trailing bytes after socket result fields");

        CheckCommon(resultCode, expectedCode, protocol, tag);
        return new ResultFields(
            resultCode, second, third, protocol, tag.ToArray(),
            flag, sixth, Tail: null);
    }

    private ResultFields ParseModeTwoResult(
        CcmpControlFrame frame, int expectedCode)
    {
        byte[] plain;
        try
        {
            plain = ControlCrypto.DecryptControlPayload(
                frame, _keys, _context32);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed Mode-2 socket result", ex);
        }

        IReadOnlyList<CcmpFrame> incoming;
        try
        {
            incoming = ControlCrypto.DecodeRecords(plain);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed socket result TLV records", ex);
        }

        if (incoming.Count != 1 || incoming[0].Type != 4)
            throw new UnsupportedControlExchangeException(
                "Socket result must contain one outer kind-4 record");

        var body = incoming[0].Body;
        var cursor = 0;
        Span<int> values = stackalloc int[5];
        for (var index = 0; index < 5; index++)
            values[index] = TakeEa(body, ref cursor);

        var resultCode = values[0];
        var port = values[1];
        var third = values[2];
        var protocol = values[3];
        var tagSize = values[4];
        if (tagSize is < 1 or > MaxTag || cursor + tagSize > body.Length)
            throw new CcmpException(
                "Socket result tag exceeds its local bound or is truncated");
        var tag = body[cursor..(cursor + tagSize)];
        cursor += tagSize;

        var tail = new List<int>();
        while (cursor < body.Length)
            tail.Add(TakeEa(body, ref cursor));

        if (expectedCode != 0 || resultCode != 0)
            throw new UnsupportedControlExchangeException(
                "Mode-2 socket result must be a direct result0");
        if (port is < 1 or > 65535)
            throw new UnsupportedControlExchangeException(
                "Socket result0 port must be 1..65535");
        CheckCommon(resultCode, expectedCode, protocol, tag);
        if (!IsCapturedTail(tail))
            throw new UnsupportedControlExchangeException(
                "Mode-2 socket result tail EAs are not the captured shape");

        return new ResultFields(
            resultCode, port, third, protocol, tag.ToArray(),
            Flag: 0, Sixth: 0, Tail: tail.ToArray());
    }

    private void CheckCommon(
        int resultCode, int expectedCode, int protocol, ReadOnlySpan<byte> tag)
    {
        var expectedTag = _tag
                          ?? throw new UnsupportedControlExchangeException(
                              "No socket request tag was recorded");
        if (resultCode != expectedCode)
            throw new UnsupportedControlExchangeException(
                "Socket result code " + resultCode + " is not the expected "
                + expectedCode);
        if (!tag.SequenceEqual(expectedTag))
            throw new UnsupportedControlExchangeException(
                "Socket result tag does not match the request tag");
        if (protocol != _ea1)
            throw new UnsupportedControlExchangeException(
                "Socket result protocol does not match the request EA1");
    }

    private void RequirePhase(string allowed, string action)
    {
        if (_phase == "failed")
            throw new UnsupportedControlExchangeException(
                "Socket exchange already failed; use a new exchange");
        if (_phase != allowed)
            throw new UnsupportedControlExchangeException(
                action + " is not allowed in socket exchange phase " + _phase);
    }

    private byte[] NextSender8()
    {
        var sender8 = _sender8Factory();
        if (sender8 is null || sender8.Length != 8)
            throw new ArgumentException(
                "Mode-1 sender must contain eight bytes");
        return sender8;
    }

    private static byte[] BuildRequestBody(int ea1, byte[] tag)
    {
        var body = new List<byte>(5 + tag.Length);
        body.AddRange(CcmpCodec.EncodeEa(0));
        body.AddRange(CcmpCodec.EncodeEa(ea1));
        body.AddRange(CcmpCodec.EncodeEa(tag.Length));
        body.AddRange(tag);
        body.AddRange(CcmpCodec.EncodeEa(1));
        return body.ToArray();
    }

    private static int TakeEa(ReadOnlySpan<byte> body, ref int cursor)
    {
        var value = 0;
        for (var index = 0; index < 4; index++)
        {
            if (cursor >= body.Length)
                throw new CcmpException("Truncated socket result EA");
            var b = body[cursor++];
            value |= (b & 0x7f) << (7 * index);
            if ((b & 0x80) != 0)
                return value;
        }
        throw new CcmpException(
            "Socket result EA has no terminator within four bytes");
    }

    private static bool IsCapturedTail(IReadOnlyList<int> tail)
        => (tail.Count == 2 && tail[0] == 1 && tail[1] == 0)
           || (tail.Count == 4 && tail[0] == 1 && tail[1] == 1 &&
               tail[2] == 1 && tail[3] == 2);

    private static void CheckTag(byte[]? tag)
    {
        if (tag is null)
            throw new ArgumentNullException(nameof(tag));
        if (tag.Length is < 1 or > MaxTag)
            throw new ArgumentException(
                "Socket request tag must contain 1..64 bytes", nameof(tag));
    }

    private static void CheckEa1(int ea1)
    {
        if (ea1 < 0 || ea1 > CcmpCodec.MaxEa)
            throw new ArgumentException(
                "Socket request EA1 candidate must be an integer in 0..0x0fffffff",
                nameof(ea1));
    }

    private readonly record struct ResultFields(
        int ResultCode,
        int Second,
        int Third,
        int Protocol,
        byte[] Tag,
        int Flag,
        int Sixth,
        int[]? Tail);
}

/// <summary>
/// Strict receiver-side responder for a phone header-4 kind-3 business request.
///
/// It only acknowledges and publishes a caller-bound listener port; it does not
/// authenticate, bind identity, pair, or open a socket.
/// </summary>
public sealed class SocketRequestResponder
{
    private const int Header = 4;
    private const int MaxTag = 64;
    private static readonly byte[] DtcpCmd = Encoding.ASCII.GetBytes("DTCP:Cmd");
    private static readonly byte[] DtcpData = Encoding.ASCII.GetBytes("DTCP:Data");
    private static readonly byte[] CapturedPhoneTail = { 0x81, 0x81, 0x81, 0x82 };
    private static readonly byte[] InitiatorTail = { 0x81 };

    private readonly AuthKeyBundle _keys;
    private readonly byte[]? _context32;
    private readonly Func<byte[]> _seed16Factory;
    private readonly bool _allowInitiatorField0Zero;

    public SocketRequestResponder(
        AuthKeyBundle keys,
        byte[]? context32 = null,
        Func<byte[]>? seed16Factory = null,
        bool allowInitiatorField0Zero = false)
    {
        ArgumentNullException.ThrowIfNull(keys);
        if (context32 is not null && context32.Length != 32)
            throw new ArgumentException("context32 must contain 32 bytes", nameof(context32));

        _keys = keys;
        _context32 = context32 is null ? null : (byte[])context32.Clone();
        _seed16Factory = seed16Factory
                         ?? (static () => RandomNumberGenerator.GetBytes(16));
        _allowInitiatorField0Zero = allowInitiatorField0Zero;
    }

    /// <summary>Decodes one received header-4 kind-3 request envelope.</summary>
    public SocketRequest ConsumeRequest(byte[] packet)
    {
        ArgumentNullException.ThrowIfNull(packet);
        var frame = CcmpCodec.DecodeControlFrame(packet);
        if (frame.Header != Header)
            throw new UnsupportedControlExchangeException(
                "Socket request must use the captured header-4 envelope");

        byte[] plain;
        try
        {
            plain = ControlCrypto.DecryptControlPayload(
                frame, _keys, _context32);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed socket request payload", ex);
        }

        IReadOnlyList<CcmpFrame> incoming;
        try
        {
            incoming = ControlCrypto.DecodeRecords(plain);
        }
        catch (CcmpException ex)
        {
            throw new UnsupportedControlExchangeException(
                "Malformed socket request TLV records", ex);
        }

        if (incoming.Count != 1 || incoming[0].Type != 3)
            throw new UnsupportedControlExchangeException(
                "Expected one socket request kind3");

        var payload = incoming[0].Body;
        var cursor = 0;
        var first = TakeEa(payload, ref cursor);
        var protocol = TakeEa(payload, ref cursor);
        var tagSize = TakeEa(payload, ref cursor);
        if (tagSize is < 1 or > MaxTag || cursor + tagSize > payload.Length)
            throw new CcmpException(
                "Socket request tag exceeds its local bound or is truncated");
        var tag = payload[cursor..(cursor + tagSize)];
        cursor += tagSize;
        var tail = payload[cursor..];
        if (tail.Length > 32)
            throw new CcmpException(
                "Socket request opaque tail exceeds its local bound");
        return new SocketRequest(first, protocol, tag.ToArray(), tail.ToArray());
    }

    /// <summary>Builds the plaintext header-4 result2 acknowledgment.</summary>
    public byte[] BuildAckReply(SocketRequest request)
    {
        CheckBusinessSocket(request, _allowInitiatorField0Zero);
        var body = new List<byte>(16 + request.Tag.Length);
        AppendReplyPrefix(body, resultCode: 2, port: 0, shadow: 0, request);
        body.AddRange(CcmpCodec.EncodeEa(0));
        body.AddRange(CcmpCodec.EncodeEa(0));

        var plain = CcmpCodec.EncodeFrame(new CcmpFrame(4, body.ToArray()));
        return CcmpCodec.EncodeControlFrame(new CcmpControlFrame(
            Header, new CcmpFrame(0, Array.Empty<byte>()), plain));
    }

    /// <summary>
    /// Builds the result0 reply publishing the already-bound listener port.
    /// <paramref name="mode"/> is <c>"plaintext"</c> or <c>"mode2"</c>; the
    /// caller owns the listener lifetime.
    /// </summary>
    public byte[] BuildReadyReply(
        SocketRequest request, int port, string mode = "plaintext")
    {
        CheckBusinessSocket(request, _allowInitiatorField0Zero);
        if (port is < 1 or > 65535)
            throw new ArgumentException(
                "Business listener port must be 1..65535", nameof(port));
        if (mode is not ("plaintext" or "mode2"))
            throw new ArgumentException(
                "Unsupported socket ready reply mode", nameof(mode));

        var body = new List<byte>(16 + request.Tag.Length);
        AppendReplyPrefix(body, resultCode: 0, port: port, shadow: 0, request);
        body.AddRange(CcmpCodec.EncodeEa(1));
        body.AddRange(CcmpCodec.EncodeEa(0));

        var plain = CcmpCodec.EncodeFrame(new CcmpFrame(4, body.ToArray()));
        if (mode == "plaintext")
        {
            return CcmpCodec.EncodeControlFrame(new CcmpControlFrame(
                Header, new CcmpFrame(0, Array.Empty<byte>()), plain));
        }

        if (_context32 is null)
            throw new UnsupportedControlExchangeException(
                "Mode-2 ready reply requires a negotiated 32-byte context");
        var seed16 = _seed16Factory();
        if (seed16 is null || seed16.Length != 16)
            throw new ArgumentException(
                "Mode-2 seed must contain sixteen bytes");
        return ControlCrypto.EncodeModeTwoControl(
            plain, _context32, seed16, Header);
    }

    private static void AppendReplyPrefix(
        List<byte> body, int resultCode, int port, int shadow, SocketRequest request)
    {
        body.AddRange(CcmpCodec.EncodeEa(resultCode));
        body.AddRange(CcmpCodec.EncodeEa(port));
        body.AddRange(CcmpCodec.EncodeEa(shadow));
        body.AddRange(CcmpCodec.EncodeEa(request.Protocol));
        body.AddRange(CcmpCodec.EncodeEa(request.Tag.Length));
        body.AddRange(request.Tag);
    }

    private static void CheckBusinessSocket(
        SocketRequest? request, bool allowInitiatorField0Zero = false)
    {
        if (request is null)
            throw new ArgumentNullException(nameof(request));
        if (request.Field0 != 3 || request.Protocol != 1)
        {
            if (!allowInitiatorField0Zero
                || request.Field0 != 0 || request.Protocol != 1)
            {
                throw new UnsupportedControlExchangeException(
                    "Socket request field0/protocol is not the captured 3/1 shape");
            }
        }
        var tag = request.Tag;
        if (tag is null ||
            (!tag.AsSpan().SequenceEqual(DtcpCmd) &&
             !tag.AsSpan().SequenceEqual(DtcpData)))
            throw new UnsupportedControlExchangeException(
                "Socket request tag is not DTCP:Cmd or DTCP:Data");
        // The captured phone request ends with 81818182; the mirrored
        // initiator (send_socket.build_socket_request) ends with one EA(1).
        // Accept both known shapes so the responder can close the local
        // exchange round trip without widening the opaque-tail bound.
        if (request.Tail is null ||
            (!request.Tail.AsSpan().SequenceEqual(CapturedPhoneTail) &&
             !request.Tail.AsSpan().SequenceEqual(InitiatorTail)))
            throw new UnsupportedControlExchangeException(
                "Socket request opaque tail is not a known captured shape");
    }

    private static int TakeEa(ReadOnlySpan<byte> body, ref int cursor)
    {
        var value = 0;
        for (var index = 0; index < 4; index++)
        {
            if (cursor >= body.Length)
                throw new CcmpException("Truncated socket request EA");
            var b = body[cursor++];
            value |= (b & 0x7f) << (7 * index);
            if ((b & 0x80) != 0)
                return value;
        }
        throw new CcmpException(
            "Socket request EA has no terminator within four bytes");
    }
}

/// <summary>Validated intermediate result2 acknowledgment; not authentication.</summary>
public sealed record SocketAck(int ResultCode, int Protocol, byte[] Tag)
{
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;
}

/// <summary>Validated result0 with a bound listener port; not authentication.</summary>
public sealed record SocketReady(
    int ResultCode, int Protocol, byte[] Tag, int Port)
{
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;
}

/// <summary>Decoded header-4 kind-3 business request; not authentication.</summary>
public sealed record SocketRequest(
    int Field0, int Protocol, byte[] Tag, byte[] Tail)
{
    public bool Authenticated => false;
    public bool IdentityBound => false;
    public bool Paired => false;
}
