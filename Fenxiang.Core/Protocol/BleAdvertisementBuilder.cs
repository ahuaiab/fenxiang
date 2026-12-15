using System.Security.Cryptography;
using System.Text;

namespace Fenxiang.Core.Protocol;

/// <summary>One advertising instance for the Intel HCI broadcaster.</summary>
/// <param name="InstanceId">1-based instance id (1 = 0x0E adv + 0x0F scan rsp; 2 = 0x1E adv).</param>
/// <param name="Advertising">Raw advertising AD section bytes (includes the leading AD length byte).</param>
/// <param name="ScanResponse">Raw scan-response AD section bytes (includes the leading AD length byte).</param>
public sealed record BleAdvInstance(int InstanceId, byte[] Advertising, byte[] ScanResponse);

/// <summary>The two-instance advertisement configuration handed to the HCI broadcaster.</summary>
public sealed class BleAdvertisementConfig
{
    public required IReadOnlyList<BleAdvInstance> Instances { get; init; }
    public required byte[] Summary6 { get; init; }
    public required string DeviceName { get; init; }
    public required bool ActiveWake { get; init; }
    public required string PublicKeySha256Hex { get; init; }
}

/// <summary>
/// Builds the three dynamic Fenxiang share BLE frames and the two-instance HCI
/// configuration. No static advertisement JSON is read and no real hardware MAC
/// or summary is embedded: the six-byte summary is always supplied by the caller
/// (computed with <see cref="Auth.AuthKeyLoader.TransformSummary(ReadOnlySpan{byte}, AuthKeyBundle)"/>).
///
/// Frame formats verified against captured BLE advertisement evidence:
/// <list type="bullet">
/// <item>passive 0x0E: <c>0e 50 f8 00 00 00 01 00 01 06 &lt;summary6&gt;</c></item>
/// <item>active wake 0x0E (D-018): <c>0e 90 00 01 00 01 00 00 00 06 &lt;summary6&gt;</c></item>
/// <item>0x0F name scan response (FE35 Service Data): marker + UTF-8 name record</item>
/// <item>0x1E public-key fingerprint (FE35 Service Data): marker + HMAC-SHA256[:20]</item>
/// </list>
/// </summary>
public static class BleAdvertisementBuilder
{
    /// <summary>Legacy BLE advertising data limit, in bytes.</summary>
    public const int BleLegacyMaxPayload = 31;

    /// <summary>Six-byte summary length.</summary>
    public const int SummaryBytes = 6;

    /// <summary>Largest UTF-8 device-name byte length that keeps the whole 0x0F section within the BLE limit.</summary>
    public const int MaxNameUtf8Bytes = BleLegacyMaxPayload - 6; // 25

    // Sub-types inside the FE35 service data / the manufacturer payload.
    private const byte FramePassive = 0x0E;
    private const byte FrameAuxName = 0x0F;
    private const byte FrameAuxSecure = 0x1E;

    // AD types.
    private const byte AdTypeManufacturer = 0xFF;
    private const byte AdTypeServiceData16 = 0x16;

    // Manufacturer company id 0x027D, little-endian; FE35 service UUID, little-endian.
    private const byte CompanyLo = 0x7D;
    private const byte CompanyHi = 0x02;
    private const byte Fe35Lo = 0x35;
    private const byte Fe35Hi = 0xFE;

    // Record kinds / header helpers.
    private const int RecordTypeSummary = 0;
    private const int RecordTypeName = 2;
    private const int RecordTypeSecure = 7;

    // 0x0E fixed metadata blocks.
    private static readonly byte[] PassiveMetadata = Convert.FromHexString("50f8000000010001");
    private static readonly byte[] ActiveWakeMetadata = Convert.FromHexString("9000010001000000");

    // ---- inner frames ---------------------------------------------------

    /// <summary>Passive 0x0E discovery frame: <c>0e 50 f8 00 00 00 01 00 01 06 &lt;summary6&gt;</c>.</summary>
    public static byte[] BuildPassiveAdvFrame(ReadOnlySpan<byte> summary6)
        => BuildAdvFrame(PassiveMetadata, summary6);

    /// <summary>Active wake 0x0E frame (D-018): <c>0e 90 00 01 00 01 00 00 00 06 &lt;summary6&gt;</c>.</summary>
    public static byte[] BuildActiveWakeAdvFrame(ReadOnlySpan<byte> summary6)
        => BuildAdvFrame(ActiveWakeMetadata, summary6);

    private static byte[] BuildAdvFrame(ReadOnlySpan<byte> metadata, ReadOnlySpan<byte> summary6)
    {
        if (metadata.Length != 8)
            throw new ArgumentException("0x0E metadata must be 8 bytes", nameof(metadata));
        if (summary6.Length != SummaryBytes)
            throw new ArgumentException($"summary must be {SummaryBytes} bytes", nameof(summary6));

        var frame = new byte[1 + 8 + 1 + SummaryBytes];
        frame[0] = FramePassive;
        metadata.CopyTo(frame.AsSpan(1, 8));
        frame[9] = (byte)((RecordTypeSummary << 5) | SummaryBytes); // 0x06
        summary6.CopyTo(frame.AsSpan(10, SummaryBytes));
        return frame;
    }

    /// <summary>0x0F device-name scan-response frame (FE35 Service Data).</summary>
    public static byte[] BuildNameScanResponseFrame(string deviceName)
    {
        var nameBytes = EncodeName(deviceName);
        return EncodeAuxFrame(FrameAuxName, RecordTypeName, nameBytes);
    }

    /// <summary>0x1E public-key fingerprint frame (FE35 Service Data).</summary>
    public static byte[] BuildSecureFrame(ReadOnlySpan<byte> publicSpki)
    {
        if (publicSpki.Length < 16)
            throw new ArgumentException("public key must contain at least the 16-byte HMAC key", nameof(publicSpki));

        Span<byte> digest = stackalloc byte[32];
        HMACSHA256.HashData(publicSpki[..16], publicSpki, digest);
        return EncodeAuxFrame(FrameAuxSecure, RecordTypeSecure, digest[..20].ToArray());
    }

    private static byte[] EncodeAuxFrame(byte marker, int kind, byte[] data)
    {
        if (data.Length > 31)
            throw new ArgumentException("record data must fit a five-bit byte length", nameof(data));

        var frame = new byte[2 + data.Length];
        frame[0] = marker;
        frame[1] = (byte)((kind << 5) | data.Length);
        data.CopyTo(frame.AsSpan(2));
        return frame;
    }

    // ---- raw AD sections (with leading AD length byte) ------------------

    public static byte[] BuildPassiveAdvRawSection(ReadOnlySpan<byte> summary6)
        => BuildRawSection(AdTypeManufacturer, ManufacturerPayload(BuildPassiveAdvFrame(summary6)));

    public static byte[] BuildActiveWakeAdvRawSection(ReadOnlySpan<byte> summary6)
        => BuildRawSection(AdTypeManufacturer, ManufacturerPayload(BuildActiveWakeAdvFrame(summary6)));

    public static byte[] BuildNameRawSection(string deviceName)
        => BuildRawSection(AdTypeServiceData16, ServiceDataPayload(BuildNameScanResponseFrame(deviceName)));

    public static byte[] BuildSecureRawSection(ReadOnlySpan<byte> publicSpki)
        => BuildRawSection(AdTypeServiceData16, ServiceDataPayload(BuildSecureFrame(publicSpki)));

    private static byte[] ManufacturerPayload(ReadOnlySpan<byte> advFrame)
    {
        var payload = new byte[2 + advFrame.Length];
        payload[0] = CompanyLo;
        payload[1] = CompanyHi;
        advFrame.CopyTo(payload.AsSpan(2));
        return payload;
    }

    private static byte[] ServiceDataPayload(ReadOnlySpan<byte> innerFrame)
    {
        var payload = new byte[2 + innerFrame.Length];
        payload[0] = Fe35Lo;
        payload[1] = Fe35Hi;
        innerFrame.CopyTo(payload.AsSpan(2));
        return payload;
    }

    private static byte[] BuildRawSection(byte adType, byte[] payload)
    {
        if (payload.Length + 2 > BleLegacyMaxPayload)
            throw new ArgumentException($"advertising section exceeds the {BleLegacyMaxPayload}-byte BLE limit", nameof(payload));

        var raw = new byte[payload.Length + 2];
        raw[0] = (byte)(payload.Length + 1); // AD length: number of bytes following this byte
        raw[1] = adType;
        payload.CopyTo(raw.AsSpan(2));
        return raw;
    }

    // ---- two-instance configuration -------------------------------------

    /// <summary>
    /// Builds the dual-instance configuration for the Intel HCI broadcaster.
    /// Instance 1 carries the 0x0E advertisement (passive, or active wake when
    /// <paramref name="activeWake"/> is set) plus the 0x0F name scan response;
    /// instance 2 carries the 0x1E public-key fingerprint advertisement.
    /// </summary>
    public static BleAdvertisementConfig BuildConfig(
        ReadOnlySpan<byte> summary6,
        string deviceName,
        ReadOnlySpan<byte> publicSpki,
        bool activeWake = false)
    {
        var advRaw = activeWake
            ? BuildActiveWakeAdvRawSection(summary6)
            : BuildPassiveAdvRawSection(summary6);
        var nameRaw = BuildNameRawSection(deviceName);
        var secureRaw = BuildSecureRawSection(publicSpki);

        var instances = new List<BleAdvInstance>
        {
            new(InstanceId: 1, Advertising: advRaw, ScanResponse: nameRaw),
            new(InstanceId: 2, Advertising: secureRaw, ScanResponse: new byte[10]),
        };

        return new BleAdvertisementConfig
        {
            Instances = instances,
            Summary6 = summary6.ToArray(),
            DeviceName = deviceName ?? string.Empty,
            ActiveWake = activeWake,
            PublicKeySha256Hex = Convert.ToHexString(SHA256.HashData(publicSpki)).ToLowerInvariant(),
        };
    }

    // ---- generic raw AD section parsing ----------------------------------

    /// <summary>
    /// Parses raw AD sections (each formatted as <c>[len][adType][payload...]</c>)
    /// into the manufacturer data and 16-bit service data payloads a WinRT
    /// advertisement can carry. This is pure byte parsing shared with the
    /// Windows WinRT BLE backend.
    ///
    /// The first <c>0xFF</c> section with at least a two-byte company id wins;
    /// no manufacturer section yields company id 0 and an empty payload. Every
    /// <c>0x16</c> section with at least a two-byte UUID is collected in order.
    /// A zero length byte terminates the current section; a truncated record is
    /// ignored rather than throwing.
    /// </summary>
    /// <param name="sections">
    /// Raw AD sections, typically every instance's advertising and scan-response
    /// bytes. Null entries and zero padding are ignored.
    /// </param>
    public static (ushort CompanyId, byte[] ManufacturerPayload, List<byte[]> ServiceData16Payloads)
        ParseAdSections(IEnumerable<byte[]?> sections)
    {
        ArgumentNullException.ThrowIfNull(sections);

        ushort companyId = 0;
        var manufacturerPayload = Array.Empty<byte>();
        var manufacturerFound = false;
        var serviceData16Payloads = new List<byte[]>();

        foreach (byte[]? section in sections)
        {
            if (section is null)
                continue;

            for (var cursor = 0; cursor < section.Length;)
            {
                int length = section[cursor];
                if (length == 0)
                    break; // AD terminator; the remaining bytes are zero padding.

                int payloadStart = cursor + 2;
                int payloadLength = length - 1;
                if (payloadStart + payloadLength > section.Length)
                    break; // Truncated record: stop parsing this section.

                byte adType = section[cursor + 1];
                if (adType == AdTypeManufacturer && payloadLength >= 2 && !manufacturerFound)
                {
                    companyId = (ushort)(section[payloadStart]
                                         | section[payloadStart + 1] << 8);
                    manufacturerPayload = section
                        .AsSpan(payloadStart + 2, payloadLength - 2)
                        .ToArray();
                    manufacturerFound = true;
                }
                else if (adType == AdTypeServiceData16 && payloadLength >= 2)
                {
                    serviceData16Payloads.Add(
                        section.AsSpan(payloadStart, payloadLength).ToArray());
                }

                cursor += length + 1;
            }
        }

        return (companyId, manufacturerPayload, serviceData16Payloads);
    }

    // ---- helpers --------------------------------------------------------

    private static byte[] EncodeName(string? deviceName)
    {
        var source = deviceName ?? string.Empty;

        var builder = new StringBuilder(source.Length);
        foreach (var ch in source)
        {
            if (!char.IsControl(ch))
                builder.Append(ch);
        }

        var text = builder.ToString().Trim();
        if (text.Length == 0)
            text = "Fenxiang";

        var truncated = new StringBuilder(text.Length);
        var usedBytes = 0;
        foreach (var rune in text.EnumerateRunes())
        {
            var runeText = rune.ToString();
            var runeBytes = Encoding.UTF8.GetByteCount(runeText);
            if (usedBytes + runeBytes > MaxNameUtf8Bytes)
                break;
            truncated.Append(runeText);
            usedBytes += runeBytes;
        }

        var result = truncated.ToString();
        if (result.Length == 0)
            result = "H"; // minimal ASCII fallback; cannot happen with MaxNameUtf8Bytes >= 25

        return Encoding.UTF8.GetBytes(result);
    }
}
