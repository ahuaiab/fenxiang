using Fenxiang.Core.Protocol;

namespace Fenxiang.Tests;

/// <summary>
/// Byte-level tests for the vendor-neutral WinRT BLE payload extraction.
///
/// The Windows publisher lives in <c>Fenxiang.Radio</c> (a Windows target), so
/// the pure AD-section parser is intentionally placed in <c>Fenxiang.Core</c>
/// and exercised here by the plain <c>net8.0</c> runner without a radio.
/// </summary>
internal sealed class WinRtBleAdvertiserTests
{
    private static byte[] Summary() => Convert.FromHexString("010203040506");

    private static byte[] PublicKey()
        => Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

    [Test]
    public static void WinRt_ParseAdSections_ExtractsManufacturerPayload()
    {
        var raw = BleAdvertisementBuilder.BuildPassiveAdvRawSection(Summary());
        var parsed = BleAdvertisementBuilder.ParseAdSections(new[] { raw });

        Check.Equal((ushort)0x027D, parsed.CompanyId,
            "company id is the little-endian 0x027D");
        Check.BytesEqual(BleAdvertisementBuilder.BuildPassiveAdvFrame(Summary()),
            parsed.ManufacturerPayload,
            "manufacturer payload is the inner 0x0E frame without the company id");
        Check.Equal(0, parsed.ServiceData16Payloads.Count,
            "manufacturer-only section yields no service data");
    }

    [Test]
    public static void WinRt_ParseAdSections_ExtractsEveryServiceData16Payload()
    {
        var name = BleAdvertisementBuilder.BuildNameRawSection("ShareLab");
        var secure = BleAdvertisementBuilder.BuildSecureRawSection(PublicKey());
        var parsed = BleAdvertisementBuilder.ParseAdSections(new[] { name, secure });

        Check.Equal((ushort)0, parsed.CompanyId, "no company id without manufacturer data");
        Check.Equal(0, parsed.ManufacturerPayload.Length,
            "no manufacturer payload without manufacturer data");
        Check.Equal(2, parsed.ServiceData16Payloads.Count, "both 0x16 sections are collected");
        Check.BytesEqual(name.AsSpan(2), parsed.ServiceData16Payloads[0],
            "name payload keeps the FE35 UUID");
        Check.BytesEqual(secure.AsSpan(2), parsed.ServiceData16Payloads[1],
            "fingerprint payload keeps the FE35 UUID");
        Check.Equal((byte)0x35, parsed.ServiceData16Payloads[0][0],
            "FE35 UUID low byte");
        Check.Equal((byte)0xFE, parsed.ServiceData16Payloads[0][1],
            "FE35 UUID high byte");
    }

    [Test]
    public static void WinRt_ParseAdSections_FullConfig_ProducesPrimaryAndAuxiliaryPayloads()
    {
        var config = BleAdvertisementBuilder.BuildConfig(
            Summary(), "ShareLab", PublicKey(), activeWake: true);

        var sections = config.Instances
            .SelectMany(instance => new[] { instance.Advertising, instance.ScanResponse })
            .ToArray();
        var parsed = BleAdvertisementBuilder.ParseAdSections(sections);

        Check.Equal((ushort)0x027D, parsed.CompanyId,
            "full config keeps the 0x027D primary");
        Check.BytesEqual(BleAdvertisementBuilder.BuildActiveWakeAdvFrame(Summary()),
            parsed.ManufacturerPayload,
            "full config primary is the active-wake 0x0E frame");
        Check.Equal(2, parsed.ServiceData16Payloads.Count,
            "full config carries two auxiliary FE35 payloads");
    }

    [Test]
    public static void WinRt_ParseAdSections_ConcatenatedSections_AndZeroPadding()
    {
        var manufacturer = BleAdvertisementBuilder.BuildPassiveAdvRawSection(Summary());
        var name = BleAdvertisementBuilder.BuildNameRawSection("ShareLab");
        var combined = manufacturer
            .Concat(name)
            .Concat(new byte[] { 0x00, 0x00, 0x00 })
            .ToArray();

        var parsed = BleAdvertisementBuilder.ParseAdSections(new[] { combined });

        Check.Equal((ushort)0x027D, parsed.CompanyId,
            "company id from concatenated records");
        Check.Equal(1, parsed.ServiceData16Payloads.Count,
            "one service-data record after the manufacturer record");
    }

    [Test]
    public static void WinRt_ParseAdSections_ShortOrMalformedRecords_AreIgnored()
    {
        var parsed = BleAdvertisementBuilder.ParseAdSections(new byte[]?[]
        {
            new byte[] { 0x02, 0xFF, 0x7D },       // one payload byte, no room for a company id
            new byte[] { 0x01, 0x16 },             // service data without a UUID
            new byte[] { 0x09, 0x16, 0x35, 0xFE }, // length byte exceeds the section
            null,
            new byte[] { 0x00, 0xFF, 0x00 },       // terminator followed by ignored bytes
        });

        Check.Equal((ushort)0, parsed.CompanyId,
            "short manufacturer data is ignored");
        Check.Equal(0, parsed.ManufacturerPayload.Length,
            "short manufacturer data has no payload");
        Check.Equal(0, parsed.ServiceData16Payloads.Count,
            "short or truncated service data is ignored");
    }

    [Test]
    public static void WinRt_ParseAdSections_FirstManufacturerRecordWins()
    {
        var first = new byte[] { 0x05, 0xFF, 0x7D, 0x02, 0xAA, 0xBB };
        var second = new byte[] { 0x05, 0xFF, 0x34, 0x12, 0xCC, 0xDD };

        var parsed = BleAdvertisementBuilder.ParseAdSections(new[] { first, second });

        Check.Equal((ushort)0x027D, parsed.CompanyId,
            "first manufacturer company id wins");
        Check.BytesEqual(new byte[] { 0xAA, 0xBB }, parsed.ManufacturerPayload,
            "first manufacturer payload wins");
    }

    [Test]
    public static void WinRt_ParseAdSections_EmptyInput_ReturnsNoPayloads()
    {
        var parsed = BleAdvertisementBuilder.ParseAdSections(Array.Empty<byte[]>());

        Check.Equal((ushort)0, parsed.CompanyId, "no company id");
        Check.Equal(0, parsed.ManufacturerPayload.Length, "no manufacturer payload");
        Check.NotNull(parsed.ServiceData16Payloads,
            "the service-data list is never null");
        Check.Equal(0, parsed.ServiceData16Payloads.Count,
            "no service-data payloads");
    }

    [Test]
    public static void WinRt_ParseAdSections_NullInput_Throws()
    {
        Check.Throws<ArgumentNullException>(
            () => BleAdvertisementBuilder.ParseAdSections(null!),
            "null section collections are rejected");
    }
}
