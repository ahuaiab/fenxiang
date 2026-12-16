using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Fenxiang.Core.Auth;
using Fenxiang.Core.Protocol;

namespace Fenxiang.Tests;

internal sealed class P2pWifiAbilityTests
{
    private const string SyntheticLocalSummary6Hex = "001122334455";
    private const string SyntheticPeerSummary6Hex = "66778899aabb";
    private const string SyntheticMac6Hex = "021122334455";
    private const string SyntheticContext32Hex =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private const string SyntheticSeed16Hex =
        "202122232425262728292a2b2c2d2e2f";

    private static byte[] Context32 => Convert.FromHexString(SyntheticContext32Hex);

    private static byte[] Seed16 => Convert.FromHexString(SyntheticSeed16Hex);

    [Test]
    public static void DecodeWifiAbility_ParsesCapturedPhoneLayout()
    {
        var plain = Convert.FromHexString(
            "81b6e56d15868383af8e808f81818082808381848186818c7fbf857f83878089808b808a80918192808d0d00112233445566778899aabb80");
        var context32 = Context32;
        var seed16 = Seed16;

        var wire = ControlCrypto.EncodeModeTwoControl(
            plain,
            context32,
            seed16,
            P2pCodec.WifiAbilityHeader);

        var info = P2pCodec.DecodeWifiAbility(wire, context32);

        Check.Equal(3, (int)info.ChannelType, "channel type mismatch");
        Check.Equal("36,40,44,48,149,153,157,161,165", string.Join(",", info.Channels5Ghz), "5GHz channel list mismatch");
        Check.Equal(string.Join(",", Enumerable.Range(1, 13)), string.Join(",", info.Channels24Ghz), "2.4GHz channel list mismatch");
        Check.True(info.IsSupport5G, "5GHz support flag expected");
        Check.False(info.IsPc, "PC flag expected false");
        Check.False(info.IsPcRequest, "PC request flag expected false");
        Check.Equal(0x80, (int)info.PeerFlags, "peer flags mismatch");
        Check.True(info.Properties.Any(p => p.Key == 9 && p.Value == 0), "property 9 expected 0");
        Check.True(info.Properties.Any(p => p.Key == 10 && p.Value == 0), "property 10 expected 0");
        Check.True(info.Properties.Any(p => p.Key == 15 && p.Value == 1), "property 15 expected 1");
    }

    [Test]
    public static void EncodeWifiAbilityRequest_RoundTripsThroughDecode()
    {
        var context32 = Context32;
        var seed16 = Seed16;

        foreach (var peerFlags in new byte[] { 0x80, 0xE0 })
        {
            const int actualRole = 2;
            const int expectRole = 1;
            const int prop15Value = 1;

            var wire = P2pCodec.EncodeWifiAbilityRequest(
                Convert.FromHexString(SyntheticLocalSummary6Hex),
                Convert.FromHexString(SyntheticPeerSummary6Hex),
                actualRole,
                expectRole,
                prop15Value,
                peerFlags,
                context32,
                seed16);
            var info = P2pCodec.DecodeWifiAbility(wire, context32);

            Check.Equal(actualRole, (int)info.Properties.Single(p => p.Key == 9).Value, "actual role round-trip mismatch");
            Check.Equal(expectRole, (int)info.Properties.Single(p => p.Key == 10).Value, "expected role round-trip mismatch");
            Check.Equal(prop15Value, (int)info.Properties.Single(p => p.Key == 15).Value, "property 15 round-trip mismatch");
            Check.Equal((int)peerFlags, (int)info.PeerFlags, "peer flags round-trip mismatch");
            Check.True(info.IsSupport5G, "5GHz support flag expected after round-trip");
            Check.Equal(peerFlags == 0xE0, info.IsPc, "PC flag round-trip mismatch");
            Check.Equal(peerFlags == 0xE0, info.IsPcRequest, "PC request flag round-trip mismatch");

            var text = info.ToString();
            Check.False(text.Contains(SyntheticLocalSummary6Hex), "local summary should be redacted");
            Check.False(text.Contains(SyntheticPeerSummary6Hex), "peer summary should be redacted");
        }
    }

    [Test]
    public static void EncodeApConflictAck_ProducesHeader4Type2Payload()
    {
        var context32 = Context32;
        var seed16 = Seed16;
        var dummyKeys = new AuthKeyBundle(
            Convert.FromHexString("0102030405060708090a0b0c0d0e0f10"),
            Convert.FromHexString("1112131415161718191a1b1c1d1e1f20"),
            Convert.FromHexString("2122232425262728292a2b2c2d2e2f30"),
            Convert.FromHexString("3132333435363738393a3b3c3d3e3f40"));

        var wire = P2pCodec.EncodeApConflictAck(context32, seed16);
        var frame = CcmpCodec.DecodeControlFrame(wire);

        Check.Equal(4, (int)frame.Header, "control frame header mismatch");
        Check.Equal(2, (int)frame.Metadata.Type, "control frame type mismatch");

        var plain = ControlCrypto.DecryptControlPayload(frame, dummyKeys, context32);
        var records = ControlCrypto.DecodeRecords(plain);

        Check.Equal(1, records.Count(), "expected exactly one decoded record");
        var record = records.Single();
        Check.Equal(2, (int)record.Type, "record type mismatch");
        Check.Equal("8382", Convert.ToHexString(record.Body), "record body mismatch");
    }

    [Test]
    public static void DescribeControlFrame_RedactsGoInfoCredentials()
    {
        var context32 = Context32;
        var seed16 = Seed16;
        var ssid = Encoding.ASCII.GetBytes("SynthNet");
        var password = Encoding.ASCII.GetBytes("Pass9876");
        var mac = Convert.FromHexString(SyntheticMac6Hex);
        var colonMac = string.Join(":", "02", "11", "22", "33", "44", "55");

        var wire = P2pCodec.EncodeGoInfoRequest(
            ssid,
            password,
            mac,
            "192.168.49.1",
            40,
            12345,
            context32,
            seed16);

        var description = P2pCodec.DescribeControlFrame(wire, context32);

        Check.True(description.Contains("ipv4=192.168.49.1"), "description should contain IPv4 address");
        Check.True(description.Contains("channel=40"), "description should contain channel");
        Check.True(description.Contains("port=12345"), "description should contain port");
        Check.False(description.Contains("SynthNet"), "SSID should be redacted");
        Check.False(description.Contains("Pass9876"), "password should be redacted");
        Check.False(description.Contains(SyntheticMac6Hex), "MAC hex should be redacted");
        Check.False(description.Contains(colonMac), "colon MAC should be redacted");
    }
}
