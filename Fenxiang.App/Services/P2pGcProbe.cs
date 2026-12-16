using System.Security.Cryptography;
using Fenxiang.Core.Auth;
using Fenxiang.Core.Config;
using Fenxiang.Core.Identity;
using Fenxiang.Core.Protocol;
using Fenxiang.Radio;

namespace Fenxiang.App.Services;

public static class P2pGcProbe
{
    public static async Task<int> RunAsync(
        AppConfig config,
        string? dataDirectory,
        string mode,
        int variant,
        int timeoutSeconds,
        TextWriter output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(output);

        if (string.IsNullOrWhiteSpace(config.Auth3KeyPath) || !File.Exists(config.Auth3KeyPath))
        {
            output.WriteLine("probe_err: missing_auth3");
            return 2;
        }

        var identity = LocalIdentityStore.LoadOrCreate(dataDirectory);
        var auth3 = AuthKeyLoader.LoadKeyBundle(config.Auth3KeyPath);
        byte[] mac6 = await BluetoothAdapterHelper.GetLocalBluetoothMac6Async(ct).ConfigureAwait(false);
        byte[] summary6 = AuthKeyLoader.TransformSummary(mac6, auth3);
        var deviceName = AppConfig.SanitizeDeviceName(config.DeviceName);

        if (string.Equals(mode, "send", StringComparison.OrdinalIgnoreCase))
        {
            AdaptiveBleAdvertiser? advertiser = null;
            BleGattShareClient? gatt = null;

            try
            {
                advertiser = new AdaptiveBleAdvertiser();
                advertiser.Start(BleAdvertisementBuilder.BuildConfig(
                    summary6,
                    deviceName,
                    identity.PublicSpki,
                    activeWake: true));

                await Task.Delay(400, ct).ConfigureAwait(false);

                var devices = await new BleShareScanner()
                    .ScanAsync(TimeSpan.FromSeconds(8), stopEarlyOnFe35: true, ct)
                    .ConfigureAwait(false);

                advertiser.Stop();

                var matches = devices.Where(static d => d.HasFe35).ToList();
                if (matches.Count == 0 && devices.Count == 1)
                {
                    matches = devices.ToList();
                }

                if (matches.Count != 1)
                {
                    output.WriteLine($"probe_scan: fe35={matches.Count}, all={devices.Count}");
                    return 1;
                }

                var target = matches[0];
                output.WriteLine($"probe_target: {target.SummaryHex}");

                gatt = new BleGattShareClient();
                await gatt.ConnectAsync(target, TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);

                var handshake = new SendHandshake(
                    identity.PrivatePkcs8,
                    identity.PublicSpki,
                    auth3,
                    summary6,
                    allowUnpinnedPeer: true);

                var reply = await gatt.ExchangeAsync(
                    handshake.InitialQuery(),
                    TimeSpan.FromSeconds(30),
                    ct).ConfigureAwait(false);
                handshake.ConsumeInitialResponse(reply);

                reply = await gatt.ExchangeAsync(
                    handshake.VersionOffer(new byte[] { 0x04 }),
                    TimeSpan.FromSeconds(30),
                    ct).ConfigureAwait(false);
                handshake.ConsumeVersionResponse(reply);

                reply = await gatt.ExchangeAsync(
                    handshake.LocalPublicKeyMessage(),
                    TimeSpan.FromSeconds(30),
                    ct).ConfigureAwait(false);
                handshake.ConsumePeerPublic(reply);

                reply = await gatt.ExchangeAsync(
                    handshake.ChallengeMessage(),
                    TimeSpan.FromSeconds(30),
                    ct).ConfigureAwait(false);
                handshake.ConsumeChallengeResponse(reply);

                byte[] context32 = handshake.Context32 ?? throw new InvalidOperationException("no_context32");
                output.WriteLine("ble_handshake_ok");

                if (variant is >= 5 and <= 7)
                {
                    byte[] peerSummary6 = Convert.FromHexString(target.SummaryHex);
                    byte[] candidate = BuildCandidate(variant, summary6, peerSummary6, context32);

                    try
                    {
                        reply = await gatt.ExchangeAsync(
                            candidate,
                            TimeSpan.FromSeconds(15),
                            ct).ConfigureAwait(false);
                        var firstDesc = P2pCodec.DescribeControlFrame(reply, context32);
                        output.WriteLine($"direct_{variant}_reply: {firstDesc}");

                        if (!firstDesc.Contains("GoInfo(", StringComparison.Ordinal))
                        {
                            for (var extraIdx = 1; extraIdx <= 3; extraIdx++)
                            {
                                try
                                {
                                    var extra = await gatt.ReceiveNextAsync(
                                        TimeSpan.FromSeconds(5),
                                        ct).ConfigureAwait(false);
                                    var desc = P2pCodec.DescribeControlFrame(extra, context32);
                                    output.WriteLine($"direct_{variant}_extra_{extraIdx}: {desc}");
                                    if (desc.Contains("GoInfo(", StringComparison.Ordinal))
                                    {
                                        break;
                                    }
                                }
                                catch (RadioException ex) when (ex.Reason == RadioFailureReason.Timeout)
                                {
                                    output.WriteLine($"direct_{variant}_extra_timeout");
                                    break;
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        output.WriteLine($"direct_{variant}_err: {ex.GetType().Name}: {ex.Message}");
                    }

                    return 0;
                }

                var notifyReq = P2pCodec.EncodeNotifyStartP2pRequest(
                    summary6,
                    context32,
                    RandomNumberGenerator.GetBytes(16));
                byte[] gcReply = await gatt.ExchangeAsync(
                    notifyReq,
                    TimeSpan.FromSeconds(15),
                    ct).ConfigureAwait(false);
                output.WriteLine("gc_reply: " + P2pCodec.DescribeControlFrame(gcReply, context32));

                if (variant == 0)
                {
                    return 0;
                }

                if (variant is >= 1 and <= 4)
                {
                    byte[] peerSummary6 = Convert.FromHexString(target.SummaryHex);
                    byte[] candidate = BuildCandidate(variant, summary6, peerSummary6, context32);

                    try
                    {
                        var variantReply = await gatt.ExchangeAsync(
                            candidate,
                            TimeSpan.FromSeconds(8),
                            ct).ConfigureAwait(false);
                        output.WriteLine(
                            $"variant_{variant}_reply: " +
                            P2pCodec.DescribeControlFrame(variantReply, context32));

                        for (var extraIdx = 1; extraIdx <= 3; extraIdx++)
                        {
                            try
                            {
                                var extra = await gatt.ReceiveNextAsync(
                                    TimeSpan.FromSeconds(5),
                                    ct).ConfigureAwait(false);
                                var desc = P2pCodec.DescribeControlFrame(extra, context32);
                                output.WriteLine($"variant_{variant}_extra_{extraIdx}: {desc}");
                                if (desc.Contains("GoInfo(", StringComparison.Ordinal))
                                {
                                    break;
                                }
                            }
                            catch (RadioException ex) when (ex.Reason == RadioFailureReason.Timeout)
                            {
                                output.WriteLine($"variant_{variant}_extra_timeout");
                            }
                            catch (Exception ex)
                            {
                                output.WriteLine($"variant_{variant}_extra_err: {ex.GetType().Name}: {ex.Message}");
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        output.WriteLine($"variant_{variant}_err: {ex.GetType().Name}: {ex.Message}");
                    }
                }

                return 0;
            }
            finally
            {
                try { gatt?.Dispose(); } catch { }
                try { advertiser?.Stop(); } catch { }
                try { advertiser?.Dispose(); } catch { }
            }
        }

        if (string.Equals(mode, "recv", StringComparison.OrdinalIgnoreCase))
        {
            AdaptiveBleAdvertiser? advertiser = null;
            BleGattShareServer? gattServer = null;
            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var gate = new SemaphoreSlim(1, 1);
            ReceiveHandshake? handshake = null;

            try
            {
                gattServer = new BleGattShareServer();
                gattServer.OnWriteReceived += async (packet, writeCt) =>
                {
                    var entered = false;
                    try
                    {
                        await gate.WaitAsync(writeCt).ConfigureAwait(false);
                        entered = true;

                        var frame = CcmpCodec.DecodeControlFrame(packet);

                        if (IsInitialQuery(frame))
                        {
                            handshake = new ReceiveHandshake(
                                identity.PrivatePkcs8,
                                identity.PublicSpki,
                                auth3,
                                summary6);
                        }

                        if (handshake?.Context32 is byte[] ctx32 && frame.Header != 0)
                        {
                            if (frame.Header == P2pCodec.WifiAbilityHeader)
                            {
                                output.WriteLine(
                                    "rx_wifi_ability: " +
                                    P2pCodec.DescribeControlFrame(packet, ctx32));

                                if (variant == 0)
                                {
                                    tcs.TrySetResult(true);
                                    return null;
                                }

                                return BuildCandidate(variant, summary6, new byte[6], ctx32);
                            }

                            output.WriteLine(
                                "rx_followup: " +
                                P2pCodec.DescribeControlFrame(packet, ctx32));
                            tcs.TrySetResult(true);
                            return null;
                        }

                        if (handshake is null)
                        {
                            return null;
                        }

                        var response = handshake.Respond(packet, RandomNumberGenerator.GetBytes(8));
                        output.WriteLine($"rx_ble_phase: {handshake.Phase}");
                        return response;
                    }
                    catch (CcmpException ex)
                    {
                        output.WriteLine($"rx_err: {ex.GetType().Name}: {ex.Message}");
                        return null;
                    }
                    catch (Exception ex)
                    {
                        output.WriteLine($"rx_err: {ex.GetType().Name}: {ex.Message}");
                        return null;
                    }
                    finally
                    {
                        if (entered)
                        {
                            gate.Release();
                        }
                    }
                };

                await gattServer.StartAsync(ct).ConfigureAwait(false);

                advertiser = new AdaptiveBleAdvertiser();
                advertiser.Start(BleAdvertisementBuilder.BuildConfig(
                    summary6,
                    deviceName,
                    identity.PublicSpki,
                    activeWake: false));

                try
                {
                    await tcs.Task
                        .WaitAsync(TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 5, 120)), ct)
                        .ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    output.WriteLine("rx_timeout");
                }

                return 0;
            }
            finally
            {
                try { advertiser?.Stop(); } catch { }
                try { gattServer?.Stop(); } catch { }
                try { advertiser?.Dispose(); } catch { }
                try { gattServer?.Dispose(); } catch { }
            }
        }

        return 0;
    }

    private static bool IsInitialQuery(CcmpControlFrame frame)
    {
        if (frame.Header != 0 ||
            frame.Metadata.Type != 0 ||
            frame.Metadata.Body.Length != 0)
        {
            return false;
        }

        try
        {
            var records = ControlCrypto.DecodeRecords(frame.Payload);
            bool hasType1 = false;
            bool hasType3 = false;
            bool hasType5 = false;

            foreach (var record in records)
            {
                switch (record.Type)
                {
                    case 1:
                        hasType1 = true;
                        break;
                    case 3:
                        hasType3 = true;
                        break;
                    case 5:
                        hasType5 = true;
                        break;
                }
            }

            return hasType1 && hasType3 && hasType5;
        }
        catch (CcmpException)
        {
            return false;
        }
    }

    private static byte[] BuildCandidate(
        int variant,
        byte[] summary6,
        byte[] peerSummary6,
        byte[] context32)
    {
        var seed16 = RandomNumberGenerator.GetBytes(16);

        return variant switch
        {
            1 => P2pCodec.EncodeWifiAbilityRequest(
                summary6,
                peerSummary6,
                actualRole: 2,
                expectRole: 1,
                prop15Value: 1,
                peerFlags: 0x80,
                context32,
                seed16),
            2 => P2pCodec.EncodeWifiAbilityRequest(
                summary6,
                peerSummary6,
                actualRole: 0,
                expectRole: 0,
                prop15Value: 1,
                peerFlags: 0x80,
                context32,
                seed16),
            3 => P2pCodec.EncodeWifiAbilityRequest(
                summary6,
                peerSummary6,
                actualRole: 2,
                expectRole: 1,
                prop15Value: 1,
                peerFlags: 0xE0,
                context32,
                seed16),
            4 => P2pCodec.EncodeApConflictAck(context32, seed16),
            5 => P2pCodec.EncodeWifiAbilityRequest(
                summary6,
                peerSummary6,
                actualRole: 0,
                expectRole: 0,
                prop15Value: 1,
                peerFlags: 0x80,
                context32,
                seed16),
            6 => P2pCodec.EncodeWifiAbilityRequest(
                summary6,
                peerSummary6,
                actualRole: 2,
                expectRole: 1,
                prop15Value: 1,
                peerFlags: 0x80,
                context32,
                seed16),
            7 => P2pCodec.EncodeWifiAbilityRequest(
                summary6,
                peerSummary6,
                actualRole: 0,
                expectRole: 0,
                prop15Value: 1,
                peerFlags: 0xE0,
                context32,
                seed16),
            _ => throw new ArgumentOutOfRangeException(nameof(variant))
        };
    }
}
