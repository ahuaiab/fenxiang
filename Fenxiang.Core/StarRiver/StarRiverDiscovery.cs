// Native HarmonyOS 5/6/7 & iPad StarRiver (UDP 5684) CoAP Discovery & Advertiser
// Protocol reference: SoulLinkIly/HiShare (PolyForm Noncommercial License 1.0.0)
// Required Notice: Copyright (c) 2026 LCH (https://github.com/SoulLinkIly/HiShare)

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Fenxiang.Core.StarRiver;

public sealed class StarRiverPeer
{
    public string Id { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string Name { get; set; } = "Huawei";
    public string Kind { get; set; } = "phone"; // phone | tablet | computer | unknown
    public bool Accepts { get; set; } = true;
    public DateTime LastSeenUtc { get; set; } = DateTime.UtcNow;

    public bool IsOnline => (DateTime.UtcNow - LastSeenUtc).TotalSeconds <= 18;
    public string KindLabel => Kind switch
    {
        "phone" => "手机",
        "tablet" => "平板",
        "computer" => "电脑",
        _ => "设备"
    };
}

public sealed class StarRiverDiscovery : IDisposable
{
    public const int Port = 5684;
    private const ulong ShareCapabilityBit = 256;
    private const ulong CapabilityBits = 455;
    private const int DeviceTypePc = 12;

    private readonly StarRiverIdentity _identity;
    private readonly string _displayName;
    private readonly int _tcpPort;
    private readonly ConcurrentDictionary<string, StarRiverPeer> _peers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _lastAnswerUtc = new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _scanRequested;

    private UdpClient? _udp;
    private CancellationTokenSource? _cts;
    private Task? _rxTask;
    private Task? _txTask;

    public event Action? PeersChanged;
    public event Action<string>? LogMessage;

    public StarRiverDiscovery(StarRiverIdentity identity, string displayName, int tcpPort = Port)
    {
        _identity = identity;
        _displayName = string.IsNullOrWhiteSpace(displayName) ? Environment.MachineName : displayName.Trim();
        _tcpPort = tcpPort;
    }

    public IReadOnlyList<StarRiverPeer> GetOnlinePeers()
    {
        var now = DateTime.UtcNow;
        var list = _peers.Values
            .Where(p => (now - p.LastSeenUtc).TotalSeconds <= 18)
            .OrderByDescending(p => p.Accepts)
            .ThenByDescending(p => p.LastSeenUtc)
            .ToList();
        return list;
    }

    public string? GetPeerNameByHost(string host)
    {
        var p = _peers.Values.FirstOrDefault(x => x.Host.Equals(host, StringComparison.OrdinalIgnoreCase));
        return p?.Name;
    }

    public void TriggerScan() => _scanRequested = true;

    /// <summary>
    /// Re-arms the multicast group memberships and forces an immediate scan so
    /// that a Wi-Fi flash/reconnect (even with the same IP) re-discovers the
    /// phone within one second. Thread-safe: reads the current socket and
    /// never throws.
    /// </summary>
    public void RefreshNetworkBindings()
    {
        var udp = _udp;
        if (udp is null) return;
        try
        {
            TryJoinMulticastGroups(udp.Client);
        }
        catch { }

        // Drop the per-host 2 s answer throttle so the phone is answered
        // immediately on the next discovery beacon instead of waiting out the
        // stale throttle window left over from before the reconnect.
        _lastAnswerUtc.Clear();
        TriggerScan();
    }

    public bool Start()
    {
        if (_udp != null) return true;
        try
        {
            var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            sock.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            sock.EnableBroadcast = true;
            sock.Bind(new IPEndPoint(IPAddress.Any, Port));
            TryJoinMulticastGroups(sock);

            // Suppress Windows UDP WSAECONNRESET (10054) on ICMP Port Unreachable
            try { sock.IOControl(unchecked((int)0x9800000C), [0], null); } catch { }

            _udp = new UdpClient { Client = sock };
            _cts = new CancellationTokenSource();
            _rxTask = Task.Run(() => RecvLoopAsync(_cts.Token));
            _txTask = Task.Run(() => BroadcastLoopAsync(_cts.Token));
            LogMessage?.Invoke($"[5684发现] 已绑定 UDP 0.0.0.0:{Port}，TCP={_tcpPort}，名称={_displayName}");
            return true;
        }
        catch (Exception ex)
        {
            LogMessage?.Invoke($"[5684发现] 绑定 UDP {Port} 失败: {ex.Message}");
            return false;
        }
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _udp?.Close(); _udp?.Dispose(); } catch { }
        _udp = null;
    }

    public void Dispose() => Stop();

    private async Task RecvLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _udp != null)
        {
            try
            {
                var res = await _udp.ReceiveAsync(ct);
                byte[] data = res.Buffer;
                string host = res.RemoteEndPoint.Address.ToString();
                if (!IsDiscoveryPacket(data)) continue;

                var subnets = NetworkFilter.GetActivePhysicalSubnets();
                if (!TryParseDiscoveryBeacon(data, host, subnets, out var peer, out bool confirmable, out byte[] msgId))
                    continue;

                if (!string.IsNullOrEmpty(peer.Id) && peer.Id.Equals(_identity.IdentityV2, StringComparison.OrdinalIgnoreCase))
                    continue;

                if (confirmable)
                {
                    byte[] ack = [0x60, 0x00, msgId[0], msgId[1]];
                    await SendUdpSafeAsync(res.RemoteEndPoint.Address, ack);
                }

                string key = !string.IsNullOrEmpty(peer.Id) ? peer.Id : peer.Host;
                bool changed = false;
                if (_peers.TryGetValue(key, out var existing))
                {
                    if (existing.Host != peer.Host || existing.Port != peer.Port ||
                        existing.Name != peer.Name || existing.Accepts != peer.Accepts ||
                        existing.Kind != peer.Kind)
                    {
                        changed = true;
                    }
                    existing.Host = peer.Host;
                    existing.Port = peer.Port;
                    existing.Name = peer.Name;
                    existing.Kind = peer.Kind;
                    existing.Accepts = peer.Accepts;
                    existing.LastSeenUtc = DateTime.UtcNow;
                }
                else
                {
                    _peers[key] = peer;
                    changed = true;
                    LogMessage?.Invoke($"[5684发现] 发现设备: {peer.Name} ({peer.Kind}) @ {peer.Host}:{peer.Port} accepts={peer.Accepts}");
                }

                // Prune duplicate IP entry with different key
                foreach (var kv in _peers)
                {
                    if (kv.Key != key && kv.Value.Host.Equals(peer.Host, StringComparison.OrdinalIgnoreCase))
                    {
                        _peers.TryRemove(kv.Key, out _);
                        changed = true;
                    }
                }

                if (changed) PeersChanged?.Invoke();

                // Unicast mode=10 answer back to peer (rate-limited once per 2s) so phone shows our PC in Huawei Share!
                var now = DateTime.UtcNow;
                if (!_lastAnswerUtc.TryGetValue(host, out var lastAns) || (now - lastAns).TotalSeconds >= 2.0)
                {
                    _lastAnswerUtc[host] = now;
                    var nic = subnets.FirstOrDefault(s => NetworkFilter.IsSameSubnet(res.RemoteEndPoint.Address, s.LocalIp, s.SubnetMask));
                    if (nic != null)
                    {
                        byte[] answer = BuildDiscoveryBeacon(nic.LocalIp.ToString(), _tcpPort, _identity.IdentityV2, _displayName, discovering: false);
                        await SendUdpSafeAsync(res.RemoteEndPoint.Address, answer);
                    }
                }
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch { await Task.Delay(50, ct).ConfigureAwait(false); }
        }
    }

    private async Task BroadcastLoopAsync(CancellationToken ct)
    {
        var lastBroadcast = DateTime.MinValue;
        var lastQuery = DateTime.MinValue;
        int lastPeerCount = -1;

        while (!ct.IsCancellationRequested && _udp != null)
        {
            try
            {
                bool force = _scanRequested;
                if (force) _scanRequested = false;

                var now = DateTime.UtcNow;
                if (force || (now - lastBroadcast).TotalMilliseconds >= 900)
                {
                    var subnets = NetworkFilter.GetActivePhysicalSubnets();
                    foreach (var nic in subnets)
                    {
                        string ip = nic.LocalIp.ToString();
                        byte[] beacon = BuildDiscoveryBeacon(ip, _tcpPort, _identity.IdentityV2, _displayName, discovering: true);
                        await SendUdpSafeAsync(nic.BroadcastIp, beacon);
                    }

                    double queryInterval = _peers.IsEmpty ? 1.5 : 8.0;
                    if (force || (now - lastQuery).TotalSeconds >= queryInterval)
                    {
                        foreach (var nic in subnets)
                        {
                            string ip = nic.LocalIp.ToString();
                            byte[] query = BuildHarmonyQuery(ip, _tcpPort, _identity.IdentityV2, _displayName);
                            await SendUdpSafeAsync(nic.BroadcastIp, query);
                        }
                        lastQuery = now;
                    }
                    lastBroadcast = now;

                    // Prune stale peers and notify UI if count changed
                    int onlineNow = 0;
                    foreach (var kv in _peers)
                    {
                        if ((now - kv.Value.LastSeenUtc).TotalSeconds > 20)
                            _peers.TryRemove(kv.Key, out _);
                        else
                            onlineNow++;
                    }
                    if (onlineNow != lastPeerCount)
                    {
                        lastPeerCount = onlineNow;
                        PeersChanged?.Invoke();
                    }
                }

                await Task.Delay(150, ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch { await Task.Delay(300, ct).ConfigureAwait(false); }
        }
    }

    private static void TryJoinMulticastGroups(Socket sock)
    {
        // Base membership on the wildcard interface (kept from the original bind).
        try
        {
            sock.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership,
                new MulticastOption(IPAddress.Parse("224.0.0.1"), IPAddress.Any));
        }
        catch { }

        // A Wi-Fi reconnect / NIC reset can invalidate the kernel's multicast
        // membership state, so the phone's unicast discovery answers stop
        // arriving. Drop + re-add the group per physical interface to rebuild
        // the membership on the freshly associated adapter.
        foreach (var nic in NetworkFilter.GetActivePhysicalSubnets())
        {
            try
            {
                sock.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.DropMembership,
                    new MulticastOption(IPAddress.Parse("224.0.0.1"), nic.LocalIp));
            }
            catch { }

            try
            {
                sock.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership,
                    new MulticastOption(IPAddress.Parse("224.0.0.1"), nic.LocalIp));
            }
            catch { }
        }
    }

    private async Task SendUdpSafeAsync(IPAddress dst, byte[] data)
    {
        if (_udp == null) return;
        try { await _udp.SendAsync(data, data.Length, new IPEndPoint(dst, Port)); }
        catch { }
    }

    public static bool IsDiscoveryPacket(ReadOnlySpan<byte> data)
    {
        if (data.Length < 32) return false;
        ReadOnlySpan<byte> marker = "device_discover"u8;
        return data.IndexOf(marker) >= 0;
    }

    private static string ClipChars(string s, int max) => s.Length <= max ? s : s[..max];

    private static string SummaryHex(string identity)
    {
        byte[] hash = SHA1.HashData(Encoding.UTF8.GetBytes(identity));
        return Convert.ToHexString(hash);
    }

    private static string JsonString(string value) => JsonSerializer.Serialize(value);

    private static void PushCoapOption(List<byte> buf, byte delta, ReadOnlySpan<byte> value)
    {
        int len = value.Length;
        if (len < 13)
        {
            buf.Add((byte)((delta << 4) | len));
        }
        else
        {
            buf.Add((byte)((delta << 4) | 13));
            buf.Add((byte)(len - 13));
        }
        foreach (byte b in value) buf.Add(b);
    }

    public static byte[] BuildDiscoveryBeacon(string localIp, int tcpPort, string identity, string name, bool discovering)
    {
        uint seqNo = (uint)RandomNumberGenerator.GetInt32(0, 65536);
        string deviceId = $"{{\"UDID\":\"{identity}\"}}";
        int mode = discovering ? 1 : 10;
        string clipped = ClipChars(name, 60);

        string json = discovering
            ? $"{{\"deviceId\":{JsonString(deviceId)},\"devicename\":{JsonString(clipped)},\"type\":{DeviceTypePc},\"hicomversion\":\"\",\"mode\":{mode},\"deviceHash\":\"\",\"serviceData\":\"port:{tcpPort},\",\"extendServiceData\":\"summary:{SummaryHex(identity)},nbVer:9,OH:1,icon:1,abl:31,rssi:-58\",\"wlanIp\":\"{localIp}\",\"capabilityBitmap\":[{CapabilityBits}],\"bType\":5,\"seqNo\":{seqNo}}}"
            : $"{{\"deviceId\":{JsonString(deviceId)},\"devicename\":{JsonString(clipped)},\"type\":{DeviceTypePc},\"hicomversion\":\"\",\"mode\":{mode},\"deviceHash\":\"\",\"serviceData\":\"port:{tcpPort},\",\"extendServiceData\":\"osType:2,nbVer:9,rssi:-58,abl:8\",\"wlanIp\":\"{localIp}\",\"capabilityBitmap\":[{CapabilityBits}],\"bType\":5,\"seqNo\":{seqNo}}}";

        byte[] jsonBytes = Encoding.UTF8.GetBytes(json);
        var outBuf = new List<byte>(32 + jsonBytes.Length);
        if (discovering)
        {
            outBuf.Add(0x50); outBuf.Add(0x02);
            byte[] mid = RandomNumberGenerator.GetBytes(2);
            outBuf.Add(mid[0]); outBuf.Add(mid[1]);
            PushCoapOption(outBuf, 3, Encoding.ASCII.GetBytes(localIp));
            PushCoapOption(outBuf, 8, "device_discover"u8);
            outBuf.Add(0xFF);
        }
        else
        {
            byte[] tok = RandomNumberGenerator.GetBytes(4);
            outBuf.Add(0x42); outBuf.Add(0x02);
            outBuf.AddRange(tok);
            outBuf.Add(0xBD); outBuf.Add(0x02);
            outBuf.AddRange("device_discover"u8.ToArray());
            outBuf.Add(0x11); outBuf.Add(0x32);
            outBuf.Add(0xFF);
        }
        outBuf.AddRange(jsonBytes);
        return outBuf.ToArray();
    }

    public static byte[] BuildHarmonyQuery(string localIp, int tcpPort, string identity, string name)
    {
        byte[] tok = RandomNumberGenerator.GetBytes(4);
        uint seqNo = (uint)RandomNumberGenerator.GetInt32(0, 65536);
        string deviceId = $"{{\"UDID\":\"{identity}\"}}";
        string clipped = ClipChars(name, 60);

        string json = $"{{\"deviceId\":{JsonString(deviceId)},\"devicename\":{JsonString(clipped)},\"type\":{DeviceTypePc},\"hicomversion\":\"\",\"mode\":1,\"deviceHash\":\"\",\"serviceData\":\"port:{tcpPort},\",\"extendServiceData\":\"osType:2,nbVer:9,rssi:-58,abl:8\",\"wlanIp\":\"{localIp}\",\"capabilityBitmap\":[{CapabilityBits}],\"bType\":5,\"seqNo\":{seqNo},\"coapUri\":\"coap://{localIp}/device_discover\"}}";
        byte[] jsonBytes = Encoding.UTF8.GetBytes(json);

        var outBuf = new List<byte>(32 + jsonBytes.Length);
        outBuf.Add(0x42); outBuf.Add(0x02);
        outBuf.AddRange(tok);
        outBuf.Add(0xBD); outBuf.Add(0x02);
        outBuf.AddRange("device_discover"u8.ToArray());
        outBuf.Add(0x11); outBuf.Add(0x32);
        outBuf.Add(0xFF);
        outBuf.AddRange(jsonBytes);
        return outBuf.ToArray();
    }

    public static bool TryParseDiscoveryBeacon(
        ReadOnlySpan<byte> data,
        string host,
        IReadOnlyList<PhysicalSubnet> subnets,
        out StarRiverPeer peer,
        out bool confirmable,
        out byte[] messageId)
    {
        peer = new StarRiverPeer();
        confirmable = false;
        messageId = [0, 0];

        if (!IPAddress.TryParse(host, out var srcIp)) return false;
        if (subnets.Any(s => s.LocalIp.Equals(srcIp))) return false;
        if (!subnets.Any(s => NetworkFilter.IsSameSubnet(srcIp, s.LocalIp, s.SubnetMask))) return false;

        if (data.Length < 4 || (data[0] >> 6) != 1 || (data[0] & 0x0F) > 8) return false;
        int msgType = (data[0] >> 4) & 3;
        int tokLen = data[0] & 0x0F;
        if (msgType > 1 || data[1] != 2 || 4 + tokLen > data.Length) return false;

        int off = 4 + tokLen;
        ulong optNum = 0;
        bool foundUri = false;
        int optCount = 0;

        static bool ReadExt(ReadOnlySpan<byte> d, byte nibble, ref int o, out ulong val)
        {
            val = 0;
            if (nibble < 13) { val = nibble; return true; }
            if (nibble == 13) { if (o >= d.Length) return false; val = (ulong)d[o++] + 13; return true; }
            if (nibble == 14) { if (o + 2 > d.Length) return false; val = (ulong)BinaryPrimitives.ReadUInt16BigEndian(d.Slice(o, 2)) + 269; o += 2; return true; }
            return false;
        }

        while (off < data.Length && data[off] != 0xFF)
        {
            byte init = data[off++];
            if (!ReadExt(data, (byte)(init >> 4), ref off, out ulong delta)) return false;
            if (!ReadExt(data, (byte)(init & 0x0F), ref off, out ulong len)) return false;
            optNum += delta;
            if (off + (int)len > data.Length || ++optCount > 16) return false;
            if (optNum == 11 && data.Slice(off, (int)len).SequenceEqual("device_discover"u8))
                foundUri = true;
            off += (int)len;
        }
        if (!foundUri || off >= data.Length || data[off] != 0xFF) return false;

        var payload = data.Slice(off + 1);
        if (payload.Length > 0 && payload[^1] == 0) payload = payload.Slice(0, payload.Length - 1);

        try
        {
            using var doc = JsonDocument.Parse(payload.ToArray());
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;
            if (!root.TryGetProperty("wlanIp", out var ipEl) || ipEl.GetString() != host) return false;
            if (!root.TryGetProperty("bType", out var btEl) || btEl.GetInt32() != 5) return false;
            if (!root.TryGetProperty("capabilityBitmap", out var capsEl) || capsEl.ValueKind != JsonValueKind.Array || capsEl.GetArrayLength() == 0) return false;

            ulong firstCap = capsEl[0].GetUInt64();
            bool accepts = (firstCap & ShareCapabilityBit) != 0;

            string kind = "unknown";
            if (root.TryGetProperty("type", out var typeEl) && typeEl.ValueKind == JsonValueKind.Number)
            {
                kind = typeEl.GetInt32() switch
                {
                    12 => "computer",
                    14 => "phone",
                    17 => "tablet",
                    _ => "unknown"
                };
            }

            string svc = root.TryGetProperty("serviceData", out var svcEl) ? (svcEl.GetString() ?? "") : "";
            int port = 0;
            foreach (var part in svc.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                string trimmed = part.Trim();
                if (trimmed.StartsWith("port:", StringComparison.OrdinalIgnoreCase) &&
                    int.TryParse(trimmed[5..], out int parsedPort) && parsedPort > 0 && parsedPort <= 65535)
                {
                    port = parsedPort;
                    break;
                }
            }
            if (port == 0) return false;

            string devName = root.TryGetProperty("devicename", out var nameEl) ? (nameEl.GetString() ?? "Huawei") : "Huawei";
            string udid = "";
            if (root.TryGetProperty("deviceId", out var didEl) && didEl.ValueKind == JsonValueKind.String)
            {
                string didRaw = didEl.GetString() ?? "";
                try
                {
                    using var didDoc = JsonDocument.Parse(didRaw);
                    if (didDoc.RootElement.TryGetProperty("UDID", out var uEl))
                        udid = (uEl.GetString() ?? "").Trim();
                }
                catch { }
            }

            peer = new StarRiverPeer
            {
                Id = udid,
                Host = host,
                Port = port,
                Name = devName,
                Kind = kind,
                Accepts = accepts,
                LastSeenUtc = DateTime.UtcNow
            };
            confirmable = msgType == 0;
            messageId = [data[2], data[3]];
            return true;
        }
        catch { return false; }
    }
}
