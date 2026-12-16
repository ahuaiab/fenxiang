// SPDX-License-Identifier: MIT
// Clean-room implementation, BCL only.

using System.Net;
using System.Net.Sockets;

namespace Fenxiang.Core.Lan;

/// <summary>
/// Broadcasts CoAP discovery requests on every physical LAN interface and
/// collects the peers that answer. All work happens on two background tasks;
/// <see cref="PeersChanged"/> is raised on one of those tasks.
/// </summary>
public sealed class LanCoapDiscoveryService : IDisposable
{
    private const int BroadcastIntervalMilliseconds = 900;
    private const int UnicastReplyIntervalMilliseconds = 1500;
    private const int PeerLifetimeSeconds = 8;

    private readonly string _localDeviceId;
    private readonly string _localDeviceName;
    private readonly int _port;

    private readonly object _lifecycleGate = new();
    private readonly object _peersGate = new();
    private readonly object _unicastGate = new();
    private readonly Dictionary<string, LanDiscoveredPeer> _peers = new(StringComparer.Ordinal);
    private readonly Dictionary<IPAddress, DateTimeOffset> _lastUnicastReplies = new();

    private HashSet<IPAddress> _localAddresses = new();
    private UdpClient? _client;
    private CancellationTokenSource? _cancellation;
    private int _messageId;
    private int _disposed;

    /// <summary>
    /// Raised when the set of known peers changes (a peer is added, refreshed
    /// with different properties, or expires). Last-seen-only refreshes do not
    /// raise the event.
    /// </summary>
    public event EventHandler? PeersChanged;

    /// <summary>
    /// Creates a discovery service that announces <paramref name="localDeviceId"/>
    /// and listens on <paramref name="port"/>.
    /// </summary>
    public LanCoapDiscoveryService(
        string localDeviceId,
        string localDeviceName,
        int port = CoapDiscoveryCodec.DefaultPort)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(localDeviceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(localDeviceName);

        if (port is < 1 or > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(port), port, "The port must be between 1 and 65535.");
        }

        _localDeviceId = localDeviceId;
        _localDeviceName = localDeviceName;
        _port = port;
        _messageId = Random.Shared.Next(1, ushort.MaxValue);
    }

    /// <summary>
    /// Starts receiving and broadcasting. Calling this method more than once
    /// while already running has no effect.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The service was disposed.</exception>
    public void Start()
    {
        lock (_lifecycleGate)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                throw new ObjectDisposedException(nameof(LanCoapDiscoveryService));
            }

            if (_client is not null)
            {
                return;
            }

            var client = new UdpClient(AddressFamily.InterNetwork);
            try
            {
                client.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                client.EnableBroadcast = true;
                client.Client.Bind(new IPEndPoint(IPAddress.Any, _port));
            }
            catch (SocketException)
            {
                client.Dispose();
                throw;
            }

            var cancellation = new CancellationTokenSource();
            _client = client;
            _cancellation = cancellation;
            Volatile.Write(ref _localAddresses, CollectLocalAddresses());

            _ = Task.Run(() => ReceiveLoopAsync(client, cancellation.Token));
            _ = Task.Run(() => BroadcastLoopAsync(client, cancellation.Token));
        }
    }

    /// <summary>Stops the background loops. Safe to call repeatedly.</summary>
    public void Stop()
    {
        UdpClient? client;
        CancellationTokenSource? cancellation;

        lock (_lifecycleGate)
        {
            client = _client;
            cancellation = _cancellation;
            _client = null;
            _cancellation = null;
        }

        cancellation?.Cancel();
        client?.Dispose();
        cancellation?.Dispose();
    }

    /// <summary>Returns a point-in-time copy of the known peers, newest first.</summary>
    public IReadOnlyList<LanDiscoveredPeer> GetPeersSnapshot()
    {
        lock (_peersGate)
        {
            return _peers.Values
                .OrderByDescending(static peer => peer.LastSeenUtc)
                .ToArray();
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Stop();
        GC.SuppressFinalize(this);
    }

    private async Task ReceiveLoopAsync(UdpClient client, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            UdpReceiveResult result;
            try
            {
                result = await client.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    break;
                }

                // A reset/ICMP error must not turn into a busy loop.
                await Task.Delay(100).ConfigureAwait(false);
                continue;
            }

            IPAddress remoteAddress = result.RemoteEndPoint.Address;
            if (!CoapDiscoveryCodec.TryParseDiscoverPacket(
                    result.Buffer,
                    remoteAddress,
                    out LanDiscoveredPeer? peer,
                    out bool isConfirmable,
                    out ushort messageId) ||
                peer is null)
            {
                continue;
            }

            if (isConfirmable)
            {
                await TrySendAsync(
                        client,
                        CoapDiscoveryCodec.BuildAckPacket(messageId),
                        result.RemoteEndPoint,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            if (string.Equals(peer.DeviceId, _localDeviceId, StringComparison.Ordinal))
            {
                continue;
            }

            if (IsLocalAddress(remoteAddress))
            {
                // Our own broadcast reflected back by the local stack.
                continue;
            }

            UpdatePeer(peer);

            if (!TryReserveUnicastReply(remoteAddress))
            {
                continue;
            }

            IPAddress? localAddress = FindLocalAddressOnSameSubnet(remoteAddress);
            if (localAddress is null)
            {
                continue;
            }

            byte[] response = CoapDiscoveryCodec.BuildDiscoverPacket(
                _localDeviceId,
                _localDeviceName,
                localAddress.ToString(),
                NextMessageId(),
                listenPort: _port,
                announceMode: false);

            await TrySendAsync(
                    client,
                    response,
                    new IPEndPoint(remoteAddress, _port),
                    cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private async Task BroadcastLoopAsync(UdpClient client, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                Volatile.Write(ref _localAddresses, CollectLocalAddresses());

                foreach (LanInterfaceInfo networkInterface in LanSubnetEnumerator.GetPhysicalLanInterfaces())
                {
                    byte[] packet = CoapDiscoveryCodec.BuildDiscoverPacket(
                        _localDeviceId,
                        _localDeviceName,
                        networkInterface.LocalAddress.ToString(),
                        NextMessageId());

                    var endpoint = new IPEndPoint(networkInterface.BroadcastAddress, _port);
                    await client.SendAsync(packet, endpoint, cancellationToken).ConfigureAwait(false);
                }

                RemoveExpiredPeers();
                PruneUnicastReplies();
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                // One unreachable broadcast must not stop the loop.
            }

            await Task.Delay(BroadcastIntervalMilliseconds).ConfigureAwait(false);
        }
    }

    private ushort NextMessageId()
        => unchecked((ushort)Interlocked.Increment(ref _messageId));

    private bool IsLocalAddress(IPAddress address)
    {
        HashSet<IPAddress> addresses = Volatile.Read(ref _localAddresses);
        return addresses.Contains(Normalize(address));
    }

    private void UpdatePeer(LanDiscoveredPeer peer)
    {
        bool changed;

        lock (_peersGate)
        {
            changed = true;
            if (_peers.TryGetValue(peer.DeviceId, out LanDiscoveredPeer? existing) && existing is not null)
            {
                changed = !string.Equals(existing.DeviceName, peer.DeviceName, StringComparison.Ordinal) ||
                          !string.Equals(existing.WlanIp, peer.WlanIp, StringComparison.Ordinal) ||
                          existing.Port != peer.Port ||
                          existing.DeviceType != peer.DeviceType ||
                          existing.CapabilityBits != peer.CapabilityBits;
            }

            _peers[peer.DeviceId] = peer;
        }

        if (changed)
        {
            PeersChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    private void RemoveExpiredPeers()
    {
        DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddSeconds(-PeerLifetimeSeconds);
        List<string>? expired = null;

        lock (_peersGate)
        {
            foreach (KeyValuePair<string, LanDiscoveredPeer> pair in _peers)
            {
                if (pair.Value.LastSeenUtc < cutoff)
                {
                    (expired ??= new List<string>()).Add(pair.Key);
                }
            }

            if (expired is null)
            {
                return;
            }

            foreach (string deviceId in expired)
            {
                _peers.Remove(deviceId);
            }
        }

        PeersChanged?.Invoke(this, EventArgs.Empty);
    }

    private void PruneUnicastReplies()
    {
        DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddMinutes(-1);

        lock (_unicastGate)
        {
            List<IPAddress>? stale = null;
            foreach (KeyValuePair<IPAddress, DateTimeOffset> pair in _lastUnicastReplies)
            {
                if (pair.Value < cutoff)
                {
                    (stale ??= new List<IPAddress>()).Add(pair.Key);
                }
            }

            if (stale is null)
            {
                return;
            }

            foreach (IPAddress address in stale)
            {
                _lastUnicastReplies.Remove(address);
            }
        }
    }

    private bool TryReserveUnicastReply(IPAddress address)
    {
        IPAddress key = Normalize(address);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        lock (_unicastGate)
        {
            if (_lastUnicastReplies.TryGetValue(key, out DateTimeOffset last) &&
                now - last < TimeSpan.FromMilliseconds(UnicastReplyIntervalMilliseconds))
            {
                return false;
            }

            _lastUnicastReplies[key] = now;
            return true;
        }
    }

    private static IPAddress? FindLocalAddressOnSameSubnet(IPAddress remoteAddress)
    {
        byte[] remoteBytes = Normalize(remoteAddress).GetAddressBytes();
        if (remoteBytes.Length != 4)
        {
            return null;
        }

        foreach (LanInterfaceInfo networkInterface in LanSubnetEnumerator.GetPhysicalLanInterfaces())
        {
            byte[] localBytes = networkInterface.LocalAddress.GetAddressBytes();
            byte[] maskBytes = networkInterface.SubnetMask.GetAddressBytes();
            if (localBytes.Length != 4 || maskBytes.Length != 4)
            {
                continue;
            }

            bool sameSubnet = true;
            for (int i = 0; i < 4; i++)
            {
                if ((localBytes[i] & maskBytes[i]) != (remoteBytes[i] & maskBytes[i]))
                {
                    sameSubnet = false;
                    break;
                }
            }

            if (sameSubnet)
            {
                return networkInterface.LocalAddress;
            }
        }

        return null;
    }

    private static async Task TrySendAsync(
        UdpClient client,
        byte[] datagram,
        IPEndPoint endpoint,
        CancellationToken cancellationToken)
    {
        try
        {
            await client.SendAsync(datagram, endpoint, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Shutdown raced the send.
        }
        catch (ObjectDisposedException)
        {
            // Shutdown raced the send.
        }
        catch (SocketException)
        {
            // A single failed datagram must not stop discovery.
        }
    }

    private static HashSet<IPAddress> CollectLocalAddresses()
    {
        var addresses = new HashSet<IPAddress>();
        foreach (LanInterfaceInfo networkInterface in LanSubnetEnumerator.GetPhysicalLanInterfaces())
        {
            addresses.Add(Normalize(networkInterface.LocalAddress));
        }

        return addresses;
    }

    private static IPAddress Normalize(IPAddress address)
        => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}
