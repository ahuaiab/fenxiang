using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Enumeration;
using Windows.Foundation;
using Windows.Storage.Streams;

namespace Fenxiang.Radio;

/// <summary>
/// In-memory lockstep GATT client for the phone-side Fenxiang FE35 share service.
///
/// The link is opened directly from a Bluetooth address (or from a scanned
/// summary) with <c>BluetoothLEDevice.FromBluetoothAddressAsync</c>. No pairing
/// is requested, no system pairing state is written, and no file queue,
/// journal, or persistent transport state is used. Raw Bluetooth addresses are
/// never included in messages, exceptions, or public members.
/// </summary>
public sealed class BleGattShareClient : IAsyncDisposable, IDisposable
{
    private static readonly Guid ShareServiceUuid =
        new("0000fe35-0000-1000-8000-00805f9b34fb");
    private static readonly Guid WriteCharacteristicUuid =
        new("00002a00-0000-1000-8000-00805f9b34fb");
    private static readonly Guid NotifyCharacteristicUuid =
        new("00002a01-0000-1000-8000-00805f9b34fb");

    private const int MaxAttributeBytes = 512;
    private const int MaxNotificationBytes = 4096;
    private const int MaxPendingNotifications = 64;
    private const ulong BluetoothAddressMask = 0x0000_FFFF_FFFF_FFFFUL;
    private const double MaximumTimeoutMilliseconds = uint.MaxValue - 1.0;

    private readonly object _stateSync = new();
    private readonly object _notificationSync = new();
    private readonly SemaphoreSlim _exchangeGate = new(1, 1);
    private readonly Queue<byte[]> _pendingNotifications = new();

    private TaskCompletionSource<byte[]>? _notificationWaiter;
    private string? _notificationFault;
    private BluetoothLEDevice? _device;
    private GattDeviceService? _service;
    private GattCharacteristic? _writeCharacteristic;
    private GattCharacteristic? _notifyCharacteristic;
    private TypedEventHandler<GattCharacteristic, GattValueChangedEventArgs>? _valueChangedHandler;
    private bool _subscribed;
    private volatile bool _disposed;

    /// <summary>
    /// Opens the FE35 service, resolves the 2A00 write characteristic and the
    /// 2A01 notify/indicate characteristic, and subscribes to notifications.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The address is not a valid 48-bit Bluetooth address, or the timeout is
    /// invalid.
    /// </exception>
    /// <exception cref="OperationCanceledException">When <paramref name="ct"/> is cancelled.</exception>
    /// <exception cref="RadioException">
    /// <see cref="RadioFailureReason.Timeout"/> when the explicit budget elapses,
    /// or <see cref="RadioFailureReason.BluetoothUnavailable"/> for link,
    /// service, characteristic, or subscription failures.
    /// </exception>
    public async Task ConnectAsync(
        ulong bluetoothAddress,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        ValidateTimeout(timeout);
        ValidateBluetoothAddress(bluetoothAddress);
        ThrowIfDisposed();
        ResetConnection();

        using CancellationTokenSource timeoutSource = CreateTimeoutSource(timeout, ct);
        CancellationToken token = timeoutSource.Token;

        try
        {
            BluetoothLEDevice? device = await BluetoothLEDevice
                .FromBluetoothAddressAsync(bluetoothAddress)
                .AsTask(token)
                .ConfigureAwait(false);
            if (device is null)
            {
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    "The BLE target could not be opened as a BluetoothLE device.");
            }

            lock (_stateSync)
                _device = device;

            DeviceAccessStatus accessStatus = device.DeviceAccessInformation.CurrentStatus;
            if (accessStatus is DeviceAccessStatus.DeniedBySystem or DeviceAccessStatus.DeniedByUser)
            {
                throw new RadioException(
                    RadioFailureReason.AccessDenied,
                    "Access to the BLE target is denied by the system or user.");
            }

            GattDeviceServicesResult servicesResult = await device
                .GetGattServicesForUuidAsync(ShareServiceUuid, BluetoothCacheMode.Uncached)
                .AsTask(token)
                .ConfigureAwait(false);
            if (servicesResult.Status != GattCommunicationStatus.Success)
            {
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    $"The FE35 GATT service query returned {servicesResult.Status}.");
            }

            GattDeviceService? service = null;
            foreach (GattDeviceService candidate in servicesResult.Services)
            {
                if (service is null && candidate.Uuid == ShareServiceUuid)
                    service = candidate;
                else
                    candidate.Dispose();
            }

            if (service is null)
            {
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    "The BLE target does not expose the FE35 GATT service.");
            }

            lock (_stateSync)
                _service = service;

            GattCharacteristic writeCharacteristic = await GetRequiredCharacteristicAsync(
                service, WriteCharacteristicUuid, token).ConfigureAwait(false);
            if ((writeCharacteristic.CharacteristicProperties & GattCharacteristicProperties.Write) == 0)
            {
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    "The FE35 write characteristic does not support write with response.");
            }

            GattCharacteristic notifyCharacteristic = await GetRequiredCharacteristicAsync(
                service, NotifyCharacteristicUuid, token).ConfigureAwait(false);
            GattCharacteristicProperties notifyProperties =
                notifyCharacteristic.CharacteristicProperties;
            GattClientCharacteristicConfigurationDescriptorValue descriptorValue;
            if ((notifyProperties & GattCharacteristicProperties.Notify) != 0)
            {
                descriptorValue = GattClientCharacteristicConfigurationDescriptorValue.Notify;
            }
            else if ((notifyProperties & GattCharacteristicProperties.Indicate) != 0)
            {
                descriptorValue = GattClientCharacteristicConfigurationDescriptorValue.Indicate;
            }
            else
            {
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    "The FE35 notify characteristic supports neither notify nor indicate.");
            }

            lock (_stateSync)
            {
                _writeCharacteristic = writeCharacteristic;
                _notifyCharacteristic = notifyCharacteristic;
            }

            var handler = new TypedEventHandler<GattCharacteristic, GattValueChangedEventArgs>(
                OnValueChanged);
            lock (_stateSync)
                _valueChangedHandler = handler;
            notifyCharacteristic.ValueChanged += handler;

            GattCommunicationStatus subscribeStatus;
            try
            {
                subscribeStatus = await notifyCharacteristic
                    .WriteClientCharacteristicConfigurationDescriptorAsync(descriptorValue)
                    .AsTask(token)
                    .ConfigureAwait(false);
            }
            catch
            {
                notifyCharacteristic.ValueChanged -= handler;
                throw;
            }

            if (subscribeStatus != GattCommunicationStatus.Success)
            {
                notifyCharacteristic.ValueChanged -= handler;
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    $"The FE35 CCCD subscription returned {subscribeStatus}.");
            }

            lock (_stateSync)
                _subscribed = true;

            lock (_notificationSync)
            {
                _pendingNotifications.Clear();
                _notificationWaiter = null;
                _notificationFault = null;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            ResetConnection();
            throw new RadioException(
                RadioFailureReason.Timeout,
                "The BLE GATT connection exceeded the requested timeout.");
        }
        catch (RadioException)
        {
            ResetConnection();
            throw;
        }
        catch (OperationCanceledException)
        {
            ResetConnection();
            throw;
        }
        catch (Exception ex)
        {
            ResetConnection();
            throw new RadioException(
                RadioFailureReason.BluetoothUnavailable,
                $"The BLE GATT connection failed ({Describe(ex)}).",
                ex.HResult);
        }
    }

    /// <summary>
    /// Scans for the given public summary and connects to the strongest
    /// matching advertiser. The scan and the connection each use
    /// <paramref name="timeout"/> as their explicit budget.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// <paramref name="targetSummaryHex"/> is not exactly 12 hexadecimal
    /// characters.
    /// </exception>
    /// <exception cref="OperationCanceledException">When <paramref name="ct"/> is cancelled.</exception>
    /// <exception cref="RadioException">
    /// <see cref="RadioFailureReason.Timeout"/> when no advertisement matches
    /// within the scan budget, or the connection failure reasons documented on
    /// the address overload.
    /// </exception>
    /// <summary>
    /// Connects directly to a previously discovered <see cref="DiscoveredShareDevice"/>
    /// without running a redundant second BLE scan when its internal Bluetooth
    /// address is already known.
    /// </summary>
    public async Task ConnectAsync(
        DiscoveredShareDevice target,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (target.BluetoothAddress != 0)
        {
            await ConnectAsync(target.BluetoothAddress, timeout, ct).ConfigureAwait(false);
            return;
        }

        await ConnectAsync(target.SummaryHex, timeout, ct).ConfigureAwait(false);
    }

    public async Task ConnectAsync(
        string targetSummaryHex,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(targetSummaryHex);
        ValidateSummaryHex(targetSummaryHex, nameof(targetSummaryHex));
        ValidateTimeout(timeout);
        ThrowIfDisposed();

        var scanner = new BleShareScanner();
        IReadOnlyList<DiscoveredShareDevice> devices = await scanner
            .ScanAsync(timeout, stopEarlyOnFe35: false, ct)
            .ConfigureAwait(false);

        DiscoveredShareDevice? match = null;
        foreach (DiscoveredShareDevice device in devices)
        {
            if (!string.Equals(
                    device.SummaryHex,
                    targetSummaryHex,
                    StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (match is null || device.BestRssiDbm > match.BestRssiDbm)
                match = device;
        }

        if (match is null || match.BluetoothAddress == 0)
        {
            throw new RadioException(
                RadioFailureReason.Timeout,
                "No BLE advertisement matched the requested share summary within the scan timeout.");
        }

        await ConnectAsync(match.BluetoothAddress, timeout, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Writes one request to 2A00 with response and returns the next 2A01
    /// notification payload. Only one exchange can be in flight at a time.
    /// </summary>
    /// <exception cref="ArgumentNullException">When <paramref name="request"/> is null.</exception>
    /// <exception cref="ArgumentException">When the request exceeds the ATT bound.</exception>
    /// <exception cref="OperationCanceledException">When <paramref name="ct"/> is cancelled.</exception>
    /// <exception cref="RadioException">
    /// <see cref="RadioFailureReason.Timeout"/> when the explicit budget elapses,
    /// or <see cref="RadioFailureReason.BluetoothUnavailable"/> for write and
    /// notification failures.
    /// </exception>
    public async Task<byte[]> ExchangeAsync(
        byte[] request,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateRequest(request);
        ValidateTimeout(timeout);
        ThrowIfDisposed();
        EnsureConnected();

        using CancellationTokenSource timeoutSource = CreateTimeoutSource(timeout, ct);
        CancellationToken token = timeoutSource.Token;
        bool gateAcquired = false;

        try
        {
            await _exchangeGate.WaitAsync(token).ConfigureAwait(false);
            gateAcquired = true;
            EnsureConnected();

            lock (_notificationSync)
            {
                if (_notificationFault is not null)
                {
                    throw new RadioException(
                        RadioFailureReason.BluetoothUnavailable,
                        _notificationFault);
                }

                // A notification left from an earlier request is not the reply
                // to this one; the protocol is strictly lockstep.
                _pendingNotifications.Clear();
            }

            await WriteCoreAsync(request, token).ConfigureAwait(false);
            Task<byte[]> notification = TakeNotificationOrCreateWaiter();
            return await notification.WaitAsync(token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new RadioException(
                RadioFailureReason.Timeout,
                "The BLE GATT exchange exceeded the requested timeout.");
        }
        finally
        {
            lock (_notificationSync)
                _notificationWaiter = null;
            if (gateAcquired)
                _exchangeGate.Release();
        }
    }

    /// <summary>
    /// Writes one request to 2A00 with response without waiting for a 2A01
    /// notification. Intended for the final <c>GoInfo</c> byte sequence.
    /// </summary>
    /// <exception cref="ArgumentNullException">When <paramref name="request"/> is null.</exception>
    /// <exception cref="ArgumentException">When the request exceeds the ATT bound.</exception>
    /// <exception cref="OperationCanceledException">When <paramref name="ct"/> is cancelled.</exception>
    /// <exception cref="RadioException">
    /// <see cref="RadioFailureReason.BluetoothUnavailable"/> when the write fails.
    /// </exception>
    public async Task WriteOnlyAsync(byte[] request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateRequest(request);
        ThrowIfDisposed();
        EnsureConnected();

        bool gateAcquired = false;
        try
        {
            await _exchangeGate.WaitAsync(ct).ConfigureAwait(false);
            gateAcquired = true;
            EnsureConnected();
            await WriteCoreAsync(request, ct).ConfigureAwait(false);
        }
        finally
        {
            if (gateAcquired)
                _exchangeGate.Release();
        }
    }

    /// <summary>
    /// Waits for the next 2A01 notification payload without clearing buffered
    /// notifications and without writing to 2A00.
    /// </summary>
    public async Task<byte[]> ReceiveNextAsync(
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        ValidateTimeout(timeout);
        ThrowIfDisposed();
        EnsureConnected();

        using CancellationTokenSource timeoutSource = CreateTimeoutSource(timeout, ct);
        CancellationToken token = timeoutSource.Token;
        bool gateAcquired = false;

        try
        {
            await _exchangeGate.WaitAsync(token).ConfigureAwait(false);
            gateAcquired = true;
            EnsureConnected();

            lock (_notificationSync)
            {
                if (_notificationFault is not null)
                {
                    throw new RadioException(
                        RadioFailureReason.BluetoothUnavailable,
                        _notificationFault);
                }
            }

            Task<byte[]> notification = TakeNotificationOrCreateWaiter();
            return await notification.WaitAsync(token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new RadioException(
                RadioFailureReason.Timeout,
                "The BLE GATT notification wait exceeded the requested timeout.");
        }
        finally
        {
            lock (_notificationSync)
                _notificationWaiter = null;
            if (gateAcquired)
                _exchangeGate.Release();
        }
    }

    /// <summary>
    /// Best-effort CCCD unsubscribe, then releases the service and device.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        BluetoothLEDevice? device;
        GattDeviceService? service;
        GattCharacteristic? notifyCharacteristic;
        TypedEventHandler<GattCharacteristic, GattValueChangedEventArgs>? handler;
        bool subscribed;

        lock (_stateSync)
        {
            if (_disposed)
                return;

            _disposed = true;
            device = _device;
            _device = null;
            service = _service;
            _service = null;
            notifyCharacteristic = _notifyCharacteristic;
            _notifyCharacteristic = null;
            _writeCharacteristic = null;
            handler = _valueChangedHandler;
            _valueChangedHandler = null;
            subscribed = _subscribed;
            _subscribed = false;
        }

        FailNotification("The BLE GATT client was disposed.");

        bool gateAcquired = false;
        try
        {
            gateAcquired = await _exchangeGate
                .WaitAsync(TimeSpan.FromSeconds(2))
                .ConfigureAwait(false);
        }
        catch
        {
            // A bounded wait is best effort; teardown still releases the rest.
        }

        try
        {
            if (notifyCharacteristic is not null && handler is not null)
            {
                try
                {
                    notifyCharacteristic.ValueChanged -= handler;
                }
                catch
                {
                    // Best effort: the handler may already be detached.
                }
            }

            if (subscribed && notifyCharacteristic is not null)
            {
                try
                {
                    await notifyCharacteristic
                        .WriteClientCharacteristicConfigurationDescriptorAsync(
                            GattClientCharacteristicConfigurationDescriptorValue.None)
                        .AsTask()
                        .WaitAsync(TimeSpan.FromSeconds(2))
                        .ConfigureAwait(false);
                }
                catch
                {
                    // Best effort: the link may already be gone.
                }
            }

            // GattCharacteristic owns no IDisposable native handle; clearing the
            // references above releases it. The service and device do.
            try
            {
                service?.Dispose();
            }
            catch
            {
                // Continue releasing the device.
            }

            try
            {
                device?.Dispose();
            }
            catch
            {
                // Best effort.
            }
        }
        finally
        {
            if (gateAcquired)
                _exchangeGate.Release();
        }

        if (gateAcquired)
            _exchangeGate.Dispose();

        GC.SuppressFinalize(this);
    }

    /// <summary>Best-effort synchronous teardown.</summary>
    public void Dispose()
    {
        DisposeAsync().AsTask().GetAwaiter().GetResult();
        GC.SuppressFinalize(this);
    }

    private static async Task<GattCharacteristic> GetRequiredCharacteristicAsync(
        GattDeviceService service,
        Guid characteristicUuid,
        CancellationToken token)
    {
        GattCharacteristicsResult result = await service
            .GetCharacteristicsForUuidAsync(characteristicUuid, BluetoothCacheMode.Uncached)
            .AsTask(token)
            .ConfigureAwait(false);

        if (result.Status != GattCommunicationStatus.Success)
        {
            throw new RadioException(
                RadioFailureReason.BluetoothUnavailable,
                $"The GATT characteristic query for {characteristicUuid:D} returned {result.Status}.");
        }

        foreach (GattCharacteristic characteristic in result.Characteristics)
        {
            if (characteristic.Uuid == characteristicUuid)
                return characteristic;
        }

        throw new RadioException(
            RadioFailureReason.BluetoothUnavailable,
            $"The FE35 service does not expose GATT characteristic {characteristicUuid:D}.");
    }

    private async Task WriteCoreAsync(byte[] request, CancellationToken token)
    {
        GattCharacteristic characteristic;
        lock (_stateSync)
        {
            characteristic = _writeCharacteristic
                ?? throw new InvalidOperationException("The BLE GATT share client is not connected.");
        }

        try
        {
            using var writer = new DataWriter();
            writer.WriteBytes(request);
            GattCommunicationStatus status = await characteristic
                .WriteValueAsync(
                    writer.DetachBuffer(),
                    GattWriteOption.WriteWithResponse)
                .AsTask(token)
                .ConfigureAwait(false);

            if (status != GattCommunicationStatus.Success)
            {
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    $"The BLE GATT write returned {status}.");
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (RadioException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new RadioException(
                RadioFailureReason.BluetoothUnavailable,
                $"The BLE GATT write failed ({Describe(ex)}).",
                ex.HResult);
        }
    }

    private void OnValueChanged(GattCharacteristic sender, GattValueChangedEventArgs args)
    {
        try
        {
            IBuffer buffer = args.CharacteristicValue;
            int length = checked((int)buffer.Length);
            if (length > MaxNotificationBytes)
            {
                FailNotification(
                    $"A BLE notification exceeded the {MaxNotificationBytes}-byte bound.");
                return;
            }

            var data = new byte[length];
            using DataReader reader = DataReader.FromBuffer(buffer);
            reader.ReadBytes(data);

            TaskCompletionSource<byte[]>? waiter;
            lock (_notificationSync)
            {
                if (_notificationFault is not null)
                    return;

                if (_notificationWaiter is { } pending && !pending.Task.IsCompleted)
                {
                    _notificationWaiter = null;
                    waiter = pending;
                }
                else
                {
                    if (_pendingNotifications.Count >= MaxPendingNotifications)
                    {
                        _notificationFault = "The BLE notification queue overflowed.";
                        return;
                    }

                    _pendingNotifications.Enqueue(data);
                    return;
                }
            }

            waiter.TrySetResult(data);
        }
        catch (Exception ex)
        {
            FailNotification($"The BLE notification callback failed ({Describe(ex)}).");
        }
    }

    private Task<byte[]> TakeNotificationOrCreateWaiter()
    {
        lock (_notificationSync)
        {
            if (_notificationFault is not null)
            {
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    _notificationFault);
            }

            if (_pendingNotifications.Count > 0)
                return Task.FromResult(_pendingNotifications.Dequeue());

            var waiter = new TaskCompletionSource<byte[]>(
                TaskCreationOptions.RunContinuationsAsynchronously);
            _notificationWaiter = waiter;
            return waiter.Task;
        }
    }

    private void FailNotification(string message)
    {
        TaskCompletionSource<byte[]>? waiter;
        lock (_notificationSync)
        {
            _notificationFault ??= message;
            waiter = _notificationWaiter;
            _notificationWaiter = null;
        }

        waiter?.TrySetException(
            new RadioException(RadioFailureReason.BluetoothUnavailable, message));
    }

    private void ResetConnection()
    {
        TypedEventHandler<GattCharacteristic, GattValueChangedEventArgs>? handler;
        GattCharacteristic? notifyCharacteristic;
        GattDeviceService? service;
        BluetoothLEDevice? device;

        lock (_stateSync)
        {
            handler = _valueChangedHandler;
            _valueChangedHandler = null;
            notifyCharacteristic = _notifyCharacteristic;
            _notifyCharacteristic = null;
            _writeCharacteristic = null;
            service = _service;
            _service = null;
            device = _device;
            _device = null;
            _subscribed = false;
        }

        if (notifyCharacteristic is not null && handler is not null)
        {
            try
            {
                notifyCharacteristic.ValueChanged -= handler;
            }
            catch
            {
                // Best effort during failure cleanup.
            }
        }

        try
        {
            service?.Dispose();
        }
        catch
        {
            // Best effort during failure cleanup.
        }

        try
        {
            device?.Dispose();
        }
        catch
        {
            // Best effort during failure cleanup.
        }
    }

    private void EnsureConnected()
    {
        lock (_stateSync)
        {
            if (_writeCharacteristic is null ||
                _notifyCharacteristic is null ||
                !_subscribed)
            {
                throw new InvalidOperationException(
                    "The BLE GATT share client is not connected.");
            }
        }
    }

    private void ThrowIfDisposed()
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(BleGattShareClient));
    }

    private static void ValidateBluetoothAddress(ulong bluetoothAddress)
    {
        if (bluetoothAddress == 0 || (bluetoothAddress & ~BluetoothAddressMask) != 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(bluetoothAddress),
                "The Bluetooth address must be a valid nonzero 48-bit value.");
        }
    }

    private static void ValidateSummaryHex(string value, string paramName)
    {
        if (value.Length != 12)
        {
            throw new ArgumentException(
                "The share summary must contain exactly 12 hexadecimal characters.",
                paramName);
        }

        foreach (char character in value)
        {
            bool isHex = character is >= '0' and <= '9'
                or >= 'a' and <= 'f'
                or >= 'A' and <= 'F';
            if (!isHex)
            {
                throw new ArgumentException(
                    "The share summary must contain only hexadecimal characters.",
                    paramName);
            }
        }
    }

    private static void ValidateRequest(byte[] request)
    {
        if (request.Length > MaxAttributeBytes)
        {
            throw new ArgumentException(
                $"A BLE GATT request cannot exceed {MaxAttributeBytes} bytes.",
                nameof(request));
        }
    }

    private static void ValidateTimeout(TimeSpan timeout)
    {
        if (timeout == Timeout.InfiniteTimeSpan)
            return;

        if (timeout <= TimeSpan.Zero || timeout.TotalMilliseconds > MaximumTimeoutMilliseconds)
        {
            throw new ArgumentOutOfRangeException(
                nameof(timeout),
                timeout,
                "The timeout must be positive and within the WinRT timer limit, or Timeout.InfiniteTimeSpan.");
        }
    }

    private static CancellationTokenSource CreateTimeoutSource(
        TimeSpan timeout,
        CancellationToken ct)
    {
        CancellationTokenSource source = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (timeout == Timeout.InfiniteTimeSpan)
            return source;

        try
        {
            source.CancelAfter(timeout);
        }
        catch
        {
            source.Dispose();
            throw;
        }

        return source;
    }

    private static string Describe(Exception ex)
        => $"{ex.GetType().Name}, HRESULT 0x{ex.HResult:x8}";
}
