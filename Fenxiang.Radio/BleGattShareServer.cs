using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Foundation;
using Windows.Storage.Streams;

namespace Fenxiang.Radio;

/// <summary>
/// In-memory WinRT GATT server for the Fenxiang FE35 share service.
///
/// It exposes the 2A00 write characteristic (write and write-without-response)
/// and the 2A01 notify/read characteristic, then forwards every inbound write to
/// <see cref="OnWriteReceived"/>. A non-null reply is returned to the subscribed
/// peer through 2A01. No disk queue, file, socket, or pairing operation is used.
/// </summary>
public sealed class BleGattShareServer : IDisposable
{
    private static readonly Guid ShareServiceUuid =
        new("0000fe35-0000-1000-8000-00805f9b34fb");
    private static readonly Guid WriteCharacteristicUuid =
        new("00002a00-0000-1000-8000-00805f9b34fb");
    private static readonly Guid NotifyCharacteristicUuid =
        new("00002a01-0000-1000-8000-00805f9b34fb");

    private const int MaxWriteBytes = 512;
    private const byte InvalidAttributeLengthProtocolError = 0x0D;
    private const byte InsufficientResourcesProtocolError = 0x11;

    private readonly object _sync = new();
    private GattServiceProvider? _provider;
    private GattLocalCharacteristic? _writeCharacteristic;
    private GattLocalCharacteristic? _notifyCharacteristic;
    private CancellationTokenSource? _lifetime;
    private bool _started;
    private bool _disposed;

    /// <summary>
    /// Raised for every inbound 2A00 write. The handler receives the ATT value
    /// and the server lifetime token, and may return reply bytes for 2A01.
    /// </summary>
    public event Func<byte[], CancellationToken, Task<byte[]?>>? OnWriteReceived;

    /// <summary>True while the provider is advertising the FE35 service.</summary>
    public bool IsRunning
    {
        get
        {
            lock (_sync)
                return _started;
        }
    }

    /// <summary>
    /// Creates the FE35 provider and characteristics, then starts connectable
    /// and discoverable advertising so a phone can open the inbound link.
    /// </summary>
    /// <exception cref="ObjectDisposedException">When this server was disposed.</exception>
    /// <exception cref="InvalidOperationException">When the server is already running.</exception>
    /// <exception cref="OperationCanceledException">When <paramref name="ct"/> is cancelled.</exception>
    /// <exception cref="RadioException">
    /// <see cref="RadioFailureReason.BluetoothUnavailable"/> when the provider,
    /// a characteristic, or advertising cannot be started.
    /// </exception>
    public async Task StartAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        lock (_sync)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(BleGattShareServer));
            if (_started)
                throw new InvalidOperationException("The FE35 GATT server is already running.");
        }

        GattServiceProvider? provider = null;
        GattLocalCharacteristic? writeCharacteristic = null;
        bool handlerAttached = false;

        try
        {
            GattServiceProviderResult providerResult = await GattServiceProvider
                .CreateAsync(ShareServiceUuid)
                .AsTask(ct)
                .ConfigureAwait(false);

            if (providerResult.Error != BluetoothError.Success ||
                providerResult.ServiceProvider is null)
            {
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    $"The FE35 GATT service provider could not be created ({providerResult.Error}).");
            }

            provider = providerResult.ServiceProvider;

            var writeParameters = new GattLocalCharacteristicParameters
            {
                CharacteristicProperties =
                    GattCharacteristicProperties.Write |
                    GattCharacteristicProperties.WriteWithoutResponse,
                ReadProtectionLevel = GattProtectionLevel.Plain,
                WriteProtectionLevel = GattProtectionLevel.Plain,
            };

            GattLocalCharacteristicResult writeResult = await provider.Service
                .CreateCharacteristicAsync(WriteCharacteristicUuid, writeParameters)
                .AsTask(ct)
                .ConfigureAwait(false);

            if (writeResult.Error != BluetoothError.Success ||
                writeResult.Characteristic is null)
            {
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    $"The FE35 2A00 write characteristic could not be created ({writeResult.Error}).");
            }

            writeCharacteristic = writeResult.Characteristic;

            var notifyParameters = new GattLocalCharacteristicParameters
            {
                CharacteristicProperties =
                    GattCharacteristicProperties.Notify |
                    GattCharacteristicProperties.Indicate,
                ReadProtectionLevel = GattProtectionLevel.Plain,
                WriteProtectionLevel = GattProtectionLevel.Plain,
            };

            GattLocalCharacteristicResult notifyResult = await provider.Service
                .CreateCharacteristicAsync(NotifyCharacteristicUuid, notifyParameters)
                .AsTask(ct)
                .ConfigureAwait(false);

            if (notifyResult.Error != BluetoothError.Success ||
                notifyResult.Characteristic is null)
            {
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    $"The FE35 2A01 notify characteristic could not be created ({notifyResult.Error}).");
            }

            GattLocalCharacteristic notifyCharacteristic = notifyResult.Characteristic;

            writeCharacteristic.WriteRequested += OnWriteRequested;
            handlerAttached = true;

            // Publish only the local FE35 GATT service table. Do NOT pass
            // advertising parameters: Windows would then claim its own extended
            // advertising instance 1 and evict the 0x37/0x38 descriptors that
            // IntelHciAdvertiser owns for the 0e50/0f/1e Fenxiang share frames.
            provider.StartAdvertising();

            CancellationTokenSource? previousLifetime;
            lock (_sync)
            {
                if (_disposed)
                    throw new ObjectDisposedException(nameof(BleGattShareServer));

                previousLifetime = _lifetime;
                _lifetime = new CancellationTokenSource();
                _provider = provider;
                _writeCharacteristic = writeCharacteristic;
                _notifyCharacteristic = notifyCharacteristic;
                _started = true;
            }

            previousLifetime?.Dispose();
        }
        catch (OperationCanceledException)
        {
            AbortStart(provider, writeCharacteristic, handlerAttached);
            throw;
        }
        catch (RadioException)
        {
            AbortStart(provider, writeCharacteristic, handlerAttached);
            throw;
        }
        catch (Exception ex)
        {
            AbortStart(provider, writeCharacteristic, handlerAttached);
            throw new RadioException(
                RadioFailureReason.BluetoothUnavailable,
                $"The FE35 GATT server could not start ({Describe(ex)}).",
                ex.HResult);
        }
    }

    /// <summary>
    /// Stops advertising, detaches the write handler, and cancels the lifetime
    /// token handed to in-flight <see cref="OnWriteReceived"/> handlers.
    /// Safe to call repeatedly.
    /// </summary>
    public void Stop()
    {
        GattServiceProvider? provider;
        GattLocalCharacteristic? writeCharacteristic;
        CancellationTokenSource? lifetime;

        lock (_sync)
        {
            if (!_started)
                return;

            _started = false;
            provider = _provider;
            _provider = null;
            writeCharacteristic = _writeCharacteristic;
            _writeCharacteristic = null;
            _notifyCharacteristic = null;
            lifetime = _lifetime;
        }

        try
        {
            lifetime?.Cancel();
        }
        catch
        {
            // Best effort.
        }

        if (writeCharacteristic is not null)
        {
            try
            {
                writeCharacteristic.WriteRequested -= OnWriteRequested;
            }
            catch
            {
                // Best effort.
            }
        }

        try
        {
            provider?.StopAdvertising();
        }
        catch
        {
            // Best effort: Windows can retain Started after StopAdvertising.
        }
    }

    /// <summary>
    /// Stops the server and releases the provider lifetime source. Safe to call
    /// repeatedly.
    /// </summary>
    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
        }

        Stop();

        CancellationTokenSource? lifetime;
        lock (_sync)
        {
            lifetime = _lifetime;
            _lifetime = null;
        }

        try
        {
            lifetime?.Dispose();
        }
        catch
        {
            // Best effort.
        }

        GC.SuppressFinalize(this);
    }

    private void AbortStart(
        GattServiceProvider? provider,
        GattLocalCharacteristic? writeCharacteristic,
        bool handlerAttached)
    {
        if (handlerAttached && writeCharacteristic is not null)
        {
            try
            {
                writeCharacteristic.WriteRequested -= OnWriteRequested;
            }
            catch
            {
                // Best effort during failed startup.
            }
        }

        if (provider is not null)
        {
            try
            {
                provider.StopAdvertising();
            }
            catch
            {
                // Best effort during failed startup.
            }
        }
    }

    private async void OnWriteRequested(
        GattLocalCharacteristic sender,
        GattWriteRequestedEventArgs args)
    {
        Deferral? deferral = null;
        GattWriteRequest? request = null;
        bool responded = false;

        try
        {
            GattSession session = args.Session;
            deferral = args.GetDeferral();
            request = await args.GetRequestAsync().AsTask().ConfigureAwait(false);

            if (request is null)
                return;

            if (request.Value.Length > MaxWriteBytes)
            {
                if (request.Option == GattWriteOption.WriteWithResponse)
                {
                    request.RespondWithProtocolError(InvalidAttributeLengthProtocolError);
                    responded = true;
                }

                return;
            }

            byte[] requestBytes = ReadBuffer(request.Value);

            if (request.Option == GattWriteOption.WriteWithResponse)
            {
                request.Respond();
                responded = true;
            }

            Func<byte[], CancellationToken, Task<byte[]?>>? handler;
            CancellationToken token;
            GattLocalCharacteristic? notifyCharacteristic;
            lock (_sync)
            {
                handler = OnWriteReceived;
                token = _lifetime?.Token ?? CancellationToken.None;
                notifyCharacteristic = _notifyCharacteristic;
            }

            if (handler is null || notifyCharacteristic is null || token.IsCancellationRequested)
                return;

            byte[]? reply = await handler(requestBytes, token).ConfigureAwait(false);
            if (reply is null || reply.Length == 0 || token.IsCancellationRequested)
                return;

            await NotifyAsync(notifyCharacteristic, session, reply).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // The server lifetime token cancelled the upper-layer handler.
        }
        catch (Exception)
        {
            if (!responded &&
                request is not null &&
                request.Option == GattWriteOption.WriteWithResponse)
            {
                try
                {
                    request.RespondWithProtocolError(InsufficientResourcesProtocolError);
                }
                catch
                {
                    // The peer may already be gone.
                }
            }
        }
        finally
        {
            try
            {
                deferral?.Complete();
            }
            catch
            {
                // The deferral may already be completed by a torn-down link.
            }
        }
    }

    private static async Task NotifyAsync(
        GattLocalCharacteristic notifyCharacteristic,
        GattSession session,
        byte[] reply)
    {
        GattSubscribedClient? target = null;
        foreach (GattSubscribedClient client in notifyCharacteristic.SubscribedClients)
        {
            if (string.Equals(
                    client.Session.DeviceId.Id,
                    session.DeviceId.Id,
                    StringComparison.Ordinal))
            {
                target = client;
                break;
            }
        }

        if (target is null)
        {
            IReadOnlyList<GattSubscribedClient> clients =
                notifyCharacteristic.SubscribedClients;
            if (clients.Count != 1)
                return;
            target = clients[0];
        }

        using var writer = new DataWriter();
        writer.WriteBytes(reply);
        await notifyCharacteristic
            .NotifyValueAsync(writer.DetachBuffer(), target)
            .AsTask()
            .ConfigureAwait(false);
    }

    private static byte[] ReadBuffer(IBuffer buffer)
    {
        int length = checked((int)buffer.Length);
        if (length == 0)
            return Array.Empty<byte>();

        var data = new byte[length];
        using DataReader reader = DataReader.FromBuffer(buffer);
        reader.ReadBytes(data);
        return data;
    }

    private static string Describe(Exception ex)
        => $"{ex.GetType().Name}, HRESULT 0x{ex.HResult:x8}";
}
