using System.Runtime.InteropServices;
using Fenxiang.Core.Protocol;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Storage.Streams;

namespace Fenxiang.Radio;

/// <summary>
/// Vendor-neutral Windows WinRT BLE advertising backend.
///
/// It publishes the <c>0x027D</c> manufacturer-data payload through
/// <see cref="BluetoothLEAdvertisementPublisher"/> and, on a best-effort basis,
/// the <c>0x16</c> / <c>0xFE35</c> service-data payloads as auxiliary
/// publishers. Any failure of an auxiliary publisher is discarded so it can
/// never prevent the primary manufacturer-data advertisement from starting.
///
/// Privacy boundary: diagnostics contain only exception type names and HRESULT
/// values. No Bluetooth address, advertisement payload or device name is logged.
/// </summary>
public sealed class WinRtBleAdvertiser : IBleAdvertiser
{
    private const byte ServiceData16DataType = 0x16;

    private readonly object _sync = new();
    private readonly List<BluetoothLEAdvertisementPublisher> _publishers = new();
    private bool _started;
    private bool _disposed;

    /// <summary>The fixed backend identifier reported to diagnostics.</summary>
    public string BackendName => "winrt_ble";

    /// <summary>True while the primary publisher is started.</summary>
    public bool IsRunning
    {
        get
        {
            lock (_sync)
                return _started;
        }
    }

    /// <summary>
    /// Extracts the manufacturer payload and every 16-bit service-data payload
    /// from the raw AD sections of all advertising instances.
    /// </summary>
    /// <exception cref="ArgumentNullException">When <paramref name="config"/> is null.</exception>
    /// <exception cref="ArgumentException">When the instance list is empty or null.</exception>
    public static (ushort CompanyId, byte[] ManufacturerPayload, List<byte[]> ServiceData16Payloads)
        ExtractPayloads(BleAdvertisementConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (config.Instances is null || config.Instances.Count == 0)
        {
            throw new ArgumentException(
                "At least one advertising instance is required.", nameof(config));
        }

        var sections = new List<byte[]?>();
        foreach (BleAdvInstance instance in config.Instances)
        {
            if (instance is null)
            {
                throw new ArgumentException(
                    "Advertising instances cannot be null.", nameof(config));
            }

            sections.Add(instance.Advertising);
            sections.Add(instance.ScanResponse);
        }

        return BleAdvertisementBuilder.ParseAdSections(sections);
    }

    /// <summary>
    /// Starts the primary manufacturer-data publisher and then attempts one
    /// auxiliary publisher per 16-bit service-data payload.
    /// </summary>
    /// <exception cref="ArgumentNullException">When <paramref name="config"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// When the configuration contains no manufacturer data with a non-empty
    /// payload.
    /// </exception>
    /// <exception cref="ObjectDisposedException">When this instance was disposed.</exception>
    /// <exception cref="InvalidOperationException">When advertising is already running.</exception>
    /// <exception cref="RadioException">
    /// <see cref="RadioFailureReason.BluetoothUnavailable"/> when the Windows
    /// publisher cannot be created, started, or is aborted immediately.
    /// </exception>
    public void Start(BleAdvertisementConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var payloads = ExtractPayloads(config);
        if (payloads.ManufacturerPayload.Length == 0)
        {
            throw new ArgumentException(
                "The configuration must contain manufacturer data with a non-empty payload.",
                nameof(config));
        }

        lock (_sync)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(WinRtBleAdvertiser));
            if (_started)
                throw new InvalidOperationException("WinRT BLE advertising is already running.");

            try
            {
                BluetoothLEAdvertisementPublisher primary = CreateManufacturerPublisher(
                    payloads.CompanyId, payloads.ManufacturerPayload);
                _publishers.Add(primary);
                primary.Start();

                if (primary.Status == BluetoothLEAdvertisementPublisherStatus.Aborted)
                {
                    throw new RadioException(
                        RadioFailureReason.BluetoothUnavailable,
                        "The Windows BLE advertisement publisher was aborted immediately.");
                }

                foreach (byte[] serviceData in payloads.ServiceData16Payloads)
                {
                    BluetoothLEAdvertisementPublisher? auxiliary =
                        TryStartServiceDataPublisher(serviceData);
                    if (auxiliary is not null)
                        _publishers.Add(auxiliary);
                }

                _started = true;
            }
            catch (RadioException)
            {
                StopLocked();
                throw;
            }
            catch (Exception ex)
            {
                StopLocked();
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    $"The Windows BLE advertisement publisher could not start ({Describe(ex)}).",
                    ex.HResult);
            }
        }
    }

    /// <summary>Stops and releases every publisher this object started.</summary>
    public void Stop()
    {
        lock (_sync)
            StopLocked();
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
            StopLocked();
        }
    }

    // ---- publisher construction ------------------------------------------

    private static BluetoothLEAdvertisementPublisher CreateManufacturerPublisher(
        ushort companyId, byte[] payload)
    {
        var publisher = new BluetoothLEAdvertisementPublisher();
        using var writer = new DataWriter();
        writer.WriteBytes(payload);
        publisher.Advertisement.ManufacturerData.Add(
            new BluetoothLEManufacturerData(companyId, writer.DetachBuffer()));
        return publisher;
    }

    /// <summary>
    /// Best effort: the primary manufacturer-data publisher must remain running
    /// even when Windows rejects, aborts or does not support this auxiliary
    /// service-data publisher. Every such failure is discarded.
    /// </summary>
    private static BluetoothLEAdvertisementPublisher? TryStartServiceDataPublisher(
        byte[] payload)
    {
        BluetoothLEAdvertisementPublisher? publisher = null;
        try
        {
            publisher = new BluetoothLEAdvertisementPublisher();
            using var writer = new DataWriter();
            writer.WriteBytes(payload);
            publisher.Advertisement.DataSections.Add(
                new BluetoothLEAdvertisementDataSection(
                    ServiceData16DataType, writer.DetachBuffer()));
            publisher.Start();

            if (publisher.Status == BluetoothLEAdvertisementPublisherStatus.Aborted)
            {
                TryStopQuietly(publisher);
                return null;
            }

            return publisher;
        }
        catch (Exception)
        {
            // ArgumentException / COMException and any other per-publisher
            // failure are expected on unsupported controllers: drop this
            // auxiliary advertisement and keep the primary one alive.
            TryStopQuietly(publisher);
            return null;
        }
    }

    private void StopLocked()
    {
        foreach (BluetoothLEAdvertisementPublisher publisher in _publishers)
            TryStopQuietly(publisher);

        // The WinRT publisher type has no Dispose/Close projection: stopping it
        // and dropping the last reference releases the advertising instance.
        _publishers.Clear();
        _started = false;
    }

    private static void TryStopQuietly(BluetoothLEAdvertisementPublisher? publisher)
    {
        if (publisher is null)
            return;

        try
        {
            publisher.Stop();
        }
        catch
        {
            // A publisher that never reached Started, or whose radio has
            // already gone away, cannot be stopped again.
        }
    }

    private static string Describe(Exception ex)
        => $"{ex.GetType().Name}, HRESULT 0x{ex.HResult:x8}";
}
