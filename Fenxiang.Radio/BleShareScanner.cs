using System.Globalization;
using System.Text;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Foundation;
using Windows.Storage.Streams;

namespace Fenxiang.Radio;

/// <summary>
/// One Fenxiang share device discovered from its public BLE advertisement.
///
/// Privacy boundary: the raw Bluetooth address is never part of the public
/// contract. <see cref="BluetoothAddress"/> is an internal routing value used
/// only by <see cref="BleGattShareClient"/> in this assembly, and
/// <see cref="ToString"/> deliberately omits it.
/// </summary>
public sealed record DiscoveredShareDevice(
    string SummaryHex,
    string? DeviceName,
    bool HasFe35,
    int BestRssiDbm,
    int SeenCount)
{
    internal ulong BluetoothAddress { get; init; }

    public override string ToString()
        => "DiscoveredShareDevice { " +
           $"SummaryHex = {SummaryHex}, " +
           $"DeviceName = {DeviceName ?? "(unknown)"}, " +
           $"HasFe35 = {HasFe35}, " +
           $"BestRssiDbm = {BestRssiDbm}, " +
           $"SeenCount = {SeenCount} }}";
}

/// <summary>
/// In-memory WinRT BLE scanner for the near-field share discovery advertisements.
///
/// It parses the <c>0x027D</c> manufacturer data <c>0x0E</c> TLV summary and the
/// <c>0xFE35</c> service data <c>0x2F</c> six-byte summary plus the <c>0x0F</c>
/// UTF-8 device name. The watcher uses active scanning and owns no file, socket,
/// journal, or persistent state.
/// </summary>
public sealed class BleShareScanner
{
    private const ushort ManufacturerCompanyId = 0x027D;
    private const byte DiscoveryRecordType = 0x0E;
    private const byte ServiceDataDataType = 0x16;
    private const byte Fe35UuidLow = 0x35;
    private const byte Fe35UuidHigh = 0xFE;
    private const byte Fe35SummarySubtype = 0x2F;
    private const byte Fe35NameSubtype = 0x0F;
    private const int SummaryBytes = 6;
    private const int MinimumDiscoveryRecordBytes = 16;
    private const int MaxManufacturerDataBytes = 64;
    private const int MaxDeviceNameCharacters = 48;
    private const double MaximumTimeoutMilliseconds = uint.MaxValue - 1.0;

    private static readonly Guid ShareServiceUuid =
        new("0000fe35-0000-1000-8000-00805f9b34fb");

    /// <summary>
    /// Scans for the supplied window (or stops 600 ms after the first named
    /// FE35 device when <paramref name="stopEarlyOnFe35"/> is true) and returns
    /// the deduplicated share devices ordered by descending RSSI. Raw Bluetooth
    /// addresses are never emitted.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="timeout"/> is zero, negative (other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>), or larger than the WinRT timer
    /// limit.
    /// </exception>
    /// <exception cref="OperationCanceledException">When <paramref name="ct"/> is cancelled.</exception>
    /// <exception cref="RadioException">
    /// <see cref="RadioFailureReason.BluetoothUnavailable"/> when the watcher
    /// cannot be started.
    /// </exception>
    public async Task<IReadOnlyList<DiscoveredShareDevice>> ScanAsync(
        TimeSpan timeout,
        bool stopEarlyOnFe35 = true,
        CancellationToken ct = default)
    {
        ValidateTimeout(timeout);
        ct.ThrowIfCancellationRequested();

        var accumulator = new ScanAccumulator();
        var firstNamedFe35 = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var watcher = new BluetoothLEAdvertisementWatcher
        {
            ScanningMode = BluetoothLEScanningMode.Active,
            AllowExtendedAdvertisements = true,
        };

        TypedEventHandler<BluetoothLEAdvertisementWatcher,
            BluetoothLEAdvertisementReceivedEventArgs> handler = (_, received) =>
        {
            try
            {
                accumulator.Observe(received);
                if (stopEarlyOnFe35 && accumulator.HasNamedFe35())
                    firstNamedFe35.TrySetResult(true);
            }
            catch
            {
                // A malformed advertisement is skipped and never changes the
                // target set. No raw address is written anywhere.
            }
        };

        watcher.Received += handler;
        try
        {
            watcher.Start();

            Task timeoutTask = Task.Delay(timeout, ct);
            if (!stopEarlyOnFe35)
            {
                await timeoutTask.ConfigureAwait(false);
            }
            else
            {
                Task first = await Task.WhenAny(timeoutTask, firstNamedFe35.Task)
                    .ConfigureAwait(false);
                if (ReferenceEquals(first, timeoutTask))
                {
                    await timeoutTask.ConfigureAwait(false);
                }
                else
                {
                    // Give a second nearby phone a short chance to appear.
                    await Task.Delay(TimeSpan.FromMilliseconds(600), ct)
                        .ConfigureAwait(false);
                }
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
                $"BLE scanning failed ({Describe(ex)}).",
                ex.HResult);
        }
        finally
        {
            try
            {
                watcher.Stop();
            }
            catch
            {
                // The watch window is over; a stop failure cannot add results.
            }

            watcher.Received -= handler;
        }

        ct.ThrowIfCancellationRequested();
        return accumulator.Snapshot();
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
                "The scan timeout must be positive and within the WinRT timer limit, or Timeout.InfiniteTimeSpan.");
        }
    }

    private static string Describe(Exception ex)
        => $"{ex.GetType().Name}, HRESULT 0x{ex.HResult:x8}";

    private sealed class ScanAccumulator
    {
        private readonly object _sync = new();
        private readonly Dictionary<string, MutableDevice> _devices =
            new(StringComparer.Ordinal);
        private readonly Dictionary<ulong, string> _summaryByAddress = new();
        private readonly Dictionary<ulong, string> _namesByAddress = new();
        private readonly HashSet<ulong> _fe35Addresses = new();

        public void Observe(BluetoothLEAdvertisementReceivedEventArgs received)
        {
            BluetoothLEAdvertisement advertisement = received.Advertisement;
            ulong address = received.BluetoothAddress;
            int rssi = received.RawSignalStrengthInDBm;

            bool hasFe35 = false;
            foreach (Guid uuid in advertisement.ServiceUuids)
            {
                if (uuid == ShareServiceUuid)
                {
                    hasFe35 = true;
                    break;
                }
            }

            byte[]? fe35Summary = ExtractFe35Summary(advertisement);
            if (fe35Summary is not null)
                hasFe35 = true;

            byte[]? summaryBytes = ExtractNearbySummary(advertisement) ?? fe35Summary;
            string? deviceName = ExtractFe35DeviceName(advertisement);

            lock (_sync)
            {
                if (hasFe35)
                    _fe35Addresses.Add(address);
                if (deviceName is not null)
                    _namesByAddress[address] = deviceName;

                if (summaryBytes is not null)
                {
                    string summary = HexLower(summaryBytes);
                    _summaryByAddress[address] = summary;

                    if (!_devices.TryGetValue(summary, out MutableDevice? device))
                    {
                        device = new MutableDevice();
                        _devices.Add(summary, device);
                    }

                    device.SeenCount++;
                    if (rssi > device.BestRssiDbm)
                    {
                        device.BestRssiDbm = rssi;
                        device.BluetoothAddress = address;
                    }

                    if (deviceName is not null)
                        device.DeviceName = deviceName;
                    else if (_namesByAddress.TryGetValue(address, out string? knownName))
                        device.DeviceName = knownName;

                    device.HasFe35 |= hasFe35 || _fe35Addresses.Contains(address);
                    return;
                }

                // A name-only or service-UUID-only frame can follow the frame
                // that carried the summary. Apply it to the same address.
                if (deviceName is not null || hasFe35)
                {
                    if (_summaryByAddress.TryGetValue(address, out string? existingSummary) &&
                        _devices.TryGetValue(existingSummary, out MutableDevice? knownDevice))
                    {
                        if (deviceName is not null)
                            knownDevice.DeviceName = deviceName;
                        if (hasFe35 || _fe35Addresses.Contains(address))
                            knownDevice.HasFe35 = true;
                    }
                }
            }
        }

        public bool HasNamedFe35()
        {
            lock (_sync)
            {
                foreach (MutableDevice device in _devices.Values)
                {
                    if (device.HasFe35 &&
                        !string.IsNullOrWhiteSpace(device.DeviceName))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        public IReadOnlyList<DiscoveredShareDevice> Snapshot()
        {
            var devices = new List<DiscoveredShareDevice>();
            lock (_sync)
            {
                foreach (KeyValuePair<string, MutableDevice> pair in _devices)
                {
                    MutableDevice device = pair.Value;
                    devices.Add(new DiscoveredShareDevice(
                        pair.Key,
                        device.DeviceName,
                        device.HasFe35,
                        device.BestRssiDbm == int.MinValue ? 0 : device.BestRssiDbm,
                        device.SeenCount)
                    {
                        BluetoothAddress = device.BluetoothAddress,
                    });
                }
            }

            devices.Sort(static (left, right) =>
            {
                int byRssi = right.BestRssiDbm.CompareTo(left.BestRssiDbm);
                return byRssi != 0
                    ? byRssi
                    : StringComparer.Ordinal.Compare(left.SummaryHex, right.SummaryHex);
            });
            return devices;
        }
    }

    private sealed class MutableDevice
    {
        public ulong BluetoothAddress { get; set; }

        public string? DeviceName { get; set; }

        public bool HasFe35 { get; set; }

        public int BestRssiDbm { get; set; } = int.MinValue;

        public int SeenCount { get; set; }
    }

    private static byte[]? ExtractNearbySummary(BluetoothLEAdvertisement advertisement)
    {
        foreach (BluetoothLEManufacturerData manufacturer in
                 advertisement.GetManufacturerDataByCompanyId(ManufacturerCompanyId))
        {
            if (manufacturer.Data.Length > MaxManufacturerDataBytes)
                continue;

            byte[] data = ReadBuffer(manufacturer.Data);
            if (data.Length >= 9 && data[0] == DiscoveryRecordType)
            {
                byte[]? summary = ExtractTlvSummary(data);
                if (summary is not null)
                    return summary;
            }
        }

        return null;
    }

    /// <summary>
    /// Walks the <c>0x0E</c> record body starting at offset 9 and returns the
    /// single type-0 six-byte record, matching the probe's TLV parser.
    /// </summary>
    private static byte[]? ExtractTlvSummary(ReadOnlySpan<byte> data)
    {
        if (data.Length < MinimumDiscoveryRecordBytes)
            return null;

        for (int cursor = 9; cursor < data.Length;)
        {
            int header = data[cursor++];
            int type = header >> 5;
            int length = header & 0x1F;
            if (length > data.Length - cursor)
                return null;

            if (length == SummaryBytes && type == 0)
                return data.Slice(cursor, SummaryBytes).ToArray();

            cursor += length;
        }

        return null;
    }

    private static byte[]? ExtractFe35Summary(BluetoothLEAdvertisement advertisement)
    {
        foreach (BluetoothLEAdvertisementDataSection section in advertisement.DataSections)
        {
            if (section.DataType != ServiceDataDataType)
                continue;

            byte[] data = ReadBuffer(section.Data);
            if (data.Length >= 12 &&
                data[0] == Fe35UuidLow &&
                data[1] == Fe35UuidHigh &&
                data[2] == Fe35SummarySubtype &&
                data[3] == 0x03 &&
                data[4] == 0x00 &&
                data[5] == 0x03)
            {
                return data.AsSpan(6, SummaryBytes).ToArray();
            }
        }

        return null;
    }

    private static string? ExtractFe35DeviceName(BluetoothLEAdvertisement advertisement)
    {
        foreach (BluetoothLEAdvertisementDataSection section in advertisement.DataSections)
        {
            if (section.DataType != ServiceDataDataType)
                continue;

            byte[] data = ReadBuffer(section.Data);
            if (data.Length < 5 ||
                data[0] != Fe35UuidLow ||
                data[1] != Fe35UuidHigh ||
                data[2] != Fe35NameSubtype)
            {
                continue;
            }

            int end = data.Length;
            while (end > 4 && (data[end - 1] == 0x00 || data[end - 1] < 0x20))
                end--;

            if (end <= 4)
                return null;

            string name = Encoding.UTF8.GetString(data, 4, end - 4).Trim();
            if (name.Length == 0 || name.Length > MaxDeviceNameCharacters)
                return null;

            foreach (char character in name)
            {
                if (char.IsControl(character) || character == '\uFFFD')
                    return null;
            }

            return name;
        }

        return null;
    }

    private static string HexLower(ReadOnlySpan<byte> bytes)
    {
        var builder = new StringBuilder(bytes.Length * 2);
        foreach (byte value in bytes)
            builder.Append(value.ToString("x2", CultureInfo.InvariantCulture));
        return builder.ToString();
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
}
