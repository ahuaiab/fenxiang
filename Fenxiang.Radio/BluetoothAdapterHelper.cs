using Windows.Devices.Bluetooth;
using Windows.Devices.Radios;

namespace Fenxiang.Radio;

/// <summary>
/// Reads the local Bluetooth radio through WinRT.
///
/// Privacy boundary: the raw 48-bit Bluetooth address is returned only as the
/// six-byte big-endian value expected by
/// <c>AuthKeyLoader.TransformSummary(mac6, auth3)</c>. It is never written to a
/// log, and no failure message below includes it.
/// </summary>
public static class BluetoothAdapterHelper
{
    private const ulong BluetoothAddressMask = 0x0000_FFFF_FFFF_FFFFUL;

    /// <summary>
    /// Returns the local Bluetooth address as six bytes in wire (big-endian)
    /// order, ready for <c>AuthKeyLoader.TransformSummary</c>.
    /// </summary>
    /// <exception cref="RadioException">
    /// <see cref="RadioFailureReason.BluetoothUnavailable"/> when no adapter or
    /// no valid 48-bit address is available.
    /// </exception>
    /// <exception cref="OperationCanceledException">When <paramref name="ct"/> is cancelled.</exception>
    public static async Task<byte[]> GetLocalBluetoothMac6Async(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        BluetoothAdapter? adapter;
        try
        {
            adapter = await BluetoothAdapter.GetDefaultAsync()
                .AsTask(ct)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new RadioException(
                RadioFailureReason.BluetoothUnavailable,
                $"The local Bluetooth adapter could not be queried ({Describe(ex)}).");
        }

        try
        {
            if (adapter is null)
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    "No local Bluetooth adapter is available.");

            var address = adapter.BluetoothAddress;
            if (address == 0 || (address & ~BluetoothAddressMask) != 0)
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    "The local Bluetooth adapter did not expose a valid 48-bit address.");

            var mac6 = new byte[6];
            for (var i = 0; i < mac6.Length; i++)
                mac6[i] = (byte)(address >> (8 * (mac6.Length - 1 - i)));
            return mac6;
        }
        finally
        {
            // The WinRT adapter projection is not IDisposable; dropping the
            // reference is enough. Never cache the MAC.
        }
    }

    /// <summary>
    /// True when a local Bluetooth adapter exists, supports BLE, and its radio
    /// reports <see cref="RadioState.On"/>. Query failures are reported as
    /// unavailable rather than leaking an adapter-specific error.
    /// </summary>
    /// <exception cref="OperationCanceledException">When <paramref name="ct"/> is cancelled.</exception>
    public static async Task<bool> IsBluetoothAvailableAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        BluetoothAdapter? adapter;
        try
        {
            adapter = await BluetoothAdapter.GetDefaultAsync()
                .AsTask(ct)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return false;
        }

        if (adapter is null)
            return false;

        try
        {
            if (!adapter.IsLowEnergySupported)
                return false;

            var radio = await adapter.GetRadioAsync()
                .AsTask(ct)
                .ConfigureAwait(false);
            return radio is not null && radio.State == RadioState.On;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    private static string Describe(Exception ex)
        => $"{ex.GetType().Name}, HRESULT 0x{ex.HResult:x8}";
}