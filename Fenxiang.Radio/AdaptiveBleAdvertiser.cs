using Fenxiang.Core.Protocol;

namespace Fenxiang.Radio;

/// <summary>
/// Chooses the advertising backend at start time.
///
/// The vendor HCI path is always attempted first. Only a missing vendor radio
/// or a vendor IOCTL failure falls back to the WinRT BLE backend, so machines
/// with the supported HCI radio keep the original behaviour unchanged. Other
/// radio failures (for example access denied) are surfaced to the caller.
/// </summary>
public sealed class AdaptiveBleAdvertiser : IBleAdvertiser
{
    private readonly object _sync = new();
    private IBleAdvertiser? _active;
    private bool _disposed;

    /// <summary>The backend currently in effect, or <c>"none"</c> when stopped.</summary>
    public string BackendName
    {
        get
        {
            lock (_sync)
                return _active?.BackendName ?? "none";
        }
    }

    public bool IsRunning
    {
        get
        {
            lock (_sync)
                return _active?.IsRunning ?? false;
        }
    }

    /// <summary>
    /// Starts the vendor HCI backend, falling back to the generic WinRT backend
    /// only when no supported vendor radio is present or its IOCTL failed.
    /// </summary>
    /// <exception cref="ArgumentNullException">When <paramref name="config"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">When this instance was disposed.</exception>
    /// <exception cref="InvalidOperationException">When advertising is already running.</exception>
    /// <exception cref="RadioException">
    /// The original vendor failure when it is not eligible for fallback, or the
    /// WinRT failure when the fallback cannot start.
    /// </exception>
    public void Start(BleAdvertisementConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        lock (_sync)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(AdaptiveBleAdvertiser));
            if (_active is not null)
                throw new InvalidOperationException("BLE advertising is already running.");

            var intel = new IntelHciAdvertiser();
            try
            {
                intel.Start(config);
                _active = intel;
                return;
            }
            catch (RadioException ex) when (
                ex.Reason is RadioFailureReason.IntelDriverNotFound
                    or RadioFailureReason.IoctlFailed)
            {
                intel.Dispose();
            }
            catch
            {
                intel.Dispose();
                throw;
            }

            var multiAdv = new MultiAdvHciAdvertiser();
            try
            {
                multiAdv.Start(config);
                _active = multiAdv;
                return;
            }
            catch (RadioException ex) when (
                ex.Reason is RadioFailureReason.IoctlFailed
                    or RadioFailureReason.BluetoothUnavailable)
            {
                multiAdv.Dispose();
            }
            catch
            {
                multiAdv.Dispose();
                throw;
            }

            var fallback = new WinRtBleAdvertiser();
            try
            {
                fallback.Start(config);
            }
            catch
            {
                fallback.Dispose();
                throw;
            }

            _active = fallback;
        }
    }

    /// <summary>Stops the active backend; safe to call repeatedly.</summary>
    public void Stop()
    {
        IBleAdvertiser? active;
        lock (_sync)
        {
            active = _active;
            _active = null;
        }

        active?.Stop();
    }

    public void Dispose()
    {
        IBleAdvertiser? active;
        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
            active = _active;
            _active = null;
        }

        if (active is null)
            return;

        try
        {
            active.Stop();
        }
        catch
        {
            // Best effort; disposal below still releases the radio handles.
        }

        try
        {
            active.Dispose();
        }
        catch
        {
            // Disposal is best effort during teardown.
        }
    }
}
