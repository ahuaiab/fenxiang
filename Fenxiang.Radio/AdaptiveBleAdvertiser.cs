using Fenxiang.Core.Protocol;

namespace Fenxiang.Radio;

/// <summary>
/// Chooses the advertising backend at start time.
///
/// The standard AOSP multi-advertising HCI backend (<c>0xFD53</c>/<c>0xFD54</c>)
/// is always attempted first. It targets modern multi-adapter radios such as
/// the Intel AX210 and avoids the Intel private <c>0xFC3B</c> command, which
/// can crash the Netwtw14 firmware (error 5007). Only an IOCTL failure, a
/// missing Bluetooth radio or an access denial falls back to the WinRT BLE
/// backend, and only when that also fails is the Intel private
/// <c>0xFC3B</c> backend tried as the last resort. Other radio failures are
/// surfaced to the caller.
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
    /// Starts the standard AOSP multi-advertising HCI backend, falling back to
    /// the WinRT BLE backend and finally the Intel private HCI backend.
    /// </summary>
    /// <exception cref="ArgumentNullException">When <paramref name="config"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">When this instance was disposed.</exception>
    /// <exception cref="InvalidOperationException">When advertising is already running.</exception>
    /// <exception cref="RadioException">
    /// The original failure when it is not eligible for fallback, or the
    /// failure of the last backend that could not start.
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

            var multiAdv = new MultiAdvHciAdvertiser();
            try
            {
                multiAdv.Start(config);
                _active = multiAdv;
                return;
            }
            catch (RadioException ex) when (
                ex.Reason is RadioFailureReason.IoctlFailed
                    or RadioFailureReason.BluetoothUnavailable
                    or RadioFailureReason.AccessDenied)
            {
                multiAdv.Dispose();
            }
            catch
            {
                multiAdv.Dispose();
                throw;
            }

            var winrt = new WinRtBleAdvertiser();
            try
            {
                winrt.Start(config);
                _active = winrt;
                return;
            }
            catch (RadioException ex) when (ex.Reason is RadioFailureReason.BluetoothUnavailable)
            {
                winrt.Dispose();
            }
            catch
            {
                winrt.Dispose();
                throw;
            }

            var intel = new IntelHciAdvertiser();
            try
            {
                intel.Start(config);
            }
            catch
            {
                intel.Dispose();
                throw;
            }

            _active = intel;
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
