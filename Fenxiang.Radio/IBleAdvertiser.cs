using Fenxiang.Core.Protocol;

namespace Fenxiang.Radio;

/// <summary>
/// A BLE advertising backend that can start, stop and report one fixed
/// advertisement configuration.
/// </summary>
public interface IBleAdvertiser : IDisposable
{
    /// <summary>True while the backend reports its advertisement as active.</summary>
    bool IsRunning { get; }

    /// <summary>Stable, secret-free backend identifier for diagnostics.</summary>
    string BackendName { get; }

    /// <summary>Starts advertising from an already-built configuration.</summary>
    void Start(BleAdvertisementConfig config);

    /// <summary>Stops advertising and releases the backend's radio resources.</summary>
    void Stop();
}
