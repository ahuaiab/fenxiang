namespace Fenxiang.Radio;

/// <summary>
/// Enumerates the radio-layer failure classes a caller can act on. The values
/// intentionally describe only the outer condition: messages never contain a
/// Bluetooth address, Wi-Fi Direct credential, or file-system path.
/// </summary>
public enum RadioFailureReason
{
    /// <summary>The supplied advertisement or GO configuration is invalid.</summary>
    InvalidConfiguration,

    /// <summary>No local Bluetooth adapter or usable local address exists.</summary>
    BluetoothUnavailable,

    /// <summary>No Intel Bluetooth radio (manufacturer id 2) was found.</summary>
    IntelDriverNotFound,

    /// <summary>The process lacks the Windows privilege required by the driver.</summary>
    AccessDenied,

    /// <summary>The Intel vendor IOCTL failed or the controller rejected a command.</summary>
    IoctlFailed,

    /// <summary>The Wi-Fi Direct publisher could not reach the requested GO state.</summary>
    WifiDirectFailed,

    /// <summary>The requested radio start-up budget elapsed.</summary>
    Timeout,
}

/// <summary>
/// A radio-layer failure with a machine-readable <see cref="Reason"/>.
/// </summary>
public sealed class RadioException : Exception
{
    public RadioException(RadioFailureReason reason, string message)
        : base(message)
    {
        Reason = reason;
    }

    public RadioException(RadioFailureReason reason, string message, int nativeErrorCode)
        : base(message)
    {
        Reason = reason;
        NativeErrorCode = nativeErrorCode;
    }

    /// <summary>The actionable failure class.</summary>
    public RadioFailureReason Reason { get; }

    /// <summary>The Win32 error code when one is relevant, otherwise zero.</summary>
    public int NativeErrorCode { get; }
}