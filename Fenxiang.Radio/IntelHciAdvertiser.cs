using System.Diagnostics;
using System.Runtime.InteropServices;
using Fenxiang.Core.Protocol;

namespace Fenxiang.Radio;

/// <summary>
/// Intel modern Bluetooth extended-advertising backend.
///
/// This is an in-memory Intel modern-path backend: vendor IOCTL
/// <c>0x410050</c>, vendor opcode <c>0xFC3B</c>,
/// two advertising instances (1 for the 0x0E/0x0F frames and 2 for 0x1E).
/// The configuration comes directly from
/// <see cref="BleAdvertisementBuilder.BuildConfig(ReadOnlySpan{byte}, string, ReadOnlySpan{byte}, bool)"/>;
/// no JSON file, stop file, or GATT journal is read or written.
///
/// Privacy boundary: messages contain only failure classes, Win32/controller
/// status values and the fixed vendor command id. No Bluetooth address or
/// advertisement payload is logged.
/// </summary>
public sealed class IntelHciAdvertiser : IBleAdvertiser
{
    private const uint VendorIoctl = 0x410050;
    private const ushort VendorOpcode = 0xFC3B;
    private const ushort IntelManufacturer = 2;

    // Advertising interval units are 0.625 ms each. The Intel AX210 firmware
    // crashes when its dual advertising instances are driven at the extreme
    // 20 ms (32 units) cadence, so the cadence is now mode-dependent:
    //   passive background receive: 100 ms .. 150 ms
    //   active wake transmit:       30 ms .. 50 ms
    // 0x13 = connectable + scannable + legacy advertising.
    private const ushort PassiveIntervalMinUnits = 160; // 100 ms
    private const ushort PassiveIntervalMaxUnits = 240; // 150 ms
    private const ushort ActiveWakeIntervalMinUnits = 48; // 30 ms
    private const ushort ActiveWakeIntervalMaxUnits = 80; // 50 ms
    private const ushort EventProperties = 0x13;

    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint SePrivilegeEnabled = 0x0002;
    private const int ErrorAccessDenied = 5;
    private const int ErrorNotAllAssigned = 1300;

    private readonly object _sync = new();
    private readonly List<byte> _ownedInstances = new();

    private IntPtr _find;
    private IntPtr _radio;
    private IntPtr _token;
    private TokenPrivileges _previousPrivileges;
    private bool _privilegeAdjusted;
    private bool _started;
    private bool _disposed;

    /// <summary>True while the two owned advertising instances are enabled.</summary>
    public bool IsRunning
    {
        get
        {
            lock (_sync)
                return _started;
        }
    }

    /// <summary>The fixed backend identifier reported to diagnostics.</summary>
    public string BackendName => "intel_hci";

    /// <summary>
    /// Starts both advertising instances from an already-built configuration.
    /// </summary>
    /// <exception cref="ArgumentNullException">When <paramref name="config"/> is null.</exception>
    /// <exception cref="ArgumentException">When the configuration is malformed.</exception>
    /// <exception cref="ObjectDisposedException">When this instance was disposed.</exception>
    /// <exception cref="InvalidOperationException">When advertising is already running.</exception>
    /// <exception cref="RadioException">
    /// <see cref="RadioFailureReason.IntelDriverNotFound"/> when no Intel radio is
    /// present, <see cref="RadioFailureReason.AccessDenied"/> when
    /// <c>SeLoadDriverPrivilege</c> is unavailable, and
    /// <see cref="RadioFailureReason.IoctlFailed"/> for driver/controller failures.
    /// </exception>
    public void Start(BleAdvertisementConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        ValidateConfig(config);

        lock (_sync)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(IntelHciAdvertiser));
            if (_started)
                throw new InvalidOperationException("Intel HCI advertising is already running.");

            try
            {
                EnableLoadDriverPrivilege();
                SelectIntelRadio();

                // Interval is mode-dependent: passive background receive uses a
                // 100..150 ms cadence, active wake transmit uses 30..50 ms.
                var (intervalMinUnits, intervalMaxUnits) = config.ActiveWake
                    ? (ActiveWakeIntervalMinUnits, ActiveWakeIntervalMaxUnits)
                    : (PassiveIntervalMinUnits, PassiveIntervalMaxUnits);

                foreach (var instance in config.Instances)
                {
                    var instanceId = (byte)instance.InstanceId;

                    // Reclaim handles a crashed or force-killed previous process
                    // may have left enabled in controller firmware. Unknown or
                    // stale instance errors (e.g. 0x42 Unknown Advertising
                    // Identifier) are ignored so the new process self-heals.
                    TryReclaimAdvertisingInstance(instanceId);

                    // Parameters alone do not enable advertising. Only claim
                    // ownership after the controller accepted them, so cleanup
                    // never disables an OS-owned instance.
                    Send(ModernParams(instanceId, intervalMinUnits, intervalMaxUnits));
                    _ownedInstances.Add(instanceId);

                    Send(ModernData(0x37, instanceId, instance.Advertising));
                    Send(ModernData(0x38, instanceId, instance.ScanResponse));
                    Send(Enable(instanceId, true));
                }

                _started = true;
            }
            catch
            {
                CleanupLocked();
                throw;
            }
        }
    }

    /// <summary>
    /// Disables and removes every instance this object successfully created,
    /// closes the radio/find handles, and restores the process token privilege.
    /// Safe to call repeatedly.
    /// </summary>
    public void Stop()
    {
        lock (_sync)
            CleanupLocked();
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
            CleanupLocked();
        }
    }

    // ---- configuration validation ---------------------------------------

    private static void ValidateConfig(BleAdvertisementConfig config)
    {
        if (config.Instances is null || config.Instances.Count is < 1 or > 3)
            throw new ArgumentException(
                "Intel advertising requires one to three distinct instances.",
                nameof(config));

        if (config.Summary6 is null || config.Summary6.Length != 6)
            throw new ArgumentException(
                "The advertisement summary must contain six bytes.",
                nameof(config));

        var ids = new HashSet<int>();
        foreach (var instance in config.Instances)
        {
            if (instance is null)
                throw new ArgumentException("Advertising instances cannot be null.", nameof(config));
            if (instance.InstanceId is < 1 or > 3 || !ids.Add(instance.InstanceId))
                throw new ArgumentException(
                    "Advertising instance ids must be distinct values in 1..3.",
                    nameof(config));

            ValidateSection(instance.Advertising, nameof(instance.Advertising));
            ValidateSection(instance.ScanResponse, nameof(instance.ScanResponse));
        }
    }

    /// <summary>
    /// Mirrors the probe's AD-section checks: at most 31 bytes, internally
    /// consistent AD records, and only zero padding after the terminator.
    /// </summary>
    private static void ValidateSection(byte[]? section, string paramName)
    {
        if (section is null)
            throw new ArgumentNullException(paramName);
        if (section.Length > 31)
            throw new ArgumentException("A BLE AD section cannot exceed 31 bytes.", paramName);

        for (var i = 0; i < section.Length;)
        {
            var size = section[i];
            if (size == 0)
            {
                for (var j = i; j < section.Length; j++)
                {
                    if (section[j] != 0)
                        throw new ArgumentException(
                            "Nonzero bytes follow the AD terminator.", paramName);
                }
                break;
            }

            if (i + size + 1 > section.Length)
                throw new ArgumentException("Malformed BLE AD section.", paramName);
            i += size + 1;
        }
    }

    // ---- privilege / radio selection ------------------------------------

    private void EnableLoadDriverPrivilege()
    {
        if (!LookupPrivilegeValue(null, "SeLoadDriverPrivilege", out var required))
            throw AccessDenied(
                "The SeLoadDriverPrivilege LUID could not be resolved.",
                Marshal.GetLastWin32Error());

        if (!OpenProcessToken(
                Process.GetCurrentProcess().Handle,
                TokenAdjustPrivileges | TokenQuery,
                out var token))
        {
            throw AccessDenied(
                "The current process token could not be opened.",
                Marshal.GetLastWin32Error());
        }

        _token = token;
        var desired = new TokenPrivileges
        {
            PrivilegeCount = 1,
            Luid = required,
            Attributes = SePrivilegeEnabled,
        };

        var size = (uint)Marshal.SizeOf<TokenPrivileges>();
        if (!AdjustTokenPrivileges(
                _token, false, ref desired, size, out _previousPrivileges, out _))
        {
            throw AccessDenied(
                "SeLoadDriverPrivilege could not be enabled for the current process.",
                Marshal.GetLastWin32Error());
        }

        var adjustError = Marshal.GetLastWin32Error();
        if (adjustError != 0)
        {
            throw AccessDenied(
                adjustError == ErrorNotAllAssigned
                    ? "The current Windows token does not hold SeLoadDriverPrivilege; run elevated."
                    : "SeLoadDriverPrivilege was not granted to the current process.",
                adjustError);
        }

        _privilegeAdjusted = true;
    }

    private void SelectIntelRadio()
    {
        var findParams = new FindParams
        {
            Size = (uint)Marshal.SizeOf<FindParams>(),
        };

        _find = BluetoothFindFirstRadio(ref findParams, out var radio);
        if (_find == IntPtr.Zero)
        {
            var error = Marshal.GetLastWin32Error();
            if (error == ErrorAccessDenied)
                throw AccessDenied("The Bluetooth radio enumeration was denied.", error);
            throw new RadioException(
                RadioFailureReason.IntelDriverNotFound,
                "No Bluetooth radio was found.");
        }

        _radio = radio;
        var denied = false;

        while (_radio != IntPtr.Zero)
        {
            var info = new RadioData
            {
                Size = (uint)Marshal.SizeOf<RadioData>(),
            };
            var infoError = BluetoothGetRadioInfo(_radio, ref info);
            if (infoError == 0 && info.Manufacturer == IntelManufacturer)
                return;
            if (infoError == ErrorAccessDenied)
                denied = true;

            CloseHandle(_radio);
            _radio = IntPtr.Zero;

            if (!BluetoothFindNextRadio(_find, out radio))
                break;
            _radio = radio;
        }

        if (denied)
            throw AccessDenied("The Bluetooth radio information query was denied.", ErrorAccessDenied);
        throw new RadioException(
            RadioFailureReason.IntelDriverNotFound,
            "No Intel Bluetooth radio (manufacturer id 2) is installed.");
    }

    // ---- vendor command construction -------------------------------------

    private static byte[] Wrap(byte[] payload)
    {
        var wire = new byte[payload.Length + 13];
        wire[0] = 2;
        wire[5] = 1;
        wire[6] = (byte)(VendorOpcode & 0xFF);
        wire[7] = (byte)(VendorOpcode >> 8);
        wire[8] = (byte)payload.Length;
        Buffer.BlockCopy(payload, 0, wire, 9, payload.Length);
        Buffer.BlockCopy(
            new byte[] { 1, 2, (byte)(VendorOpcode & 0xFF), (byte)(VendorOpcode >> 8) },
            0,
            wire,
            9 + payload.Length,
            4);
        return wire;
    }

    internal static byte[] ModernParams(byte id, ushort intervalMinUnits, ushort intervalMaxUnits)
    {
        var value = new byte[28];
        value[0] = 0x36;
        value[1] = 0x20;
        value[2] = 25;
        value[3] = id;
        value[4] = (byte)EventProperties;
        value[5] = (byte)(EventProperties >> 8);
        value[6] = (byte)(intervalMinUnits & 0xFF);
        value[7] = (byte)(intervalMinUnits >> 8);
        value[8] = 0;
        value[9] = (byte)(intervalMaxUnits & 0xFF);
        value[10] = (byte)(intervalMaxUnits >> 8);
        value[11] = 0;
        value[12] = 7;
        value[23] = 1;
        value[25] = 1;
        return value;
    }

    private static byte[] ModernData(byte command, byte id, byte[] raw)
    {
        var value = new byte[38];
        value[0] = command;
        value[1] = 0x20;
        value[2] = (byte)(raw.Length + 4);
        value[3] = id;
        value[4] = 3;
        value[6] = (byte)raw.Length;
        Buffer.BlockCopy(raw, 0, value, 7, raw.Length);
        return value;
    }

    private static byte[] Enable(byte id, bool on)
        => new byte[] { 0x39, 0x20, 6, (byte)(on ? 1 : 0), 1, id, 0, 0, 0 };

    private static byte[] Remove(byte id)
        => new byte[] { 0x3C, 0x20, 1, id };

    // ---- IOCTL transport / response decoding ----------------------------

    /// <summary>
    /// Disables then removes one advertising instance, ignoring stale/unknown
    /// identifier statuses. Only a Win32 ERROR_ACCESS_DENIED escapes.
    /// </summary>
    private void TryReclaimAdvertisingInstance(byte id)
    {
        TrySendCleanupCommand(Enable(id, false));
        TrySendCleanupCommand(Remove(id));
    }

    private void TrySendCleanupCommand(byte[] payload)
    {
        try
        {
            var request = Wrap(payload);
            var response = new byte[255];

            var ok = DeviceIoControl(
                _radio,
                VendorIoctl,
                request,
                (uint)request.Length,
                response,
                (uint)response.Length,
                out var returned,
                IntPtr.Zero);

            if (!ok)
            {
                var error = Marshal.GetLastWin32Error();
                if (error == ErrorAccessDenied)
                {
                    throw AccessDenied(
                        "The Bluetooth vendor IOCTL was denied.", error);
                }

                // Command Disallowed / invalid handle: nothing to reclaim.
                return;
            }

            if (returned > (uint)response.Length)
                return;

            // Controller status is deliberately ignored here (0x42 unknown id,
            // etc.); the following real start will report a hard failure.
            _ = TryDecodeResponse(response.AsSpan(0, (int)returned), out _);
        }
        catch (RadioException ex) when (ex.Reason == RadioFailureReason.AccessDenied)
        {
            throw;
        }
        catch
        {
            // A single best-effort reclaim failure must not block startup.
        }
    }

    private void Send(byte[] payload)
    {
        var request = Wrap(payload);
        var response = new byte[255];

        var ok = DeviceIoControl(
            _radio,
            VendorIoctl,
            request,
            (uint)request.Length,
            response,
            (uint)response.Length,
            out var returned,
            IntPtr.Zero);

        if (!ok)
        {
            var error = Marshal.GetLastWin32Error();
            if (error == ErrorAccessDenied)
                throw AccessDenied("The Bluetooth vendor IOCTL was denied.", error);
            throw new RadioException(
                RadioFailureReason.IoctlFailed,
                $"DeviceIoControl(0x{VendorIoctl:x6}) failed (Win32 error {error}).",
                error);
        }

        if (returned > (uint)response.Length)
        {
            throw new RadioException(
                RadioFailureReason.IoctlFailed,
                "The Bluetooth driver returned an invalid response length.");
        }

        if (!TryDecodeResponse(
                response.AsSpan(0, (int)returned),
                out var controllerStatus))
        {
            throw new RadioException(
                RadioFailureReason.IoctlFailed,
                $"The Bluetooth driver returned an unrecognized response to vendor command 0x{payload[0]:x2}.");
        }

        if (controllerStatus != 0)
        {
            throw new RadioException(
                RadioFailureReason.IoctlFailed,
                $"The Bluetooth controller rejected vendor command 0x{payload[0]:x2} (status 0x{controllerStatus:x2}).");
        }
    }

    private static bool TryCompleteEvent(
        ReadOnlySpan<byte> data,
        int start,
        int end,
        ushort opcode,
        out int status)
    {
        status = 0;
        if (start < 0 || start + 6 > end || end > data.Length)
            return false;
        if (data[start] != 0x0E || data[start + 1] < 4)
            return false;
        if (start + 2 + data[start + 1] != end)
            return false;
        if (data[start + 3] != (byte)opcode || data[start + 4] != (byte)(opcode >> 8))
            return false;

        status = data[start + 5];
        return true;
    }

    /// <summary>
    /// Accepts either the raw HCI event returned by this machine's Intel driver
    /// or the Windows vendor-event notification envelope, then unwraps the
    /// nested modern-control completion event (0x2036/37/38/39/3C).
    /// </summary>
    private static bool TryDecodeResponse(ReadOnlySpan<byte> response, out int controllerStatus)
    {
        controllerStatus = 0;
        var start = 0;
        var end = response.Length;

        if (!TryCompleteEvent(response, 0, end, VendorOpcode, out var outerStatus))
        {
            if (response.Length < 18)
                return false;

            var size = BitConverter.ToUInt32(response.Slice(8, 4));
            if (size < 6 || size > (uint)(response.Length - 12))
                return false;

            start = 12;
            end = start + (int)size;
            if (!TryCompleteEvent(response, start, end, VendorOpcode, out outerStatus))
                return false;
        }

        if (outerStatus != 0)
        {
            controllerStatus = outerStatus;
            return true;
        }

        var nested = start + 6;
        if (nested + 6 > end)
            return false;

        var innerOpcode = (ushort)(response[nested + 3] | response[nested + 4] << 8);
        if (innerOpcode is not (0x2036 or 0x2037 or 0x2038 or 0x2039 or 0x203C))
            return false;

        if (!TryCompleteEvent(response, nested, end, innerOpcode, out var innerStatus))
            return false;

        controllerStatus = innerStatus;
        return true;
    }

    // ---- teardown --------------------------------------------------------

    private void CleanupLocked()
    {
        if (_radio != IntPtr.Zero)
        {
            foreach (var id in _ownedInstances)
            {
                var disabled = false;
                try
                {
                    Send(Enable(id, false));
                    disabled = true;
                }
                catch
                {
                    // Keep closing the handles even if the controller is gone.
                }

                if (disabled)
                {
                    try
                    {
                        Send(Remove(id));
                    }
                    catch
                    {
                        // Best effort: the instance is already disabled.
                    }
                }
            }

            CloseHandle(_radio);
            _radio = IntPtr.Zero;
        }

        if (_find != IntPtr.Zero)
        {
            BluetoothFindRadioClose(_find);
            _find = IntPtr.Zero;
        }

        if (_privilegeAdjusted && _token != IntPtr.Zero)
        {
            try
            {
                var restore = _previousPrivileges;
                AdjustTokenPrivileges(
                    _token,
                    false,
                    ref restore,
                    (uint)Marshal.SizeOf<TokenPrivileges>(),
                    out _,
                    out _);
            }
            catch
            {
                // Best effort; the token handle is closed below regardless.
            }
            _privilegeAdjusted = false;
        }

        if (_token != IntPtr.Zero)
        {
            CloseHandle(_token);
            _token = IntPtr.Zero;
        }

        _previousPrivileges = default;
        _ownedInstances.Clear();
        _started = false;
    }

    private static RadioException AccessDenied(string message, int error)
        => new(RadioFailureReason.AccessDenied, message, error);

    // ---- Win32 interop ---------------------------------------------------

    [StructLayout(LayoutKind.Sequential)]
    private struct FindParams
    {
        public uint Size;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RadioData
    {
        public uint Size;
        public ulong Address;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 248)]
        public string Name;
        public uint DeviceClass;
        public ushort Subversion;
        public ushort Manufacturer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public Luid Luid;
        public uint Attributes;
    }

    [DllImport("BluetoothApis.dll", SetLastError = true)]
    private static extern IntPtr BluetoothFindFirstRadio(ref FindParams findParams, out IntPtr radio);

    [DllImport("BluetoothApis.dll", SetLastError = true)]
    private static extern bool BluetoothFindNextRadio(IntPtr find, out IntPtr radio);

    [DllImport("BluetoothApis.dll", SetLastError = true)]
    private static extern bool BluetoothFindRadioClose(IntPtr find);

    [DllImport("BluetoothApis.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint BluetoothGetRadioInfo(IntPtr radio, ref RadioData info);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        IntPtr handle,
        uint code,
        [In] byte[] input,
        uint inputSize,
        [Out] byte[] output,
        uint outputSize,
        out uint returned,
        IntPtr overlapped);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out Luid value);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr token,
        bool disableAll,
        ref TokenPrivileges state,
        uint size,
        out TokenPrivileges previous,
        out uint returned);
}
