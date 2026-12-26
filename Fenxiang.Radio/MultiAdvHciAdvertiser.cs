using System.Diagnostics;
using System.Runtime.InteropServices;
using Fenxiang.Core.Protocol;

namespace Fenxiang.Radio;

/// <summary>
/// Universal BLE multi-advertising HCI backend using the standard AOSP/Google
/// vendor extension (<c>0xFD53</c> capabilities + <c>0xFD54</c>
/// <c>LE_Multi_Advt_Command</c>) over Microsoft's standard
/// <c>IOCTL_BTH_HCI_VENDOR_COMMAND</c> (<c>0x410050</c>).
///
/// Works across non-Intel Bluetooth 5.x adapters whose firmware implements
/// <c>0xFD53</c>/<c>0xFD54</c> (including MediaTek MT7922/RZ616, Realtek,
/// Qualcomm, and Broadcom), allowing full raw AD sections (<c>0xFF</c> +
/// <c>0x16</c>) to be broadcast without Windows WinRT AD-type restrictions.
/// </summary>
public sealed class MultiAdvHciAdvertiser : IBleAdvertiser
{
    private const uint VendorIoctl = 0x410050;
    private const ushort OpcodeVendorCaps = 0xFD53;
    private const ushort OpcodeMultiAdv = 0xFD54;

    private const byte SubcmdSetParams = 0x01;
    private const byte SubcmdSetAdvData = 0x02;
    private const byte SubcmdSetScanResp = 0x03;
    private const byte SubcmdSetEnable = 0x05;

    // Advertising interval units are 0.625 ms each. Cadence is mode-dependent:
    //   passive background receive: 100 ms .. 150 ms
    //   active wake transmit:       30 ms .. 50 ms
    private const ushort PassiveIntervalMinUnits = 160; // 100 ms
    private const ushort PassiveIntervalMaxUnits = 240; // 150 ms
    private const ushort ActiveWakeIntervalMinUnits = 48; // 30 ms
    private const ushort ActiveWakeIntervalMaxUnits = 80; // 50 ms
    private const byte AdvTypeConnectableScannableUndirected = 0x00; // ADV_IND
    private const byte OwnAddressTypePublic = 0x00;
    private const byte AllAdvChannels = 0x07;
    private const byte FilterAllowAny = 0x00;
    private const byte TxPowerZeroDbm = 0x00;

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
    private ushort _manufacturerId;
    private ulong _radioAddress;
    private bool _started;
    private bool _disposed;

    public string BackendName => "multi_adv_hci";

    public bool IsRunning
    {
        get
        {
            lock (_sync)
                return _started;
        }
    }

    public void Start(BleAdvertisementConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        ValidateConfig(config);

        lock (_sync)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(MultiAdvHciAdvertiser));
            if (_started)
                throw new InvalidOperationException("Multi-adv HCI advertising is already running.");

            try
            {
                EnableLoadDriverPrivilege();
                SelectMultiAdvCapableRadio(requiredInstances: config.Instances.Count);

                // Interval is mode-dependent: passive background receive uses a
                // 100..150 ms cadence, active wake transmit uses 30..50 ms.
                var (intervalMinUnits, intervalMaxUnits) = config.ActiveWake
                    ? (ActiveWakeIntervalMinUnits, ActiveWakeIntervalMaxUnits)
                    : (PassiveIntervalMinUnits, PassiveIntervalMaxUnits);

                foreach (var instance in config.Instances)
                {
                    var id = checked((byte)instance.InstanceId);

                    // Best-effort reclaim in case a prior run left the slot enabled.
                    TrySendVendor(OpcodeMultiAdv, BuildEnablePayload(id, enable: false), out _);

                    SendMultiAdv(
                        BuildSetParamsPayload(id, _radioAddress, intervalMinUnits, intervalMaxUnits),
                        "set_params");
                    SendMultiAdv(BuildSetDataPayload(SubcmdSetAdvData, id, instance.Advertising), "set_adv_data");

                    if (instance.ScanResponse.Length > 0)
                    {
                        SendMultiAdv(
                            BuildSetDataPayload(SubcmdSetScanResp, id, instance.ScanResponse),
                            "set_scan_rsp");
                    }

                    SendMultiAdv(BuildEnablePayload(id, enable: true), "set_enable");
                    _ownedInstances.Add(id);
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
            CleanupLocked();
            _disposed = true;
        }
    }

    // ---- payload builders (AOSP LE_Multi_Advt_Command 0xFD54) ------------

    internal static byte[] BuildSetParamsPayload(
        byte instanceId,
        ulong publicAddress,
        ushort intervalMinUnits = PassiveIntervalMinUnits,
        ushort intervalMaxUnits = PassiveIntervalMaxUnits)
    {
        var p = new byte[24];
        p[0] = SubcmdSetParams;
        p[1] = (byte)(intervalMinUnits & 0xFF);
        p[2] = (byte)(intervalMinUnits >> 8);
        p[3] = (byte)(intervalMaxUnits & 0xFF);
        p[4] = (byte)(intervalMaxUnits >> 8);
        p[5] = AdvTypeConnectableScannableUndirected;
        p[6] = OwnAddressTypePublic;
        for (var i = 0; i < 6; i++)
            p[7 + i] = (byte)((publicAddress >> (i * 8)) & 0xFF);
        p[13] = 0x00; // Direct_Address_Type
        // p[14..19] = 0 (Direct_Address)
        p[20] = AllAdvChannels;
        p[21] = FilterAllowAny;
        p[22] = instanceId;
        p[23] = TxPowerZeroDbm;
        return p;
    }

    internal static byte[] BuildSetDataPayload(byte subcmd, byte instanceId, ReadOnlySpan<byte> data)
    {
        if (data.Length > BleAdvertisementBuilder.BleLegacyMaxPayload)
            throw new ArgumentException("BLE advertising payload exceeds 31 bytes.", nameof(data));

        var p = new byte[34];
        p[0] = subcmd;
        p[1] = (byte)data.Length;
        data.CopyTo(p.AsSpan(2));
        p[33] = instanceId;
        return p;
    }

    internal static byte[] BuildEnablePayload(byte instanceId, bool enable)
        => new byte[] { SubcmdSetEnable, enable ? (byte)1 : (byte)0, instanceId };

    // ---- radio discovery & capability check ------------------------------

    private void SelectMultiAdvCapableRadio(int requiredInstances)
    {
        var findParams = new FindParams { Size = (uint)Marshal.SizeOf<FindParams>() };
        _find = BluetoothFindFirstRadio(ref findParams, out var radio);
        if (_find == IntPtr.Zero)
        {
            var err = Marshal.GetLastWin32Error();
            if (err == ErrorAccessDenied)
                throw new RadioException(RadioFailureReason.AccessDenied, "Bluetooth radio enumeration denied.", err);
            throw new RadioException(RadioFailureReason.BluetoothUnavailable, "No Bluetooth radio found.", err);
        }

        _radio = radio;
        while (_radio != IntPtr.Zero)
        {
            var info = new RadioData { Size = (uint)Marshal.SizeOf<RadioData>() };
            if (BluetoothGetRadioInfo(_radio, ref info) == 0)
            {
                _manufacturerId = info.Manufacturer;
                _radioAddress = info.Address;

                if (TryQueryMaxAdvtInstances(out var maxInstances) && maxInstances >= requiredInstances)
                    return;
            }

            CloseHandle(_radio);
            _radio = IntPtr.Zero;

            if (!BluetoothFindNextRadio(_find, out radio))
                break;
            _radio = radio;
        }

        throw new RadioException(
            RadioFailureReason.IoctlFailed,
            "No Bluetooth radio reporting 0xFD53 multi-advertising support was found.");
    }

    private bool TryQueryMaxAdvtInstances(out int maxInstances)
    {
        maxInstances = 0;
        if (!TrySendVendor(OpcodeVendorCaps, Array.Empty<byte>(), out var response))
            return false;

        if (response.Length >= 7 &&
            response[0] == 0x0E &&
            response[3] == (byte)(OpcodeVendorCaps & 0xFF) &&
            response[4] == (byte)(OpcodeVendorCaps >> 8) &&
            response[5] == 0x00)
        {
            maxInstances = response[6];
            return maxInstances > 0;
        }

        return false;
    }

    private void SendMultiAdv(byte[] payload, string step)
    {
        if (!TrySendVendor(OpcodeMultiAdv, payload, out var response, out var win32Err))
        {
            if (win32Err == ErrorAccessDenied)
                throw new RadioException(RadioFailureReason.AccessDenied, "Vendor IOCTL access denied.", win32Err);
            throw new RadioException(
                RadioFailureReason.IoctlFailed,
                $"Multi-adv HCI {step} IOCTL failed (win32={win32Err}).",
                win32Err);
        }

        if (response.Length < 6 ||
            response[0] != 0x0E ||
            response[3] != (byte)(OpcodeMultiAdv & 0xFF) ||
            response[4] != (byte)(OpcodeMultiAdv >> 8))
        {
            throw new RadioException(
                RadioFailureReason.IoctlFailed,
                $"Multi-adv HCI {step} returned an unrecognized event.");
        }

        if (response[5] != 0x00)
        {
            throw new RadioException(
                RadioFailureReason.IoctlFailed,
                $"Multi-adv HCI {step} rejected by controller (status=0x{response[5]:X2}).");
        }
    }

    private bool TrySendVendor(ushort opcode, byte[] payload, out byte[] response)
        => TrySendVendor(opcode, payload, out response, out _);

    private bool TrySendVendor(ushort opcode, byte[] payload, out byte[] response, out int win32Error)
    {
        response = Array.Empty<byte>();
        win32Error = 0;

        var wire = new byte[payload.Length + 13];
        wire[0] = (byte)(_manufacturerId & 0xFF);
        wire[1] = (byte)(_manufacturerId >> 8);
        wire[5] = 1; // MatchAnySinglePattern
        wire[6] = (byte)(opcode & 0xFF);
        wire[7] = (byte)(opcode >> 8);
        wire[8] = (byte)payload.Length;
        if (payload.Length > 0)
            Buffer.BlockCopy(payload, 0, wire, 9, payload.Length);
        wire[9 + payload.Length + 0] = 1;
        wire[9 + payload.Length + 1] = 2;
        wire[9 + payload.Length + 2] = (byte)(opcode & 0xFF);
        wire[9 + payload.Length + 3] = (byte)(opcode >> 8);

        var buffer = new byte[255];
        var ok = DeviceIoControl(
            _radio,
            VendorIoctl,
            wire,
            (uint)wire.Length,
            buffer,
            (uint)buffer.Length,
            out var returned,
            IntPtr.Zero);

        if (!ok)
        {
            win32Error = Marshal.GetLastWin32Error();
            return false;
        }

        var len = (int)Math.Min(returned, (uint)buffer.Length);
        response = new byte[len];
        Buffer.BlockCopy(buffer, 0, response, 0, len);
        return true;
    }

    private static void ValidateConfig(BleAdvertisementConfig config)
    {
        if (config.Instances is null || config.Instances.Count == 0)
            throw new ArgumentException("At least one advertising instance is required.", nameof(config));

        foreach (var inst in config.Instances)
        {
            if (inst is null)
                throw new ArgumentException("Advertising instance cannot be null.", nameof(config));
            if (inst.InstanceId is < 1 or > 254)
                throw new ArgumentException("Advertising instance id must be in 1..254.", nameof(config));
            if (inst.Advertising is null || inst.Advertising.Length == 0 ||
                inst.Advertising.Length > BleAdvertisementBuilder.BleLegacyMaxPayload)
            {
                throw new ArgumentException("Advertising payload length must be 1..31 bytes.", nameof(config));
            }
            if (inst.ScanResponse is null ||
                inst.ScanResponse.Length > BleAdvertisementBuilder.BleLegacyMaxPayload)
            {
                throw new ArgumentException("Scan response payload length must be 0..31 bytes.", nameof(config));
            }
        }
    }

    private void EnableLoadDriverPrivilege()
    {
        if (!OpenProcessToken(
                Process.GetCurrentProcess().Handle,
                TokenAdjustPrivileges | TokenQuery,
                out _token))
        {
            throw new RadioException(
                RadioFailureReason.AccessDenied,
                "Unable to open process token for SeLoadDriverPrivilege.",
                Marshal.GetLastWin32Error());
        }

        if (!LookupPrivilegeValue(null, "SeLoadDriverPrivilege", out var luid))
        {
            throw new RadioException(
                RadioFailureReason.AccessDenied,
                "Unable to look up SeLoadDriverPrivilege.",
                Marshal.GetLastWin32Error());
        }

        var desired = new TokenPrivileges
        {
            PrivilegeCount = 1,
            Luid = luid,
            Attributes = SePrivilegeEnabled,
        };

        if (!AdjustTokenPrivileges(
                _token,
                false,
                ref desired,
                (uint)Marshal.SizeOf<TokenPrivileges>(),
                out _previousPrivileges,
                out _))
        {
            throw new RadioException(
                RadioFailureReason.AccessDenied,
                "Unable to adjust SeLoadDriverPrivilege.",
                Marshal.GetLastWin32Error());
        }

        var err = Marshal.GetLastWin32Error();
        if (err == ErrorNotAllAssigned)
        {
            throw new RadioException(
                RadioFailureReason.AccessDenied,
                "SeLoadDriverPrivilege is not held by this process.",
                ErrorAccessDenied);
        }

        _privilegeAdjusted = true;
    }

    private void CleanupLocked()
    {
        if (_radio != IntPtr.Zero)
        {
            foreach (var id in _ownedInstances)
            {
                try
                {
                    TrySendVendor(OpcodeMultiAdv, BuildEnablePayload(id, enable: false), out _);
                }
                catch
                {
                    // Best effort during shutdown.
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
                    _token, false, ref restore,
                    (uint)Marshal.SizeOf<TokenPrivileges>(), out _, out _);
            }
            catch { }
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

    [StructLayout(LayoutKind.Sequential)]
    private struct FindParams { public uint Size; }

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
    private struct Luid { public uint LowPart; public int HighPart; }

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
        IntPtr handle, uint code, [In] byte[] input, uint inputSize,
        [Out] byte[] output, uint outputSize, out uint returned, IntPtr overlapped);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out Luid value);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr token, bool disableAll, ref TokenPrivileges state, uint size,
        out TokenPrivileges previous, out uint returned);
}
