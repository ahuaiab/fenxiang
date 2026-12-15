using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace Fenxiang.Radio;

/// <summary>
/// Safe, strictly read-only probe of local Bluetooth radios via standard
/// <c>IOCTL_BTH_HCI_VENDOR_COMMAND</c> (<c>0x410050</c>). Never modifies radio
/// state and never records Bluetooth addresses or names.
/// </summary>
public static class BluetoothVendorProbe
{
    private const uint VendorIoctl = 0x410050;
    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint SePrivilegeEnabled = 0x0002;

    // Strictly read-only vendor capability opcodes.
    private const ushort OpcodeAndroidVendorCaps = 0xFD53; // LE_Get_Vendor_Capabilities
    private const ushort OpcodeMsftExtension = 0xFC1E;     // MSFT Read Supported Features (subcmd 0x00)

    public static string RunReadOnlyProbe()
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== Fenxiang Read-Only Bluetooth Vendor Probe ===");

        IntPtr token = IntPtr.Zero;
        TokenPrivileges prevPriv = default;
        bool privAdjusted = false;
        IntPtr find = IntPtr.Zero;

        try
        {
            if (TryEnableLoadDriverPrivilege(out token, out prevPriv))
            {
                privAdjusted = true;
                sb.AppendLine("SeLoadDriverPrivilege: enabled");
            }
            else
            {
                sb.AppendLine($"SeLoadDriverPrivilege: failed (win32={Marshal.GetLastWin32Error()})");
            }

            var findParams = new FindParams { Size = (uint)Marshal.SizeOf<FindParams>() };
            find = BluetoothFindFirstRadio(ref findParams, out var radio);
            if (find == IntPtr.Zero)
            {
                sb.AppendLine($"Radios: none found (win32={Marshal.GetLastWin32Error()})");
                return sb.ToString();
            }

            var index = 0;
            while (radio != IntPtr.Zero)
            {
                try
                {
                    var info = new RadioData { Size = (uint)Marshal.SizeOf<RadioData>() };
                    var infoErr = BluetoothGetRadioInfo(radio, ref info);
                    sb.AppendLine($"--- Radio #{index} ---");
                    if (infoErr != 0)
                    {
                        sb.AppendLine($"  BluetoothGetRadioInfo failed (win32={infoErr})");
                    }
                    else
                    {
                        sb.AppendLine($"  ManufacturerId: 0x{info.Manufacturer:X4} ({info.Manufacturer})");
                        sb.AppendLine($"  LmpSubversion:  0x{info.Subversion:X4}");

                        // Probe 1: Read-only 0xFD53 (LE_Get_Vendor_Capabilities, 0 bytes)
                        ProbeOpcode(sb, radio, info.Manufacturer, OpcodeAndroidVendorCaps, Array.Empty<byte>(), "0xFD53 (Android Vendor Caps)");

                        // Probe 2: Read-only 0xFC1E subcmd 0x00 (MSFT Read Supported Features)
                        ProbeOpcode(sb, radio, info.Manufacturer, OpcodeMsftExtension, new byte[] { 0x00 }, "0xFC1E/00 (MSFT Features)");
                    }
                }
                finally
                {
                    CloseHandle(radio);
                }

                index++;
                if (!BluetoothFindNextRadio(find, out radio))
                    break;
            }
        }
        finally
        {
            if (find != IntPtr.Zero)
                BluetoothFindRadioClose(find);

            if (privAdjusted && token != IntPtr.Zero)
            {
                try
                {
                    AdjustTokenPrivileges(
                        token, false, ref prevPriv,
                        (uint)Marshal.SizeOf<TokenPrivileges>(), out _, out _);
                }
                catch { }
            }

            if (token != IntPtr.Zero)
                CloseHandle(token);
        }

        return sb.ToString();
    }

    private static void ProbeOpcode(
        StringBuilder sb,
        IntPtr radio,
        ushort manufacturerId,
        ushort opcode,
        byte[] payload,
        string label)
    {
        var wire = new byte[payload.Length + 13];
        wire[0] = (byte)(manufacturerId & 0xFF);
        wire[1] = (byte)(manufacturerId >> 8);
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

        var response = new byte[255];
        var ok = DeviceIoControl(
            radio,
            VendorIoctl,
            wire,
            (uint)wire.Length,
            response,
            (uint)response.Length,
            out var returned,
            IntPtr.Zero);

        if (!ok)
        {
            sb.AppendLine($"  {label}: IOCTL_FAILED (win32={Marshal.GetLastWin32Error()})");
            return;
        }

        var len = (int)Math.Min(returned, (uint)response.Length);
        var hex = Convert.ToHexString(response, 0, len);
        sb.AppendLine($"  {label}: OK len={len} hex={hex}");

        // Parse standard HCI Command Complete (0x0E, paramLen, numPkts, opLo, opHi, status, ...)
        if (opcode == OpcodeAndroidVendorCaps && len >= 7 && response[0] == 0x0E)
        {
            var status = response[5];
            var maxAdvt = response[6];
            sb.AppendLine($"    -> status=0x{status:X2}, max_advt_instances={maxAdvt}");
        }
    }

    private static bool TryEnableLoadDriverPrivilege(out IntPtr token, out TokenPrivileges previous)
    {
        token = IntPtr.Zero;
        previous = default;

        if (!OpenProcessToken(Process.GetCurrentProcess().Handle, TokenAdjustPrivileges | TokenQuery, out token))
            return false;

        if (!LookupPrivilegeValue(null, "SeLoadDriverPrivilege", out var luid))
            return false;

        var desired = new TokenPrivileges
        {
            PrivilegeCount = 1,
            Luid = luid,
            Attributes = SePrivilegeEnabled,
        };

        if (!AdjustTokenPrivileges(token, false, ref desired, (uint)Marshal.SizeOf<TokenPrivileges>(), out previous, out _))
            return false;

        return Marshal.GetLastWin32Error() == 0;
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
