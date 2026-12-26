using System.Text;

namespace Fenxiang.Core.Config;

/// <summary>
/// User-facing configuration for Fenxiang.
///
/// All defaults are safe for a fresh install and contain no proprietary key
/// material (no vendor key content and no 16-byte seed constant). Users
/// import their own external share.key; this object only remembers a path.
/// </summary>
public sealed class AppConfig
{
    /// <summary>Default peer policy: accept any device, no pinned public key (D-017).</summary>
    public const string OpenPeerPolicy = "open";

    /// <summary>Maximum UTF-8 byte length used when deriving the default BLE device name.</summary>
    public const int MaxDeviceNameUtf8Bytes = 24;

    /// <summary>
    /// Directory where inbound files are saved.
    /// Default: <c>%USERPROFILE%\Downloads\Fenxiang</c>.
    /// </summary>
    public string SaveDirectory { get; set; } = DefaultSaveDirectory();

    /// <summary>
    /// BLE device name.
    /// Default: a sanitized, length-limited <see cref="Environment.MachineName"/>.
    /// </summary>
    public string DeviceName { get; set; } = DefaultDeviceName();

    /// <summary>Whether the app registers itself to start with Windows. Default <c>false</c>.</summary>
    public bool AutoStart { get; set; }

    /// <summary>
    /// Optional path to a user-imported external share.key. <c>null</c> until the
    /// user imports one; never bundled with the public build.
    /// </summary>
    public string? Auth3KeyPath { get; set; }

    /// <summary>
    /// Peer trust policy. Default <c>"open"</c>: generic multi-device, no pinned
    /// public key (D-017).
    /// </summary>
    public string PeerPolicy { get; set; } = OpenPeerPolicy;

    /// <summary>
    /// Automatically accept every inbound share the original protocol allows
    /// (D-001). Default <c>true</c>; there is no per-transfer confirm button.
    /// </summary>
    public bool AutoAcceptInbound { get; set; } = true;

    /// <summary>
    /// 默认 <c>false</c>：BLE 与 5684 局域网双通道并行，确保跨网段 / AP 隔离 /
    /// 无同 Wi-Fi 等任意环境下只要有蓝牙即可发现和收发；设为 <c>true</c> 时才在
    /// 物理局域网在线期间暂停被动蓝牙广播。
    /// </summary>
    public bool SingleBroadcastPreferLan { get; set; } = false;

    /// <summary>
    /// Whether the Explorer file context menu "发送" is registered.
    /// Default <c>true</c>.
    /// </summary>
    public bool ShellContextMenu { get; set; } = true;

    /// <summary>
    /// Optional normalized version string (e.g. "0.3.3") that the user chose to
    /// skip during automatic update checks. Manual checks still surface it.
    /// </summary>
    public string? SkippedUpdateVersion { get; set; }

    /// <summary>Default save directory rooted at the current user's profile.</summary>
    public static string DefaultSaveDirectory()
        => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Downloads",
            "Fenxiang");

    /// <summary>Default device name derived from, and sanitized out of, the machine name.</summary>
    public static string DefaultDeviceName()
        => SanitizeDeviceName(Environment.MachineName);

    /// <summary>
    /// Cleans a candidate device name:
    /// <list type="bullet">
    /// <item>removes control characters,</item>
    /// <item>trims and collapses internal whitespace,</item>
    /// <item>truncates to <paramref name="maxUtf8Bytes"/> UTF-8 bytes at a code-point boundary,</item>
    /// <item>never returns an empty string.</item>
    /// </list>
    /// </summary>
    public static string SanitizeDeviceName(string? raw, int maxUtf8Bytes = MaxDeviceNameUtf8Bytes)
    {
        if (maxUtf8Bytes <= 0)
            maxUtf8Bytes = MaxDeviceNameUtf8Bytes;

        if (string.IsNullOrWhiteSpace(raw))
            return "Fenxiang";

        var builder = new StringBuilder(raw.Length);
        foreach (var ch in raw)
        {
            if (!char.IsControl(ch))
                builder.Append(ch);
        }

        var cleaned = builder.ToString().Trim();
        var parts = cleaned.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        cleaned = string.Join(' ', parts);
        if (cleaned.Length == 0)
            return "Fenxiang";

        // Truncate on a rune boundary so the resulting UTF-8 stays valid.
        var truncated = new StringBuilder(cleaned.Length);
        var usedBytes = 0;
        foreach (var rune in cleaned.EnumerateRunes())
        {
            var runeText = rune.ToString();
            var runeBytes = Encoding.UTF8.GetByteCount(runeText);
            if (usedBytes + runeBytes > maxUtf8Bytes)
                break;
            truncated.Append(runeText);
            usedBytes += runeBytes;
        }

        var result = truncated.ToString().Trim();
        return result.Length == 0 ? "Fenxiang" : result;
    }

    /// <summary>Shallow copy (all members are immutable value/string types).</summary>
    public AppConfig Clone() => (AppConfig)MemberwiseClone();
}
