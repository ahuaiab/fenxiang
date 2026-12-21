using Windows.Networking.Connectivity;

namespace Fenxiang.Radio;

/// <summary>
/// WinRT-backed WWAN/cellular adapter identification used by
/// <c>Fenxiang.Core.StarRiver.NetworkFilter.ExcludedAdapterIdsProvider</c>.
/// Kept in <c>Fenxiang.Radio</c> so the pure <c>net8.0</c> Core project never
/// references the Windows WinRT projection.
/// </summary>
public static class WindowsNetworkProfileHelper
{
    /// <summary>
    /// Best-effort enumeration of the network adapter GUIDs that back an active
    /// WWAN/cellular connection profile. Returns an empty set on any failure.
    /// </summary>
    public static IReadOnlySet<Guid> GetWwanAdapterIds()
    {
        var ids = new HashSet<Guid>();
        try
        {
            foreach (var profile in NetworkInformation.GetConnectionProfiles())
            {
                if (profile is null)
                    continue;

                try
                {
                    if (!IsWwanProfile(profile))
                        continue;

                    var adapterId = profile.NetworkAdapter?.NetworkAdapterId ?? Guid.Empty;
                    if (adapterId == Guid.Empty)
                        continue;

                    ids.Add(adapterId);
                }
                catch
                {
                    // A single profile must not abort the whole enumeration.
                }
            }
        }
        catch
        {
            // Best effort: WinRT availability is never fatal.
        }

        return ids;
    }

    /// <summary>
    /// True when <paramref name="profile"/> is a WWAN connection profile or its
    /// adapter reports a WWANPP/WWANPP2 IANA interface type. Returns
    /// <c>false</c> on any WinRT failure.
    /// </summary>
    internal static bool IsWwanProfile(ConnectionProfile profile)
    {
        try
        {
            if (profile.IsWwanConnectionProfile)
                return true;

            uint? ianaType = profile.NetworkAdapter?.IanaInterfaceType;
            return ianaType is 243 or 244;
        }
        catch
        {
            return false;
        }
    }
}
