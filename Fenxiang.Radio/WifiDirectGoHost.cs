using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Windows.Devices.WiFiDirect;
using Windows.Networking.Connectivity;
using Windows.Networking.NetworkOperators;

namespace Fenxiang.Radio;

/// <summary>
/// Starts a Group Owner entirely in memory using a WinRT Wi-Fi Direct autonomous
/// Group Owner advertisement and waits for the virtual adapter that owns
/// <c>192.168.137.1</c>.
///
/// Credentials are generated locally, written to the advertisement, then read
/// back after the interface appears. They are never logged;
/// <see cref="WifiDirectGoCredentials.ToString"/> redacts them.
/// </summary>
public sealed class WifiDirectGoHost : IDisposable
{
    private const string GoIpv4 = "192.168.137.1";
    private const int GoChannel = 149;
    private const int PollIntervalMilliseconds = 100;
    private const int StopWaitMilliseconds = 2000;
    private const int TetheringFallbackDelayMilliseconds = 1200;
    private const int PassphraseLength = 8;
    private const string PassphraseAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    private static readonly IPAddress GoAddress = IPAddress.Parse(GoIpv4);

    private readonly object _sync = new();

    private WiFiDirectAdvertisementPublisher? _publisher;
    private NetworkOperatorTetheringManager? _tetheringManager;
    private string? _tetheringOriginalSsid;
    private string? _tetheringOriginalPassphrase;
    private TetheringWiFiBand _tetheringOriginalBand;
    private bool _tetheringStartRequested;
    private CancellationTokenSource? _lifetime;
    private bool _startAttempted;
    private bool _starting;
    private bool _running;
    private bool _stopping;
    private bool _disposed;
    private string? _publisherError;
    private string _activeBackend = "none";

    /// <summary>True after <see cref="StartAsync"/> returned credentials.</summary>
    public bool IsRunning
    {
        get
        {
            lock (_sync)
                return _running;
        }
    }

    /// <summary>
    /// Backend that produced the active credentials: <c>"none"</c> before start
    /// and after <see cref="Stop"/>, or <c>"wifidirect_legacy"</c> while the
    /// Wi-Fi Direct advertisement is running.
    /// </summary>
    public string ActiveBackend
    {
        get
        {
            lock (_sync)
                return _activeBackend;
        }
    }

    /// <summary>
    /// Starts the autonomous Wi-Fi Direct GO advertisement and polls for the
    /// <c>192.168.137.1</c> interface. On timeout, cancellation, or publisher
    /// abort, the advertisement is stopped before the exception escapes.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">When <paramref name="timeout"/> is not positive.</exception>
    /// <exception cref="ObjectDisposedException">When this instance was disposed.</exception>
    /// <exception cref="InvalidOperationException">When already running.</exception>
    /// <exception cref="RadioException">
    /// <see cref="RadioFailureReason.Timeout"/> or
    /// <see cref="RadioFailureReason.WifiDirectFailed"/>.
    /// </exception>
    /// <exception cref="OperationCanceledException">When <paramref name="ct"/> is cancelled.</exception>
    public async Task<WifiDirectGoCredentials> StartAsync(
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout), "Start-up timeout must be positive.");
        ct.ThrowIfCancellationRequested();

        CancellationTokenSource lifetime;
        CancellationTokenSource linked;

        lock (_sync)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(WifiDirectGoHost));
            if (_publisher is not null || _starting)
                throw new InvalidOperationException("The Wi-Fi Direct GO host is already running.");

            lifetime = new CancellationTokenSource();
            linked = CancellationTokenSource.CreateLinkedTokenSource(ct, lifetime.Token);

            _lifetime = lifetime;
            _publisherError = null;
            _running = false;
            _stopping = false;
            _startAttempted = false;
            _tetheringStartRequested = false;
            _starting = true;
            _activeBackend = "none";
        }

        try
        {
            if (!IsExternalWifiConnected())
            {
                var tetheringBudget = TimeSpan.FromTicks(timeout.Ticks / 2);
                if (tetheringBudget > TimeSpan.FromSeconds(8))
                    tetheringBudget = TimeSpan.FromSeconds(8);
                if (tetheringBudget < TimeSpan.FromSeconds(2))
                    tetheringBudget = TimeSpan.FromSeconds(2);

                WifiDirectGoCredentials? tetheringCredentials =
                    await TryStartTethering5GHzAsync(tetheringBudget, linked.Token)
                        .ConfigureAwait(false);
                if (tetheringCredentials is not null)
                    return tetheringCredentials;

                bool startRequested;
                lock (_sync)
                    startRequested = _tetheringStartRequested;
                if (startRequested)
                {
                    // Give the driver a moment to release the virtual adapter
                    // before the legacy Wi-Fi Direct publisher binds it again.
                    await Task.Delay(TetheringFallbackDelayMilliseconds, linked.Token)
                        .ConfigureAwait(false);
                }
            }

            return await StartLegacyAsync(timeout, lifetime, linked.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            Stop();
            throw;
        }
        catch (RadioException)
        {
            Stop();
            throw;
        }
        catch (Exception ex)
        {
            Stop();
            throw new RadioException(
                RadioFailureReason.WifiDirectFailed,
                $"Wi-Fi Direct GO start-up failed ({Describe(ex)}).");
        }
        finally
        {
            linked.Dispose();
        }
    }

    /// <summary>
    /// Original Wi-Fi Direct publisher path. The caller owns
    /// <paramref name="lifetime"/> and <paramref name="linkedToken"/>; failures
    /// propagate to <see cref="StartAsync"/>, which performs the cleanup.
    /// </summary>
    private async Task<WifiDirectGoCredentials> StartLegacyAsync(
        TimeSpan timeout,
        CancellationTokenSource lifetime,
        CancellationToken linkedToken)
    {
        WiFiDirectAdvertisementPublisher publisher;
        var ssid = CreateSsid();
        var passphrase = CreatePassphrase();

        lock (_sync)
        {
            if (_disposed || _lifetime != lifetime || _stopping)
                throw new OperationCanceledException(lifetime.Token);

            publisher = new WiFiDirectAdvertisementPublisher();
            var startCalled = false;

            try
            {
                publisher.StatusChanged += OnPublisherStatusChanged;

                var advertisement = publisher.Advertisement;
                advertisement.IsAutonomousGroupOwnerEnabled = true;

                var legacy = advertisement.LegacySettings;
                legacy.IsEnabled = true;
                legacy.Ssid = ssid;
                var credential = legacy.Passphrase
                    ?? throw new RadioException(
                        RadioFailureReason.WifiDirectFailed,
                        "The Wi-Fi Direct legacy settings did not expose a passphrase object.");
                credential.Password = passphrase;

                startCalled = true;
                publisher.Start();
            }
            catch (RadioException)
            {
                if (startCalled)
                    TryStopPublisher(publisher);
                ReleasePublisher(publisher);
                throw;
            }
            catch (Exception ex)
            {
                if (startCalled)
                    TryStopPublisher(publisher);
                ReleasePublisher(publisher);
                throw new RadioException(
                    RadioFailureReason.WifiDirectFailed,
                    $"The Wi-Fi Direct publisher could not be configured ({Describe(ex)}).");
            }

            // Publish state only after Start returned successfully, so a failed
            // start leaves this object immediately reusable.
            _publisher = publisher;
            _publisherError = null;
            _running = false;
            _stopping = false;
            _startAttempted = true;
            _starting = false;
            _activeBackend = "none";
        }

        var started = Stopwatch.StartNew();

        while (true)
        {
            linkedToken.ThrowIfCancellationRequested();

            if (started.Elapsed >= timeout)
            {
                throw new RadioException(
                    RadioFailureReason.Timeout,
                    $"Wi-Fi Direct GO did not publish {GoIpv4} within {timeout.TotalSeconds:0.###} s.");
            }

            WiFiDirectAdvertisementPublisher current;
            lock (_sync)
            {
                if (_publisher is null || _stopping || _lifetime != lifetime)
                    throw new OperationCanceledException(lifetime.Token);
                current = _publisher;
            }

            if (current.Status == WiFiDirectAdvertisementPublisherStatus.Aborted)
            {
                string error;
                lock (_sync)
                    error = _publisherError ?? "unknown";
                throw new RadioException(
                    RadioFailureReason.WifiDirectFailed,
                    $"The Wi-Fi Direct publisher aborted ({error}).");
            }

            // Only read credentials once the publisher has actually entered the
            // Started state; otherwise we could misread another process's
            // pre-existing 192.168.137.1 adapter.
            if (current.Status == WiFiDirectAdvertisementPublisherStatus.Started)
            {
                var credentials = ReadCredentials(current);
                if (credentials is not null)
                {
                    lock (_sync)
                    {
                        if (_publisher != current || _stopping || _lifetime != lifetime)
                            throw new OperationCanceledException(lifetime.Token);
                        _running = true;
                        _activeBackend = "wifidirect_legacy";
                        return credentials;
                    }
                }
            }

            var remaining = timeout - started.Elapsed;
            if (remaining <= TimeSpan.Zero)
                continue;

            var delay = remaining < TimeSpan.FromMilliseconds(PollIntervalMilliseconds)
                ? remaining
                : TimeSpan.FromMilliseconds(PollIntervalMilliseconds);
            await Task.Delay(delay, linkedToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// True only when a real (non-virtual, non-Wi-Fi-Direct) 802.11 adapter is
    /// associated, in which case the 5 GHz mobile hotspot must not touch the
    /// radio and the original Wi-Fi Direct publisher is used immediately.
    /// </summary>
    private static bool IsExternalWifiConnected()
    {
        NetworkInterface[] interfaces;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch
        {
            return false;
        }

        foreach (var nic in interfaces)
        {
            if (nic.NetworkInterfaceType != NetworkInterfaceType.Wireless80211 ||
                nic.OperationalStatus != OperationalStatus.Up)
            {
                continue;
            }

            string description;
            try
            {
                description = nic.Description;
            }
            catch
            {
                description = string.Empty;
            }

            if (description.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase) ||
                description.Contains("Virtual", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            return true;
        }

        return false;
    }

    /// <summary>
    /// Selects the best candidate connection profile for a 5 GHz mobile
    /// hotspot, in order: the internet connection profile first, then every
    /// connection profile. WWAN/cellular profiles, external Wi-Fi profiles,
    /// disconnected profiles and profiles that cannot host tethering are
    /// skipped. Returns <c>null</c> when nothing usable exists (e.g. the PC is
    /// only connected through a 4G modem), so the caller skips tethering
    /// entirely and starts the autonomous GO.
    /// </summary>
    private static ConnectionProfile? TrySelectTetheringProfile()
    {
        List<ConnectionProfile> candidates;
        try
        {
            candidates = new List<ConnectionProfile>();
            var internet = NetworkInformation.GetInternetConnectionProfile();
            if (internet is not null)
                candidates.Add(internet);
            foreach (var candidate in NetworkInformation.GetConnectionProfiles())
            {
                if (candidate is not null)
                    candidates.Add(candidate);
            }
        }
        catch
        {
            return null;
        }

        foreach (var profile in candidates)
        {
            if (WindowsNetworkProfileHelper.IsWwanProfile(profile))
                continue;

            try
            {
                if (profile.IsWlanConnectionProfile)
                    continue;
            }
            catch
            {
                continue;
            }

            try
            {
                if (profile.GetNetworkConnectivityLevel() == NetworkConnectivityLevel.None)
                    continue;
            }
            catch
            {
                continue;
            }

            try
            {
                if (NetworkOperatorTetheringManager.GetTetheringCapabilityFromConnectionProfile(profile)
                    != TetheringCapability.Enabled)
                {
                    continue;
                }
            }
            catch
            {
                continue;
            }

            return profile;
        }

        return null;
    }

    /// <summary>
    /// Best-effort, bounded stop of a tethering manager. Polls
    /// <see cref="NetworkOperatorTetheringManager.TetheringOperationalState"/>
    /// for up to <c>StopWaitMilliseconds * 2</c> and only calls
    /// <c>StopTetheringAsync</c> when the state is not already <c>Off</c> and
    /// not <c>InTransition</c>. All WinRT calls are swallowed.
    /// </summary>
    private static void StopTetheringBestEffort(NetworkOperatorTetheringManager manager)
    {
        var stopwatch = Stopwatch.StartNew();
        var window = StopWaitMilliseconds * 2;

        while (stopwatch.ElapsedMilliseconds < window)
        {
            TetheringOperationalState state;
            try
            {
                state = manager.TetheringOperationalState;
            }
            catch
            {
                return;
            }

            if (state == TetheringOperationalState.Off)
                return;

            if (state == TetheringOperationalState.InTransition)
            {
                Thread.Sleep(150);
                continue;
            }

            try
            {
                manager.StopTetheringAsync().AsTask().Wait(StopWaitMilliseconds);
            }
            catch
            {
                // Best effort; keep polling until the window elapses.
            }

            if (stopwatch.ElapsedMilliseconds >= window)
                return;

            Thread.Sleep(150);
        }
    }

    /// <summary>
    /// Attempts to turn the PC into a 5 GHz mobile hotspot and returns its
    /// credentials once <c>192.168.137.1</c> appears. Returns <c>null</c> on
    /// any failure or budget expiry so the caller can fall back to Wi-Fi Direct.
    /// </summary>
    private async Task<WifiDirectGoCredentials?> TryStartTethering5GHzAsync(
        TimeSpan budget,
        CancellationToken ct)
    {
        if (budget <= TimeSpan.Zero)
            return null;

        NetworkOperatorTetheringManager? manager = null;
        NetworkOperatorTetheringAccessPointConfiguration? original = null;
        string? originalSsid = null;
        string? originalPassphrase = null;
        var originalBand = TetheringWiFiBand.FiveGigahertz;
        var startRequested = false;
        var succeeded = false;

        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(ct);
        attempt.CancelAfter(budget);

        try
        {
            ConnectionProfile? profile = TrySelectTetheringProfile();
            if (profile is null)
                return null;

            manager = NetworkOperatorTetheringManager.CreateFromConnectionProfile(profile);
            if (manager.TetheringOperationalState == TetheringOperationalState.On)
                return null;

            original = manager.GetCurrentAccessPointConfiguration();
            if (!original.IsBandSupported(TetheringWiFiBand.FiveGigahertz))
                return null;

            originalSsid = original.Ssid;
            originalPassphrase = original.Passphrase;
            originalBand = original.Band;

            var ssid = CreateTetheringSsid();
            var passphrase = CreatePassphrase();
            var configuration = new NetworkOperatorTetheringAccessPointConfiguration
            {
                Ssid = ssid,
                Passphrase = passphrase,
                Band = TetheringWiFiBand.FiveGigahertz,
            };

            // ConfigureAccessPointAsync returns IAsyncAction (void when awaited).
            await manager.ConfigureAccessPointAsync(configuration)
                .AsTask(attempt.Token)
                .ConfigureAwait(false);

            startRequested = true;
            lock (_sync)
            {
                _tetheringManager = manager;
                _tetheringOriginalSsid = originalSsid;
                _tetheringOriginalPassphrase = originalPassphrase;
                _tetheringOriginalBand = originalBand;
                _tetheringStartRequested = true;
            }

            var startResult = await manager.StartTetheringAsync()
                .AsTask(attempt.Token)
                .ConfigureAwait(false);
            if (startResult.Status != TetheringOperationStatus.Success)
                return null;

            var started = Stopwatch.StartNew();
            while (true)
            {
                attempt.Token.ThrowIfCancellationRequested();

                WifiDirectGoCredentials? credentials =
                    ReadTetheringCredentials(ssid, passphrase);
                if (credentials is not null)
                {
                    lock (_sync)
                    {
                        if (!ReferenceEquals(_tetheringManager, manager))
                            return null;
                        _running = true;
                        _activeBackend = "tethering_5ghz";
                        _starting = false;
                        succeeded = true;
                        return credentials;
                    }
                }

                var remaining = budget - started.Elapsed;
                if (remaining <= TimeSpan.Zero)
                    return null;

                var delay = remaining < TimeSpan.FromMilliseconds(PollIntervalMilliseconds)
                    ? remaining
                    : TimeSpan.FromMilliseconds(PollIntervalMilliseconds);
                await Task.Delay(delay, attempt.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        finally
        {
            if (!succeeded)
            {
                lock (_sync)
                {
                    if (ReferenceEquals(_tetheringManager, manager))
                    {
                        _tetheringManager = null;
                        _tetheringOriginalSsid = null;
                        _tetheringOriginalPassphrase = null;
                    }
                }

                if (startRequested && manager is not null)
                {
                    StopTetheringBestEffort(manager);
                    TryRestoreTetheringConfiguration(
                        manager, originalSsid, originalPassphrase, originalBand);
                }
            }
        }
    }

    /// <summary>
    /// Stops the active backend, waits briefly for the Stopped/Aborted
    /// transition, detaches the status handler, and releases the publisher
    /// projection. Safe to call repeatedly.
    /// </summary>
    public void Stop()
    {
        WiFiDirectAdvertisementPublisher? publisher;
        NetworkOperatorTetheringManager? tetheringManager;
        string? tetheringSsid;
        string? tetheringPassphrase;
        TetheringWiFiBand tetheringBand;
        CancellationTokenSource? lifetime;
        bool startAttempted;

        lock (_sync)
        {
            publisher = _publisher;
            tetheringManager = _tetheringManager;
            tetheringSsid = _tetheringOriginalSsid;
            tetheringPassphrase = _tetheringOriginalPassphrase;
            tetheringBand = _tetheringOriginalBand;
            lifetime = _lifetime;
            startAttempted = _startAttempted;

            _publisher = null;
            _tetheringManager = null;
            _tetheringOriginalSsid = null;
            _tetheringOriginalPassphrase = null;
            _tetheringStartRequested = false;
            _lifetime = null;
            _startAttempted = false;
            _starting = false;
            _running = false;
            _stopping = true;
            _publisherError = null;
            _activeBackend = "none";
        }

        try
        {
            lifetime?.Cancel();
        }
        catch
        {
            // Best effort.
        }
        lifetime?.Dispose();

        if (tetheringManager is not null)
        {
            StopTetheringBestEffort(tetheringManager);

            TryRestoreTetheringConfiguration(
                tetheringManager, tetheringSsid, tetheringPassphrase, tetheringBand);
        }

        if (publisher is not null)
        {
            if (startAttempted)
            {
                try
                {
                    publisher.Stop();
                }
                catch
                {
                    // Still detach and release below.
                }
            }

            var wait = Stopwatch.StartNew();
            while (wait.ElapsedMilliseconds < StopWaitMilliseconds)
            {
                WiFiDirectAdvertisementPublisherStatus status;
                try
                {
                    status = publisher.Status;
                }
                catch
                {
                    break;
                }

                if (status is WiFiDirectAdvertisementPublisherStatus.Stopped
                    or WiFiDirectAdvertisementPublisherStatus.Aborted)
                {
                    break;
                }

                Thread.Sleep(50);
            }

            try
            {
                publisher.StatusChanged -= OnPublisherStatusChanged;
            }
            catch
            {
                // Best effort.
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
        }

        Stop();
    }

    // ---- GO state observation -------------------------------------------

    private void OnPublisherStatusChanged(
        WiFiDirectAdvertisementPublisher sender,
        WiFiDirectAdvertisementPublisherStatusChangedEventArgs args)
    {
        try
        {
            if (args.Status == WiFiDirectAdvertisementPublisherStatus.Aborted)
            {
                var error = args.Error.ToString();
                lock (_sync)
                    _publisherError = error;
            }
        }
        catch
        {
            lock (_sync)
                _publisherError = "status_callback_failed";
        }
    }

    private static WifiDirectGoCredentials? ReadCredentials(
        WiFiDirectAdvertisementPublisher publisher)
    {
        NetworkInterface[] interfaces;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch
        {
            return null;
        }

        foreach (var nic in interfaces)
        {
            if (nic.OperationalStatus != OperationalStatus.Up || !OwnsGoAddress(nic))
                continue;

            byte[] mac6;
            try
            {
                mac6 = nic.GetPhysicalAddress().GetAddressBytes();
            }
            catch
            {
                continue;
            }

            if (mac6.Length != 6 || !IsNonzeroUnicast(mac6))
                continue;

            string? ssid;
            string? passphrase;
            try
            {
                var legacy = publisher.Advertisement.LegacySettings;
                ssid = legacy.Ssid;
                passphrase = legacy.Passphrase?.Password;
            }
            catch
            {
                return null;
            }

            if (string.IsNullOrEmpty(ssid) || string.IsNullOrEmpty(passphrase))
                continue;

            var passphraseBytes = Encoding.ASCII.GetBytes(passphrase);
            if (!IsPrintableAscii(passphraseBytes))
                continue;

            try
            {
                return new WifiDirectGoCredentials(
                    mac6,
                    Encoding.UTF8.GetBytes(ssid),
                    passphraseBytes,
                    GoIpv4,
                    GoChannel);
            }
            catch (ArgumentException)
            {
                // A malformed interface/credential is ignored until the timeout;
                // the exception text would only repeat non-secret field names.
                continue;
            }
        }

        return null;
    }

    private static bool OwnsGoAddress(NetworkInterface nic)
    {
        try
        {
            foreach (var address in nic.GetIPProperties().UnicastAddresses)
            {
                if (address.Address.AddressFamily == AddressFamily.InterNetwork &&
                    address.Address.Equals(GoAddress))
                {
                    return true;
                }
            }
        }
        catch
        {
            // The adapter may disappear between enumeration and inspection.
        }
        return false;
    }

    private static bool IsNonzeroUnicast(byte[] mac6)
    {
        if ((mac6[0] & 1) != 0)
            return false;
        foreach (var b in mac6)
        {
            if (b != 0)
                return true;
        }
        return false;
    }

    private static bool IsPrintableAscii(byte[] value)
    {
        if (value.Length is < 8 or > 63)
            return false;
        foreach (var b in value)
        {
            if (b is < 0x20 or > 0x7E)
                return false;
        }
        return true;
    }

    // ---- credential generation ------------------------------------------

    private static string CreateSsid()
    {
        Span<byte> random = stackalloc byte[3];
        RandomNumberGenerator.Fill(random);
        return "DIRECT-" + Convert.ToHexString(random) + "-Fenxiang";
    }

    private static string CreatePassphrase()
    {
        var chars = new char[PassphraseLength];
        for (var i = 0; i < chars.Length; i++)
            chars[i] = PassphraseAlphabet[RandomNumberGenerator.GetInt32(PassphraseAlphabet.Length)];
        return new string(chars);
    }

    private static string CreateTetheringSsid()
    {
        Span<byte> random = stackalloc byte[3];
        RandomNumberGenerator.Fill(random);
        // Windows mobile hotspot rejects a "DIRECT-" SSID (error 31); plain
        // random names work for both the hotspot and the peer.
        return "Fenxiang-" + Convert.ToHexString(random);
    }

    private static WifiDirectGoCredentials? ReadTetheringCredentials(
        string ssid, string passphrase)
    {
        byte[] passphraseBytes = Encoding.ASCII.GetBytes(passphrase);
        if (!IsPrintableAscii(passphraseBytes))
            return null;

        NetworkInterface[] interfaces;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch
        {
            return null;
        }

        foreach (var nic in interfaces)
        {
            if (nic.OperationalStatus != OperationalStatus.Up || !OwnsGoAddress(nic))
                continue;

            byte[] mac6;
            try
            {
                mac6 = nic.GetPhysicalAddress().GetAddressBytes();
            }
            catch
            {
                continue;
            }

            if (mac6.Length != 6 || !IsNonzeroUnicast(mac6))
                continue;

            try
            {
                return new WifiDirectGoCredentials(
                    mac6,
                    Encoding.UTF8.GetBytes(ssid),
                    passphraseBytes,
                    GoIpv4,
                    GoChannel);
            }
            catch (ArgumentException)
            {
                continue;
            }
        }

        return null;
    }

    // ---- cleanup helpers -------------------------------------------------

    private static void TryRestoreTetheringConfiguration(
        NetworkOperatorTetheringManager manager,
        string? ssid,
        string? passphrase,
        TetheringWiFiBand band)
    {
        if (string.IsNullOrEmpty(ssid) || string.IsNullOrEmpty(passphrase))
            return;

        try
        {
            var restore = new NetworkOperatorTetheringAccessPointConfiguration
            {
                Ssid = ssid,
                Passphrase = passphrase,
                Band = band,
            };
            manager.ConfigureAccessPointAsync(restore)
                .AsTask()
                .Wait(StopWaitMilliseconds);
        }
        catch
        {
            // Best effort: a failed restore must not break shutdown.
        }
    }

    private static void TryStopPublisher(WiFiDirectAdvertisementPublisher publisher)
    {
        try
        {
            publisher.Stop();
        }
        catch
        {
            // Best effort.
        }
    }

    private void ReleasePublisher(WiFiDirectAdvertisementPublisher publisher)
    {
        try
        {
            publisher.StatusChanged -= OnPublisherStatusChanged;
        }
        catch
        {
            // Best effort.
        }
    }

    private static string Describe(Exception ex)
        => $"{ex.GetType().Name}, HRESULT 0x{ex.HResult:x8}";
}
