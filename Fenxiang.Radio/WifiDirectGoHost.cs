using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Windows.Devices.WiFiDirect;

namespace Fenxiang.Radio;

/// <summary>
/// Starts a WinRT Wi-Fi Direct autonomous Group Owner entirely in memory and
/// waits for the virtual adapter that owns <c>192.168.137.1</c>.
///
/// The legacy GO credentials are generated locally, written only to the
/// publisher object, then read back after the interface appears. They are
/// never logged; <see cref="WifiDirectGoCredentials.ToString"/> redacts them.
/// </summary>
public sealed class WifiDirectGoHost : IDisposable
{
    private const string GoIpv4 = "192.168.137.1";
    private const int GoChannel = 149;
    private const int PollIntervalMilliseconds = 100;
    private const int StopWaitMilliseconds = 2000;
    private const int PassphraseLength = 8;
    private const string PassphraseAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    private static readonly IPAddress GoAddress = IPAddress.Parse(GoIpv4);

    private readonly object _sync = new();

    private WiFiDirectAdvertisementPublisher? _publisher;
    private CancellationTokenSource? _lifetime;
    private bool _startAttempted;
    private bool _running;
    private bool _stopping;
    private bool _disposed;
    private string? _publisherError;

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
    /// Starts the autonomous GO advertisement and polls for the
    /// <c>192.168.137.1</c> interface. On timeout, cancellation, or publisher
    /// abort, the publisher is stopped before the exception escapes.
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
            if (_publisher is not null)
                throw new InvalidOperationException("The Wi-Fi Direct GO host is already running.");

            var ssid = CreateSsid();
            var passphrase = CreatePassphrase();
            var publisher = new WiFiDirectAdvertisementPublisher();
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

                lifetime = new CancellationTokenSource();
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
            _lifetime = lifetime;
            linked = CancellationTokenSource.CreateLinkedTokenSource(ct, lifetime.Token);
        }

        var started = Stopwatch.StartNew();

        try
        {
            while (true)
            {
                linked.Token.ThrowIfCancellationRequested();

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

                var credentials = ReadCredentials(current);
                if (credentials is not null)
                {
                    lock (_sync)
                    {
                        if (_publisher != current || _stopping || _lifetime != lifetime)
                            throw new OperationCanceledException(lifetime.Token);
                        _running = true;
                        return credentials;
                    }
                }

                var remaining = timeout - started.Elapsed;
                if (remaining <= TimeSpan.Zero)
                    continue;

                var delay = remaining < TimeSpan.FromMilliseconds(PollIntervalMilliseconds)
                    ? remaining
                    : TimeSpan.FromMilliseconds(PollIntervalMilliseconds);
                await Task.Delay(delay, linked.Token).ConfigureAwait(false);
            }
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
    /// Stops the publisher, waits briefly for the Stopped/Aborted transition,
    /// detaches the status handler, and releases the publisher projection.
    /// Safe to call repeatedly.
    /// </summary>
    public void Stop()
    {
        WiFiDirectAdvertisementPublisher? publisher;
        CancellationTokenSource? lifetime;
        bool startAttempted;

        lock (_sync)
        {
            publisher = _publisher;
            lifetime = _lifetime;
            startAttempted = _startAttempted;

            _publisher = null;
            _lifetime = null;
            _startAttempted = false;
            _running = false;
            _stopping = true;
            _publisherError = null;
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

        if (publisher is null)
            return;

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

    // ---- cleanup helpers -------------------------------------------------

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
