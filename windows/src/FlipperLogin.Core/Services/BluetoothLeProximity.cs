using Windows.Devices.Bluetooth.Advertisement;

namespace FlipperLogin.Core.Services;

/// <summary>
/// Optional Bluetooth LE proximity monitor for Flipper Zero.
/// Watches BLE advertisements for a nearby Flipper Zero ("Flipper ...") so walking away
/// can trigger lock-on-away even without a USB cable connected.
/// </summary>
public sealed class BluetoothLeProximity : IDisposable
{
    private readonly object _gate = new();
    private BluetoothLEAdvertisementWatcher? _watcher;
    private DateTime _lastSeenUtc = DateTime.MinValue;
    private string _lastDeviceName = string.Empty;
    private ulong _lastAddress;
    private short _lastRssi;

    public short RssiThreshold { get; set; } = -78;
    public ulong TargetBluetoothAddress { get; set; }
    public TimeSpan PresenceTimeout { get; set; } = TimeSpan.FromSeconds(10);

    public bool IsRunning
    {
        get { lock (_gate) return _watcher is not null; }
    }

    public bool IsFlipperNearby
    {
        get
        {
            lock (_gate)
            {
                if (_watcher is null || _lastSeenUtc == DateTime.MinValue)
                    return false;
                return DateTime.UtcNow - _lastSeenUtc <= PresenceTimeout && _lastRssi >= RssiThreshold;
            }
        }
    }

    public string LastDeviceName
    {
        get { lock (_gate) return _lastDeviceName; }
    }

    public ulong LastAddress
    {
        get { lock (_gate) return _lastAddress; }
    }

    public short LastRssi
    {
        get { lock (_gate) return _lastRssi; }
    }

    public void Start()
    {
        lock (_gate)
        {
            if (_watcher is not null)
                return;

            try
            {
                var watcher = new BluetoothLEAdvertisementWatcher
                {
                    ScanningMode = BluetoothLEScanningMode.Passive
                };
                watcher.Received += OnAdvertisementReceived;
                watcher.Start();
                _watcher = watcher;
            }
            catch
            {
                _watcher = null;
            }
        }
    }

    public void Stop()
    {
        lock (_gate)
        {
            if (_watcher is null)
                return;
            try
            {
                _watcher.Received -= OnAdvertisementReceived;
                _watcher.Stop();
            }
            catch
            {
                // Ignore shutdown errors
            }
            _watcher = null;
            _lastSeenUtc = DateTime.MinValue;
        }
    }

    private void OnAdvertisementReceived(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
    {
        if (TargetBluetoothAddress != 0 && args.BluetoothAddress != TargetBluetoothAddress)
            return;

        string name = args.Advertisement?.LocalName ?? string.Empty;
        if (TargetBluetoothAddress == 0 &&
            (string.IsNullOrWhiteSpace(name) || !name.StartsWith("Flipper", StringComparison.OrdinalIgnoreCase)))
            return;

        if (args.RawSignalStrengthInDBm < RssiThreshold)
            return;

        lock (_gate)
        {
            _lastSeenUtc = DateTime.UtcNow;
            if (!string.IsNullOrWhiteSpace(name))
                _lastDeviceName = name;
            _lastAddress = args.BluetoothAddress;
            _lastRssi = args.RawSignalStrengthInDBm;
        }
    }

    public void Dispose() => Stop();
}
