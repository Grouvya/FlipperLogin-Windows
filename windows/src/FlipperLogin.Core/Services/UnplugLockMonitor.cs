using System.Runtime.InteropServices;
using FlipperLogin.Core.Models;

namespace FlipperLogin.Core.Services;

/// <summary>
/// Debounced "Lock Screen on Unplug" state machine matching the Linux unplug_lock.py behavior.
/// Waits 2.5 seconds after Flipper Zero disconnects before calling LockWorkStation(), so switching
/// between Normal USB mode and U2F mode (which briefly re-enumerates USB) never false-locks.
/// </summary>
public sealed class UnplugLockMonitor
{
    public static readonly TimeSpan DefaultDebounce = TimeSpan.FromMilliseconds(2500);
    private const int MaxLockAttempts = 3;

    private TimeSpan _debounce;
    private readonly Func<DateTime> _clock;
    private readonly Func<bool> _lockAction;

    private bool _wasConnected;
    private DateTime? _disconnectedSince;
    private bool _lockedForCurrentDisconnect;
    private int _failedLockAttempts;

    public UnplugLockMonitor(
        TimeSpan? debounce = null,
        Func<DateTime>? clock = null,
        Func<bool>? lockAction = null)
    {
        _debounce = debounce ?? DefaultDebounce;
        _clock = clock ?? (() => DateTime.UtcNow);
        _lockAction = lockAction ?? (() => LockWorkStation());
    }

    public UnplugLockMonitor(
        TimeSpan? debounce,
        Func<DateTime>? clock,
        Action lockAction)
        : this(debounce, clock, () => { lockAction(); return true; })
    {
    }

    public bool Enabled { get; set; }

    public TimeSpan Debounce
    {
        get => _debounce;
        set => _debounce = value < TimeSpan.FromMilliseconds(500) ? TimeSpan.FromMilliseconds(500) : value;
    }

    public bool PauseInPresentation { get; set; }

    public bool IsCountingDown => Enabled && _wasConnected && _disconnectedSince.HasValue && !_lockedForCurrentDisconnect;

    /// <summary>
    /// Clears any pending disconnect timer when Windows is already locked (e.g. via Win+L)
    /// so unplugging while locked cannot trigger a lock right after the user unlocks.
    /// </summary>
    public void NotifySessionLocked()
    {
        _disconnectedSince = null;
        _lockedForCurrentDisconnect = true;
        _wasConnected = false;
        _failedLockAttempts = 0;
    }

    /// <summary>
    /// Feed the latest detected FlipperStatus (and optional BLE proximity). Returns true if a lock was triggered on this tick.
    /// </summary>
    public bool Update(FlipperStatus status, bool bleNearby = false)
    {
        bool connected = status.IsFlipperConnected || bleNearby;
        DateTime now = _clock();

        if (!Enabled)
        {
            _wasConnected = connected;
            _disconnectedSince = null;
            _lockedForCurrentDisconnect = false;
            _failedLockAttempts = 0;
            return false;
        }

        if (connected)
        {
            _wasConnected = true;
            _disconnectedSince = null;
            _lockedForCurrentDisconnect = false;
            _failedLockAttempts = 0;
            return false;
        }

        if (!_wasConnected || _lockedForCurrentDisconnect)
            return false;

        _disconnectedSince ??= now;

        if (now - _disconnectedSince.Value >= _debounce)
        {
            if (PauseInPresentation && IsPresentationOrFullscreenActive())
                return false;

            if (!_lockAction())
            {
                _failedLockAttempts++;
                if (_failedLockAttempts >= MaxLockAttempts)
                {
                    _lockedForCurrentDisconnect = true;
                    _wasConnected = false;
                    _disconnectedSince = null;
                }
                return false;
            }

            _lockedForCurrentDisconnect = true;
            _wasConnected = false;
            _disconnectedSince = null;
            _failedLockAttempts = 0;
            return true;
        }

        return false;
    }

    public static bool TriggerLockScreenNow() => LockWorkStation();

    public static bool IsPresentationOrFullscreenActive()
    {
        try
        {
            if (SHQueryUserNotificationState(out int state) == 0)
            {
                // 2 = QUNS_BUSY, 3 = QUNS_RUNNING_D3D_FULL_SCREEN, 4 = QUNS_PRESENTATION_MODE
                return state is 2 or 3 or 4;
            }
        }
        catch
        {
            // Ignore on unsupported systems
        }
        return false;
    }

    [DllImport("shell32.dll")]
    private static extern int SHQueryUserNotificationState(out int pquns);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool LockWorkStation();
}
