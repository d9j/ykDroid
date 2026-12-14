package net.pp3345.ykdroid;

/** In-memory idle deadline measured with a monotonic clock, including device sleep. */
final class VaultTimeout {
    static final long[] DURATIONS = {60000, 300000, 900000, 3600000};
    static final long DEFAULT_DURATION = 3600000;
    private long duration, lastActivity;
    private boolean active;

    VaultTimeout(long duration) { setDuration(duration); }
    void setDuration(long value) {
        boolean valid = false;
        for (long choice : DURATIONS) valid |= choice == value;
        if (!valid) throw new IllegalArgumentException("Unsupported vault timeout");
        duration = value;
    }
    void unlock(long now) { active = true; lastActivity = now; }
    void lock() { active = false; }
    boolean expired(long now) { return active && now - lastActivity >= duration; }
    boolean touch(long now) {
        if (!active || expired(now)) return false;
        lastActivity = now;
        return true;
    }
    long remaining(long now) { return active ? Math.max(0, duration - (now - lastActivity)) : -1; }
}
