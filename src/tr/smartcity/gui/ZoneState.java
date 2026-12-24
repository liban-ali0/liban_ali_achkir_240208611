package tr.smartcity.gui;

/** Liveness of one process as shown in the zone panel, derived from when it last reported. */
public enum ZoneState {
    /** Reported within the last 3 seconds. */
    UP,
    /** Silent for more than 3 seconds. */
    STALE,
    /** Silent for more than 10 seconds, or never heard from. */
    DOWN;

    /** A process silent for longer than this is stale. */
    public static final long STALE_AFTER_MS = 3000;
    /** A process silent for longer than this is down. */
    public static final long DOWN_AFTER_MS = 10_000;

    /**
     * Derives the state from the time of the last accepted report.
     * {@code lastSeen} of 0 or less means nothing was ever received.
     */
    public static ZoneState derive(long lastSeen, long now) {
        if (lastSeen <= 0) {
            return DOWN;
        }
        long age = now - lastSeen;
        if (age > DOWN_AFTER_MS) {
            return DOWN;
        }
        return age > STALE_AFTER_MS ? STALE : UP;
    }
}
