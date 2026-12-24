package tr.smartcity.monitoring;

/**
 * Small token bucket used inside the monitoring package: caps alerts at the
 * emitter and datagrams per source at the collector. (The banking API has its
 * own public TokenBucket; monitoring must not depend on the banking package.)
 */
final class RateCap {
    private final double ratePerSec;
    private final double burst;
    private double tokens;
    private long last;
    private boolean started;

    /** Creates a full bucket of {@code burst} tokens that regains {@code ratePerSec} tokens a second. */
    RateCap(double ratePerSec, double burst) {
        this.ratePerSec = ratePerSec;
        this.burst = burst;
        this.tokens = burst;
    }

    /** Spends one token if there is one; {@code nowNanos} must come from one monotonic clock. */
    synchronized boolean tryTake(long nowNanos) {
        if (started && nowNanos > last) {
            tokens = Math.min(burst, tokens + (nowNanos - last) * ratePerSec / 1e9);
        }
        if (!started || nowNanos > last) {
            last = nowNanos;
            started = true;
        }
        if (tokens >= 1 - 1e-9) {
            tokens = Math.max(0, tokens - 1);
            return true;
        }
        return false;
    }
}
