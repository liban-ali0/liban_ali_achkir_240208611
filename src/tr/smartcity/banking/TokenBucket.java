package tr.smartcity.banking;

/**
 * Classic token bucket: holds at most {@code burst} tokens, gains
 * {@code ratePerSec} tokens a second, and each request spends one. The caller
 * supplies the time, which keeps the class deterministic and testable.
 */
public final class TokenBucket {
    private final double ratePerSec;
    private final double burst;
    private double tokens;
    private long last;
    private boolean started;

    /** Creates a full bucket; the rate must be positive and the burst at least one token. */
    public TokenBucket(double ratePerSec, double burst) {
        if (!(ratePerSec > 0) || !(burst >= 1) || Double.isInfinite(ratePerSec) || Double.isInfinite(burst)) {
            throw new IllegalArgumentException("rate must be > 0 and burst >= 1");
        }
        this.ratePerSec = ratePerSec;
        this.burst = burst;
        this.tokens = burst;
    }

    /** Spends one token if there is one; {@code nowNanos} is a monotonic clock reading such as System.nanoTime(). */
    public synchronized boolean tryTake(long nowNanos) {
        long elapsed = started ? nowNanos - last : 0;
        if (elapsed > 0 || !started) { // a clock that steps backwards earns nothing
            tokens = Math.min(burst, tokens + elapsed * ratePerSec / 1e9);
            last = nowNanos;
            started = true;
        }
        // the small tolerance absorbs floating-point rounding in the refill
        if (tokens >= 1 - 1e-9) {
            tokens = Math.max(0, tokens - 1);
            return true;
        }
        return false;
    }

    /** Clock reading of the latest call to {@link #tryTake}; used to find idle buckets. */
    public synchronized long lastUsed() {
        return last;
    }
}
