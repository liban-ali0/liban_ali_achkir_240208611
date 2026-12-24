package tr.smartcity.banking;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Request rate limiter for the public API: one token bucket per client
 * address plus one global bucket. Memory is bounded: buckets idle for a full
 * refill are evicted, and once {@code maxTracked} addresses are held every
 * further unknown address shares a single bucket, so a flood of spoofed
 * sources can neither exhaust the heap nor earn a fresh burst each.
 */
public final class RateLimiter {
    private static final long SWEEP_MIN_GAP_NANOS = 1_000_000_000L;

    private final double perIpRate;
    private final double perIpBurst;
    private final int maxTracked;
    private final long idleNanos;
    private final LongSupplier clock;
    private final TokenBucket global;
    private final TokenBucket shared;
    private final Map<InetAddress, TokenBucket> buckets = new HashMap<>();
    private long lastSweep;
    private boolean swept;

    /** Creates a limiter on the system monotonic clock; the global burst is one second of {@code globalRate}. */
    public RateLimiter(double perIpRate, double perIpBurst, double globalRate, int maxTracked) {
        this(perIpRate, perIpBurst, globalRate, maxTracked, System::nanoTime);
    }

    /** As above with an injectable nanosecond clock, used by {@link #allow(InetAddress)}. */
    public RateLimiter(double perIpRate, double perIpBurst, double globalRate, int maxTracked,
            LongSupplier nanoClock) {
        if (maxTracked < 1) {
            throw new IllegalArgumentException("maxTracked must be at least 1");
        }
        this.perIpRate = perIpRate;
        this.perIpBurst = perIpBurst;
        this.maxTracked = maxTracked;
        this.clock = nanoClock;
        this.global = new TokenBucket(globalRate, Math.max(1, globalRate));
        this.shared = new TokenBucket(perIpRate, perIpBurst);
        // after this long without a request a bucket is full again, so dropping it changes nothing
        this.idleNanos = (long) Math.ceil(perIpBurst / perIpRate * 1e9);
    }

    /** Returns true if a request from this address may be served now. */
    public boolean allow(InetAddress ip) {
        return allow(ip, clock.getAsLong());
    }

    /**
     * Same decision at an explicit clock reading. The address bucket is asked
     * first, so requests refused per address never drain the global budget.
     */
    public synchronized boolean allow(InetAddress ip, long nowNanos) {
        return bucketFor(ip, nowNanos).tryTake(nowNanos) && global.tryTake(nowNanos);
    }

    /** Number of addresses that currently have their own bucket. */
    public synchronized int tracked() {
        return buckets.size();
    }

    private TokenBucket bucketFor(InetAddress ip, long now) {
        if (!swept) {
            lastSweep = now;
            swept = true;
        }
        if (now - lastSweep >= idleNanos) {
            sweep(now);
        }
        TokenBucket b = buckets.get(ip);
        if (b != null) {
            return b;
        }
        // when full, sweep at most once a second so a flood cannot make every request cost O(maxTracked)
        if (buckets.size() >= maxTracked && now - lastSweep >= SWEEP_MIN_GAP_NANOS) {
            sweep(now);
        }
        if (buckets.size() >= maxTracked) {
            return shared;
        }
        b = new TokenBucket(perIpRate, perIpBurst);
        buckets.put(ip, b);
        return b;
    }

    private void sweep(long now) {
        buckets.values().removeIf(b -> now - b.lastUsed() >= idleNanos);
        lastSweep = now;
    }
}
