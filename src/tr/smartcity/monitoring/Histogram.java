package tr.smartcity.monitoring;

import java.util.concurrent.atomic.AtomicLongArray;

/**
 * Thread-safe latency histogram with fixed log-scale buckets from 1 us to
 * 10 s. Each bucket is 5 % wider than the one before, so a percentile is off
 * by at most about 2.5 % while memory stays constant (332 counters) whatever
 * the number of samples. Values outside the range go to the first or last bucket.
 */
public final class Histogram {
    private static final long MIN_MICROS = 1;
    private static final long MAX_MICROS = 10_000_000;
    private static final double LOG_GROWTH = Math.log(1.05);
    private static final int BUCKETS = (int) (Math.log(MAX_MICROS) / LOG_GROWTH) + 2;

    private final AtomicLongArray counts = new AtomicLongArray(BUCKETS);

    /** Creates an empty histogram. */
    public Histogram() {
    }

    /** Adds one sample, in microseconds. */
    public void record(long micros) {
        counts.incrementAndGet(bucketOf(micros));
    }

    /** Number of samples recorded since creation or the last reset. */
    public long count() {
        long total = 0;
        for (int i = 0; i < BUCKETS; i++) {
            total += counts.get(i);
        }
        return total;
    }

    /**
     * Returns the value in microseconds below which {@code p} percent of the
     * samples fall ({@code p} from 0 to 100, clamped); 0 if there are no samples.
     */
    public long percentile(double p) {
        long total = count();
        if (total == 0) {
            return 0;
        }
        long rank = Math.max(1, (long) Math.ceil(Math.min(100, Math.max(0, p)) / 100 * total));
        long seen = 0;
        int last = 0;
        for (int i = 0; i < BUCKETS; i++) {
            long n = counts.get(i);
            if (n > 0) {
                seen += n;
                last = i;
                if (seen >= rank) {
                    break;
                }
            }
        }
        return valueOf(last);
    }

    /** Returns a copy of the current data and empties this histogram; no sample is lost or counted twice. */
    public Histogram snapshotAndReset() {
        Histogram copy = new Histogram();
        for (int i = 0; i < BUCKETS; i++) {
            copy.counts.set(i, counts.getAndSet(i, 0));
        }
        return copy;
    }

    private static int bucketOf(long micros) {
        if (micros <= MIN_MICROS) {
            return 0;
        }
        return Math.min(BUCKETS - 1, (int) (Math.log(micros) / LOG_GROWTH));
    }

    /** Representative value of a bucket: its geometric middle, kept inside the range. */
    private static long valueOf(int bucket) {
        return Math.min(MAX_MICROS, Math.max(MIN_MICROS, Math.round(Math.exp((bucket + 0.5) * LOG_GROWTH))));
    }
}
