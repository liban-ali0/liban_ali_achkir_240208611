package tr.smartcity.monitoring;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests the log-scale latency histogram: accuracy, range clamping, reset and thread safety. */
public final class HistogramTest implements Suite {
    @Override
    public void run(T t) {
        t.test("an empty histogram reports zero", () -> {
            Histogram h = new Histogram();
            T.eq(0L, h.count());
            T.eq(0L, h.percentile(95));
        });
        t.test("a single value comes back within 5 percent over the whole range", () -> {
            for (long v : new long[] {1, 2, 3, 7, 10, 15, 99, 250, 1_000, 12_345, 999_999, 4_000_000, 10_000_000}) {
                Histogram h = new Histogram();
                h.record(v);
                long got = h.percentile(50);
                T.check(Math.abs(got - v) <= Math.max(1, v * 0.05), "recorded " + v + " but read " + got);
            }
        });
        t.test("percentiles of a uniform 1..1000 sample", () -> {
            Histogram h = new Histogram();
            for (long v = 1; v <= 1000; v++) {
                h.record(v);
            }
            T.eq(1000L, h.count());
            near(500, h.percentile(50));
            near(950, h.percentile(95));
            near(990, h.percentile(99));
            near(1000, h.percentile(100));
            T.eq(1L, h.percentile(0));
            T.check(h.percentile(50) <= h.percentile(95) && h.percentile(95) <= h.percentile(99), "monotonic");
        });
        t.test("values outside 1 us .. 10 s are clamped, odd percentiles tolerated", () -> {
            Histogram h = new Histogram();
            h.record(0);
            h.record(-5);
            h.record(Long.MIN_VALUE);
            T.eq(1L, h.percentile(100));
            h.record(3_600_000_000L);
            h.record(Long.MAX_VALUE);
            T.eq(5L, h.count());
            T.eq(10_000_000L, h.percentile(100));
            T.eq(10_000_000L, h.percentile(250));
            T.eq(1L, h.percentile(-3));
            T.eq(1L, h.percentile(Double.NaN));
        });
        t.test("snapshotAndReset hands over the data and starts again from empty", () -> {
            Histogram h = new Histogram();
            h.record(100);
            h.record(200);
            Histogram snap = h.snapshotAndReset();
            T.eq(2L, snap.count());
            near(200, snap.percentile(99));
            T.eq(0L, h.count());
            h.record(5000);
            T.eq(1L, h.count());
            T.eq(2L, snap.count());
        });
        t.test("concurrent recording loses nothing", () -> {
            Histogram h = new Histogram();
            Thread[] threads = new Thread[8];
            for (int i = 0; i < threads.length; i++) {
                threads[i] = new Thread(() -> {
                    for (int n = 1; n <= 20_000; n++) {
                        h.record(n);
                    }
                });
                threads[i].start();
            }
            long total = 0;
            for (int i = 0; i < 50; i++) {
                total += h.snapshotAndReset().count(); // resets race with the writers
            }
            for (Thread th : threads) {
                th.join();
            }
            T.eq(160_000L, total + h.count());
        });
    }

    private static void near(long expected, long actual) {
        T.check(Math.abs(actual - expected) <= expected * 0.05, "expected about " + expected + " but was " + actual);
    }
}
