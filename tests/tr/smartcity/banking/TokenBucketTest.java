package tr.smartcity.banking;

import java.net.InetAddress;
import java.util.concurrent.atomic.AtomicLong;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests the token bucket and the per-address rate limiter with an explicit clock, so nothing sleeps. */
public final class TokenBucketTest implements Suite {
    private static final long MS = 1_000_000L;
    private static final long SEC = 1_000_000_000L;

    @Override
    public void run(T t) {
        t.test("bucket starts full, serves a burst, then refuses", () -> {
            TokenBucket b = new TokenBucket(10, 5);
            long t0 = -123_456_789L; // nanoTime may be negative
            T.eq(5, take(b, t0, 10));
        });
        t.test("bucket refills at the configured rate and never above the burst", () -> {
            TokenBucket b = new TokenBucket(10, 5);
            T.eq(5, take(b, 0, 10));
            T.eq(0, take(b, 99 * MS, 3));
            T.eq(1, take(b, 100 * MS, 3));
            T.eq(3, take(b, 400 * MS, 10));
            T.eq(5, take(b, 60 * SEC, 10));
        });
        t.test("a clock that steps backwards gives no tokens and does no harm", () -> {
            TokenBucket b = new TokenBucket(10, 2);
            T.eq(2, take(b, 5 * SEC, 5));
            T.eq(0, take(b, 1 * SEC, 5));
            T.eq(1, take(b, 5 * SEC + 100 * MS, 5));
        });
        t.test("bucket and limiter refuse meaningless settings", () -> {
            T.throwsEx(IllegalArgumentException.class, () -> new TokenBucket(0, 5));
            T.throwsEx(IllegalArgumentException.class, () -> new TokenBucket(5, 0.5));
            T.throwsEx(IllegalArgumentException.class, () -> new TokenBucket(Double.NaN, 5));
            T.throwsEx(IllegalArgumentException.class, () -> new RateLimiter(20, 40, 400, 0));
            T.throwsEx(IllegalArgumentException.class, () -> new RateLimiter(20, 40, 0, 10));
        });
        t.test("41st immediate request from one address is refused while another is served", () -> {
            RateLimiter rl = new RateLimiter(20, 40, 400, 1000);
            InetAddress a = ip(1);
            InetAddress b = ip(2);
            for (int i = 1; i <= 40; i++) {
                T.check(rl.allow(a, 0), "request " + i + " must pass");
            }
            T.check(!rl.allow(a, 0), "41st request must be refused");
            T.check(rl.allow(b, 0), "another address is still served");
            T.check(!rl.allow(a, 49 * MS), "no token back before 50 ms");
            T.check(rl.allow(a, 50 * MS), "one token back after 50 ms at 20/s");
            T.check(!rl.allow(a, 50 * MS), "and only one");
        });
        t.test("global limit caps the total over all addresses", () -> {
            RateLimiter rl = new RateLimiter(20, 40, 100, 1000);
            int served = 0;
            for (int i = 0; i < 200; i++) {
                served += rl.allow(ip(1 + i % 5), 0) ? 1 : 0;
            }
            T.eq(100, served);
            served = 0;
            for (int i = 0; i < 200; i++) {
                served += rl.allow(ip(1 + i % 5), 500 * MS) ? 1 : 0;
            }
            T.eq(50, served);
        });
        t.test("a refused flooder does not use up the global budget", () -> {
            RateLimiter rl = new RateLimiter(20, 40, 100, 1000);
            for (int i = 0; i < 10_000; i++) {
                rl.allow(ip(1), 0);
            }
            T.eq(40, count(rl, ip(2), 0, 100));
        });
        t.test("idle buckets are evicted", () -> {
            RateLimiter rl = new RateLimiter(20, 40, 400, 1000);
            for (int i = 1; i <= 10; i++) {
                rl.allow(ip(i), 0);
            }
            T.eq(10, rl.tracked());
            rl.allow(ip(3), 1900 * MS);
            rl.allow(ip(99), 3 * SEC);
            T.eq(2, rl.tracked()); // 3 was used 1.1 s ago, the others have been idle for a full refill
        });
        t.test("once maxTracked is reached unknown addresses share one bucket", () -> {
            RateLimiter rl = new RateLimiter(20, 40, 1_000_000, 3);
            for (int i = 1; i <= 3; i++) {
                T.check(rl.allow(ip(i), 0), "tracked address served");
            }
            int served = 0;
            for (int i = 0; i < 100; i++) {
                served += rl.allow(ip(10 + i), 0) ? 1 : 0;
            }
            T.eq(40, served);
            T.eq(3, rl.tracked());
            T.check(!rl.allow(ip(200), 0), "a further unknown address finds the shared bucket empty");
            T.check(rl.allow(ip(1), 0), "tracked addresses keep their own bucket");
        });
        t.test("allow(ip) reads the injected clock", () -> {
            AtomicLong now = new AtomicLong(7 * SEC);
            RateLimiter rl = new RateLimiter(1, 2, 400, 10, now::get);
            T.check(rl.allow(ip(1)) && rl.allow(ip(1)) && !rl.allow(ip(1)), "burst of two");
            now.addAndGet(SEC);
            T.check(rl.allow(ip(1)) && !rl.allow(ip(1)), "one token a second");
            T.check(new RateLimiter(20, 40, 400, 10).allow(ip(1)), "default clock works");
        });
    }

    private static int take(TokenBucket b, long now, int attempts) {
        int ok = 0;
        for (int i = 0; i < attempts; i++) {
            ok += b.tryTake(now) ? 1 : 0;
        }
        return ok;
    }

    private static int count(RateLimiter rl, InetAddress ip, long now, int attempts) {
        int ok = 0;
        for (int i = 0; i < attempts; i++) {
            ok += rl.allow(ip, now) ? 1 : 0;
        }
        return ok;
    }

    private static InetAddress ip(int n) throws Exception {
        return InetAddress.getByAddress(new byte[] {10, 0, (byte) (n >> 8), (byte) n});
    }
}
