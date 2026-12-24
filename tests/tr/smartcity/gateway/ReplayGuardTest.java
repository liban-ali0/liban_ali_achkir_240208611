package tr.smartcity.gateway;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests the replay checks: timestamp window, nonce cache, sequence window, persistence. */
public final class ReplayGuardTest implements Suite {
    private static final long W = 5000;
    private static final int SEQ_W = 1024;
    private static final long T0 = 1_000_000;

    private static ReplayGuard guard(Path file, long start) {
        return new ReplayGuard(file, W, SEQ_W, start);
    }

    private static Path tempFile() throws Exception {
        return Files.createTempDirectory("replayguard").resolve("replay.state");
    }

    /** Asserts that the call is rejected with exactly the given reason. */
    private static void rejected(Reason want, ReplayGuard g, String nonce, long seq, long ts, long now) {
        RejectedException e = T.throwsEx(RejectedException.class, () -> g.accept("bank", nonce, seq, ts, now));
        T.eq(want, e.reason());
    }

    @Override
    public void run(T t) throws Exception {
        t.test("concurrentDuplicate: 64 threads, same triple, exactly one accepted", () -> {
            ReplayGuard g = guard(tempFile(), 0);
            int n = 64;
            CountDownLatch ready = new CountDownLatch(n);
            CountDownLatch go = new CountDownLatch(1);
            AtomicInteger ok = new AtomicInteger();
            AtomicInteger replay = new AtomicInteger();
            Thread[] threads = new Thread[n];
            for (int i = 0; i < n; i++) {
                threads[i] = new Thread(() -> {
                    ready.countDown();
                    try {
                        go.await();
                        g.accept("bank", "same-nonce", 7, T0, T0);
                        ok.incrementAndGet();
                    } catch (RejectedException e) {
                        if (e.reason() == Reason.REPLAY_NONCE) {
                            replay.incrementAndGet();
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                });
                threads[i].start();
            }
            ready.await();
            go.countDown();
            for (Thread th : threads) {
                th.join();
            }
            T.eq(1, ok.get());
            T.eq(n - 1, replay.get());
        });

        t.test("out-of-order sequences inside the window are accepted once each", () -> {
            ReplayGuard g = guard(tempFile(), 0);
            g.accept("bank", "top", 2000, T0, T0);
            for (long seq = 1999; seq > 2000 - SEQ_W; seq--) {
                g.accept("bank", "a" + seq, seq, T0, T0);
            }
            for (long seq = 2000; seq > 2000 - SEQ_W; seq--) {
                rejected(Reason.REPLAY_SEQUENCE, g, "b" + seq, seq, T0, T0);
            }
            g.accept("bank", "next", 2001, T0, T0);
        });

        t.test("a sequence 1025 below the highest is rejected", () -> {
            ReplayGuard g = guard(tempFile(), 0);
            g.accept("bank", "n1", 5000, T0, T0);
            rejected(Reason.REPLAY_SEQUENCE, g, "n2", 5000 - 1025, T0, T0);
            rejected(Reason.REPLAY_SEQUENCE, g, "n3", 5000 - SEQ_W, T0, T0);
            g.accept("bank", "n4", 5000 - (SEQ_W - 1), T0, T0);
            rejected(Reason.BAD_INPUT, g, "n5", -1, T0, T0);
        });

        t.test("a jump far ahead forgets the old window but keeps replay protection", () -> {
            ReplayGuard g = guard(tempFile(), 0);
            g.accept("bank", "n1", 10, T0, T0);
            g.accept("bank", "n2", 10 + 3L * SEQ_W, T0, T0);
            rejected(Reason.REPLAY_SEQUENCE, g, "n3", 10, T0, T0);
            rejected(Reason.REPLAY_SEQUENCE, g, "n4", 10 + 3L * SEQ_W, T0, T0);
            g.accept("bank", "n5", 9 + 3L * SEQ_W, T0, T0);
        });

        t.test("timestamps 5001 ms old or ahead are rejected, 4999 accepted", () -> {
            ReplayGuard g = guard(tempFile(), 0);
            rejected(Reason.STALE_TIMESTAMP, g, "n1", 1, T0 - 5001, T0);
            rejected(Reason.STALE_TIMESTAMP, g, "n2", 2, T0 + 5001, T0);
            rejected(Reason.STALE_TIMESTAMP, g, "n3", 3, Long.MIN_VALUE + T0, T0);
            g.accept("bank", "n4", 4, T0 - 4999, T0);
            g.accept("bank", "n5", 5, T0 + 4999, T0);
            g.accept("bank", "n6", 6, T0 - 5000, T0);
        });

        t.test("a nonce is reusable after expiry only with a fresh seq and ts", () -> {
            ReplayGuard g = guard(tempFile(), 0);
            g.accept("bank", "n", 1, T0, T0);
            rejected(Reason.REPLAY_NONCE, g, "n", 2, T0 + W, T0 + W);
            rejected(Reason.REPLAY_NONCE, g, "n", 2, T0 + 2 * W - 1, T0 + 2 * W - 1);
            long later = T0 + 2 * W;
            rejected(Reason.REPLAY_SEQUENCE, g, "n", 1, later, later);
            rejected(Reason.STALE_TIMESTAMP, g, "n", 2, T0, later);
            g.accept("bank", "n", 2, later, later);
            rejected(Reason.REPLAY_NONCE, g, "n", 3, later, later);
        });

        t.test("issuers are tracked independently", () -> {
            ReplayGuard g = guard(tempFile(), 0);
            g.accept("bank", "n", 1, T0, T0);
            g.accept("emergency", "n", 1, T0, T0);
            rejected(Reason.REPLAY_NONCE, g, "n", 2, T0, T0);
        });

        t.test("restart: a later start time rejects earlier commands, marks survive", () -> {
            Path file = tempFile();
            ReplayGuard g1 = guard(file, 0);
            g1.accept("bank", "n1", 5, T0, T0);
            g1.flush();
            T.check(Files.exists(file), "state file written by flush");

            long start = T0 + 1000;
            ReplayGuard g2 = guard(file, start);
            long now = start + 5000;
            rejected(Reason.STALE_TIMESTAMP, g2, "n2", 6, start - 1, start + 500);
            rejected(Reason.REPLAY_SEQUENCE, g2, "n3", 5, now, now);
            rejected(Reason.REPLAY_SEQUENCE, g2, "n4", 4, now, now);
            g2.accept("bank", "n5", 6, now, now);
        });

        t.test("restart: a future-dated command accepted before a crash cannot be replayed", () -> {
            Path file = tempFile();
            ReplayGuard g1 = guard(file, 0);
            g1.accept("bank", "n1", 5, T0, T0);
            g1.flush();
            // Accepted just before the crash; its sequence mark is never saved.
            g1.accept("bank", "nF", 7, T0 + 4000, T0 + 100);

            long start = T0 + 1000;
            ReplayGuard g2 = guard(file, start);
            rejected(Reason.STALE_TIMESTAMP, g2, "nF", 7, T0 + 4000, start + 500);
            // Once the window after the restart has passed, fresh commands are accepted.
            g2.accept("bank", "n8", 8, start + 5000, start + 5000);
        });

        t.test("restart: a crash before the first save still closes the replay span", () -> {
            Path file = tempFile();
            ReplayGuard g1 = guard(file, T0);
            // Accepted on a first start, then a crash with no flush and no periodic save.
            g1.accept("bank", "nF", 7, T0 + 4000, T0 + 100);

            long start = T0 + 1000;
            ReplayGuard g2 = guard(file, start);
            rejected(Reason.STALE_TIMESTAMP, g2, "nF", 7, T0 + 4000, start + 500);
        });

        t.test("restart: read-only requests are answered inside the floor, state-changing commands are not", () -> {
            Path file = tempFile();
            ReplayGuard g1 = guard(file, 0);
            g1.accept("bank", "n1", 5, T0, T0);
            g1.flush();

            long start = T0 + 1000;
            ReplayGuard g2 = guard(file, start);
            long now = start + 100;
            // A state-changing command dated inside the floor (start .. start + W) is refused.
            rejected(Reason.STALE_TIMESTAMP, g2, "w1", 6, now, now);
            // A read-only request with the same date is accepted, and so is one sent just before the start.
            g2.accept("bank", "r1", 6, now, now, true);
            g2.accept("bank", "r2", 7, start - 50, now, true);
            // It still goes through every other check: nonce, sequence number and the timestamp window.
            T.eq(Reason.REPLAY_NONCE,
                    T.throwsEx(RejectedException.class, () -> g2.accept("bank", "r1", 8, now, now, true)).reason());
            T.eq(Reason.REPLAY_SEQUENCE,
                    T.throwsEx(RejectedException.class, () -> g2.accept("bank", "r3", 6, now, now, true)).reason());
            T.eq(Reason.REPLAY_SEQUENCE,
                    T.throwsEx(RejectedException.class, () -> g2.accept("bank", "r4", 5, now, now, true)).reason());
            T.eq(Reason.STALE_TIMESTAMP,
                    T.throwsEx(RejectedException.class, () -> g2.accept("bank", "r5", 8, now - W - 1, now, true)).reason());
            T.eq(Reason.STALE_TIMESTAMP,
                    T.throwsEx(RejectedException.class, () -> g2.accept("bank", "r6", 8, now + W + 1, now, true)).reason());
            // The floor still holds for state-changing commands until it has passed.
            rejected(Reason.STALE_TIMESTAMP, g2, "w2", 9, start + W - 1, start + W - 1);
            g2.accept("bank", "w3", 9, start + W, start + W);
        });

        t.test("high-water marks are saved about once a second without flush", () -> {
            Path file = tempFile();
            ReplayGuard g1 = guard(file, 0);
            g1.accept("bank", "n1", 41, T0, T0);
            g1.accept("bank", "n2", 42, T0 + 1000, T0 + 1000);
            T.check(Files.exists(file), "state file written after one second");
            ReplayGuard g2 = guard(file, T0 + 2000);
            rejected(Reason.REPLAY_SEQUENCE, g2, "n3", 42, T0 + 7000, T0 + 7000);
            g2.accept("bank", "n4", 43, T0 + 7000, T0 + 7000);
        });

        t.test("a rejected call leaves state unchanged", () -> {
            ReplayGuard g = guard(tempFile(), 0);
            g.accept("bank", "used", 10, T0, T0);
            // Stale timestamp: neither the nonce nor the sequence may be recorded.
            rejected(Reason.STALE_TIMESTAMP, g, "a", 11, T0 - 5001, T0);
            // Replayed nonce: the fresh sequence 11 may not be recorded.
            rejected(Reason.REPLAY_NONCE, g, "used", 11, T0, T0);
            // Replayed sequence: the fresh nonce "a" may not be recorded.
            rejected(Reason.REPLAY_SEQUENCE, g, "a", 10, T0, T0);
            // A sequence far ahead on a rejected call may not move the window.
            rejected(Reason.REPLAY_NONCE, g, "used", 10 + 5L * SEQ_W, T0, T0);
            g.accept("bank", "a", 11, T0, T0);
            g.accept("bank", "b", 9, T0, T0);
        });
    }
}
