package tr.smartcity.tools;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Tests the availability probe: fixed-rate slots, late and failed outcomes,
 * a hung call that must not delay later slots, CSV rows and the multi-probe runner.
 * The plan's figures (10 Hz, 250 ms deadline, 300 ms slow call) are scaled to
 * 50 Hz, 100 ms and 150 ms so that 100 probes take 2 s instead of 10 s.
 */
public final class AvailabilityProbeTest implements Suite {
    @Override
    public void run(T t) throws Exception {
        t.test("a call that is slow every 10th time gives 90% and those probes count as late", () -> {
            AtomicInteger calls = new AtomicInteger();
            AvailabilityProbe probe = new AvailabilityProbe("slow10", () -> {
                if (calls.incrementAndGet() % 10 == 0) {
                    Thread.sleep(150);
                }
                return true;
            }, 50, 100);
            long t0 = System.nanoTime();
            probe.start();
            while (probe.current().attempts() < 100) {
                Thread.sleep(5);
            }
            AvailabilityProbe.Result r = probe.stop();
            long ms = (System.nanoTime() - t0) / 1_000_000;
            T.eq("slow10", r.name());
            T.check(r.attempts() >= 100 && r.attempts() <= 115, "attempts " + r);
            T.eq(r.attempts() / 10, r.late());
            T.eq(0L, r.failed());
            T.eq(r.attempts() - r.late(), r.ok());
            T.check(Math.abs(r.availability() - 0.90) < 0.01, "availability " + r.availability());
            // The slow calls did not push the timetable back: 100 slots at 50 Hz take 2 s.
            T.check(ms >= 1900 && ms < 3000, "100 slots took " + ms + " ms");
            T.eq(r, probe.current());
        });

        t.test("a false answer or an exception counts as failed", () -> {
            AtomicInteger calls = new AtomicInteger();
            AvailabilityProbe probe = new AvailabilityProbe("flaky", () -> {
                int n = calls.incrementAndGet();
                if (n % 3 == 0) {
                    throw new IllegalStateException("no answer");
                }
                return n % 3 == 1;
            }, 100, 100);
            probe.start();
            while (probe.current().attempts() < 30) {
                Thread.sleep(5);
            }
            AvailabilityProbe.Result r = probe.stop();
            T.eq(0L, r.late());
            T.eq(r.attempts(), r.ok() + r.failed());
            T.check(Math.abs(r.availability() - 1.0 / 3) < 0.05, r.toString());
        });

        t.test("hung calls use up the pool; the slots that cannot be started count as failed", () -> {
            CountDownLatch never = new CountDownLatch(1);
            AvailabilityProbe probe = new AvailabilityProbe("hung", () -> {
                never.await();
                return true;
            }, 50, 60, 2);
            probe.start();
            Thread.sleep(500);
            long t0 = System.nanoTime();
            AvailabilityProbe.Result r = probe.stop();
            T.check((System.nanoTime() - t0) / 1_000_000 < 1000, "stop waited for a hung call");
            T.eq(2L, r.late());
            T.eq(0L, r.ok());
            T.check(r.failed() >= 15 && r.failed() <= 30, "failed " + r);
            T.eq(r.attempts(), r.late() + r.failed());
            T.eq(0.0, r.availability());
            never.countDown();
        });

        t.test("no attempts means no availability claim", () -> {
            AvailabilityProbe.Result none = new AvailabilityProbe("idle", () -> true, 10, 250).current();
            T.eq(0L, none.attempts());
            T.eq(0.0, none.availability());
            T.eq(0.995, new AvailabilityProbe.Result("x", 1000, 995, 3, 2).availability());
        });

        t.test("bad arguments and a second start are refused", () -> {
            T.throwsEx(IllegalArgumentException.class, () -> new AvailabilityProbe("x", () -> true, 0, 250));
            T.throwsEx(IllegalArgumentException.class, () -> new AvailabilityProbe("x", () -> true, 10, 0));
            AvailabilityProbe probe = new AvailabilityProbe("x", () -> true, 10, 250);
            probe.start();
            T.throwsEx(IllegalStateException.class, probe::start);
            T.throwsEx(IllegalStateException.class, () -> probe.setCsv(Path.of("late.csv")));
            probe.stop();
        });

        t.test("csv has a header and one row per probe: slot time, latency, outcome", () -> {
            Path csv = Files.createTempDirectory("probe").resolve("sub").resolve("probe.csv");
            AtomicInteger calls = new AtomicInteger();
            AvailabilityProbe probe = new AvailabilityProbe("csv", () -> {
                int n = calls.incrementAndGet();
                if (n == 3) {
                    Thread.sleep(200);
                }
                return n != 5;
            }, 50, 100);
            probe.setCsv(csv);
            long before = System.currentTimeMillis();
            probe.start();
            while (probe.current().attempts() < 20) {
                Thread.sleep(5);
            }
            AvailabilityProbe.Result r = probe.stop();
            List<String> lines = Files.readAllLines(csv);
            T.eq("slot_ms,latency_us,outcome", lines.get(0));
            T.eq(r.attempts(), (long) lines.size() - 1);
            long ok = 0;
            long late = 0;
            long failed = 0;
            for (String line : lines.subList(1, lines.size())) {
                String[] f = line.split(",");
                T.eq(3, f.length);
                long slot = Long.parseLong(f[0]);
                T.check(slot >= before && slot <= System.currentTimeMillis(), "slot time " + line);
                long micros = Long.parseLong(f[1]);
                switch (f[2]) {
                    case "ok" -> {
                        ok++;
                        T.check(micros >= 0 && micros <= 100_000, line);
                    }
                    case "late" -> late++;
                    case "failed" -> failed++;
                    default -> throw new AssertionError("unknown outcome: " + line);
                }
            }
            T.eq(r.ok(), ok);
            T.eq(r.late(), late);
            T.eq(r.failed(), failed);
            T.eq(1L, late);
            T.eq(1L, failed);
        });

        t.test("runAll probes several services together and prints a line per second and a summary", () -> {
            Map<String, Callable<Boolean>> probes = new LinkedHashMap<>();
            probes.put("emergency", () -> true);
            probes.put("telemetry", () -> false);
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            List<AvailabilityProbe.Result> results = AvailabilityProbe.runAll(probes, 20, 100,
                    Duration.ofMillis(2200), new PrintStream(buf, true, StandardCharsets.UTF_8));
            String out = buf.toString(StandardCharsets.UTF_8);
            T.eq(2, results.size());
            T.eq("emergency", results.get(0).name());
            T.eq(1.0, results.get(0).availability());
            T.eq("telemetry", results.get(1).name());
            T.eq(0.0, results.get(1).availability());
            T.check(results.get(0).attempts() >= 40 && results.get(0).attempts() <= 50, results.toString());
            List<String> lines = out.lines().toList();
            T.check(lines.size() >= 4, out); // 2 per-second lines, then one summary line per probe
            T.check(lines.get(0).contains("emergency") && lines.get(0).contains("telemetry"), out);
            T.check(out.contains("SUMMARY emergency") && out.contains("100.00%"), out);
            T.check(out.contains("SUMMARY telemetry") && out.contains("0.00%"), out);
        });
    }
}
