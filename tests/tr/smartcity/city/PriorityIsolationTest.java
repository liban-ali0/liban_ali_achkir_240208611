package tr.smartcity.city;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import javax.net.ssl.SSLContext;

import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.gateway.TelemetryReply;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;
import tr.smartcity.tools.Provision;

/**
 * Review focus 3: the normal listener is saturated and a priority command
 * must still complete inside 250 ms.
 *
 * <p>An in-process city with the hardened pool sizes is hammered on its
 * normal listener by 64 threads sending valid, signed payment commands. At
 * the same time one thread sends EMERGENCY_OVERRIDE and one GET_TELEMETRY at
 * 10 Hz on the priority listener, each over its own kept-alive connection.
 * A priority request is timed from its slot in the fixed timetable, so one
 * that is sent late counts as slow. The run is repeated, shorter, with
 * {@code defence.prioritySplit=false} (the baseline profile): once with the
 * same flood, where every priority command queues behind the payments, and
 * once with a flood larger than the shared queue, where priority commands
 * are answered BUSY. Those numbers are printed for comparison and nothing is
 * asserted about them. All of them are also written to
 * {@code out/priority-isolation.txt}.
 */
public final class PriorityIsolationTest implements Suite {
    private static final int HAMMER_THREADS = 64;
    /** More connections than the shared pool and queue of the baseline profile can hold (8 + 64). */
    private static final int OVERFLOW_THREADS = 160;
    private static final int PERIOD_MS = 100;
    private static final int DEADLINE_MS = 250;

    /** What one priority stream saw: attempts, verified successes and the latencies of the successes in ms. */
    private record Stream10Hz(String name, int sent, int ok, double[] sortedMs) {
        double pct(double p) {
            return sortedMs.length == 0 ? Double.NaN
                    : sortedMs[Math.max(0, (int) Math.ceil(p * sortedMs.length) - 1)];
        }

        String line() {
            return String.format(Locale.ROOT, "%-9s ok %d/%d  p50 %.1f ms  p95 %.1f ms  p99 %.1f ms  max %.1f ms",
                    name, ok, sent, pct(0.50), pct(0.95), pct(0.99), pct(1.0));
        }
    }

    /** One measured run: both priority streams and the totals of the normal stream. */
    private record Run(boolean split, int seconds, int threads, Stream10Hz override, Stream10Hz telemetry,
            long executed, long busy, long failed) {
        String text() {
            long attempts = executed + busy + failed;
            double all = Math.max(1, attempts);
            return String.format(Locale.ROOT, "prioritySplit=%s, %d s, %d threads on the normal listener%n"
                    + "  %s%n  %s%n  normal    %.0f commands/s executed; of %d attempts %.1f %% answered BUSY and"
                    + " %.1f %% dropped or timed out (queue and busy backlog full)", split, seconds, threads,
                    override.line(), telemetry.line(), executed / (double) seconds, attempts, 100.0 * busy / all,
                    100.0 * failed / all);
        }
    }

    private Path run;
    private PublicKey receiptKey;
    private final AtomicLong paymentSeq = new AtomicLong();
    private final AtomicLong emergencySeq = new AtomicLong();
    private final AtomicLong monitorSeq = new AtomicLong();
    private final AtomicLong paymentIds = new AtomicLong();

    /** A mutual-TLS client of the given service, dialling from that service's dev address. */
    private LineClient client(String service, String from, CityMain city, int port, int timeoutMs) throws Exception {
        Path dir = run.resolve(service);
        char[] pass = Files.readString(dir.resolve("tls.pass")).toCharArray();
        SSLContext ctx = TlsContexts.client(dir.resolve("tls.p12"), pass, dir.resolve("trust.p12"), pass);
        return new LineClient(ctx, new InetSocketAddress(InetAddress.getByName(from), 0),
                new InetSocketAddress(city.host(), port), timeoutMs);
    }

    /** Signs envelopes of one provisioned identity. */
    private final class Signer {
        private final String service;
        private final String keyId;
        private final PrivateKey key;
        private final String cap;
        private final AtomicLong seq;

        Signer(String service, String keyId, AtomicLong seq) throws IOException {
            this.service = service;
            this.keyId = keyId;
            this.key = Crypto.loadPrivate(run.resolve(service).resolve(keyId + ".key"));
            this.cap = Files.readString(run.resolve(service).resolve("cap-" + keyId + ".token")).trim();
            this.seq = seq;
        }

        Envelope sign(String type, String target, Map<String, Object> params) {
            return Envelope.create(type, target, params, service, keyId, cap, seq.incrementAndGet(),
                    System.currentTimeMillis(), key);
        }
    }

    /** Sends one priority request and says whether the reply is the verified answer to it. */
    @FunctionalInterface
    private interface Probe {
        boolean once(LineClient client) throws Exception;
    }

    /** One 10 Hz stream on a kept-alive connection; the connection is opened and warmed before the timetable starts. */
    private Stream10Hz stream(String name, LineClient client, Probe probe, long startNanos, int count) {
        List<Double> ms = new ArrayList<>();
        int ok = 0;
        for (int i = 0; i < count; i++) {
            long slot = startNanos + i * PERIOD_MS * 1_000_000L;
            long wait = slot - System.nanoTime();
            if (wait > 0) {
                try {
                    Thread.sleep(wait / 1_000_000, (int) (wait % 1_000_000));
                } catch (InterruptedException e) {
                    break;
                }
            }
            try {
                if (probe.once(client)) {
                    ok++;
                    ms.add((System.nanoTime() - slot) / 1e6);
                }
            } catch (Exception e) {
                // Counted as a failed probe; the client reconnects on the next one.
            }
        }
        double[] sorted = ms.stream().mapToDouble(Double::doubleValue).sorted().toArray();
        return new Stream10Hz(name, count, ok, sorted);
    }

    /** Starts a city, saturates its normal listener and measures both priority streams for the given time. */
    private Run measure(boolean split, int seconds, int hammerThreads) throws Exception {
        // A fresh replay state: a restarted guard would refuse everything for one timestamp window.
        Files.deleteIfExists(run.resolve("city").resolve("replay-normal.state"));
        Files.deleteIfExists(run.resolve("city").resolve("replay-priority.state"));
        CityController.getInstance().resetForTests();
        CityMain city = CityMain.loopback(run, Map.of("defence.prioritySplit", Boolean.toString(split)));
        city.start();
        AtomicBoolean stop = new AtomicBoolean();
        AtomicLong executed = new AtomicLong();
        AtomicLong busy = new AtomicLong();
        AtomicLong failed = new AtomicLong();
        List<Thread> threads = new ArrayList<>();
        try (LineClient em = client("emergency", "127.0.20.1", city, city.priorityPort(), 1000);
                LineClient mon = client("monitor", "127.0.50.1", city, city.priorityPort(), 1000)) {
            Signer payments = new Signer("banking", "banking-payments", paymentSeq);
            Signer emergency = new Signer("emergency", "emergency", emergencySeq);
            Signer monitor = new Signer("monitor", "monitor", monitorSeq);
            Probe override = c -> {
                Envelope e = emergency.sign("EMERGENCY_OVERRIDE", "corridor-a", Map.of());
                Receipt r = Receipt.fromJson(c.request(e.toJson()));
                return r.verify(receiptKey) && "EXECUTED".equals(r.status()) && e.cmdId().equals(r.cmdId());
            };
            Probe telemetry = c -> {
                Envelope e = monitor.sign("GET_TELEMETRY", "grid-north", Map.of());
                TelemetryReply r = TelemetryReply.fromJson(c.request(e.toJson()));
                return r.verify(receiptKey) && e.cmdId().equals(r.cmdId()) && r.readings().containsKey("loadKw");
            };
            T.check(override.once(em) && telemetry.once(mon), "priority connections are up before the flood");

            for (int i = 0; i < hammerThreads; i++) {
                int id = i;
                LineClient bank = client("banking", "127.0.10.1", city, city.normalPort(), 400);
                Thread th = new Thread(() -> {
                    try {
                        while (!stop.get()) {
                            long n = paymentIds.incrementAndGet();
                            boolean charger = n % 2 == 0;
                            Envelope e = payments.sign(charger ? "UNLOCK_CHARGER" : "OPEN_TRANSIT_GATE",
                                    String.format(charger ? "charger-%02d" : "gate-%02d", 1 + n % (charger ? 20 : 10)),
                                    Map.of("paymentId", "iso-" + n));
                            try {
                                Receipt r = Receipt.fromJson(bank.request(e.toJson()));
                                if ("EXECUTED".equals(r.status())) {
                                    executed.incrementAndGet();
                                } else if ("BUSY".equals(r.reason())) {
                                    busy.incrementAndGet();
                                    bank.close(); // the listener closes a connection it answered with BUSY
                                } else {
                                    failed.incrementAndGet();
                                }
                            } catch (IOException | RuntimeException x) {
                                failed.incrementAndGet();
                            }
                        }
                    } finally {
                        bank.close();
                    }
                }, "hammer-" + id);
                th.setDaemon(true);
                threads.add(th);
                th.start();
            }
            Thread.sleep(500); // let the flood reach saturation before the timetable starts
            executed.set(0);
            busy.set(0);
            failed.set(0);

            long start = System.nanoTime() + 20_000_000L;
            int count = seconds * 1000 / PERIOD_MS;
            Stream10Hz[] result = new Stream10Hz[2];
            Thread o = new Thread(() -> result[0] = stream("override", em, override, start, count), "probe-override");
            Thread g = new Thread(() -> result[1] = stream("telemetry", mon, telemetry, start, count), "probe-telemetry");
            o.start();
            g.start();
            o.join();
            g.join();
            return new Run(split, seconds, hammerThreads, result[0], result[1], executed.get(), busy.get(), failed.get());
        } finally {
            stop.set(true);
            for (Thread th : threads) {
                th.join(2000);
            }
            city.stop();
        }
    }

    @Override
    public void run(T t) throws Exception {
        Path tmp = Files.createTempDirectory("smartcity-isolation");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> deleteTree(tmp)));
        run = tmp.resolve("run");
        Provision.provision(run);
        receiptKey = Crypto.loadPublic(run.resolve("pub").resolve("city-receipt.pub"));
        List<String> report = new ArrayList<>();

        t.test("isolation: with the normal listener saturated, all 200 priority requests succeed, p99 < 250 ms", () -> {
            Run r = measure(true, 10, HAMMER_THREADS);
            report.add(r.text());
            System.out.println(r.text());
            T.check(r.busy() > 0, "the normal queue was saturated: BUSY replies were observed");
            T.check(r.executed() > 0, "the normal listener still executed valid commands");
            for (Stream10Hz s : Arrays.asList(r.override(), r.telemetry())) {
                T.eq(100, s.sent());
                T.eq(100, s.ok());
                T.check(s.pct(0.99) < DEADLINE_MS, s.name() + " p99 is " + s.pct(0.99) + " ms");
            }
        });

        t.test("isolation: prioritySplit off is measured under the same and a larger flood (latency not asserted)", () -> {
            Path log = run.resolve("city").resolve("audit.log");
            int before = Files.readAllLines(log).size();
            Run r = measure(false, 5, HAMMER_THREADS);
            Run overflow = measure(false, 3, OVERFLOW_THREADS);
            report.add(r.text());
            report.add(overflow.text());
            System.out.println(r.text());
            System.out.println(overflow.text());
            T.eq(50, r.override().sent());
            T.eq(50, r.telemetry().sent());
            // What is asserted is the switch itself: with the split on, the records of the priority
            // listener are flagged as overtaking; with it off, none is.
            List<String> lines = Files.readAllLines(log);
            T.check(lines.subList(0, before).stream().filter(l -> l.contains("\"proc\":\"emergency\""))
                    .allMatch(l -> l.contains("\"priority\":true")), "split on: priority records are flagged");
            T.check(lines.subList(before, lines.size()).stream().noneMatch(l -> l.contains("\"priority\":true")),
                    "split off: every record is a normal one");
        });

        if (Files.isDirectory(Path.of("out"))) {
            Files.write(Path.of("out", "priority-isolation.txt"), report);
        }
        CityController.getInstance().resetForTests();
    }

    private static void deleteTree(Path dir) {
        try (Stream<Path> s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException e) {
            // Best effort: the directory is in the system temp area anyway.
        }
    }
}
