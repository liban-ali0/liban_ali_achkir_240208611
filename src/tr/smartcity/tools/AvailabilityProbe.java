package tr.smartcity.tools;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;

import tr.smartcity.common.Config;
import tr.smartcity.monitoring.MetricEmitter;

/**
 * Measures the availability of one service from outside it: a call is made
 * on a fixed timetable and must answer true within a deadline.
 *
 * <p>The timetable is absolute (slot n is due at start + n / hz) and is kept
 * by a dedicated timer thread that never runs a call itself; calls run on a
 * small pool, so a hung call cannot delay the next slot. Latency and the
 * deadline are counted from the slot's scheduled time, so a probe that
 * started late is not flattered. Every slot ends as exactly one of:
 * <ul>
 * <li>ok: the call returned true within the deadline;</li>
 * <li>late: the call was still running at the deadline;</li>
 * <li>failed: the call returned false or threw, or it could not be started
 * at all (every pool thread is held by an earlier call, or the prober itself
 * was blocked past the slot's deadline).</li>
 * </ul>
 * Availability is ok / attempts, so late and failed both count against it.
 */
public final class AvailabilityProbe {
    /** Process name under which the command-line probe reports to the monitor. */
    public static final String PROC = "probe";
    /** Prefix of the four gauges that carry the emergency probe's running totals. */
    public static final String GAUGE_PREFIX = "probe.emergency.";
    /** Threads for calls in flight; with all of them held, further slots count as failed. */
    static final int POOL_SIZE = 8;

    /** Counts of one probe; attempts = ok + late + failed. */
    public record Result(String name, long attempts, long ok, long late, long failed) {
        /** Share of attempts that succeeded in time, 0..1; 0 while nothing was attempted. */
        public double availability() {
            return attempts == 0 ? 0.0 : (double) ok / attempts;
        }
    }

    /** One slot of the timetable and the call made for it. */
    private final class Slot implements Runnable {
        final long dueNanos;
        final long dueMs;
        volatile boolean settled;

        Slot(long dueNanos, long dueMs) {
            this.dueNanos = dueNanos;
            this.dueMs = dueMs;
        }

        @Override
        public void run() {
            boolean good;
            try {
                good = Boolean.TRUE.equals(call.call());
            } catch (Exception e) {
                good = false;
            }
            long elapsed = System.nanoTime() - dueNanos;
            settle(this, elapsed > deadlineNanos ? "late" : good ? "ok" : "failed", elapsed / 1000);
        }
    }

    private final String name;
    private final Callable<Boolean> call;
    private final long periodNanos;
    private final long deadlineNanos;
    private final ThreadPoolExecutor pool;
    private final Thread timer = new Thread(this::timerLoop, "probe-timer");
    /** Slots whose call may still be running, oldest first; used by the timer thread, then by stop(). */
    private final ArrayDeque<Slot> inFlight = new ArrayDeque<>();
    private volatile boolean running;

    // Guarded by this.
    private boolean started;
    private boolean stopped;
    private long ok;
    private long late;
    private long failed;
    private BufferedWriter csv;

    /** Creates a probe that makes {@code call} {@code hz} times a second, each with {@code deadlineMs} to answer true. */
    public AvailabilityProbe(String name, Callable<Boolean> call, int hz, int deadlineMs) {
        this(name, call, hz, deadlineMs, POOL_SIZE);
    }

    /** As above with a chosen number of pool threads; for tests. */
    AvailabilityProbe(String name, Callable<Boolean> call, int hz, int deadlineMs, int poolSize) {
        if (hz < 1 || hz > 1000 || deadlineMs < 1 || poolSize < 1) {
            throw new IllegalArgumentException("rate, deadline and pool size must be positive");
        }
        this.name = name;
        this.call = call;
        this.periodNanos = TimeUnit.SECONDS.toNanos(1) / hz;
        this.deadlineNanos = TimeUnit.MILLISECONDS.toNanos(deadlineMs);
        // No queue: a call either gets a thread at once or the slot fails.
        this.pool = new ThreadPoolExecutor(poolSize, poolSize, 0, TimeUnit.SECONDS, new SynchronousQueue<>(), r -> {
            Thread t = new Thread(r, "probe-" + name);
            t.setDaemon(true);
            return t;
        });
        timer.setDaemon(true);
        timer.setPriority(Thread.MAX_PRIORITY);
    }

    /**
     * Writes one row per probe to the file (created with its directory):
     * {@code slot_ms} is the slot's scheduled time in epoch milliseconds,
     * {@code latency_us} the time from then until the call returned, or -1 if
     * it had not returned (or was never started) when the slot was counted,
     * and {@code outcome} is ok, late or failed. Must be called before start().
     */
    public synchronized void setCsv(Path file) {
        if (started) {
            throw new IllegalStateException("the CSV file must be set before the probe starts");
        }
        try {
            if (file.toAbsolutePath().getParent() != null) {
                Files.createDirectories(file.toAbsolutePath().getParent());
            }
            csv = Files.newBufferedWriter(file);
            csv.write("slot_ms,latency_us,outcome\n");
        } catch (IOException e) {
            throw new UncheckedIOException("cannot write probe CSV " + file, e);
        }
    }

    /** Starts the timetable; the first slot is due at once. A probe can be started only once. */
    public synchronized void start() {
        if (started) {
            throw new IllegalStateException("probe " + name + " was already started");
        }
        started = true;
        running = true;
        timer.start();
    }

    /**
     * Stops the timetable, waits (at most the deadline) for the calls still
     * in flight to be counted, closes the CSV file and returns the totals.
     * Calling it again, or without start(), just returns the totals.
     */
    public Result stop() {
        synchronized (this) {
            if (!started || stopped) {
                return current();
            }
            stopped = true;
        }
        running = false;
        LockSupport.unpark(timer);
        boolean interrupted = false;
        while (timer.isAlive()) {
            try {
                timer.join();
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        while (!sweep()) {
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1));
        }
        pool.shutdownNow();
        synchronized (this) {
            if (csv != null) {
                try {
                    csv.close();
                } catch (IOException e) {
                    throw new UncheckedIOException("cannot finish probe CSV", e);
                }
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
        return current();
    }

    /** Totals of the slots counted so far, for live display; calls still in flight are not included yet. */
    public synchronized Result current() {
        return new Result(name, ok + late + failed, ok, late, failed);
    }

    /**
     * Runs one probe per named call, all at the same rate and deadline, for
     * the given time. Prints one line per second with the running totals and
     * a SUMMARY line per probe at the end, and returns the results in the
     * map's order. This is the entry point for a command-line prober: build
     * the calls for the services to watch and pass them in.
     */
    public static List<Result> runAll(Map<String, Callable<Boolean>> calls, int hz, int deadlineMs,
            Duration duration, PrintStream out) throws InterruptedException {
        return runAll(calls, hz, deadlineMs, duration, out, null, totals -> { });
    }

    /**
     * As above; with a {@code csvDir} each probe also writes its rows to
     * {@code <csvDir>/<name>.csv}, and {@code report} is given the running
     * totals every second and the final ones at the end.
     */
    private static List<Result> runAll(Map<String, Callable<Boolean>> calls, int hz, int deadlineMs,
            Duration duration, PrintStream out, Path csvDir, Consumer<List<Result>> report)
            throws InterruptedException {
        List<AvailabilityProbe> probes = new ArrayList<>();
        calls.forEach((name, call) -> {
            AvailabilityProbe p = new AvailabilityProbe(name, call, hz, deadlineMs);
            if (csvDir != null) {
                p.setCsv(csvDir.resolve(name + ".csv"));
            }
            probes.add(p);
        });
        List<Result> results = new ArrayList<>();
        long start = System.nanoTime();
        long end = start + duration.toNanos();
        probes.forEach(AvailabilityProbe::start);
        try {
            for (long second = 1;; second++) {
                long tick = Math.min(end, start + TimeUnit.SECONDS.toNanos(second));
                TimeUnit.NANOSECONDS.sleep(Math.max(0, tick - System.nanoTime()));
                if (tick == end) {
                    break;
                }
                List<Result> totals = probes.stream().map(AvailabilityProbe::current).toList();
                StringBuilder line = new StringBuilder(String.format(Locale.ROOT, "t=%ds", second));
                totals.forEach(r -> line.append("  ").append(format(r)));
                out.println(line);
                report.accept(totals);
            }
        } finally {
            probes.forEach(p -> results.add(p.stop()));
        }
        results.forEach(r -> out.println("SUMMARY " + format(r)));
        report.accept(results);
        return results;
    }

    /**
     * Probes the priority services of a deployment from outside them, for
     * the given time, at {@code probe.hz} with {@code probe.deadlineMs}:
     * Emergency Override on {@code corridor-a} as a logged-in officer (see
     * {@link OfficerOverrideCall}; run it on the Safety LAN) and, only if
     * {@code telemetry} is set, GET_TELEMETRY on the city's priority port
     * under the monitor identity (possible only in the management zone).
     * Output is that of {@link #runAll}; with a {@code csvDir} the per-probe
     * rows go to {@code emergency.csv} and {@code telemetry.csv} there.
     *
     * <p>The running totals of the emergency probe are also reported to the
     * monitor every second, as the gauges {@code probe.emergency.attempts},
     * {@code .ok}, {@code .late} and {@code .failed} of the process
     * {@code probe}: authenticated datagrams from {@code probe.host} under
     * the key in {@code <runDir>/officer/metrics.key}. The dashboard's
     * Emergency availability is built from them, so it never rests on what
     * the emergency service says about itself.
     */
    public static List<Result> probeServices(Config cfg, Duration duration, Path csvDir, boolean telemetry,
            PrintStream out) throws IOException, GeneralSecurityException, InterruptedException {
        Path officerDir = Path.of(cfg.get("runDir")).resolve("officer");
        try (OfficerOverrideCall officer = new OfficerOverrideCall(cfg);
                TelemetryCall grid = telemetry ? new TelemetryCall(cfg, 1) : null;
                MetricEmitter emitter = MetricEmitter.forService(cfg, PROC, officerDir.resolve("metrics.key"))) {
            officer.login(); // wrong credentials or an unreachable service end the run here, with the reason
            Map<String, Callable<Boolean>> calls = new LinkedHashMap<>();
            calls.put("emergency", officer);
            if (grid != null) {
                calls.put("telemetry", grid);
            }
            return runAll(calls, cfg.getInt("probe.hz"), cfg.getInt("probe.deadlineMs"), duration, out, csvDir,
                    totals -> {
                        Result r = totals.get(0);
                        emitter.gauge(GAUGE_PREFIX + "attempts", r.attempts());
                        emitter.gauge(GAUGE_PREFIX + "ok", r.ok());
                        emitter.gauge(GAUGE_PREFIX + "late", r.late());
                        emitter.gauge(GAUGE_PREFIX + "failed", r.failed());
                    });
        }
    }

    /**
     * Command line:
     * {@code AvailabilityProbe --config <file> --seconds N [--csv dir] [--telemetry]}.
     * See {@link #probeServices}. Exits 2 on bad usage and 1 if the probes could not be run.
     */
    public static void main(String[] args) {
        Path config = null;
        Path csv = null;
        int seconds = 0;
        boolean telemetry = false;
        try {
            for (int i = 0; i < args.length; i++) {
                switch (args[i]) {
                    case "--config" -> config = Path.of(args[++i]);
                    case "--seconds" -> seconds = Integer.parseInt(args[++i]);
                    case "--csv" -> csv = Path.of(args[++i]);
                    case "--telemetry" -> telemetry = true;
                    default -> throw new IllegalArgumentException(args[i]);
                }
            }
        } catch (RuntimeException e) {
            config = null;
        }
        if (config == null || seconds < 1) {
            System.err.println("usage: AvailabilityProbe --config <file> --seconds N [--csv dir] [--telemetry]");
            System.exit(2);
        }
        try {
            probeServices(Config.load(config), Duration.ofSeconds(seconds), csv, telemetry, System.out);
            System.exit(0);
        } catch (Exception e) {
            System.err.println("probe: " + e);
            System.exit(1);
        }
    }

    private static String format(Result r) {
        return String.format(Locale.ROOT, "%s attempts=%d ok=%d late=%d failed=%d availability=%.2f%%",
                r.name(), r.attempts(), r.ok(), r.late(), r.failed(), 100 * r.availability());
    }

    /** Timer thread: fire each slot when it is due and count calls that passed their deadline. */
    private void timerLoop() {
        long startNanos = System.nanoTime();
        long startMs = System.currentTimeMillis();
        for (long n = 0; running;) {
            long due = startNanos + n * periodNanos;
            long now = System.nanoTime();
            if (now >= due) { // after a stall the missed slots are fired one by one, never skipped
                fire(new Slot(due, startMs + n * periodNanos / 1_000_000), now);
                n++;
                continue;
            }
            sweep();
            Slot oldest = inFlight.peek();
            long wake = oldest == null ? due : Math.min(due, oldest.dueNanos + deadlineNanos + 1);
            LockSupport.parkNanos(wake - System.nanoTime());
        }
    }

    /** Starts the call of one slot, or counts the slot as failed if that is not possible. */
    private void fire(Slot slot, long now) {
        if (now - slot.dueNanos > deadlineNanos) {
            settle(slot, "failed", -1); // the prober itself was blocked: never sent
            return;
        }
        try {
            pool.execute(slot);
            inFlight.add(slot);
        } catch (RejectedExecutionException e) {
            settle(slot, "failed", -1); // every thread is held by an earlier call: never sent
        }
    }

    /** Counts in-flight slots that passed their deadline as late; returns true when none is left in flight. */
    private boolean sweep() {
        long now = System.nanoTime();
        for (Slot s = inFlight.peek(); s != null; s = inFlight.peek()) {
            if (!s.settled) {
                if (now - s.dueNanos <= deadlineNanos) {
                    return false;
                }
                settle(s, "late", -1);
            }
            inFlight.poll();
        }
        return true;
    }

    /** Counts a slot once, whoever gets here first: its call on return or the sweep at the deadline. */
    private synchronized void settle(Slot slot, String outcome, long micros) {
        if (slot.settled) {
            return;
        }
        slot.settled = true;
        switch (outcome) {
            case "ok" -> ok++;
            case "late" -> late++;
            default -> failed++;
        }
        if (csv != null) {
            try {
                csv.write(slot.dueMs + "," + micros + "," + outcome + "\n");
            } catch (IOException e) {
                System.err.println("probe " + name + ": CSV write failed, no more rows: " + e);
                csv = null;
            }
        }
    }
}
