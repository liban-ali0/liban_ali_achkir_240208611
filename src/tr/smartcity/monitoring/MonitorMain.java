package tr.smartcity.monitoring;

import java.awt.GraphicsEnvironment;
import java.io.BufferedWriter;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.swing.SwingUtilities;

import tr.smartcity.audit.WitnessStore;
import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.LineServer;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.gui.Dashboard;
import tr.smartcity.gui.DashboardModel;
import tr.smartcity.gui.Figures;
import tr.smartcity.gui.MetricNames;
import tr.smartcity.monitoring.MetricCollector.Alert;
import tr.smartcity.monitoring.MetricCollector.ProcView;
import tr.smartcity.monitoring.MetricCollector.Snapshot;
import tr.smartcity.tools.AvailabilityProbe;
import tr.smartcity.tools.TelemetryCall;

/**
 * The {@code monitor} process of the management zone. It runs
 * <ul>
 * <li>the {@link MetricCollector} on {@code monitor.metrics.port} (UDP), with
 *     the keys in {@code <runDir>/monitor/metrics-keys/} and each reporter's
 *     only permitted source address from its {@code <proc>.host} key;</li>
 * <li>the audit witness: a mutual-TLS listener on
 *     {@code monitor.checkpoint.port} that serves the certificate
 *     {@code city} from {@code monitor.checkpoint.allowedPeers} only and
 *     stores its checkpoints through a {@link WitnessStore} in
 *     {@code <runDir>/monitor/witness/}; a conflicting or rolled-back
 *     checkpoint raises an alert on the dashboard;</li>
 * <li>the Grid Telemetry probe: a signed read from the city's priority port
 *     at {@code probe.hz}, shown over the last {@value #PROBE_WINDOW_S} s;</li>
 * <li>the Swing {@link Dashboard}, unless started headless or without a
 *     display, with this object as its {@link DashboardModel};</li>
 * <li>a one-second log of the dashboard's key figures in
 *     {@code <runDir>/monitor/metrics.csv}, written in both modes.</li>
 * </ul>
 * Emergency Override availability is never taken from the emergency service:
 * it is built from the totals that the external probe
 * ({@link AvailabilityProbe#probeServices}) reports as process {@code probe}.
 *
 * <p>The verifier status of the audit panel is the witness's own view: OK
 * while every checkpoint it was offered extended the stored ones, MISMATCH
 * after a conflict. A conflict is kept on disk by the {@link WitnessStore}
 * ({@code <runDir>/monitor/witness/conflicts.log}), so after a restart the
 * monitor still shows MISMATCH and raises the alert again. It stays that way
 * until an operator, having investigated, runs
 * {@code MonitorMain <config> --ack-conflicts} (or
 * {@code ./run.sh monitor --ack-conflicts}), which renames the file to
 * {@code conflicts.acked-<time>.log} and exits; the monitor shows OK again
 * from its next start. Checking the city's log file against the witness is the
 * job of {@code AuditVerifier}, run where that file can be read.
 */
public final class MonitorMain implements DashboardModel {
    /** The processes whose datagrams are accepted, each from its own address. */
    public static final List<String> REPORTERS = List.of(MetricNames.PROC_BANKING, MetricNames.PROC_CRYPTO,
            MetricNames.PROC_CITY, MetricNames.PROC_EMERGENCY, AvailabilityProbe.PROC);
    /** City gauge that carries the index of the last audit record. */
    public static final String AUDIT_LAST_IDX = "audit.lastIdx";
    /** Name of the alert raised when the witness refuses a conflicting or rolled-back checkpoint. */
    public static final String WITNESS_ALERT = "alert.witness_conflict";
    /** Seconds of history the telemetry availability is computed over. */
    public static final int PROBE_WINDOW_S = 120;
    /** Header line of {@code metrics.csv}; missing values are left empty. */
    public static final String CSV_HEADER = "ts_ms,pay_p50_ms,pay_p95_ms,pay_p99_ms,offered_rps,ok_rps,err_pct,"
            + "legit_rejected_pct,cmd_p95_ms,emergency_avail_pct,telemetry_avail_pct,alerts,rejected_datagrams";

    private static final int MAX_LOCAL_ALERTS = 50;

    private final Config cfg;
    private final Path dir;
    private volatile boolean headless;

    // Assigned by start() under the lock. The volatile ones are also read without it: by the
    // dashboard's thread through the DashboardModel methods, and by the once-a-second ticker.
    private volatile MetricCollector collector;
    private volatile WitnessStore witness;
    private LineServer checkpoints;
    private TelemetryCall telemetryCall;
    private volatile AvailabilityProbe telemetry;
    private ScheduledExecutorService ticker;
    private volatile BufferedWriter csv;
    private volatile Dashboard dashboard;

    private final Deque<Alert> localAlerts = new ArrayDeque<>(); // guarded by itself
    private final Deque<AvailabilityProbe.Result> telemetryHistory = new ArrayDeque<>(); // guarded by itself

    /** Creates the monitor from a profile; nothing is opened until {@link #start}. */
    public MonitorMain(Config cfg) {
        this.cfg = cfg;
        this.dir = Path.of(cfg.get("runDir")).resolve("monitor");
    }

    /**
     * Factory for in-process use by tests: a headless monitor over the
     * provisioned run directory with the dev addresses of every zone, the
     * hardened profile's probe settings and ephemeral ports (read them with
     * {@link #metricsPort} and {@link #checkpointPort} after start). The city
     * is expected on 127.0.40.1 with its priority listener on the given
     * port. {@code overrides} replaces individual config keys.
     */
    public static MonitorMain loopback(Path runDir, int cityPriorityPort, Map<String, String> overrides) {
        Map<String, String> m = new HashMap<>();
        m.put("runDir", runDir.toString());
        m.put("banking.host", "127.0.10.1");
        m.put("emergency.host", "127.0.20.1");
        m.put("probe.host", "127.0.20.9");
        m.put("crypto.host", "127.0.30.1");
        m.put("city.host", "127.0.40.1");
        m.put("city.priority.port", Integer.toString(cityPriorityPort));
        m.put("monitor.host", "127.0.50.1");
        m.put("monitor.metrics.port", "0");
        m.put("monitor.checkpoint.port", "0");
        m.put("monitor.checkpoint.allowedPeers", "127.0.40.1");
        m.put("monitor.checkpoint.workers", "2");
        m.put("monitor.checkpoint.queue", "8");
        m.put("probe.hz", "10");
        m.put("probe.deadlineMs", "250");
        m.putAll(overrides);
        MonitorMain monitor = new MonitorMain(Config.of(m));
        monitor.setHeadless(true);
        return monitor;
    }

    /** Chooses whether {@link #start} opens the dashboard window (default: it does, if there is a display). */
    public void setHeadless(boolean headless) {
        this.headless = headless;
    }

    /**
     * Loads keys and starts the collector, the witness listener, the
     * telemetry probe, the CSV log and, unless headless, the dashboard.
     * Throws if key material is missing, the witness file is damaged or a
     * port cannot be bound; whatever was opened is closed again.
     */
    public synchronized void start() throws IOException, GeneralSecurityException {
        if (collector != null) {
            throw new IllegalStateException("monitor was already started");
        }
        Path pub = Path.of(cfg.get("runDir")).resolve("pub");
        try {
            Map<String, byte[]> keys = new HashMap<>();
            Map<String, InetAddress> sources = new HashMap<>();
            for (String proc : REPORTERS) {
                Path keyFile = dir.resolve("metrics-keys").resolve(proc + ".key");
                String address = cfg.get(proc + ".host", null);
                if (address != null && Files.isRegularFile(keyFile)) {
                    keys.put(proc, Crypto.unb64(Files.readString(keyFile).trim()));
                    sources.put(proc, InetAddress.getByName(address));
                }
            }
            collector = new MetricCollector(new InetSocketAddress(host(), cfg.getInt("monitor.metrics.port")), keys,
                    sources);
            collector.start();

            witness = new WitnessStore(witnessDir(), Crypto.loadPublic(pub.resolve("city-audit.pub")),
                    Crypto.loadPrivate(dir.resolve("witness.key")));
            witness.setConflictListener(detail -> raiseAlert(WITNESS_ALERT, detail));
            if (witness.conflictCount() > 0) {
                raiseAlert(WITNESS_ALERT, witness.conflictCount() + " unacknowledged from an earlier run; first: "
                        + witness.firstConflict());
            }
            Set<InetAddress> allowed = new HashSet<>();
            for (String a : cfg.get("monitor.checkpoint.allowedPeers").split(",")) {
                if (!a.isBlank()) {
                    allowed.add(InetAddress.getByName(a.trim()));
                }
            }
            char[] pass = Files.readString(dir.resolve("tls.pass")).trim().toCharArray();
            SSLContext tls = TlsContexts.server(dir.resolve("tls.p12"), pass, dir.resolve("trust.p12"), pass);
            WitnessStore store = witness;
            // The transport checks the certificate; the zone's address allowlist is checked here.
            checkpoints = new LineServer("monitor-checkpoint", tls,
                    new InetSocketAddress(host(), cfg.getInt("monitor.checkpoint.port")), true, Set.of("city"),
                    cfg.getInt("monitor.checkpoint.workers"), cfg.getInt("monitor.checkpoint.queue"),
                    WitnessStore.BUSY_REPLY, (line, peer) -> allowed.contains(peer.address()) ? store.accept(line) : null);
            checkpoints.start();

            telemetryCall = new TelemetryCall(cfg, 0);
            telemetry = new AvailabilityProbe("telemetry", telemetryCall, cfg.getInt("probe.hz"),
                    cfg.getInt("probe.deadlineMs"));
            telemetry.start();

            Path file = metricsCsv();
            boolean fresh = !Files.exists(file) || Files.size(file) == 0;
            csv = Files.newBufferedWriter(file, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            if (fresh) {
                csv.write(CSV_HEADER + "\n");
                csv.flush();
            }
            ticker = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "monitor-ticker");
                t.setDaemon(true);
                return t;
            });
            ticker.scheduleAtFixedRate(this::tick, 1, 1, TimeUnit.SECONDS);

            if (!headless && !GraphicsEnvironment.isHeadless()) {
                SwingUtilities.invokeLater(() -> {
                    dashboard = new Dashboard(this);
                    dashboard.showWindow();
                });
            }
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            stop();
            throw e;
        }
    }

    /** Stops everything {@link #start} started; stored checkpoints and the CSV log stay on disk. Safe to call twice. */
    public synchronized void stop() {
        if (ticker != null) {
            ticker.shutdownNow();
            try {
                ticker.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            ticker = null;
        }
        if (telemetry != null) {
            telemetry.stop();
        }
        if (telemetryCall != null) {
            telemetryCall.close();
        }
        if (checkpoints != null) {
            checkpoints.stop();
        }
        if (collector != null) {
            collector.stop();
        }
        if (csv != null) {
            try {
                csv.close();
            } catch (IOException e) {
                System.err.println("monitor: cannot close " + metricsCsv() + ": " + e);
            }
            csv = null;
        }
        Dashboard d = dashboard;
        if (d != null) {
            d.close();
        }
    }

    /** The address both listeners bind to. */
    public InetAddress host() throws IOException {
        return InetAddress.getByName(cfg.get("monitor.host"));
    }

    /** The bound UDP port of the metrics collector (after start). */
    public synchronized int metricsPort() {
        return collector.port();
    }

    /** The bound port of the checkpoint listener (after start). */
    public synchronized int checkpointPort() {
        return checkpoints.port();
    }

    /** The witness's own directory, {@code <runDir>/monitor/witness}. */
    public Path witnessDir() {
        return dir.resolve("witness");
    }

    /** The one-second log of key figures, {@code <runDir>/monitor/metrics.csv}. */
    public Path metricsCsv() {
        return dir.resolve("metrics.csv");
    }

    /** The witness store behind the checkpoint listener (after start). */
    public synchronized WitnessStore witness() {
        return witness;
    }

    /**
     * Raises an alert of the monitor itself. It is shown with the alerts the
     * collector received, as process {@code monitor} and trusted; the last
     * {@value #MAX_LOCAL_ALERTS} are kept.
     */
    public void raiseAlert(String name, String detail) {
        Alert a = new Alert(System.currentTimeMillis(), MetricCollector.SELF, name, MetricEmitter.clean(detail), true,
                false);
        synchronized (localAlerts) {
            localAlerts.addLast(a);
            if (localAlerts.size() > MAX_LOCAL_ALERTS) {
                localAlerts.removeFirst();
            }
        }
    }

    // ---- DashboardModel ----

    /** The collector's live snapshot with the monitor's own alerts merged in by time; null before start. */
    @Override
    public Snapshot snapshot() {
        MetricCollector c = collector;
        if (c == null) {
            return null;
        }
        Snapshot s = c.current();
        List<Alert> merged = new ArrayList<>(s.alerts());
        synchronized (localAlerts) {
            if (localAlerts.isEmpty()) {
                return s;
            }
            merged.addAll(localAlerts);
        }
        merged.sort(Comparator.comparingLong(Alert::time));
        return new Snapshot(s.takenAt(), s.procs(), List.copyOf(merged), s.accepted(), s.rejected());
    }

    /**
     * Probe results: {@code emergency} from the totals last reported by the
     * external probe (absent until it has reported), then {@code telemetry}
     * from the monitor's own probe over the last {@value #PROBE_WINDOW_S} s.
     */
    @Override
    public List<ProbeView> probes() {
        List<ProbeView> out = new ArrayList<>();
        MetricCollector c = collector;
        ProcView probe = c == null ? null : c.current().proc(AvailabilityProbe.PROC);
        Long attempts = probe == null ? null : probe.gauges().get(AvailabilityProbe.GAUGE_PREFIX + "attempts");
        if (attempts != null) {
            Map<String, Long> g = probe.gauges();
            out.add(view("emergency", attempts, g.getOrDefault(AvailabilityProbe.GAUGE_PREFIX + "ok", 0L),
                    g.getOrDefault(AvailabilityProbe.GAUGE_PREFIX + "late", 0L),
                    g.getOrDefault(AvailabilityProbe.GAUGE_PREFIX + "failed", 0L)));
        }
        AvailabilityProbe t = telemetry;
        if (t != null) {
            AvailabilityProbe.Result now = t.current();
            AvailabilityProbe.Result base;
            synchronized (telemetryHistory) {
                base = telemetryHistory.peekFirst();
            }
            out.add(base == null ? view("telemetry", now.attempts(), now.ok(), now.late(), now.failed())
                    : view("telemetry", now.attempts() - base.attempts(), now.ok() - base.ok(),
                            now.late() - base.late(), now.failed() - base.failed()));
        }
        return out;
    }

    /** Last audit index reported by the city, the witness's last checkpoint and the witness's verdict. */
    @Override
    public AuditView audit() {
        MetricCollector c = collector;
        WitnessStore w = witness;
        if (c == null || w == null) {
            return null;
        }
        ProcView city = c.current().proc(MetricNames.PROC_CITY);
        Long last = city == null ? null : city.gauges().get(AUDIT_LAST_IDX);
        long conflicts = w.conflictCount();
        String status = conflicts > 0 ? "MISMATCH (" + conflicts + "): " + w.lastConflict()
                : w.lastIdx() < 0 ? "no checkpoint yet" : "OK";
        return new AuditView(last == null ? -1 : last, w.lastIdx(), w.lastTs(), status);
    }

    /**
     * Runs the monitor: {@code MonitorMain <config.properties> [--headless]}.
     * Stops cleanly on SIGTERM; closing the dashboard window does not end
     * the process, because the collector and the witness must keep running.
     * {@code MonitorMain <config.properties> --ack-conflicts} starts nothing:
     * it acknowledges the recorded witness conflicts (see the class comment) and exits.
     */
    public static void main(String[] args) throws Exception {
        List<String> rest = new ArrayList<>(List.of(args));
        boolean headless = rest.remove("--headless");
        boolean ack = rest.remove("--ack-conflicts");
        if (rest.size() != 1 || rest.get(0).startsWith("-")) {
            System.err.println("usage: MonitorMain <config.properties> [--headless | --ack-conflicts]");
            System.exit(2);
        }
        MonitorMain monitor = new MonitorMain(Config.load(Path.of(rest.get(0))));
        if (ack) {
            Path kept = WitnessStore.acknowledgeConflicts(monitor.witnessDir());
            System.out.println(kept == null ? "monitor: no witness conflict on record"
                    : "monitor: conflicts acknowledged, record kept as " + kept + "; restart the monitor");
            return;
        }
        monitor.setHeadless(headless);
        Runtime.getRuntime().addShutdownHook(new Thread(monitor::stop, "monitor-shutdown"));
        monitor.start();
        System.out.println("monitor: metrics on " + monitor.host().getHostAddress() + ":" + monitor.metricsPort()
                + "/udp, checkpoints on port " + monitor.checkpointPort() + ", figures in " + monitor.metricsCsv()
                + (headless || GraphicsEnvironment.isHeadless() ? " (headless)" : ""));
        new CountDownLatch(1).await(); // the worker threads are daemons
    }

    private static ProbeView view(String name, long attempts, long ok, long late, long failed) {
        return new ProbeView(name, attempts, ok, late, failed, attempts <= 0 ? Double.NaN : 100.0 * ok / attempts);
    }

    /** Once a second: remember the telemetry totals for the rolling window and append one CSV row. */
    private void tick() {
        try {
            synchronized (telemetryHistory) {
                telemetryHistory.addLast(telemetry.current());
                if (telemetryHistory.size() > PROBE_WINDOW_S) {
                    telemetryHistory.removeFirst();
                }
            }
            Snapshot s = snapshot();
            Figures f = Figures.of(s, probes());
            StringBuilder row = new StringBuilder().append(s.takenAt());
            for (double v : new double[] {f.p50Ms(), f.p95Ms(), f.p99Ms(), f.offered(), f.successful(), f.errorPct(),
                f.rejectPct(), f.cmdP95Ms(), f.emergencyAvail(), f.telemetryAvail()}) {
                row.append(',').append(Double.isNaN(v) ? "" : String.format(Locale.ROOT, "%.3f", v));
            }
            row.append(',').append(s.alerts().size()).append(',').append(s.rejectedTotal()).append('\n');
            BufferedWriter out = csv;
            if (out != null) { // null once stop() has closed the file
                out.write(row.toString());
                out.flush();
            }
        } catch (IOException | RuntimeException e) {
            System.err.println("monitor: cannot write a metrics row: " + e); // the next second tries again
        }
    }
}
