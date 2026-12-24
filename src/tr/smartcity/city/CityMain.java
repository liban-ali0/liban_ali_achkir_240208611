package tr.smartcity.city;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import javax.net.ssl.SSLContext;

import tr.smartcity.audit.AuditLog;
import tr.smartcity.audit.Checkpoint;
import tr.smartcity.audit.WitnessClient;
import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.KeyRegistry;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.LineHandler;
import tr.smartcity.common.LineServer;
import tr.smartcity.common.PeerInfo;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.gateway.EmergencyCommandProcessor;
import tr.smartcity.gateway.PaymentCommandProcessor;
import tr.smartcity.gateway.Reason;
import tr.smartcity.gateway.RejectionListener;
import tr.smartcity.gateway.ReplayGuard;
import tr.smartcity.gateway.SecureCommandProcessor;
import tr.smartcity.gateway.SecurityGateway;
import tr.smartcity.monitoring.AlertObserver;
import tr.smartcity.monitoring.AuditObserver;
import tr.smartcity.monitoring.MetricEmitter;
import tr.smartcity.monitoring.MetricsObserver;
import tr.smartcity.monitoring.SecurityEvent;
import tr.smartcity.monitoring.SecurityEventBus;

/**
 * The {@code city} process: the OT side of the bridge. It wires the security
 * gateway, the audit log and two mutual-TLS listeners, the normal one for
 * the bank and the priority one for emergency and telemetry.
 *
 * <p>Priority isolation: the listeners share nothing that can queue. Each has
 * its own acceptor, worker pool, bounded queue, processor instance and replay
 * state file; the only shared parts are the device table (one lock per
 * device) and the audit writer, which serves priority records first.
 *
 * <p>{@code defence.prioritySplit=false} (the baseline profile) removes that
 * split so its cost can be measured: every command of both listeners then
 * waits in ONE bounded queue for ONE worker pool (sized by
 * {@code city.normal.workers} and {@code city.normal.queue}), a full queue
 * answers BUSY to either listener, and priority audit records queue like
 * normal ones. All security checks are unchanged. A missing key means true.
 *
 * <p>Monitoring, when {@code monitor.host} is configured: signed audit
 * checkpoints go to the monitor's witness through a {@link WitnessClient},
 * and a {@link MetricEmitter} bound to the city's own address reports the
 * timing {@code cmd.latency} (queue wait included when the split is off),
 * the counter {@code cmd.ok}, one counter {@code reject.<reason>} per
 * {@link Reason}, and the gauges {@code audit.lastIdx},
 * {@code queue.depth.normal} and {@code queue.depth.priority}. Refused
 * commands reach the monitor through a {@link SecurityEventBus} (Observer
 * pattern) with a {@link MetricsObserver}, an {@link AlertObserver} and an
 * {@link AuditObserver}. None of this can block or fail a command: with the
 * monitor down the city runs the same. Without {@code monitor.host} nothing
 * is sent and checkpoints are kept locally.
 *
 * <p>Files, all under {@code <runDir>/city/}: {@code audit.log},
 * {@code outcomes.log}, {@code replay-normal.state},
 * {@code replay-priority.state} and, when no monitor is configured,
 * {@code witness-local/checkpoints.log}.
 */
public final class CityMain {
    /** Process name in metrics and security events. */
    public static final String PROC = "city";

    private static final String BUSY_ID = "0".repeat(64);
    /** How an executed command (or telemetry read) shows in the reply line; its other fields cannot contain it. */
    private static final String EXECUTED_MARK = "\"status\":\"" + SecureCommandProcessor.EXECUTED + "\"";

    private final Config cfg;
    private final Path cityDir;
    private volatile Consumer<Checkpoint> checkpointSink;
    private volatile boolean sinkReplaced;
    private volatile RejectionListener rejectionListener = (processor, reason, detail, peer) -> { };

    // Assigned by start() under the lock. The volatile ones are also read without it, by the
    // worker threads (rejections, busy counts) and by the metrics sampler.
    private volatile AuditLog audit;
    private OutcomeStore outcomes;
    private ReplayGuard normalReplay;
    private ReplayGuard priorityReplay;
    private volatile LineServer normal;
    private volatile LineServer priority;
    /** The one pool both listeners share when the priority split is off; null otherwise. */
    private volatile ThreadPoolExecutor sharedPool;
    private volatile MetricEmitter emitter;
    private volatile SecurityEventBus bus;
    /** The link to the monitor's witness; null while checkpoints go to another sink. */
    private volatile WitnessClient witness;
    private ScheduledExecutorService sampler;
    private long refusedSeen; // sampler thread only

    /** Creates the service from a profile; nothing is opened until {@link #start}. */
    public CityMain(Config cfg) {
        this.cfg = cfg;
        this.cityDir = Path.of(cfg.get("runDir")).resolve("city");
        Path local = cityDir.resolve("witness-local");
        this.checkpointSink = c -> c.appendTo(local);
    }

    /**
     * Factory for in-process use by tests: a city over the provisioned run
     * directory with the hardened profile's dev address (127.0.40.1), peer
     * allowlists and pool sizes, but ephemeral ports (read them with
     * {@link #normalPort} and {@link #priorityPort} after start).
     * {@code overrides} replaces individual config keys.
     */
    public static CityMain loopback(Path runDir, Map<String, String> overrides) {
        Map<String, String> m = new HashMap<>();
        m.put("runDir", runDir.toString());
        m.put("city.host", "127.0.40.1");
        m.put("city.normal.port", "0");
        m.put("city.priority.port", "0");
        m.put("city.normal.allowedPeers", "127.0.10.1");
        m.put("city.priority.allowedPeers", "127.0.20.1,127.0.50.1");
        m.put("city.normal.workers", "8");
        m.put("city.normal.queue", "64");
        m.put("city.priority.workers", "4");
        m.put("city.priority.queue", "32");
        m.put("replay.windowMs", "5000");
        m.put("replay.seqWindow", "1024");
        m.put("audit.checkpointRecords", "50");
        m.put("audit.checkpointMs", "2000");
        m.put("defence.prioritySplit", "true");
        m.putAll(overrides);
        return new CityMain(Config.of(m));
    }

    /**
     * Loads keys, opens the audit log and the outcome table, and starts both
     * listeners. Throws if key material is missing, a state file is corrupt
     * or a port cannot be bound; whatever was opened is closed again.
     */
    public synchronized void start() throws IOException, GeneralSecurityException {
        if (audit != null) {
            throw new IllegalStateException("city was already started");
        }
        Path pub = Path.of(cfg.get("runDir")).resolve("pub");
        long startMs = System.currentTimeMillis();
        try {
            SecurityGateway.getInstance().init(KeyRegistry.load(pub), Crypto.loadPublic(pub.resolve("authority.pub")));
            PrivateKey receiptKey = Crypto.loadPrivate(cityDir.resolve("city-receipt.key"));
            char[] pass = Files.readString(cityDir.resolve("tls.pass")).trim().toCharArray();
            SSLContext tls = TlsContexts.server(cityDir.resolve("tls.p12"), pass, cityDir.resolve("trust.p12"), pass);

            emitter = MetricEmitter.forService(cfg, PROC, cityDir.resolve("metrics.key"));
            String monitorHost = cfg.get("monitor.host", null);
            if (monitorHost != null && !sinkReplaced) {
                // Leaves from the city's own address, the only one the witness serves. Only queues: never blocks.
                witness = new WitnessClient(new LineClient(
                        TlsContexts.client(cityDir.resolve("tls.p12"), pass, cityDir.resolve("trust.p12"), pass),
                        new InetSocketAddress(host(), 0), new InetSocketAddress(InetAddress.getByName(monitorHost),
                                cfg.getInt("monitor.checkpoint.port")), 1000));
                checkpointSink = witness;
            }
            // The sink is read on every checkpoint, so it can be replaced while running.
            audit = new AuditLog(cityDir.resolve("audit.log"), Crypto.loadPrivate(cityDir.resolve("city-audit.key")),
                    cfg.getInt("audit.checkpointRecords"), cfg.getInt("audit.checkpointMs"),
                    c -> checkpointSink.accept(c));
            outcomes = new OutcomeStore(cityDir.resolve("outcomes.log"));
            normalReplay = replayGuard("replay-normal.state", startMs);
            priorityReplay = replayGuard("replay-priority.state", startMs);

            PaymentCommandProcessor payment = new PaymentCommandProcessor(normalReplay, audit, receiptKey,
                    addresses("city.normal.allowedPeers"), outcomes);
            EmergencyCommandProcessor emergency = new EmergencyCommandProcessor(priorityReplay, audit, receiptKey,
                    addresses("city.priority.allowedPeers"));
            // Observer pattern: refused commands are published once and each observer does its part.
            // The gateway audits its rejections itself, so the audit observer records the other events only.
            bus = new SecurityEventBus();
            bus.subscribe(new MetricsObserver(emitter));
            bus.subscribe(new AlertObserver(emitter));
            bus.subscribe(new AuditObserver(audit, false));
            RejectionListener bridge = this::onRejected;
            payment.setRejectionListener(bridge);
            emergency.setRejectionListener(bridge);

            String busy = busyReply(receiptKey);
            if (prioritySplit()) {
                normal = listener("normal", tls, Set.of("banking"), busy, measured(payment::process),
                        cfg.getInt("city.normal.workers"), cfg.getInt("city.normal.queue"));
                priority = listener("priority", tls, Set.of("emergency", "monitor"), busy,
                        measured(emergency::process), cfg.getInt("city.priority.workers"),
                        cfg.getInt("city.priority.queue"));
            } else {
                // No split: the listener threads only hold connections (enough of them to fill the
                // shared queue); every command is run by the shared pool, in arrival order.
                int workers = cfg.getInt("city.normal.workers");
                int queue = cfg.getInt("city.normal.queue");
                sharedPool = new ThreadPoolExecutor(workers, workers, 0, TimeUnit.MILLISECONDS,
                        new ArrayBlockingQueue<>(queue), r -> {
                            Thread t = new Thread(r, "city-shared-worker");
                            t.setDaemon(true);
                            return t;
                        });
                emergency.setAuditPriority(false);
                normal = listener("normal", tls, Set.of("banking"), busy, measured(shared(payment::process, busy)),
                        workers + queue, queue);
                priority = listener("priority", tls, Set.of("emergency", "monitor"), busy,
                        measured(shared(emergency::process, busy)), workers + queue, queue);
            }
            normal.start();
            priority.start();
            sampler = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "city-metrics-sampler");
                t.setDaemon(true);
                return t;
            });
            sampler.scheduleAtFixedRate(this::sample, 0, 1, TimeUnit.SECONDS);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            stop();
            throw e;
        }
    }

    /**
     * Stops both listeners, saves replay state and closes the audit log
     * (which emits a last checkpoint), then gives the witness link a few
     * seconds to deliver what is queued and sends a last metrics report.
     */
    public synchronized void stop() {
        if (sampler != null) {
            sampler.shutdownNow();
        }
        if (normal != null) {
            normal.stop();
        }
        if (priority != null) {
            priority.stop();
        }
        if (sharedPool != null) {
            sharedPool.shutdownNow();
        }
        for (ReplayGuard guard : new ReplayGuard[] {normalReplay, priorityReplay}) {
            try {
                if (guard != null) {
                    guard.flush();
                }
            } catch (RuntimeException e) {
                System.err.println("city: cannot save replay state: " + e);
            }
        }
        if (bus != null) {
            bus.close(); // delivers what is queued while the audit log is still open
        }
        if (audit != null) {
            audit.close();
        }
        if (outcomes != null) {
            outcomes.close();
        }
        if (witness != null) {
            try {
                witness.close();
            } catch (IllegalStateException e) {
                System.err.println("city: " + e.getMessage());
            }
        }
        if (emitter != null) {
            emitter.close();
        }
    }

    /**
     * Replaces where signed audit checkpoints go (default: the monitor's
     * witness if {@code monitor.host} is configured, else appended to
     * {@code <runDir>/city/witness-local/}). The sink runs on the audit
     * writer thread and must return quickly. May be called at any time.
     */
    public void setCheckpointSink(Consumer<Checkpoint> sink) {
        this.sinkReplaced = true;
        this.checkpointSink = sink;
    }

    /** Sets the hook told about every refused command on either listener. May be called at any time. */
    public void setRejectionListener(RejectionListener listener) {
        this.rejectionListener = listener;
    }

    /** The address both listeners bind to. */
    public InetAddress host() throws IOException {
        return InetAddress.getByName(cfg.get("city.host"));
    }

    /** The bound port of the normal listener (after start). */
    public synchronized int normalPort() {
        return normal.port();
    }

    /** The bound port of the priority listener (after start). */
    public synchronized int priorityPort() {
        return priority.port();
    }

    /** The audit log file. */
    public Path auditLog() {
        return cityDir.resolve("audit.log");
    }

    /** Runs the city service: {@code CityMain <config.properties>}. Stops cleanly on SIGTERM. */
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: CityMain <config.properties>");
            System.exit(2);
        }
        CityMain city = new CityMain(Config.load(Path.of(args[0])));
        Runtime.getRuntime().addShutdownHook(new Thread(city::stop, "city-shutdown"));
        city.start();
        System.out.println("city: normal listener on " + city.host().getHostAddress() + ":" + city.normalPort()
                + ", priority listener on port " + city.priorityPort()
                + (city.prioritySplit() ? "" : " (priority split OFF: one shared pool and queue)"));
    }

    /**
     * The fixed reply of a listener whose queue is full: a REJECTED receipt
     * with reason BUSY, signed once at start. It is bound to no command
     * (command id of zeros, audit index -1) and is not audited: overload is
     * visible in the metrics, and auditing it would let a flood fill the log.
     */
    static String busyReply(PrivateKey receiptKey) {
        return Receipt.create(BUSY_ID, null, BUSY_ID, SecureCommandProcessor.REJECTED, Reason.BUSY.name(), -1,
                System.currentTimeMillis(), receiptKey).toJson();
    }

    /**
     * Bridge from the gateway's hook to the event bus and the hook set by
     * {@link #setRejectionListener}. Runs on a command's worker thread: it
     * only queues the event.
     */
    private void onRejected(String processor, Reason reason, String detail, PeerInfo peer) {
        String from = peer == null || peer.address() == null ? "?" : peer.address().getHostAddress();
        bus.publish(SecurityEvent.rejected(PROC, reason, processor + ": " + detail + " (from " + from + ")"));
        rejectionListener.onRejected(processor, reason, detail, peer);
    }

    /** Wraps a listener's handler so that every command is timed and executed ones are counted. */
    private LineHandler measured(LineHandler handler) {
        MetricEmitter metrics = emitter;
        return (line, peer) -> {
            long start = System.nanoTime();
            String reply = handler.handle(line, peer);
            metrics.timing("cmd.latency", (System.nanoTime() - start) / 1000);
            if (reply != null && reply.contains(EXECUTED_MARK)) {
                metrics.count("cmd.ok");
            }
            return reply;
        };
    }

    /** Once a second: sets the gauges and reports checkpoints the witness refused for good. */
    private void sample() {
        try {
            emitter.gauge("audit.lastIdx", audit.lastIdx());
            emitter.gauge("queue.depth.normal",
                    normal.queued() + (sharedPool == null ? 0 : sharedPool.getQueue().size()));
            emitter.gauge("queue.depth.priority", priority.queued());
            long refused = witness == null ? 0 : witness.refused();
            if (refused > refusedSeen) {
                bus.publish(SecurityEvent.of(PROC, SecurityEvent.ALERT, "the witness refused "
                        + (refused - refusedSeen) + " audit checkpoint(s): the log no longer matches what it holds"));
                refusedSeen = refused;
            }
        } catch (RuntimeException e) {
            // stopping, or a figure is not available this second: the next run tries again
        }
    }

    private ReplayGuard replayGuard(String file, long startMs) {
        return new ReplayGuard(cityDir.resolve(file), cfg.getInt("replay.windowMs"), cfg.getInt("replay.seqWindow"),
                startMs);
    }

    /** True unless the profile switches the split between normal and priority resources off. */
    private boolean prioritySplit() {
        return cfg.get("defence.prioritySplit", null) == null || cfg.getBool("defence.prioritySplit");
    }

    private LineServer listener(String which, SSLContext tls, Set<String> cns, String busy, LineHandler handler,
            int workers, int queue) throws IOException {
        InetSocketAddress bind = new InetSocketAddress(host(), cfg.getInt("city." + which + ".port"));
        return new LineServer("city-" + which, tls, bind, true, cns, workers, queue, busy, handler);
    }

    /**
     * Wraps a listener's handler so that the command waits in the shared
     * queue and runs on the shared pool; a full queue is answered with the
     * busy receipt. Used only when the priority split is off.
     */
    private LineHandler shared(LineHandler handler, String busy) {
        ThreadPoolExecutor pool = sharedPool;
        return (line, peer) -> {
            try {
                return pool.submit(() -> handler.handle(line, peer)).get();
            } catch (RejectedExecutionException e) {
                emitter.count("reject.busy");
                return busy;
            } catch (ExecutionException e) {
                return null; // cannot happen (process never throws); drop the connection if it does
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        };
    }

    /** Parses a comma-separated allowlist of literal addresses. */
    private Set<InetAddress> addresses(String key) throws IOException {
        Set<InetAddress> set = new HashSet<>();
        for (String a : cfg.get(key).split(",")) {
            if (!a.isBlank()) {
                set.add(InetAddress.getByName(a.trim()));
            }
        }
        return set;
    }
}
