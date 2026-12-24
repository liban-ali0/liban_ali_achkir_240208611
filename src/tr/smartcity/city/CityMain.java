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
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import javax.net.ssl.SSLContext;

import tr.smartcity.audit.AuditLog;
import tr.smartcity.audit.Checkpoint;
import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.KeyRegistry;
import tr.smartcity.common.LineHandler;
import tr.smartcity.common.LineServer;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.gateway.EmergencyCommandProcessor;
import tr.smartcity.gateway.PaymentCommandProcessor;
import tr.smartcity.gateway.Reason;
import tr.smartcity.gateway.RejectionListener;
import tr.smartcity.gateway.ReplayGuard;
import tr.smartcity.gateway.SecureCommandProcessor;
import tr.smartcity.gateway.SecurityGateway;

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
 * <p>Files, all under {@code <runDir>/city/}: {@code audit.log},
 * {@code outcomes.log}, {@code replay-normal.state},
 * {@code replay-priority.state} and, until the witness service takes over,
 * {@code witness-local/checkpoints.log}.
 */
public final class CityMain {
    private static final String BUSY_ID = "0".repeat(64);

    private final Config cfg;
    private final Path cityDir;
    private volatile Consumer<Checkpoint> checkpointSink;
    private volatile RejectionListener rejectionListener = (processor, reason, detail, peer) -> { };

    private AuditLog audit;
    private OutcomeStore outcomes;
    private ReplayGuard normalReplay;
    private ReplayGuard priorityReplay;
    private LineServer normal;
    private LineServer priority;
    /** The one pool both listeners share when the priority split is off; null otherwise. */
    private ThreadPoolExecutor sharedPool;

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
            // Read the listener field on every event, so it can be replaced while running.
            payment.setRejectionListener((p, reason, detail, peer) -> rejectionListener.onRejected(p, reason, detail, peer));
            emergency.setRejectionListener((p, reason, detail, peer) -> rejectionListener.onRejected(p, reason, detail, peer));

            String busy = busyReply(receiptKey);
            if (prioritySplit()) {
                normal = listener("normal", tls, Set.of("banking"), busy, payment::process,
                        cfg.getInt("city.normal.workers"), cfg.getInt("city.normal.queue"));
                priority = listener("priority", tls, Set.of("emergency", "monitor"), busy, emergency::process,
                        cfg.getInt("city.priority.workers"), cfg.getInt("city.priority.queue"));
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
                normal = listener("normal", tls, Set.of("banking"), busy, shared(payment::process, busy),
                        workers + queue, queue);
                priority = listener("priority", tls, Set.of("emergency", "monitor"), busy,
                        shared(emergency::process, busy), workers + queue, queue);
            }
            normal.start();
            priority.start();
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            stop();
            throw e;
        }
    }

    /** Stops both listeners, saves replay state and closes the audit log (which emits a last checkpoint). */
    public synchronized void stop() {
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
        if (audit != null) {
            audit.close();
        }
        if (outcomes != null) {
            outcomes.close();
        }
    }

    /**
     * Replaces where signed audit checkpoints go (default: appended to
     * {@code <runDir>/city/witness-local/}). The sink runs on the audit
     * writer thread and must return quickly. May be called at any time.
     */
    public void setCheckpointSink(Consumer<Checkpoint> sink) {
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
