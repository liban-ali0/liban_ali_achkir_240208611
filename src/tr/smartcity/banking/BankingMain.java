package tr.smartcity.banking;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.crypto.CryptoClient;
import tr.smartcity.crypto.CryptoException;
import tr.smartcity.crypto.CryptoPaymentProvider;
import tr.smartcity.monitoring.MetricEmitter;

/**
 * The {@code banking} process: the public HTTPS API, the database, the two
 * signed links to the city, the crypto sandbox client, the reconciler and
 * the delinquency job.
 *
 * <p>Overload behaviour: admission before queueing. The JDK server hands
 * every request (and the TLS handshake of every new connection) to one
 * executor and offers no hook before that, so the executor it is given is a
 * small <em>intake</em> pool ({@code banking.intake} threads) that does only
 * the cheap part: the rate limiter decides (429) and only an admitted
 * request is offered to the real pool, {@code banking.workers} threads fed
 * by a bounded queue of {@code banking.queue} entries; a full queue answers
 * 503 at once from the intake thread. The worker queue therefore never
 * grows, never holds a request the limiter would refuse, and a flood from a
 * few addresses cannot crowd legitimate users out of it. (Before Phase 5
 * the limiter ran on the worker, after queueing: 256 flooding connections
 * kept the queue full and legitimate requests were shed with 503.)
 *
 * <p>What this does not stop, and who does: the intake pool still pays a
 * TLS handshake per new connection and reads each request head, so a flood
 * that reconnects for every request, one from very many addresses, or
 * clients that trickle their request head (each holds an intake thread
 * until the header timeout) can still exhaust it. The intake queue is
 * bounded by {@code limit.hardMaxQueue}; beyond it connections are closed
 * unanswered. Those volumetric and connection-level floods belong to the
 * network layer: SYN cookies and per-source connection limits on 8443
 * (nftables, netns profile).
 *
 * <p>Files under {@code <runDir>/banking/}: {@code tls.p12}, {@code tls.pass},
 * {@code trust.p12}, the command keys and capability tokens of
 * {@code banking-payments} and {@code banking-delinquency}, their sequence
 * counters ({@code *.seq}), {@code metrics.key}, the H2 database and
 * {@code seed-users.txt}.
 */
public final class BankingMain {
    /** Config key of the hourly limit on crypto-funded actuations per user. */
    public static final String CRYPTO_LIMIT_KEY = "banking.crypto.maxPerHour";
    /** The limit used when the key is missing: a safe positive number, not "off". */
    public static final int DEFAULT_CRYPTO_MAX_PER_HOUR = 5;

    private static final String PAYMENTS = "banking-payments";
    private static final String DELINQUENCY = "banking-delinquency";
    private static final int DEFAULT_INTAKE_THREADS = 8;
    private static final int WARM_UP_TRIES = 3;

    private final Config cfg;
    private final Path dir;
    /** Test hook: wraps the transport of the payments link (fault injection). Set before start. */
    UnaryOperator<CityLink.Transport> transportWrapper = UnaryOperator.identity();
    /** Test hook: replaces the crypto provider. Set before start. */
    CryptoPaymentProvider cryptoOverride;
    /** Test hook: replaces the metrics sink. Set before start. */
    BankMetrics metricsOverride;

    private Db db;
    private AuthService auth;
    private PaymentService payments;
    private Reconciler reconciler;
    private DelinquencyJob delinquency;
    private ApiHandlers handlers;
    private CityLink payLink;
    private CityLink delinquencyLink;
    private CryptoClient cryptoClient;
    private MetricEmitter emitter;
    /** Volatile: the queue-depth gauge reads it from a metrics thread, outside the lock of start(). */
    private volatile ThreadPoolExecutor workers;
    private ThreadPoolExecutor intake;
    private HttpsServer server;

    /** Creates the service from a profile; nothing is opened until {@link #start}. */
    public BankingMain(Config cfg) {
        this.cfg = cfg;
        this.dir = Path.of(cfg.get("runDir")).resolve("banking");
    }

    /**
     * Factory for in-process use by tests: a bank over the provisioned run
     * directory on the hardened profile's dev address (127.0.10.1) with an
     * ephemeral port (read it with {@link #port} after start), a private
     * in-memory database, no seeding, no metrics, no crypto sandbox, and the
     * reconciler and delinquency schedules off (call them directly).
     * {@code overrides} replaces individual config keys.
     */
    public static BankingMain loopback(Path runDir, int cityPort, Map<String, String> overrides) {
        Map<String, String> m = new HashMap<>();
        m.put("runDir", runDir.toString());
        m.put("banking.host", "127.0.10.1");
        m.put("banking.port", "0");
        m.put("banking.workers", "16");
        m.put("banking.queue", "128");
        m.put("banking.allowedOrigins", "https://127.0.10.1:8443,https://localhost:8443");
        m.put("banking.maxBodyBytes", "4096");
        m.put("banking.headerTimeoutMs", "5000");
        m.put("banking.db.url", "jdbc:h2:mem:" + UUID.randomUUID().toString().replace("-", "") + ";DB_CLOSE_DELAY=-1");
        m.put("banking.seed", "false");
        m.put("banking.metrics", "false");
        m.put("banking.crypto.enabled", "false");
        m.put("banking.reconcile.periodMs", "0");
        m.put("banking.delinquency.periodMs", "0");
        m.put("city.host", "127.0.40.1");
        m.put("city.normal.port", Integer.toString(cityPort));
        m.put("city.normal.workers", "8");
        m.put("defence.rateLimit", "false");
        m.putAll(overrides);
        return new BankingMain(Config.of(m));
    }

    /**
     * Opens the database, loads keys, connects the links lazily and starts
     * listening. Throws if key material is missing or the port cannot be
     * bound; whatever was opened is closed again.
     */
    public synchronized void start() throws IOException, GeneralSecurityException, SQLException {
        if (db != null) {
            throw new IllegalStateException("banking was already started");
        }
        try {
            open();
        } catch (IOException | GeneralSecurityException | SQLException | RuntimeException e) {
            stop();
            throw e;
        }
    }

    /** Stops listening, ends the schedules and closes links, emitter and database. */
    public synchronized void stop() {
        if (server != null) {
            server.stop(0);
        }
        if (workers != null) {
            workers.shutdownNow();
            intake.shutdownNow();
        }
        if (reconciler != null) {
            reconciler.stop();
            delinquency.stop();
        }
        if (payLink != null) {
            payLink.close();
        }
        if (delinquencyLink != null) {
            delinquencyLink.close();
        }
        if (cryptoClient != null) {
            cryptoClient.close();
        }
        if (emitter != null) {
            emitter.close();
        }
        if (db != null) {
            db.close();
        }
    }

    /** The bound HTTPS port (after start). */
    public synchronized int port() {
        return server.getAddress().getPort();
    }

    /** The database (after start). */
    public synchronized Db db() {
        return db;
    }

    /** The login and session service (after start). */
    public synchronized AuthService auth() {
        return auth;
    }

    /** The payment service (after start). */
    public synchronized PaymentService payments() {
        return payments;
    }

    /** The reconciler (after start); its schedule runs unless {@code banking.reconcile.periodMs} is 0. */
    public synchronized Reconciler reconciler() {
        return reconciler;
    }

    /** The delinquency job (after start); its schedule runs unless {@code banking.delinquency.periodMs} is 0. */
    public synchronized DelinquencyJob delinquency() {
        return delinquency;
    }

    /** The request handler (after start); tests reach its hook through this. */
    synchronized ApiHandlers handlers() {
        return handlers;
    }

    /** Runs the banking service: {@code BankingMain <config.properties>}. Stops cleanly on SIGTERM. */
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: BankingMain <config.properties>");
            System.exit(2);
        }
        BankingMain bank = new BankingMain(Config.load(Path.of(args[0])));
        Runtime.getRuntime().addShutdownHook(new Thread(bank::stop, "banking-shutdown"));
        bank.start();
        System.out.println("banking: HTTPS API on port " + bank.port());
        new CountDownLatch(1).await(); // the worker threads are daemons
    }

    private void open() throws IOException, GeneralSecurityException, SQLException {
        InetAddress host = InetAddress.getByName(cfg.get("banking.host"));
        int workerCount = cfg.getInt("banking.workers");
        char[] pass = Files.readString(dir.resolve("tls.pass")).trim().toCharArray();
        // One context serves both roles: server certificate for the API, client certificate for the links.
        SSLContext tls = TlsContexts.server(dir.resolve("tls.p12"), pass, dir.resolve("trust.p12"), pass);
        BankMetrics metrics = metrics(host);

        db = new Db(cfg.get("banking.db.url", "jdbc:h2:file:" + dir.resolve("bank").toAbsolutePath()),
                workerCount + 2);
        db.migrate();
        auth = new AuthService(db, System::currentTimeMillis, AuthService.DEFAULT_HASH_PERMITS,
                intOf("session.lifetimeMin", (int) (AuthService.SESSION_MS / 60_000)) * 60_000L);
        if (cfg.get("banking.seed", "true").equals("true")) {
            auth.seed(dir.resolve("seed-users.txt"));
        }

        int timeoutMs = intOf("banking.city.timeoutMs", 3000);
        int pool = intOf("banking.city.pool", 4);
        if (pool + 1 > cfg.getInt("city.normal.workers")) {
            throw new IllegalArgumentException("banking.city.pool + 1 must not exceed city.normal.workers");
        }
        InetSocketAddress local = new InetSocketAddress(host, 0);
        InetSocketAddress city = new InetSocketAddress(InetAddress.getByName(cfg.get("city.host")),
                cfg.getInt("city.normal.port"));
        PublicKey receiptKey = Crypto.loadPublic(Path.of(cfg.get("runDir")).resolve("pub").resolve("city-receipt.pub"));
        payLink = link(PAYMENTS, transportWrapper.apply(CityLink.pool(tls, local, city, timeoutMs, pool)), receiptKey);
        delinquencyLink = link(DELINQUENCY, CityLink.pool(tls, local, city, timeoutMs, 1), receiptKey);

        payments = new PaymentService(db, payLink, crypto(tls, local), System::currentTimeMillis, metrics,
                timeoutMs + 2000L);
        payments.setCryptoActuationLimit(cryptoLimit(cfg, System.err));
        int seedDue = intOf("banking.seed.utilityDueMinor", 0);
        if (seedDue > 0) {
            payments.seedUtilityDue(seedDue); // demo data: a utility bill for every resident that has none
        }
        long window = intOf("replay.windowMs", 5000);
        reconciler = new Reconciler(db, payments, payLink, System::currentTimeMillis, metrics,
                new Reconciler.Settings(intOf("banking.reconcile.resendAfterMs", (int) (2 * window + 1000)),
                        intOf("banking.reconcile.backoffMs", 2000), intOf("banking.reconcile.maxBackoffMs", 60_000),
                        intOf("banking.reconcile.alertAfter", 10)));
        delinquency = new DelinquencyJob(db, delinquencyLink, System::currentTimeMillis,
                intOf("banking.delinquency.graceMin", 4320) * 60_000L, intOf("banking.delinquency.percent", 50),
                metrics);
        int period = intOf("banking.reconcile.periodMs", 2000);
        if (period > 0) {
            reconciler.start(period);
        }
        period = intOf("banking.delinquency.periodMs", 60_000);
        if (period > 0) {
            delinquency.start(period);
        }

        RateLimiter limiter = cfg.getBool("defence.rateLimit")
                ? new RateLimiter(Double.parseDouble(cfg.get("ratelimit.perIp.rate")),
                        Double.parseDouble(cfg.get("ratelimit.perIp.burst")),
                        Double.parseDouble(cfg.get("ratelimit.global.rate")), cfg.getInt("ratelimit.maxTracked"))
                : null;
        listen(host, tls, workerCount, limiter, metrics);
    }

    private void listen(InetAddress host, SSLContext tls, int workerCount, RateLimiter limiter, BankMetrics metrics)
            throws IOException {
        // The JDK server reads these once, when its classes load: a request must be complete within the
        // header timeout and a response written within twice that, or the connection is closed.
        long seconds = Math.max(1, (intOf("banking.headerTimeoutMs", 5000) + 999) / 1000);
        setIfAbsent("sun.net.httpserver.maxReqTime", Long.toString(seconds));
        setIfAbsent("sun.net.httpserver.maxRspTime", Long.toString(2 * seconds));
        // A request refused before its body was read (429, 503, 401...) must not be drained by the server:
        // an attacker could send large or never-arriving bodies and keep intake threads reading them.
        // With a drain amount of 0 such a connection is closed instead.
        setIfAbsent("sun.net.httpserver.drainAmount", "0");
        setIfAbsent("jdk.httpserver.maxConnections", Integer.toString(intOf("limit.hardMaxConnections", 10_000)));

        // Stage 2: the workers. A full queue throws, and the intake thread answers 503.
        workers = new ThreadPoolExecutor(workerCount, workerCount, 0, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(cfg.getInt("banking.queue")), threads("banking-worker"));
        // Stage 1: intake. Its queue holds at most one entry per open connection; past the hard cap the
        // executor throws and the server closes that connection.
        int intakeThreads = intOf("banking.intake", DEFAULT_INTAKE_THREADS);
        intake = new ThreadPoolExecutor(intakeThreads, intakeThreads, 0, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(intOf("limit.hardMaxQueue", 10_000)), threads("banking-intake"));
        Set<String> origins = new HashSet<>();
        for (String o : cfg.get("banking.allowedOrigins").split(",")) {
            if (!o.isBlank()) {
                origins.add(o.trim());
            }
        }
        handlers = new ApiHandlers(auth, payments, limiter, origins, cfg.getInt("banking.maxBodyBytes"), metrics,
                () -> workers.getQueue().size(), workers);

        server = HttpsServer.create(new InetSocketAddress(host, cfg.getInt("banking.port")), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(tls) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters p = TlsContexts.restrict(getSSLContext().getDefaultSSLParameters());
                p.setNeedClientAuth(false); // residents authenticate with a session token, not a certificate
                params.setSSLParameters(p);
            }
        });
        server.createContext("/", handlers);
        server.setExecutor(intake);
        server.start();
    }

    private CityLink link(String keyId, CityLink.Transport transport, PublicKey receiptKey) throws IOException {
        return new CityLink(transport, Crypto.loadPrivate(dir.resolve(keyId + ".key")), keyId,
                Files.readString(dir.resolve("cap-" + keyId + ".token")).trim(), dir.resolve(keyId + ".seq"),
                receiptKey);
    }

    /**
     * The crypto provider: the sandbox client, warmed so the first payment
     * does not pay for the handshake and kept warm so that a payment after an
     * idle spell does not either.
     */
    private CryptoPaymentProvider crypto(SSLContext tls, InetSocketAddress local) throws IOException {
        if (cryptoOverride != null) {
            return cryptoOverride;
        }
        if (!cfg.get("banking.crypto.enabled", "true").equals("true")) {
            return null;
        }
        // Out-of-range values (a timeout above the 100 ms hard limit, for one) stop the start.
        CryptoClient.Limits limits = new CryptoClient.Limits(intOf("crypto.timeoutMs", CryptoClient.TIMEOUT_MS),
                intOf("crypto.breaker.failures", CryptoClient.FAILURE_THRESHOLD),
                intOf("crypto.breaker.openMs", (int) CryptoClient.OPEN_MS));
        cryptoClient = CryptoClient.connect(tls, local,
                new InetSocketAddress(InetAddress.getByName(cfg.get("crypto.host")), cfg.getInt("crypto.port")),
                limits);
        // The very first TLS handshake of a JVM can exceed the 100 ms deadline, so try a few times.
        for (int attempt = 1; attempt <= WARM_UP_TRIES; attempt++) {
            try {
                cryptoClient.quote(PaymentService.DEFAULT_ASSET, 100);
                break;
            } catch (CryptoException e) {
                if (attempt == WARM_UP_TRIES) {
                    System.err.println("banking: crypto sandbox not reachable at start: " + e.code());
                }
            }
        }
        // From here on an idle link is pinged, so that later payments never pay for a handshake either.
        cryptoClient.keepWarm(CryptoClient.KEEP_WARM_MS);
        return cryptoClient;
    }

    private BankMetrics metrics(InetAddress host) throws IOException {
        if (metricsOverride != null) {
            return metricsOverride;
        }
        if (!cfg.get("banking.metrics", "true").equals("true")) {
            return BankMetrics.NONE;
        }
        byte[] key = Crypto.unb64(Files.readString(dir.resolve("metrics.key")).trim());
        emitter = new MetricEmitter("banking", key, new InetSocketAddress(
                InetAddress.getByName(cfg.get("monitor.host")), cfg.getInt("monitor.metrics.port")), host);
        return BankMetrics.of(emitter);
    }

    /**
     * The hourly limit on crypto-funded actuations per user from
     * {@code banking.crypto.maxPerHour}. A missing key means
     * {@link #DEFAULT_CRYPTO_MAX_PER_HOUR}, never "no limit". 0 switches the
     * limit off, and that is said loudly on {@code warn}; a negative or
     * non-numeric value stops the start.
     */
    static int cryptoLimit(Config cfg, java.io.PrintStream warn) {
        String text = cfg.get(CRYPTO_LIMIT_KEY, Integer.toString(DEFAULT_CRYPTO_MAX_PER_HOUR)).trim();
        int limit;
        try {
            limit = Integer.parseInt(text);
        } catch (NumberFormatException e) {
            limit = -1;
        }
        if (limit < 0) {
            throw new IllegalArgumentException(CRYPTO_LIMIT_KEY + " must be 0 (off) or a positive number: " + text);
        }
        if (limit == 0) {
            warn.println("banking: WARNING: " + CRYPTO_LIMIT_KEY + "=0, the limit on crypto-funded actuations"
                    + " per user is OFF. A crypto provider that confirms transfers that never happened then gives"
                    + " a resident any number of actuations. Use 0 only for load experiments.");
        }
        return limit;
    }

    private int intOf(String key, int dflt) {
        return Integer.parseInt(cfg.get(key, Integer.toString(dflt)));
    }

    private static void setIfAbsent(String property, String value) {
        if (System.getProperty(property) == null) {
            System.setProperty(property, value);
        }
    }

    private static ThreadFactory threads(String prefix) {
        AtomicInteger n = new AtomicInteger();
        return r -> {
            Thread t = new Thread(r, prefix + "-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
    }
}
