package tr.smartcity.banking;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BinaryOperator;
import java.util.stream.Stream;

import javax.net.ssl.SSLContext;

import tr.smartcity.city.CityController;
import tr.smartcity.city.CityMain;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.crypto.CryptoPaymentProvider;
import tr.smartcity.tools.Provision;

/**
 * Shared set-up of the banking test suites: one provisioned run directory
 * per JVM, an in-process city on real mutual TLS, links with the provisioned
 * keys, a transport that injects faults, and small database helpers.
 */
final class BankFixture {
    private static Path run;

    private BankFixture() {
    }

    /** The provisioned run directory (created on first use, deleted at exit). */
    static synchronized Path run() throws Exception {
        if (run == null) {
            Path tmp = Files.createTempDirectory("smartcity-bank");
            Runtime.getRuntime().addShutdownHook(new Thread(() -> deleteTree(tmp)));
            Provision.provision(tmp.resolve("run"));
            run = tmp.resolve("run");
        }
        return run;
    }

    /** Starts a city with no history: its state files are deleted and every device is reset first. */
    static CityMain freshCity() throws Exception {
        Path city = run().resolve("city");
        for (String f : List.of("audit.log", "outcomes.log", "replay-normal.state", "replay-priority.state")) {
            Files.deleteIfExists(city.resolve(f));
        }
        deleteTree(city.resolve("witness-local"));
        CityController.getInstance().resetForTests();
        CityMain main = CityMain.loopback(run(), Map.of());
        main.start();
        return main;
    }

    /** Starts the city again on the same port and state files, as after a crash; overrides replace config keys. */
    static CityMain restartCity(int port, Map<String, String> overrides) throws Exception {
        Map<String, String> m = new HashMap<>(overrides);
        m.put("city.normal.port", Integer.toString(port));
        CityMain main = CityMain.loopback(run(), m);
        main.start();
        return main;
    }

    /** The bank's TLS context: its certificate for mutual TLS and the project CA as trust anchor. */
    static SSLContext bankTls() throws Exception {
        Path dir = run().resolve("banking");
        char[] pass = Files.readString(dir.resolve("tls.pass")).trim().toCharArray();
        return TlsContexts.server(dir.resolve("tls.p12"), pass, dir.resolve("trust.p12"), pass);
    }

    /** A real pooled transport from the bank's dev address to the city's normal listener. */
    static CityLink.Transport transport(int cityPort, int size) throws Exception {
        return CityLink.pool(bankTls(), new InetSocketAddress(InetAddress.getByName("127.0.10.1"), 0),
                new InetSocketAddress(InetAddress.getByName("127.0.40.1"), cityPort), 2000, size);
    }

    /** A link for one of the bank's provisioned identities over the given transport. */
    static CityLink link(String keyId, CityLink.Transport transport) throws Exception {
        Path dir = run().resolve("banking");
        return new CityLink(transport, Crypto.loadPrivate(dir.resolve(keyId + ".key")), keyId,
                Files.readString(dir.resolve("cap-" + keyId + ".token")).trim(), dir.resolve(keyId + ".seq"),
                receiptKey());
    }

    /** The city's public receipt key. */
    static PublicKey receiptKey() throws Exception {
        return Crypto.loadPublic(run().resolve("pub").resolve("city-receipt.pub"));
    }

    /** The city's private receipt key: lets a test forge what only a compromised city could. */
    static PrivateKey cityReceiptKey() throws Exception {
        return Crypto.loadPrivate(run().resolve("city").resolve("city-receipt.key"));
    }

    /** A migrated private in-memory database. */
    static Db memDb() throws SQLException {
        Db db = new Db("jdbc:h2:mem:" + UUID.randomUUID().toString().replace("-", "") + ";DB_CLOSE_DELAY=-1", 12);
        db.migrate();
        return db;
    }

    /** Inserts a user (no usable password) with an account and returns a session for it. */
    static Session user(Db db, String name, String role, String targets, long balance) throws SQLException {
        try (Connection c = db.get()) {
            long id;
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO users(username, pw_hash, salt, role, merchant_targets) VALUES (?, ?, ?, ?, ?)",
                    Statement.RETURN_GENERATED_KEYS)) {
                ps.setString(1, name);
                ps.setBytes(2, new byte[32]);
                ps.setBytes(3, new byte[16]);
                ps.setString(4, role);
                ps.setString(5, targets);
                ps.executeUpdate();
                try (ResultSet rs = ps.getGeneratedKeys()) {
                    rs.next();
                    id = rs.getLong(1);
                }
            }
            update(db, "INSERT INTO accounts(user_id, balance_minor, reserved_minor) VALUES (?, ?, 0)", id, balance);
            return new Session(id, role);
        }
    }

    /** Runs one update with bound parameters. */
    static int update(Db db, String sql, Object... args) throws SQLException {
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) {
                ps.setObject(i + 1, args[i]);
            }
            return ps.executeUpdate();
        }
    }

    /** The first column of the first row as a long (0 for SQL NULL). */
    static long num(Db db, String sql, Object... args) throws SQLException {
        return ((Number) one(db, sql, args)).longValue();
    }

    /** The first column of the first row as text. */
    static String str(Db db, String sql, Object... args) throws SQLException {
        return (String) one(db, sql, args);
    }

    private static Object one(Db db, String sql, Object... args) throws SQLException {
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) {
                ps.setObject(i + 1, args[i]);
            }
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw new AssertionError("no row for: " + sql);
                }
                Object v = rs.getObject(1);
                return v == null ? Long.valueOf(0) : v;
            }
        }
    }

    /** Balance of a user in minor units. */
    static long balance(Db db, Session s) throws SQLException {
        return num(db, "SELECT balance_minor FROM accounts WHERE user_id = ?", s.userId());
    }

    /** Reserved amount of a user in minor units. */
    static long reserved(Db db, Session s) throws SQLException {
        return num(db, "SELECT reserved_minor FROM accounts WHERE user_id = ?", s.userId());
    }

    /** Lifecycle state of a payment. */
    static String state(Db db, String paymentId) throws SQLException {
        return str(db, "SELECT state FROM payments WHERE id = ?", paymentId);
    }

    static void deleteTree(Path dir) {
        if (!Files.exists(dir)) {
            return;
        }
        try (Stream<Path> s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException e) {
            // Best effort: the directory is in the system temp area anyway.
        }
    }

    /** What a {@link Faulty} transport does to one request. */
    enum Fault {
        /** This request passes untouched (to aim a later fault at the request after it). */
        NONE,
        /** The request never reaches the city. */
        DROP_REQUEST,
        /** The city acts on the request, but its reply is lost. */
        DROP_RESPONSE,
        /** As DROP_RESPONSE, but the caller dies with an unchecked exception, like a crashing process. */
        CRASH_AFTER_DELIVERY
    }

    /** Records every metric call. */
    static final class Recorder implements BankMetrics {
        final List<String> alerts = new CopyOnWriteArrayList<>();
        final List<String> counts = new CopyOnWriteArrayList<>();

        @Override
        public void count(String name) {
            counts.add(name);
        }

        @Override
        public void timing(String name, long micros) {
        }

        @Override
        public void gauge(String name, long value) {
        }

        @Override
        public void alert(String name, String detail) {
            alerts.add(name + " " + detail);
        }
    }

    /** A transport between bank and city that loses, delays or rewrites traffic on request. */
    static final class Faulty implements CityLink.Transport {
        private final CityLink.Transport inner;
        private final ConcurrentLinkedQueue<Fault> faults = new ConcurrentLinkedQueue<>();
        /** While true every request fails before delivery, as if the city were unreachable. */
        volatile boolean down;
        /** Added to every request. */
        volatile long delayMs;
        /** If set, rewrites the next delivered reply (argument: request line, reply line), once. */
        volatile BinaryOperator<String> rewriteNext;
        /** Every request line that was handed to this transport. */
        final List<String> requests = new ArrayList<>();

        Faulty(CityLink.Transport inner) {
            this.inner = inner;
        }

        /** Applies the fault to the next request (faults queue up in order). */
        void failNext(Fault f) {
            faults.add(f);
        }

        /** Number of requests seen whose type field is the given command type. */
        synchronized long sent(String type) {
            return requests.stream().filter(l -> l.contains("\"type\":\"" + type + "\"")).count();
        }

        /** Direct access to the city, bypassing every fault. */
        CityLink.Transport direct() {
            return inner;
        }

        @Override
        public String request(String line) throws IOException {
            synchronized (this) {
                requests.add(line);
            }
            if (down) {
                throw new IOException("city unreachable (injected)");
            }
            if (delayMs > 0) {
                try {
                    Thread.sleep(delayMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            Fault f = faults.poll();
            if (f == Fault.DROP_REQUEST) {
                throw new IOException("request lost (injected)");
            }
            String reply = inner.request(line);
            if (f == Fault.DROP_RESPONSE) {
                throw new IOException("response lost (injected)");
            }
            if (f == Fault.CRASH_AFTER_DELIVERY) {
                throw new IllegalStateException("bank crashed (injected)");
            }
            BinaryOperator<String> rewrite = rewriteNext;
            if (rewrite != null) {
                rewriteNext = null;
                return rewrite.apply(line, reply);
            }
            return reply;
        }

        @Override
        public void close() {
            inner.close();
        }
    }

    /**
     * A bank without its HTTP front: database, payments link through a
     * {@link Faulty} transport, payment service and reconciler. Its clock is
     * the wall clock plus {@link #skew}, so a test can let time pass at once.
     * By default the reconciler acts immediately (no delays, no backoff) and
     * alerts after three failed attempts.
     */
    static final class Bank implements AutoCloseable {
        static final Reconciler.Settings IMMEDIATE = new Reconciler.Settings(0, 0, 0, 3);

        final Db db;
        final boolean ownsDb;
        final Faulty net;
        final CityLink link;
        final Recorder metrics = new Recorder();
        final AtomicLong skew = new AtomicLong();
        final PaymentService payments;
        final Reconciler reconciler;

        Bank(int cityPort) throws Exception {
            this(cityPort, null, null, IMMEDIATE);
        }

        /** With db null a new in-memory database is created (and closed with the bank). */
        Bank(int cityPort, Db db, CryptoPaymentProvider crypto, Reconciler.Settings settings) throws Exception {
            this.ownsDb = db == null;
            this.db = ownsDb ? memDb() : db;
            this.net = new Faulty(transport(cityPort, 4));
            this.link = link("banking-payments", net);
            this.payments = new PaymentService(this.db, link, crypto, this::now, metrics, 0);
            this.reconciler = new Reconciler(this.db, payments, link, this::now, metrics, settings);
        }

        long now() {
            return System.currentTimeMillis() + skew.get();
        }

        @Override
        public void close() {
            link.close();
            if (ownsDb) {
                db.close();
            }
        }
    }
}
