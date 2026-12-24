package tr.smartcity.banking;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import tr.smartcity.common.Crypto;

/**
 * Password login and bearer sessions for the banking API.
 *
 * Passwords are stored as PBKDF2-HMAC-SHA256 (210 000 iterations, 16-byte
 * per-user salt, 32-byte hash). A session token is 32 random bytes; only its
 * SHA-256 is stored, so a copy of the sessions table cannot be used to log in.
 * Every failure is the same {@link AuthException}, and an unknown or malformed
 * user name costs the same PBKDF2 run as a real one, so neither the error nor
 * the timing tells an attacker which accounts exist.
 *
 * Guessing is limited at several levels, all decided in one atomic step
 * before the password is checked, so concurrent guesses cannot outrun them:
 * <ul>
 * <li>five failures in a row lock one (user name, source) pair for 60 s, so a
 *     stranger cannot lock a resident out of the resident's own address;</li>
 * <li>a source with 20 failures inside a minute, over any user names, is
 *     refused for 60 s;</li>
 * <li>a user name with 30 failures inside five minutes, over all sources, is
 *     throttled for 60 s. This is a deliberate trade-off: it lets a large
 *     distributed attacker delay a victim's logins, in exchange for capping
 *     distributed guessing against one account at 30 tries per minute;</li>
 * <li>a source gets 60 attempts a minute whatever their outcome, and at most
 *     two password hashes in flight, so it cannot buy unlimited hashing work.</li>
 * </ul>
 * A source is an IPv4 address or an IPv6 /64 prefix. Hashing runs with no
 * database connection held and under a bounded, fair set of permits.
 */
public final class AuthService {
    /** Opening balance of a seeded resident, in minor units. */
    public static final long SEED_BALANCE_MINOR = 1_000_000;
    /** Lifetime of a session unless the profile sets another ({@code session.lifetimeMin}). */
    public static final long SESSION_MS = 15 * 60_000L;
    /** Longest session lifetime a profile may ask for: one day. */
    public static final long MAX_SESSION_MS = 24 * 60 * 60_000L;
    /** Consecutive failed logins that lock a user name. */
    public static final int MAX_FAILURES = 5;
    /** How long a lock on a (user, source) pair or a refusal of a source lasts. */
    public static final long LOCK_MS = 60_000;
    /** Failed logins from one source, over all user names, that get the source refused. */
    public static final int MAX_SOURCE_FAILURES = 20;
    /** Window in which the failures of one source are counted. */
    public static final long SOURCE_WINDOW_MS = 60_000;
    /** Failed logins for one user name, over all sources, that get the name throttled. */
    public static final int MAX_NAME_FAILURES = 30;
    /** Window in which the failures of one user name are counted. */
    public static final long NAME_WINDOW_MS = 5 * 60_000L;
    /** Login attempts of any outcome one source may make per {@link #SOURCE_WINDOW_MS}. */
    public static final int MAX_SOURCE_ATTEMPTS = 60;
    /** Password hashes one source may have in flight. */
    public static final int MAX_HASHES_PER_SOURCE = 2;
    /** Password hashes that may run at once unless the constructor says otherwise. */
    public static final int DEFAULT_HASH_PERMITS = 4;

    private static final int ITERATIONS = 210_000;
    private static final int SALT_BYTES = 16;
    private static final int HASH_BITS = 256;
    private static final int TOKEN_BYTES = 32;
    private static final int MAX_TRACKED = 10_000;
    private static final long HASH_WAIT_MS = 250;
    private static final Pattern USERNAME = Pattern.compile("[a-z0-9]{3,20}");
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final String BEARER = "Bearer ";
    private static final String PASSWORD_ALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private static final String FIND_USER = "SELECT id, pw_hash, salt FROM users WHERE username = ?";
    private static final String INSERT_USER =
            "INSERT INTO users(username, pw_hash, salt, role, merchant_targets) VALUES (?, ?, ?, ?, ?)";
    private static final String INSERT_ACCOUNT =
            "INSERT INTO accounts(user_id, balance_minor, reserved_minor) VALUES (?, ?, 0)";
    private static final String INSERT_SESSION =
            "INSERT INTO sessions(token_hash, user_id, expires_ts) VALUES (?, ?, ?)";
    private static final String FIND_SESSION = "SELECT s.user_id, s.expires_ts, u.role FROM sessions s "
            + "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?";
    private static final String DELETE_SESSION = "DELETE FROM sessions WHERE token_hash = ?";
    private static final String DELETE_EXPIRED = "DELETE FROM sessions WHERE expires_ts <= ?";

    /** A counter with the start of its window and, once its limit is hit, when the lock ends (0: none). */
    private static final class Attempts {
        int failures;
        long lockedUntil;
        long windowStart;
    }

    /** A user to be inserted: name, clear password (seed file only), salt, hash, role, targets, balance. */
    private record NewUser(String username, String password, byte[] salt, byte[] hash, String role,
            String merchantTargets, long balanceMinor) {
    }

    private final Db db;
    private final LongSupplier clockMs;
    private final long sessionMs;
    private final SecureRandom random = new SecureRandom();
    private final byte[] dummySalt = randomBytes(SALT_BYTES);
    private final byte[] dummyHash = randomBytes(HASH_BITS / 8);
    private final Semaphore hashPermits;
    /** Guards the maps below. Each LinkedHashMap is bounded by maxTracked (see {@link #counter}). */
    private final Object limits = new Object();
    /** Failures per "user|source". */
    private final Map<String, Attempts> pairs = new LinkedHashMap<>();
    /** Failures per source. */
    private final Map<String, Attempts> sources = new LinkedHashMap<>();
    /** Failures per user name over all sources. */
    private final Map<String, Attempts> names = new LinkedHashMap<>();
    /** Attempts of any outcome per source. */
    private final Map<String, Attempts> sourceAttempts = new LinkedHashMap<>();
    /** Hashes in flight per source; an entry exists only while its count is positive. */
    private final Map<String, Integer> inFlight = new HashMap<>();
    /** Test hook: runs just before each login password hash, with a hashing permit held. */
    volatile Runnable beforeHash = () -> { };
    /** Test hook: hashes one source may have in flight. */
    volatile int maxInFlightPerSource = MAX_HASHES_PER_SOURCE;
    /** Test hook: entries each tracking map may hold. */
    volatile int maxTracked = MAX_TRACKED;

    /** Creates the service on a migrated database; {@code clockMs} supplies the current time. */
    public AuthService(Db db, LongSupplier clockMs) {
        this(db, clockMs, DEFAULT_HASH_PERMITS);
    }

    /** As above, with the number of login password hashes allowed to run at once. */
    public AuthService(Db db, LongSupplier clockMs, int hashPermits) {
        this(db, clockMs, hashPermits, SESSION_MS);
    }

    /** As above, with the lifetime of a session in milliseconds (1 ms to {@link #MAX_SESSION_MS}). */
    public AuthService(Db db, LongSupplier clockMs, int hashPermits, long sessionMs) {
        if (hashPermits < 1) {
            throw new IllegalArgumentException("hash permits must be at least 1");
        }
        if (sessionMs < 1 || sessionMs > MAX_SESSION_MS) {
            throw new IllegalArgumentException("session lifetime must be between 1 ms and one day");
        }
        this.sessionMs = sessionMs;
        this.db = db;
        this.clockMs = clockMs;
        this.hashPermits = new Semaphore(hashPermits, true);
    }

    /** How long a session lasts from login, in milliseconds. */
    public long sessionMs() {
        return sessionMs;
    }

    /** {@link #login(String, String, InetAddress)} for a caller with no known address (counted as loopback). */
    public String login(String username, String password) throws AuthException {
        return login(username, password, null);
    }

    /**
     * Checks a password and opens a 15-minute session.
     *
     * @param source the client's address, used for the lockout and the per-source limit; null means loopback
     * @return the bearer token (43 base64url characters); it is not stored anywhere
     * @throws AuthException for any failure: malformed input, unknown user, wrong password, lockout,
     *         a refused source, or no hashing capacity
     */
    public String login(String username, String password, InetAddress source) throws AuthException {
        boolean nameOk = username != null && USERNAME.matcher(username).matches();
        boolean passwordOk = password != null && password.length() >= 8 && password.length() <= 128;
        long now = clockMs.getAsLong();
        String sourceKey = sourceKey(source);
        String nameKey = nameOk ? username : null;
        // The attempt is counted as a failure up front and given back only if it turns out not to be one.
        if (!reserve(nameKey, sourceKey, now)) {
            throw new AuthException();
        }
        long userId = -1;
        byte[] salt = dummySalt;
        byte[] expected = dummyHash;
        byte[] actual;
        try {
            try {
                if (nameOk) {
                    try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(FIND_USER)) {
                        ps.setString(1, username);
                        try (ResultSet rs = ps.executeQuery()) {
                            if (rs.next()) {
                                userId = rs.getLong(1);
                                expected = rs.getBytes(2);
                                salt = rs.getBytes(3);
                            }
                        }
                    }
                }
                // No connection is held from here until the session insert.
                if (!acquireHashPermit()) {
                    giveBack(nameKey, sourceKey, false);
                    throw new AuthException();
                }
                try {
                    beforeHash.run();
                    // Always one PBKDF2 run, so every kind of failure takes about as long as a success.
                    actual = pbkdf2(passwordOk ? password : "malformed-password", salt);
                } finally {
                    hashPermits.release();
                }
            } finally {
                endFlight(sourceKey);
            }
            if (!(Crypto.constantTimeEquals(actual, expected) && userId >= 0 && passwordOk)) {
                throw new AuthException();
            }
            giveBack(nameKey, sourceKey, true);
            String token = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes(TOKEN_BYTES));
            try (Connection c = db.get(); PreparedStatement del = c.prepareStatement(DELETE_EXPIRED);
                    PreparedStatement ins = c.prepareStatement(INSERT_SESSION)) {
                del.setLong(1, now);
                del.executeUpdate();
                ins.setString(1, tokenHash(token));
                ins.setLong(2, userId);
                ins.setLong(3, now + sessionMs);
                ins.executeUpdate();
            }
            return token;
        } catch (SQLException e) {
            throw new IllegalStateException("login failed on the database", e);
        }
    }

    /**
     * Resolves a bearer token (with or without the "Bearer " prefix) to its session.
     *
     * @throws AuthException if the token is malformed, unknown or expired; an expired session is deleted
     */
    public Session require(String bearer) throws AuthException {
        String token = token(bearer);
        if (token == null) {
            throw new AuthException();
        }
        String hash = tokenHash(token);
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(FIND_SESSION)) {
            ps.setString(1, hash);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw new AuthException();
                }
                if (clockMs.getAsLong() >= rs.getLong(2)) {
                    deleteSession(c, hash);
                    throw new AuthException();
                }
                return new Session(rs.getLong(1), rs.getString(3));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("session lookup failed on the database", e);
        }
    }

    /** Ends the session of a bearer token; an unknown or malformed token is ignored. */
    public void logout(String bearer) {
        String token = token(bearer);
        if (token == null) {
            return;
        }
        try (Connection c = db.get()) {
            deleteSession(c, tokenHash(token));
        } catch (SQLException e) {
            throw new IllegalStateException("logout failed on the database", e);
        }
    }

    /**
     * Creates a user with an empty account and returns the new user id.
     *
     * @param merchantTargets comma-separated target ids a MERCHANT may pay for; empty for other roles
     * @throws IllegalArgumentException if the name or password is malformed
     * @throws IllegalStateException if the database refuses the row (duplicate name, unknown role)
     */
    public long createUser(String username, String password, String role, String merchantTargets) {
        if (username == null || !USERNAME.matcher(username).matches()) {
            throw new IllegalArgumentException("user name must match [a-z0-9]{3,20}");
        }
        if (password == null || password.length() < 8 || password.length() > 128) {
            throw new IllegalArgumentException("password must be 8 to 128 characters");
        }
        byte[] salt = randomBytes(SALT_BYTES);
        NewUser u = new NewUser(username, password, salt, pbkdf2(password, salt), role,
                merchantTargets == null ? "" : merchantTargets, 0);
        try (Connection c = db.get()) {
            c.setAutoCommit(false);
            long id = insert(c, u);
            c.commit();
            return id;
        } catch (SQLException e) {
            throw new IllegalStateException("cannot create user " + username, e);
        }
    }

    /**
     * Creates the demo population: residents res001..res200 with a balance of
     * {@link #SEED_BALANCE_MINOR} and merchants mer01..mer05 with their targets.
     * Each gets a random 12-character password, written as "username password"
     * lines to {@code seedFile} (mode 0600). Does nothing if already seeded.
     * The 205 password hashes are computed in parallel at the full iteration count.
     */
    public void seed(Path seedFile) throws IOException {
        try (Connection c = db.get()) {
            try (PreparedStatement ps = c.prepareStatement(FIND_USER)) {
                ps.setString(1, "res001");
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return;
                    }
                }
            }
            List<NewUser> users = hashAll(seedPlan());
            c.setAutoCommit(false);
            StringBuilder lines = new StringBuilder();
            for (NewUser u : users) {
                insert(c, u);
                lines.append(u.username()).append(' ').append(u.password()).append('\n');
            }
            if (seedFile.getParent() != null) {
                Files.createDirectories(seedFile.getParent());
            }
            Files.deleteIfExists(seedFile);
            Files.createFile(seedFile,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            Files.writeString(seedFile, lines, StandardCharsets.US_ASCII);
            c.commit();
        } catch (SQLException e) {
            throw new IllegalStateException("seeding failed on the database", e);
        }
    }

    /**
     * Names, roles, targets and fresh passwords of the seed users (not hashed yet). Names and target ids are
     * formatted with Locale.ROOT: the default locale of an ar-SA or fa-IR host would write its own digits.
     */
    private List<NewUser> seedPlan() {
        List<NewUser> plan = new ArrayList<>();
        for (int i = 1; i <= 200; i++) {
            plan.add(new NewUser(String.format(Locale.ROOT, "res%03d", i), randomPassword(), null, null, "RESIDENT", "",
                    SEED_BALANCE_MINOR));
        }
        String[] targets = {range("charger", 1, 4), range("charger", 5, 8), range("gate", 1, 5),
            range("gate", 6, 10), range("charger", 9, 20)};
        for (int i = 0; i < targets.length; i++) {
            plan.add(new NewUser(String.format(Locale.ROOT, "mer%02d", i + 1), randomPassword(), null, null, "MERCHANT",
                    targets[i], 0));
        }
        return plan;
    }

    /** "prefix-NN" ids from..to joined by commas. */
    private static String range(String prefix, int from, int to) {
        List<String> ids = new ArrayList<>();
        for (int i = from; i <= to; i++) {
            ids.add(String.format(Locale.ROOT, "%s-%02d", prefix, i));
        }
        return String.join(",", ids);
    }

    /** Salts and hashes every planned user on a small thread pool. */
    private List<NewUser> hashAll(List<NewUser> plan) {
        int threads = Math.max(1, Math.min(8, Runtime.getRuntime().availableProcessors()));
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<NewUser>> jobs = new ArrayList<>();
            for (NewUser u : plan) {
                byte[] salt = randomBytes(SALT_BYTES);
                jobs.add(pool.submit(() -> new NewUser(u.username(), u.password(), salt,
                        pbkdf2(u.password(), salt), u.role(), u.merchantTargets(), u.balanceMinor())));
            }
            List<NewUser> done = new ArrayList<>();
            for (Future<NewUser> job : jobs) {
                done.add(job.get());
            }
            return done;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while hashing seed passwords", e);
        } catch (ExecutionException e) {
            throw new IllegalStateException("hashing seed passwords failed", e.getCause());
        } finally {
            pool.shutdownNow();
        }
    }

    /** Inserts the user row and its account on the caller's transaction; returns the user id. */
    private static long insert(Connection c, NewUser u) throws SQLException {
        long id;
        try (PreparedStatement ps = c.prepareStatement(INSERT_USER, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, u.username());
            ps.setBytes(2, u.hash());
            ps.setBytes(3, u.salt());
            ps.setString(4, u.role());
            ps.setString(5, u.merchantTargets());
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                keys.next();
                id = keys.getLong(1);
            }
        }
        try (PreparedStatement ps = c.prepareStatement(INSERT_ACCOUNT)) {
            ps.setLong(1, id);
            ps.setLong(2, u.balanceMinor());
            ps.executeUpdate();
        }
        return id;
    }

    private static void deleteSession(Connection c, String hash) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(DELETE_SESSION)) {
            ps.setString(1, hash);
            ps.executeUpdate();
        }
    }

    /**
     * One atomic step before any password check. Consumes one of the source's
     * attempts, refuses if the source, the user name or the pair is locked or
     * the source already has its share of hashes in flight, and otherwise
     * counts this attempt as a failure against all three, locking whichever
     * reaches its limit. {@code name} is null for a malformed user name.
     */
    private boolean reserve(String name, String sourceKey, long now) {
        String pairKey = name == null ? null : name + "|" + sourceKey;
        synchronized (limits) {
            Attempts total = counter(sourceAttempts, sourceKey, SOURCE_WINDOW_MS, now);
            if (total.failures >= MAX_SOURCE_ATTEMPTS) {
                total.lockedUntil = total.windowStart + SOURCE_WINDOW_MS; // protects the entry from eviction
                return false;
            }
            total.failures++;
            if (locked(sources, sourceKey, now) || locked(names, name, now) || locked(pairs, pairKey, now)) {
                return false;
            }
            int flying = inFlight.getOrDefault(sourceKey, 0);
            if (flying >= maxInFlightPerSource) {
                return false;
            }
            inFlight.put(sourceKey, flying + 1);
            count(counter(sources, sourceKey, SOURCE_WINDOW_MS, now), MAX_SOURCE_FAILURES, now);
            if (name != null) {
                count(counter(names, name, NAME_WINDOW_MS, now), MAX_NAME_FAILURES, now);
                count(counter(pairs, pairKey, Long.MAX_VALUE, now), MAX_FAILURES, now);
            }
            return true;
        }
    }

    /** True while the key is locked; a lock that has run out is removed with its count. */
    private static boolean locked(Map<String, Attempts> map, String key, long now) {
        Attempts a = key == null ? null : map.get(key);
        if (a == null || a.lockedUntil == 0) {
            return false;
        }
        if (now < a.lockedUntil) {
            return true;
        }
        map.remove(key);
        return false;
    }

    /**
     * The key's counter, started afresh if it is missing, its window has passed
     * or its lock has run out. When the map is full, room is made by evicting
     * the oldest entry that is not locked; a locked entry goes only if all are locked.
     */
    private Attempts counter(Map<String, Attempts> map, String key, long windowMs, long now) {
        Attempts a = map.get(key);
        boolean stale = a != null && (a.lockedUntil != 0 ? now >= a.lockedUntil : now - a.windowStart >= windowMs);
        if (a != null && !stale) {
            return a;
        }
        map.remove(key);
        if (map.size() >= maxTracked) {
            Iterator<Attempts> it = map.values().iterator();
            while (it.hasNext()) {
                if (it.next().lockedUntil <= now) {
                    it.remove();
                    break;
                }
            }
            if (map.size() >= maxTracked) {
                map.remove(map.keySet().iterator().next());
            }
        }
        a = new Attempts();
        a.windowStart = now;
        map.put(key, a);
        return a;
    }

    private static void count(Attempts a, int limit, long now) {
        if (++a.failures >= limit && a.lockedUntil == 0) {
            a.lockedUntil = now + LOCK_MS;
        }
    }

    /**
     * Takes back a reserved attempt that was not a failure. A success also
     * clears the pair's count; an attempt that was never evaluated only
     * removes its own reservation. The source's attempt budget is not refunded.
     */
    private void giveBack(String name, String sourceKey, boolean success) {
        synchronized (limits) {
            unreserve(sources.get(sourceKey), MAX_SOURCE_FAILURES);
            if (name == null) {
                return;
            }
            unreserve(names.get(name), MAX_NAME_FAILURES);
            String pairKey = name + "|" + sourceKey;
            if (success) {
                pairs.remove(pairKey);
            } else {
                unreserve(pairs.get(pairKey), MAX_FAILURES);
            }
        }
    }

    private static void unreserve(Attempts a, int limit) {
        if (a != null && a.failures > 0 && --a.failures < limit) {
            a.lockedUntil = 0;
        }
    }

    /** Frees the source's in-flight slot taken by {@link #reserve}. */
    private void endFlight(String sourceKey) {
        synchronized (limits) {
            inFlight.computeIfPresent(sourceKey, (k, n) -> n > 1 ? n - 1 : null);
        }
    }

    /** Limiter key of a client address: the address itself for IPv4, the /64 prefix for IPv6; null is loopback. */
    private static String sourceKey(InetAddress source) {
        InetAddress addr = source == null ? InetAddress.getLoopbackAddress() : source;
        if (addr instanceof Inet6Address) {
            return Crypto.hex(Arrays.copyOf(addr.getAddress(), 8)) + "/64";
        }
        return addr.getHostAddress();
    }

    /** Waits briefly for a hashing permit; false means the service is saturated. */
    private boolean acquireHashPermit() {
        try {
            return hashPermits.tryAcquire(HASH_WAIT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** The bare token of a header value, or null if it is not shaped like one of our tokens. */
    private static String token(String bearer) {
        if (bearer == null) {
            return null;
        }
        String t = bearer.startsWith(BEARER) ? bearer.substring(BEARER.length()) : bearer;
        return TOKEN.matcher(t).matches() ? t : null;
    }

    private static String tokenHash(String token) {
        return Crypto.hex(Crypto.sha256(token.getBytes(StandardCharsets.US_ASCII)));
    }

    private static byte[] pbkdf2(String password, byte[] salt) {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, HASH_BITS);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable", e);
        } finally {
            spec.clearPassword();
        }
    }

    private byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        random.nextBytes(b);
        return b;
    }

    private String randomPassword() {
        StringBuilder sb = new StringBuilder(12);
        for (int i = 0; i < 12; i++) {
            sb.append(PASSWORD_ALPHABET.charAt(random.nextInt(PASSWORD_ALPHABET.length())));
        }
        return sb.toString();
    }
}
