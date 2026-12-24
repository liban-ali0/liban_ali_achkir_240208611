package tr.smartcity.banking;

import java.io.IOException;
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
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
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
 */
public final class AuthService {
    /** Opening balance of a seeded resident, in minor units. */
    public static final long SEED_BALANCE_MINOR = 1_000_000;
    /** Lifetime of a session. */
    public static final long SESSION_MS = 15 * 60_000L;
    /** Consecutive failed logins that lock a user name. */
    public static final int MAX_FAILURES = 5;
    /** How long a lock lasts. */
    public static final long LOCK_MS = 60_000;

    private static final int ITERATIONS = 210_000;
    private static final int SALT_BYTES = 16;
    private static final int HASH_BITS = 256;
    private static final int TOKEN_BYTES = 32;
    private static final int MAX_TRACKED = 10_000;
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

    /** Failure count and lock deadline of one user name. */
    private static final class Attempts {
        int failures;
        long lockedUntil;
    }

    /** A user to be inserted: name, clear password (seed file only), salt, hash, role, targets, balance. */
    private record NewUser(String username, String password, byte[] salt, byte[] hash, String role,
            String merchantTargets, long balanceMinor) {
    }

    private final Db db;
    private final LongSupplier clockMs;
    private final SecureRandom random = new SecureRandom();
    private final byte[] dummySalt = randomBytes(SALT_BYTES);
    private final byte[] dummyHash = randomBytes(HASH_BITS / 8);
    /** Bounded, insertion-ordered: the oldest entry is dropped once MAX_TRACKED names are tracked. */
    private final Map<String, Attempts> attempts = new LinkedHashMap<>() {
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Attempts> eldest) {
            return size() > MAX_TRACKED;
        }
    };

    /** Creates the service on a migrated database; {@code clockMs} supplies the current time. */
    public AuthService(Db db, LongSupplier clockMs) {
        this.db = db;
        this.clockMs = clockMs;
    }

    /**
     * Checks a password and opens a 15-minute session.
     *
     * @return the bearer token (43 base64url characters); it is not stored anywhere
     * @throws AuthException for any failure: malformed input, unknown user, wrong password or lockout
     */
    public String login(String username, String password) throws AuthException {
        boolean nameOk = username != null && USERNAME.matcher(username).matches();
        boolean passwordOk = password != null && password.length() >= 8 && password.length() <= 128;
        long now = clockMs.getAsLong();
        if (nameOk && isLocked(username, now)) {
            throw new AuthException();
        }
        long userId = -1;
        byte[] salt = dummySalt;
        byte[] expected = dummyHash;
        try (Connection c = db.get()) {
            if (nameOk) {
                try (PreparedStatement ps = c.prepareStatement(FIND_USER)) {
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
            // Always one PBKDF2 run, so every kind of failure takes about as long as a success.
            byte[] actual = pbkdf2(passwordOk ? password : "malformed-password", salt);
            boolean ok = Crypto.constantTimeEquals(actual, expected) && userId >= 0 && passwordOk;
            if (nameOk) {
                record(username, ok, now);
            }
            if (!ok) {
                throw new AuthException();
            }
            String token = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes(TOKEN_BYTES));
            try (PreparedStatement del = c.prepareStatement(DELETE_EXPIRED);
                    PreparedStatement ins = c.prepareStatement(INSERT_SESSION)) {
                del.setLong(1, now);
                del.executeUpdate();
                ins.setString(1, tokenHash(token));
                ins.setLong(2, userId);
                ins.setLong(3, now + SESSION_MS);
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

    /** Names, roles, targets and fresh passwords of the seed users (not hashed yet). */
    private List<NewUser> seedPlan() {
        List<NewUser> plan = new ArrayList<>();
        for (int i = 1; i <= 200; i++) {
            plan.add(new NewUser(String.format("res%03d", i), randomPassword(), null, null, "RESIDENT", "",
                    SEED_BALANCE_MINOR));
        }
        String[] targets = {range("charger", 1, 4), range("charger", 5, 8), range("gate", 1, 5),
            range("gate", 6, 10), range("charger", 9, 20)};
        for (int i = 0; i < targets.length; i++) {
            plan.add(new NewUser(String.format("mer%02d", i + 1), randomPassword(), null, null, "MERCHANT",
                    targets[i], 0));
        }
        return plan;
    }

    /** "prefix-NN" ids from..to joined by commas. */
    private static String range(String prefix, int from, int to) {
        List<String> ids = new ArrayList<>();
        for (int i = from; i <= to; i++) {
            ids.add(String.format("%s-%02d", prefix, i));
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

    /** True while the name is locked; an elapsed lock is cleared. */
    private boolean isLocked(String username, long now) {
        synchronized (attempts) {
            Attempts a = attempts.get(username);
            if (a == null || a.lockedUntil == 0) {
                return false;
            }
            if (now < a.lockedUntil) {
                return true;
            }
            attempts.remove(username);
            return false;
        }
    }

    /** Counts a failure (locking at the fifth in a row) or clears the count on success. */
    private void record(String username, boolean success, long now) {
        synchronized (attempts) {
            if (success) {
                attempts.remove(username);
                return;
            }
            Attempts a = attempts.computeIfAbsent(username, k -> new Attempts());
            if (++a.failures >= MAX_FAILURES && a.lockedUntil == 0) {
                a.lockedUntil = now + LOCK_MS;
            }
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
