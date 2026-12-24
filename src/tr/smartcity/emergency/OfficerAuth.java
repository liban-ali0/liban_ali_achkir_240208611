package tr.smartcity.emergency;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import tr.smartcity.common.Crypto;

/**
 * Password login and sessions of the Public Safety officers (role
 * {@link #ROLE}). The Safety zone has no database: the few officers live in
 * {@code officers.txt}, one {@code username saltHex hashHex} line each, and
 * sessions are kept in memory, so a restart logs everybody out.
 *
 * <p>The scheme is the banking one: PBKDF2-HMAC-SHA256 with 210 000
 * iterations, a 16-byte salt per officer and a 32-byte hash compared in
 * constant time. A session token is 32 random bytes; only its SHA-256 is
 * kept. Every failure looks the same to the caller, and an unknown or
 * malformed user name costs the same PBKDF2 run as a real one.
 *
 * <p>Guessing: each attempt is counted as a failure in one atomic step before
 * the password is checked and given back only on success, so concurrent
 * guesses cannot outrun the limit. {@link #MAX_FAILURES} failures in a row
 * lock one (user, peer) pair for {@link #LOCK_MS}; the pair, not the user, so
 * a stranger cannot lock an officer out of the officer's own station. Both
 * the attempt table and the session table are bounded.
 */
public final class OfficerAuth {
    /** The one role this service knows. */
    public static final String ROLE = "SAFETY_OFFICER";
    /** Lifetime of a session unless the profile sets another ({@code session.lifetimeMin}). */
    public static final long SESSION_MS = 15 * 60_000L;
    /** Longest session lifetime a profile may ask for: one day. */
    public static final long MAX_SESSION_MS = 24 * 60 * 60_000L;
    /** Consecutive failed logins that lock a (user, peer) pair. */
    public static final int MAX_FAILURES = 5;
    /** How long a lock lasts. */
    public static final long LOCK_MS = 60_000;

    private static final int ITERATIONS = 210_000;
    private static final int SALT_BYTES = 16;
    private static final int HASH_BITS = 256;
    private static final int TOKEN_BYTES = 32;
    private static final int MAX_OFFICERS = 1000;
    private static final int MAX_SESSIONS = 64;
    private static final int MAX_TRACKED = 1024;
    private static final int SEED_OFFICERS = 3;
    private static final Pattern USERNAME = Pattern.compile("[a-z0-9]{3,20}");
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final String PASSWORD_ALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final String FILE_MODE = "rw-------";

    /** The stored half of an officer's credentials. */
    private record Officer(byte[] salt, byte[] hash) {
    }

    /** A live session: who it belongs to and when it ends. */
    private record Session(String user, long expiresMs) {
    }

    /** Failures in a row of one (user, peer) pair and, once the limit is hit, when the lock ends (0: none). */
    private static final class Attempts {
        int failures;
        long lockedUntil;
    }

    private final LongSupplier clockMs;
    private final long sessionMs;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, Officer> officers = new HashMap<>(); // read-only after construction
    private final byte[] dummySalt = randomBytes(SALT_BYTES);
    private final byte[] dummyHash = randomBytes(HASH_BITS / 8);
    /** Guards both maps below; each is in insertion order and bounded. */
    private final Object lock = new Object();
    private final Map<String, Attempts> attempts = new LinkedHashMap<>();
    /** Sessions by the hex SHA-256 of their token. */
    private final Map<String, Session> sessions = new LinkedHashMap<>();

    /**
     * Loads {@code dir/officers.txt}. If it does not exist (first start) it is
     * created with officers off01..off03 and random passwords, which are
     * written once to {@code dir/seed-officers.txt} (mode 0600). Throws
     * IllegalStateException for a damaged officers file: the service must
     * not start with an unknown set of officers.
     */
    public OfficerAuth(Path dir, LongSupplier clockMs) throws IOException {
        this(dir, clockMs, SESSION_MS);
    }

    /** As above, with the lifetime of a session in milliseconds (1 ms to {@link #MAX_SESSION_MS}). */
    public OfficerAuth(Path dir, LongSupplier clockMs, long sessionMs) throws IOException {
        if (sessionMs < 1 || sessionMs > MAX_SESSION_MS) {
            throw new IllegalArgumentException("session lifetime must be between 1 ms and one day");
        }
        this.sessionMs = sessionMs;
        this.clockMs = clockMs;
        Path file = dir.resolve("officers.txt");
        if (!Files.exists(file)) {
            seed(dir, file);
        }
        HexFormat hex = HexFormat.of();
        for (String line : Files.readAllLines(file, StandardCharsets.US_ASCII)) {
            String[] f = line.split(" ");
            try {
                if (f.length != 3 || !USERNAME.matcher(f[0]).matches() || officers.size() >= MAX_OFFICERS) {
                    throw new IllegalArgumentException("malformed line");
                }
                Officer o = new Officer(hex.parseHex(f[1]), hex.parseHex(f[2]));
                if (o.salt().length != SALT_BYTES || o.hash().length != HASH_BITS / 8
                        || officers.put(f[0], o) != null) {
                    throw new IllegalArgumentException("wrong length or duplicate name");
                }
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("damaged officers file " + file, e);
            }
        }
    }

    /**
     * Checks a password and opens a 15-minute session. {@code peer} names
     * where the attempt comes from (address and certificate) for the lockout.
     * Returns the session token (43 base64url characters), or null for any
     * failure: malformed input, unknown officer, wrong password or lockout.
     */
    public String login(String user, String password, String peer) {
        boolean nameOk = user != null && USERNAME.matcher(user).matches();
        boolean passwordOk = password != null && password.length() >= 8 && password.length() <= 128;
        long now = clockMs.getAsLong();
        // Malformed names share one counter per peer, so they are limited too without growing the table.
        String key = (nameOk ? user : "?") + "|" + peer;
        if (!reserve(key, now)) {
            return null;
        }
        Officer o = nameOk ? officers.get(user) : null;
        // Always one PBKDF2 run, so every kind of failure takes about as long as a success.
        byte[] actual = pbkdf2(passwordOk ? password : "malformed-password", o == null ? dummySalt : o.salt());
        if (!(Crypto.constantTimeEquals(actual, o == null ? dummyHash : o.hash()) && o != null && passwordOk)) {
            return null;
        }
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes(TOKEN_BYTES));
        synchronized (lock) {
            attempts.remove(key);
            sessions.values().removeIf(s -> now >= s.expiresMs());
            if (sessions.size() >= MAX_SESSIONS) {
                sessions.remove(sessions.keySet().iterator().next()); // the oldest login makes room
            }
            sessions.put(tokenHash(token), new Session(user, now + sessionMs));
        }
        return token;
    }

    /**
     * True if the text is the name of an officer on file. Only such a name
     * may be shown to an operator: anything else a client sends as a user
     * name is attacker-chosen text.
     */
    public boolean knows(String user) {
        return user != null && USERNAME.matcher(user).matches() && officers.containsKey(user);
    }

    /** Returns the officer a session token belongs to, or null if it is malformed, unknown or expired. */
    public String officer(String token) {
        if (token == null || !TOKEN.matcher(token).matches()) {
            return null;
        }
        String hash = tokenHash(token);
        synchronized (lock) {
            Session s = sessions.get(hash);
            if (s == null) {
                return null;
            }
            if (clockMs.getAsLong() >= s.expiresMs()) {
                sessions.remove(hash);
                return null;
            }
            return s.user();
        }
    }

    /** Ends the session of a token; an unknown or malformed token is ignored. */
    public void logout(String token) {
        if (token != null && TOKEN.matcher(token).matches()) {
            synchronized (lock) {
                sessions.remove(tokenHash(token));
            }
        }
    }

    /**
     * One atomic step before any password check: refuses a locked pair,
     * otherwise counts this attempt as a failure and locks the pair when the
     * limit is reached. When the table is full the oldest entry that is not
     * locked makes room; a locked one goes only if all are locked.
     */
    private boolean reserve(String key, long now) {
        synchronized (lock) {
            Attempts a = attempts.get(key);
            if (a != null && a.lockedUntil != 0) {
                if (now < a.lockedUntil) {
                    return false;
                }
                attempts.remove(key); // the lock ran out: start afresh
                a = null;
            }
            if (a == null) {
                if (attempts.size() >= MAX_TRACKED) {
                    Iterator<Attempts> it = attempts.values().iterator();
                    while (it.hasNext()) {
                        if (it.next().lockedUntil <= now) {
                            it.remove();
                            break;
                        }
                    }
                    if (attempts.size() >= MAX_TRACKED) {
                        attempts.remove(attempts.keySet().iterator().next());
                    }
                }
                a = new Attempts();
                attempts.put(key, a);
            }
            if (++a.failures >= MAX_FAILURES) {
                a.lockedUntil = now + LOCK_MS;
            }
            return true;
        }
    }

    /** Creates the officers file and the one-time list of their passwords. */
    private void seed(Path dir, Path file) throws IOException {
        Files.createDirectories(dir);
        HexFormat hex = HexFormat.of();
        StringBuilder stored = new StringBuilder();
        StringBuilder clear = new StringBuilder();
        for (int i = 1; i <= SEED_OFFICERS; i++) {
            String user = String.format(Locale.ROOT, "off%02d", i); // Locale.ROOT: ASCII digits on every host
            String password = randomPassword();
            byte[] salt = randomBytes(SALT_BYTES);
            stored.append(user).append(' ').append(hex.formatHex(salt)).append(' ')
                    .append(hex.formatHex(pbkdf2(password, salt))).append('\n');
            clear.append(user).append(' ').append(password).append('\n');
        }
        writePrivate(dir.resolve("seed-officers.txt"), clear.toString());
        // The officers file appears last and in one step, so a crash in between just seeds again.
        Path tmp = dir.resolve("officers.txt.tmp");
        writePrivate(tmp, stored.toString());
        Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE);
    }

    private static void writePrivate(Path file, String content) throws IOException {
        Files.deleteIfExists(file);
        Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(FILE_MODE)));
        Files.writeString(file, content, StandardCharsets.US_ASCII);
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
