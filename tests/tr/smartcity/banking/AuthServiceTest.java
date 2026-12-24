package tr.smartcity.banking;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import tr.smartcity.common.Crypto;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests password login, sessions, lockout, SQL-injection resistance and seeding. */
public final class AuthServiceTest implements Suite {
    private static final String PW = "correct-horse-1";
    private static final List<String> INJECTIONS = List.of(
            "' OR '1'='1",
            "alice' --",
            "alice'; DROP TABLE users; --",
            "' UNION SELECT id, pw_hash, salt, role FROM users --",
            "alice\\' OR 1=1 #");

    /** A database, a settable clock and the service under test. */
    private static final class Fixture implements AutoCloseable {
        final Db db;
        final AtomicLong clock = new AtomicLong(1_798_113_600_000L);
        final AuthService auth;

        Fixture() throws SQLException {
            this(Db.DEFAULT_POOL_SIZE);
        }

        Fixture(int poolSize) throws SQLException {
            db = new Db(DbTest.memUrl(), poolSize);
            db.migrate();
            auth = new AuthService(db, clock::get);
        }

        /** Every row of a table rendered as text (binary columns as hex). */
        List<String> dump(String sql) throws SQLException {
            List<String> rows = new ArrayList<>();
            try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(sql);
                    ResultSet rs = ps.executeQuery()) {
                ResultSetMetaData md = rs.getMetaData();
                while (rs.next()) {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 1; i <= md.getColumnCount(); i++) {
                        Object v = rs.getObject(i);
                        sb.append(v instanceof byte[] b ? Crypto.hex(b) : String.valueOf(v)).append('|');
                    }
                    rows.add(sb.toString());
                }
            }
            return rows;
        }

        List<String> users() throws SQLException {
            return dump("SELECT * FROM users ORDER BY id");
        }

        List<String> sessions() throws SQLException {
            return dump("SELECT * FROM sessions ORDER BY token_hash");
        }

        @Override
        public void close() {
            db.close();
        }
    }

    private static void denied(AuthService auth, String user, String password) {
        AuthException e = T.throwsEx(AuthException.class, () -> auth.login(user, password));
        T.eq(new AuthException().getMessage(), e.getMessage());
    }

    @Override
    public void run(T t) {
        t.test("login returns a 32-byte base64url token that resolves to the user's session", () -> {
            try (Fixture f = new Fixture()) {
                long id = f.auth.createUser("alice", PW, "RESIDENT", "");
                long mid = f.auth.createUser("shop01", PW, "MERCHANT", "charger-01,charger-02");
                String token = f.auth.login("alice", PW);
                T.check(token.matches("[A-Za-z0-9_-]{43}"), "token format: " + token);
                T.eq(new Session(id, "RESIDENT"), f.auth.require(token));
                T.eq(new Session(id, "RESIDENT"), f.auth.require("Bearer " + token));
                T.eq(new Session(mid, "MERCHANT"), f.auth.require(f.auth.login("shop01", PW)));
                T.check(!token.equals(f.auth.login("alice", PW)), "tokens must be unique per login");
            }
        });

        t.test("wrong password, unknown user and malformed input all fail with the same error", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                denied(f.auth, "alice", "wrong-password");
                denied(f.auth, "nobody", PW);
                denied(f.auth, "ALICE", PW);
                denied(f.auth, "al", PW);
                denied(f.auth, "a".repeat(21), PW);
                denied(f.auth, "alice", "short");
                denied(f.auth, "alice", "x".repeat(129));
                denied(f.auth, null, PW);
                denied(f.auth, "alice", null);
                T.eq(0, f.sessions().size());
                T.check(new AuthException().getMessage().equals("authentication failed"), "generic message");
            }
        });

        t.test("SQL-injection strings as username or password fail and leave the users table unchanged", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                f.auth.createUser("bob", PW, "RESIDENT", "");
                List<String> before = f.users();
                T.eq(2, before.size());
                for (String inj : INJECTIONS) {
                    denied(f.auth, inj, PW);
                    denied(f.auth, inj, inj);
                    denied(f.auth, "bob", inj);
                    T.throwsEx(AuthException.class, () -> f.auth.require(inj));
                    f.auth.logout(inj);
                    T.throwsEx(IllegalArgumentException.class, () -> f.auth.createUser(inj, PW, "RESIDENT", ""));
                }
                T.eq(before, f.users());
                T.eq(0, f.sessions().size());
                f.auth.require(f.auth.login("alice", PW));
            }
        });

        t.test("a session lasts 15 minutes; an expired one is rejected and deleted", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                String token = f.auth.login("alice", PW);
                f.clock.addAndGet(15 * 60_000L - 1);
                f.auth.require(token);
                f.clock.addAndGet(1);
                T.throwsEx(AuthException.class, () -> f.auth.require(token));
                T.eq(0, f.sessions().size());
                f.clock.addAndGet(-60_000L);
                T.throwsEx(AuthException.class, () -> f.auth.require(token));
            }
        });

        t.test("session.lifetimeMin: a configured lifetime of 2 minutes ends the session after 2 minutes", () -> {
            try (Fixture f = new Fixture()) {
                AuthService shortLived = new AuthService(f.db, f.clock::get, AuthService.DEFAULT_HASH_PERMITS,
                        2 * 60_000L);
                T.eq(120_000L, shortLived.sessionMs());
                T.eq(AuthService.SESSION_MS, f.auth.sessionMs());
                f.auth.createUser("zeynep", PW, "RESIDENT", "");
                String token = shortLived.login("zeynep", PW);
                f.clock.addAndGet(2 * 60_000L - 1);
                shortLived.require(token); // still valid just before the configured end
                f.clock.addAndGet(1);
                T.throwsEx(AuthException.class, () -> shortLived.require(token));
                T.throwsEx(IllegalArgumentException.class, () -> new AuthService(f.db, f.clock::get, 4, 0));
                T.throwsEx(IllegalArgumentException.class,
                        () -> new AuthService(f.db, f.clock::get, 4, AuthService.MAX_SESSION_MS + 1));
            }
        });

        t.test("only the SHA-256 of a token is stored; the token cannot be read from the table", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                String token = f.auth.login("alice", PW);
                List<String> rows = f.sessions();
                T.eq(1, rows.size());
                String row = rows.get(0);
                T.check(!row.contains(token), "raw token stored");
                T.check(!row.contains(Crypto.hex(Base64.getUrlDecoder().decode(token))), "raw token bytes stored");
                T.check(row.contains(Crypto.hex(Crypto.sha256(token.getBytes(StandardCharsets.US_ASCII)))),
                        "expected the SHA-256 of the token in " + row);
                // Presenting the stored hash instead of the token must not work.
                String stored = row.substring(0, row.indexOf('|'));
                T.throwsEx(AuthException.class, () -> f.auth.require(stored));
            }
        });

        t.test("passwords are stored as PBKDF2-HMAC-SHA256, 210000 iterations, 16-byte per-user salt", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                f.auth.createUser("bob", PW, "RESIDENT", "");
                Map<String, byte[][]> stored = new HashMap<>();
                try (Connection c = f.db.get(); PreparedStatement ps = c.prepareStatement(
                        "SELECT username, salt, pw_hash FROM users"); ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        stored.put(rs.getString(1), new byte[][] {rs.getBytes(2), rs.getBytes(3)});
                    }
                }
                byte[][] a = stored.get("alice");
                T.eq(16, a[0].length);
                T.eq(32, a[1].length);
                byte[] expect = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                        .generateSecret(new PBEKeySpec(PW.toCharArray(), a[0], 210_000, 256)).getEncoded();
                T.eq(Crypto.hex(expect), Crypto.hex(a[1]));
                T.check(!Crypto.hex(a[0]).equals(Crypto.hex(stored.get("bob")[0])), "salts must differ");
                T.check(!Crypto.hex(a[1]).equals(Crypto.hex(stored.get("bob")[1])), "hashes must differ");
            }
        });

        t.test("five consecutive failures lock the username for 60 s, even for the right password", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                f.auth.createUser("bob", PW, "RESIDENT", "");
                for (int i = 0; i < 4; i++) {
                    denied(f.auth, "alice", "wrong-password");
                }
                f.auth.login("alice", PW); // a success resets the count
                for (int i = 0; i < 5; i++) {
                    denied(f.auth, "alice", "wrong-password");
                }
                denied(f.auth, "alice", PW);
                f.auth.login("bob", PW); // other users are unaffected
                f.clock.addAndGet(59_999);
                denied(f.auth, "alice", PW);
                f.clock.addAndGet(1);
                f.auth.require(f.auth.login("alice", PW));
            }
        });

        t.test("20 concurrent wrong passwords for one user reach at most 5 password checks", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                AuthService auth = new AuthService(f.db, f.clock::get, 8); // room for all five checks at once
                AtomicInteger hashes = new AtomicInteger();
                auth.beforeHash = hashes::incrementAndGet;
                auth.maxInFlightPerSource = 20; // lift the per-source cap so only the lockout limits the checks
                ExecutorService pool = Executors.newFixedThreadPool(20);
                try {
                    CountDownLatch go = new CountDownLatch(1);
                    List<Future<Boolean>> jobs = new ArrayList<>();
                    for (int i = 0; i < 20; i++) {
                        jobs.add(pool.submit(() -> {
                            go.await();
                            try {
                                auth.login("alice", "wrong-password");
                                return true;
                            } catch (AuthException e) {
                                return false;
                            }
                        }));
                    }
                    go.countDown();
                    for (Future<Boolean> job : jobs) {
                        T.check(!job.get(30, TimeUnit.SECONDS), "a wrong password was accepted");
                    }
                } finally {
                    pool.shutdownNow();
                }
                T.check(hashes.get() <= 5, "password checks evaluated: " + hashes.get());
                T.eq(5, hashes.get());
                denied(auth, "alice", PW);
                T.eq(5, hashes.get());
            }
        });

        t.test("a login that is busy hashing holds no pooled connection", () -> {
            try (Fixture f = new Fixture(1)) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                CountDownLatch hashing = new CountDownLatch(1);
                CountDownLatch release = new CountDownLatch(1);
                f.auth.beforeHash = () -> {
                    hashing.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                };
                CompletableFuture<String> login = CompletableFuture.supplyAsync(() -> {
                    try {
                        return f.auth.login("alice", PW);
                    } catch (AuthException e) {
                        throw new IllegalStateException(e);
                    }
                });
                try {
                    T.check(hashing.await(5, TimeUnit.SECONDS), "login never reached the hash");
                    CompletableFuture<Integer> other = CompletableFuture.supplyAsync(() -> {
                        try {
                            return f.users().size();
                        } catch (SQLException e) {
                            throw new IllegalStateException(e);
                        }
                    });
                    T.eq(1, other.get(1, TimeUnit.SECONDS));
                } finally {
                    release.countDown();
                }
                f.auth.require(login.get(10, TimeUnit.SECONDS));
            }
        });

        t.test("when every hashing permit is busy a login fails generically instead of queueing", () -> {
            try (Fixture f = new Fixture()) {
                AuthService auth = new AuthService(f.db, f.clock::get, 1);
                auth.createUser("alice", PW, "RESIDENT", "");
                auth.createUser("bob", PW, "RESIDENT", "");
                CountDownLatch hashing = new CountDownLatch(1);
                CountDownLatch release = new CountDownLatch(1);
                AtomicInteger hashes = new AtomicInteger();
                auth.beforeHash = () -> {
                    hashes.incrementAndGet();
                    hashing.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                };
                CompletableFuture<String> first = CompletableFuture.supplyAsync(() -> {
                    try {
                        return auth.login("alice", PW);
                    } catch (AuthException e) {
                        throw new IllegalStateException(e);
                    }
                });
                try {
                    T.check(hashing.await(5, TimeUnit.SECONDS), "login never reached the hash");
                    for (int i = 0; i < 6; i++) {
                        denied(auth, "bob", PW);
                    }
                    T.eq(1, hashes.get());
                } finally {
                    release.countDown();
                }
                auth.require(first.get(10, TimeUnit.SECONDS));
                // Attempts refused for lack of capacity were not counted as failures.
                auth.require(auth.login("bob", PW));
            }
        });

        t.test("a lockout is per (user, source): the right password from another source still works", () -> {
            try (Fixture f = new Fixture()) {
                long id = f.auth.createUser("alice", PW, "RESIDENT", "");
                InetAddress a = InetAddress.getByName("192.0.2.10");
                InetAddress b = InetAddress.getByName("192.0.2.20");
                for (int i = 0; i < 5; i++) {
                    T.throwsEx(AuthException.class, () -> f.auth.login("alice", "wrong-password", a));
                }
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", PW, a));
                T.eq(id, f.auth.require(f.auth.login("alice", PW, b)).userId());
                T.eq(id, f.auth.require(f.auth.login("alice", PW)).userId());
                T.eq(id, f.auth.require(f.auth.login("alice", PW, null)).userId());
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", PW, a));
                f.clock.addAndGet(60_000);
                T.eq(id, f.auth.require(f.auth.login("alice", PW, a)).userId());
            }
        });

        t.test("a source failing across many user names is refused for 60 s; others are not", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                InetAddress bad = InetAddress.getByName("192.0.2.66");
                InetAddress good = InetAddress.getByName("192.0.2.7");
                AtomicInteger hashes = new AtomicInteger();
                f.auth.beforeHash = hashes::incrementAndGet;
                for (int i = 0; i < 19; i++) {
                    String name = "guess" + i;
                    T.throwsEx(AuthException.class, () -> f.auth.login(name, "wrong-password", bad));
                }
                f.auth.login("alice", PW, bad); // 19 failures: still allowed, and a success is not a failure
                T.throwsEx(AuthException.class, () -> f.auth.login("guess19", "wrong-password", bad));
                T.eq(21, hashes.get());
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", PW, bad));
                T.eq(21, hashes.get());
                f.auth.login("alice", PW, good);
                f.clock.addAndGet(59_999);
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", PW, bad));
                f.clock.addAndGet(1);
                f.auth.login("alice", PW, bad);
            }
        });

        t.test("failures older than the one-minute window do not count against a source", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                InetAddress src = InetAddress.getByName("192.0.2.99");
                for (int round = 0; round < 3; round++) {
                    for (int i = 0; i < 15; i++) {
                        String name = "guess" + i;
                        T.throwsEx(AuthException.class, () -> f.auth.login(name, "wrong-password", src));
                    }
                    f.clock.addAndGet(60_000);
                }
                f.auth.login("alice", PW, src);
            }
        });

        t.test("IPv6 sources inside one /64 share a lockout; another /64 does not", () -> {
            try (Fixture f = new Fixture()) {
                long id = f.auth.createUser("alice", PW, "RESIDENT", "");
                InetAddress a = InetAddress.getByName("2001:db8:1:2::1");
                InetAddress b = InetAddress.getByName("2001:db8:1:2:ffff:0:0:9");
                for (int i = 0; i < 5; i++) {
                    InetAddress src = i < 3 ? a : b;
                    T.throwsEx(AuthException.class, () -> f.auth.login("alice", "wrong-password", src));
                }
                InetAddress same = InetAddress.getByName("2001:db8:1:2:1234:5678:9abc:def0");
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", PW, same));
                InetAddress other = InetAddress.getByName("2001:db8:1:3::1");
                T.eq(id, f.auth.require(f.auth.login("alice", PW, other)).userId());
            }
        });

        t.test("30 failures spread over 30 sources throttle the user name for 60 s", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                f.auth.createUser("bob", PW, "RESIDENT", "");
                for (int i = 1; i <= 29; i++) {
                    InetAddress src = InetAddress.getByName("198.51.100." + i);
                    T.throwsEx(AuthException.class, () -> f.auth.login("alice", "wrong-password", src));
                }
                InetAddress fresh = InetAddress.getByName("203.0.113.5");
                f.auth.login("alice", PW, fresh); // 29 failures: not throttled yet
                InetAddress last = InetAddress.getByName("198.51.100.30");
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", "wrong-password", last));
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", PW, fresh));
                f.auth.login("bob", PW, fresh);
                f.clock.addAndGet(59_999);
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", PW, fresh));
                f.clock.addAndGet(1);
                f.auth.login("alice", PW, fresh);
            }
        });

        t.test("one source cannot run more than 2 password hashes at once", () -> {
            try (Fixture f = new Fixture()) {
                for (int i = 0; i < 6; i++) {
                    f.auth.createUser("user" + i, PW, "RESIDENT", "");
                }
                InetAddress src = InetAddress.getByName("192.0.2.50");
                InetAddress other = InetAddress.getByName("192.0.2.51");
                CountDownLatch two = new CountDownLatch(2);
                CountDownLatch three = new CountDownLatch(3);
                CountDownLatch release = new CountDownLatch(1);
                AtomicInteger hashes = new AtomicInteger();
                f.auth.beforeHash = () -> {
                    hashes.incrementAndGet();
                    two.countDown();
                    three.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                };
                ExecutorService pool = Executors.newFixedThreadPool(8);
                try {
                    List<Future<String>> held = new ArrayList<>();
                    held.add(pool.submit(() -> f.auth.login("user0", PW, src)));
                    held.add(pool.submit(() -> f.auth.login("user1", PW, src)));
                    T.check(two.await(5, TimeUnit.SECONDS), "two logins should be hashing");
                    for (int i = 2; i < 6; i++) {
                        String name = "user" + i;
                        // Run on the pool with a deadline, so a missing cap fails the test instead of hanging it.
                        Future<String> extra = pool.submit(() -> f.auth.login(name, PW, src));
                        ExecutionException e = T.throwsEx(ExecutionException.class,
                                () -> extra.get(5, TimeUnit.SECONDS));
                        T.check(e.getCause() instanceof AuthException, "expected a refusal, got " + e.getCause());
                    }
                    T.eq(2, hashes.get());
                    held.add(pool.submit(() -> f.auth.login("user2", PW, other)));
                    T.check(three.await(5, TimeUnit.SECONDS), "another source must still be served");
                    release.countDown();
                    for (Future<String> h : held) {
                        f.auth.require(h.get(10, TimeUnit.SECONDS));
                    }
                    // The refusals were not failures, and the slots are free again.
                    f.auth.require(f.auth.login("user3", PW, src));
                } finally {
                    release.countDown();
                    pool.shutdownNow();
                }
            }
        });

        t.test("the 61st attempt in a minute from one source is refused even if all 60 succeeded", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                InetAddress src = InetAddress.getByName("192.0.2.60");
                AtomicInteger hashes = new AtomicInteger();
                f.auth.beforeHash = hashes::incrementAndGet;
                for (int i = 0; i < 60; i++) {
                    f.auth.login("alice", PW, src);
                }
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", PW, src));
                T.eq(60, hashes.get());
                f.auth.login("alice", PW, InetAddress.getByName("192.0.2.61"));
                f.clock.addAndGet(59_999);
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", PW, src));
                f.clock.addAndGet(1);
                f.auth.login("alice", PW, src);
            }
        });

        t.test("a full tracking map evicts unlocked entries first, so a lock survives the pressure", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                f.auth.maxTracked = 3;
                InetAddress a = InetAddress.getByName("192.0.2.70");
                for (int i = 0; i < 5; i++) {
                    T.throwsEx(AuthException.class, () -> f.auth.login("alice", "wrong-password", a));
                }
                for (int i = 0; i < 8; i++) {
                    String name = "guess" + i;
                    InetAddress src = InetAddress.getByName("192.0.2." + (80 + i));
                    T.throwsEx(AuthException.class, () -> f.auth.login(name, "wrong-password", src));
                }
                AtomicInteger hashes = new AtomicInteger();
                f.auth.beforeHash = hashes::incrementAndGet;
                T.throwsEx(AuthException.class, () -> f.auth.login("alice", PW, a));
                T.eq(0, hashes.get());
            }
        });

        t.test("two residents hold separate sessions; logout ends only the caller's", () -> {
            try (Fixture f = new Fixture()) {
                long a = f.auth.createUser("alice", PW, "RESIDENT", "");
                long b = f.auth.createUser("bob", "another-pass-2", "RESIDENT", "");
                String ta = f.auth.login("alice", PW);
                String tb = f.auth.login("bob", "another-pass-2");
                T.eq(a, f.auth.require(ta).userId());
                T.eq(b, f.auth.require(tb).userId());
                denied(f.auth, "alice", "another-pass-2");
                f.auth.logout(ta);
                T.throwsEx(AuthException.class, () -> f.auth.require(ta));
                T.eq(b, f.auth.require(tb).userId());
                f.auth.logout(ta); // repeating a logout is harmless
                T.throwsEx(AuthException.class, () -> f.auth.require(null));
                T.throwsEx(AuthException.class, () -> f.auth.require(""));
                T.throwsEx(AuthException.class, () -> f.auth.require("Bearer "));
            }
        });

        t.test("createUser rejects bad names, bad passwords, bad roles and duplicates", () -> {
            try (Fixture f = new Fixture()) {
                f.auth.createUser("alice", PW, "RESIDENT", "");
                T.throwsEx(IllegalArgumentException.class, () -> f.auth.createUser("Al", PW, "RESIDENT", ""));
                T.throwsEx(IllegalArgumentException.class, () -> f.auth.createUser("carol", "short", "RESIDENT", ""));
                T.throwsEx(IllegalStateException.class, () -> f.auth.createUser("carol", PW, "ROOT", ""));
                T.throwsEx(IllegalStateException.class, () -> f.auth.createUser("alice", PW, "RESIDENT", ""));
                T.eq(1, f.users().size());
                T.eq(1, f.dump("SELECT * FROM accounts").size());
            }
        });

        t.test("seed creates 200 residents and 5 merchants and writes their passwords with mode 0600", () -> {
            Path dir = Files.createTempDirectory("smartcity-seed");
            Path file = dir.resolve("banking").resolve("seed-users.txt");
            try (Fixture f = new Fixture()) {
                f.auth.seed(file);
                T.eq("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
                List<String> lines = Files.readAllLines(file);
                T.eq(205, lines.size());
                Map<String, String> pw = new HashMap<>();
                for (String line : lines) {
                    T.check(line.matches("(res\\d{3}|mer\\d{2}) \\S{12}"), "bad seed line");
                    pw.put(line.substring(0, line.indexOf(' ')), line.substring(line.indexOf(' ') + 1));
                }
                T.eq(205, pw.size());
                T.check(pw.containsKey("res001") && pw.containsKey("res200") && pw.containsKey("mer05"), "names");
                T.check(!pw.get("res001").equals(pw.get("res002")), "passwords must differ");

                T.eq(List.of("200|"), f.dump("SELECT COUNT(*) FROM users WHERE role = 'RESIDENT'"));
                T.eq(List.of("200|"), f.dump("SELECT COUNT(*) FROM accounts a JOIN users u ON u.id = a.user_id "
                        + "WHERE u.role = 'RESIDENT' AND a.balance_minor = 1000000 AND a.reserved_minor = 0"));
                T.eq(List.of("mer01|charger-01,charger-02,charger-03,charger-04|",
                        "mer02|charger-05,charger-06,charger-07,charger-08|",
                        "mer03|gate-01,gate-02,gate-03,gate-04,gate-05|",
                        "mer04|gate-06,gate-07,gate-08,gate-09,gate-10|",
                        "mer05|charger-09,charger-10,charger-11,charger-12,charger-13,charger-14,charger-15,"
                                + "charger-16,charger-17,charger-18,charger-19,charger-20|"),
                        f.dump("SELECT username, merchant_targets FROM users WHERE role = 'MERCHANT' "
                                + "ORDER BY username"));

                T.eq("RESIDENT", f.auth.require(f.auth.login("res117", pw.get("res117"))).role());
                T.eq("MERCHANT", f.auth.require(f.auth.login("mer03", pw.get("mer03"))).role());
                denied(f.auth, "res001", pw.get("res002"));

                // Seeding again changes neither the users nor the password file.
                List<String> before = f.users();
                f.auth.seed(file);
                T.eq(before, f.users());
                T.eq(lines, Files.readAllLines(file));
            } finally {
                Files.deleteIfExists(file);
                Files.deleteIfExists(file.getParent());
                Files.deleteIfExists(dir);
            }
        });
    }
}
