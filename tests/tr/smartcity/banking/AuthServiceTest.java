package tr.smartcity.banking;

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
            db = new Db(DbTest.memUrl());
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
