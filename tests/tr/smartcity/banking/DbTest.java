package tr.smartcity.banking;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Tests the banking database: schema, CHECK constraints, the connection pool,
 * and a source scan proving that the package builds no SQL from variables.
 */
public final class DbTest implements Suite {
    private static final Path BANKING_SRC = Path.of("src", "tr", "smartcity", "banking");
    private static final Pattern SQL_WORD =
            Pattern.compile("\\b(SELECT|INSERT|UPDATE|DELETE|MERGE|CREATE|ALTER|DROP|TRUNCATE|WHERE|VALUES)\\b");
    /** A run of string literals joined by '+', after literals were reduced to "S" (SQL) or "N" (other). */
    private static final Pattern CHAIN = Pattern.compile("\"[SN]\"(?:\\s*\\+\\s*\"[SN]\")*");

    /** A fresh private in-memory database URL. */
    static String memUrl() {
        return "jdbc:h2:mem:" + UUID.randomUUID().toString().replace("-", "") + ";DB_CLOSE_DELAY=-1";
    }

    /** Opens a migrated database of the given pool size. */
    private static Db open(int pool) throws SQLException {
        Db db = new Db(memUrl(), pool);
        db.migrate();
        return db;
    }

    private static int update(Db db, String sql, Object... args) throws SQLException {
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) {
                ps.setObject(i + 1, args[i]);
            }
            return ps.executeUpdate();
        }
    }

    private static long queryLong(Db db, String sql, Object... args) throws SQLException {
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) {
                ps.setObject(i + 1, args[i]);
            }
            try (ResultSet rs = ps.executeQuery()) {
                T.check(rs.next(), "no row");
                return rs.getLong(1);
            }
        }
    }

    /** Inserts a user with an account and returns the user id. */
    private static long user(Db db, String name, long balance) throws SQLException {
        update(db, "INSERT INTO users(username, pw_hash, salt, role) VALUES (?, ?, ?, 'RESIDENT')",
                name, new byte[32], new byte[16]);
        long id = queryLong(db, "SELECT id FROM users WHERE username = ?", name);
        update(db, "INSERT INTO accounts(user_id, balance_minor, reserved_minor) VALUES (?, ?, 0)", id, balance);
        return id;
    }

    private static Set<String> columns(Db db, String table) throws SQLException {
        Set<String> cols = new HashSet<>();
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(
                "SELECT column_name FROM information_schema.columns "
                        + "WHERE table_schema = 'PUBLIC' AND table_name = ?")) {
            ps.setString(1, table);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    cols.add(rs.getString(1).toLowerCase());
                }
            }
        }
        return cols;
    }

    /**
     * Reduces Java source to a skeleton: comments and character literals are
     * dropped, every string literal or text block becomes "S" if it holds an
     * upper-case SQL keyword and "N" otherwise.
     */
    static String skeleton(String src) {
        StringBuilder out = new StringBuilder();
        int i = 0;
        int n = src.length();
        while (i < n) {
            char ch = src.charAt(i);
            if (src.startsWith("//", i)) {
                int e = src.indexOf('\n', i);
                i = e < 0 ? n : e;
            } else if (src.startsWith("/*", i)) {
                int e = src.indexOf("*/", i + 2);
                i = e < 0 ? n : e + 2;
            } else if (src.startsWith("\"\"\"", i)) {
                int e = src.indexOf("\"\"\"", i + 3);
                e = e < 0 ? n : e;
                out.append(mark(src.substring(i + 3, e)));
                i = Math.min(n, e + 3);
            } else if (ch == '"' || ch == '\'') {
                int e = i + 1;
                while (e < n && src.charAt(e) != ch && src.charAt(e) != '\n') {
                    e += src.charAt(e) == '\\' ? 2 : 1;
                }
                out.append(ch == '"' ? mark(src.substring(i + 1, Math.min(e, n))) : "0");
                i = Math.min(n, e + 1);
            } else {
                out.append(ch);
                i++;
            }
        }
        return out.toString();
    }

    private static String mark(String literal) {
        return SQL_WORD.matcher(literal).find() ? "\"S\"" : "\"N\"";
    }

    /** Lists the ways a source file breaks the "prepared statements with constant SQL only" rule. */
    static List<String> sqlViolations(String src) {
        List<String> found = new ArrayList<>();
        String sk = skeleton(src);
        if (sk.contains("createStatement(")) {
            found.add("uses createStatement(");
        }
        Matcher m = CHAIN.matcher(sk);
        while (m.find()) {
            if (!m.group().contains("S")) {
                continue;
            }
            String before = sk.substring(0, m.start()).stripTrailing();
            String after = sk.substring(m.end()).stripLeading();
            if (before.endsWith("+") || after.startsWith("+")) {
                found.add("SQL text concatenated with a non-literal");
            }
            if (after.startsWith(".formatted(") || after.startsWith(".replace(") || after.startsWith(".concat(")
                    || before.endsWith("format(") || before.endsWith("append(")) {
                found.add("SQL text built by formatting");
            }
        }
        return found;
    }

    @Override
    public void run(T t) {
        t.test("migrate creates the four tables with the planned columns and is idempotent", () -> {
            try (Db db = open(2)) {
                db.migrate();
                T.eq(Set.of("id", "username", "pw_hash", "salt", "role", "merchant_targets"), columns(db, "USERS"));
                T.eq(Set.of("user_id", "balance_minor", "reserved_minor", "utility_due_minor",
                        "utility_due_since_ts", "throttle_percent"), columns(db, "ACCOUNTS"));
                T.eq(Set.of("id", "user_id", "service", "target", "amount_minor", "method", "state", "cmd_id",
                        "receipt_json", "created_ts", "updated_ts", "idem_key", "cmd_line", "sent_ts", "attempts",
                        "next_attempt_ts", "tx_ref", "refund_state"), columns(db, "PAYMENTS"));
                T.eq(Set.of("token_hash", "user_id", "expires_ts"), columns(db, "SESSIONS"));
                T.eq(1L, queryLong(db, "SELECT COUNT(*) FROM information_schema.index_columns "
                        + "WHERE table_schema = 'PUBLIC' AND table_name = 'PAYMENTS' AND column_name = 'STATE'"));
            }
        });

        t.test("CHECK constraints reject an overdraw, a negative balance and a negative reservation", () -> {
            try (Db db = open(2)) {
                long id = user(db, "alice", 1000);
                T.eq(1, update(db, "UPDATE accounts SET reserved_minor = 1000 WHERE user_id = ?", id));
                T.throwsEx(SQLException.class,
                        () -> update(db, "UPDATE accounts SET reserved_minor = 1001 WHERE user_id = ?", id));
                T.throwsEx(SQLException.class,
                        () -> update(db, "UPDATE accounts SET balance_minor = 999 WHERE user_id = ?", id));
                T.throwsEx(SQLException.class, () -> update(db,
                        "UPDATE accounts SET balance_minor = -1, reserved_minor = -1 WHERE user_id = ?", id));
                T.throwsEx(SQLException.class,
                        () -> update(db, "UPDATE accounts SET reserved_minor = -1 WHERE user_id = ?", id));
                T.eq(1000L, queryLong(db, "SELECT balance_minor FROM accounts WHERE user_id = ?", id));
                T.eq(1000L, queryLong(db, "SELECT reserved_minor FROM accounts WHERE user_id = ?", id));
            }
        });

        t.test("payments accept the five lifecycle states and nothing else; usernames are unique", () -> {
            try (Db db = open(2)) {
                long id = user(db, "alice", 1000);
                String ins = "INSERT INTO payments(id, user_id, service, target, amount_minor, method, state, "
                        + "created_ts, updated_ts) VALUES (?, ?, 'EV_CHARGE', 'charger-01', ?, 'FIAT', ?, 1, 1)";
                int n = 0;
                for (String state : List.of("RESERVED", "SENT", "COMMITTED", "RELEASED", "PENDING_RECONCILE")) {
                    T.eq(1, update(db, ins, String.format("%032x", n++), id, 100L, state));
                }
                T.throwsEx(SQLException.class, () -> update(db, ins, "f".repeat(32), id, 100L, "PAID"));
                T.throwsEx(SQLException.class, () -> update(db, ins, "e".repeat(32), id, 0L, "RESERVED"));
                T.throwsEx(SQLException.class, () -> update(db, ins, "0".repeat(32), id, 100L, "RESERVED"));
                T.throwsEx(SQLException.class, () -> user(db, "alice", 5));
            }
        });

        t.test("pool hands out at most its size, blocks when empty and reuses returned connections", () -> {
            try (Db db = open(2)) {
                Set<Object> raw = new HashSet<>();
                for (int i = 0; i < 50; i++) {
                    try (Connection c = db.get()) {
                        raw.add(c.unwrap(Connection.class));
                    }
                }
                T.check(raw.size() <= 2, "more physical connections than the pool size: " + raw.size());

                Connection a = db.get();
                Connection b = db.get();
                CompletableFuture<Connection> third = CompletableFuture.supplyAsync(() -> {
                    try {
                        return db.get();
                    } catch (SQLException e) {
                        throw new IllegalStateException(e);
                    }
                });
                Thread.sleep(150);
                T.check(!third.isDone(), "a third connection was handed out by a pool of two");
                a.close();
                Connection c = third.get(3, TimeUnit.SECONDS);
                T.check(a.isClosed(), "a returned connection must report closed");
                T.throwsEx(SQLException.class, () -> a.prepareStatement("SELECT 1"));
                a.close();
                b.close();
                c.close();
            }
        });

        t.test("a connection returned mid-transaction is rolled back and reset to auto-commit", () -> {
            try (Db db = open(1)) {
                long id = user(db, "alice", 1000);
                try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(
                        "UPDATE accounts SET balance_minor = 5 WHERE user_id = ?")) {
                    c.setAutoCommit(false);
                    ps.setLong(1, id);
                    T.eq(1, ps.executeUpdate());
                }
                try (Connection c = db.get()) {
                    T.check(c.getAutoCommit(), "auto-commit not restored");
                }
                T.eq(1000L, queryLong(db, "SELECT balance_minor FROM accounts WHERE user_id = ?", id));
            }
        });

        t.test("close shuts the pool", () -> {
            Db db = open(2);
            db.close();
            T.throwsEx(SQLException.class, db::get);
        });

        t.test("the source scanner catches createStatement and SQL built from variables", () -> {
            T.eq(0, sqlViolations("c.prepareStatement(\"SELECT a FROM t WHERE x = ?\");").size());
            T.eq(0, sqlViolations("String Q = \"SELECT a \"\n + \"FROM t WHERE x = ?\";").size());
            T.eq(0, sqlViolations("String Q = \"\"\"\n SELECT a FROM t\n WHERE x = ?\"\"\";").size());
            T.eq(0, sqlViolations("// createStatement( is banned\nlog(\"user \" + name);").size());
            T.eq(1, sqlViolations("c.createStatement().execute(Q);").size());
            T.eq(1, sqlViolations("ps(\"SELECT a FROM t WHERE x = '\" + name + \"'\");").size());
            T.eq(1, sqlViolations("ps(\"SELECT a FROM t \"\n + \"WHERE x = \" + id);").size());
            T.eq(1, sqlViolations("String q = prefix + \" WHERE x = 1\";").size());
            T.eq(1, sqlViolations("ps(\"\"\"\n SELECT a FROM t WHERE x = \"\"\" + id);").size());
            T.eq(1, sqlViolations("ps(\"SELECT a FROM %s\".formatted(table));").size());
            T.eq(1, sqlViolations("ps(String.format(\"DELETE FROM %s\", table));").size());
            T.eq(1, sqlViolations("sb.append(\"SELECT a FROM t WHERE x = \").append(id);").size());
        });

        t.test("no banking source uses createStatement or builds SQL from a variable", () -> {
            List<String> bad = new ArrayList<>();
            int files = 0;
            try (Stream<Path> s = Files.walk(BANKING_SRC)) {
                for (Path p : s.filter(f -> f.toString().endsWith(".java")).toList()) {
                    files++;
                    for (String v : sqlViolations(read(p))) {
                        bad.add(p + ": " + v);
                    }
                }
            }
            T.check(files >= 2, "scan found no sources under " + BANKING_SRC);
            T.check(bad.isEmpty(), String.join("; ", bad));
        });
    }

    private static String read(Path p) throws IOException {
        return Files.readString(p);
    }
}
