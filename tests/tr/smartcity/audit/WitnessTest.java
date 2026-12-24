package tr.smartcity.audit;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import javax.net.ssl.SSLContext;

import tr.smartcity.common.Crypto;
import tr.smartcity.common.Json;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.LineServer;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;
import tr.smartcity.testkit.TestPki;

/**
 * Tests the audit witness: what the store accepts and refuses, its
 * countersigned file, and the client that carries checkpoints from the audit
 * writer to the witness over mTLS without ever holding the writer up.
 */
public final class WitnessTest implements Suite {
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();
    private static final KeyPair CITY = Crypto.newEd25519();
    private static final KeyPair WITNESS = Crypto.newEd25519();
    private static final long NEVER = 600_000;

    private SSLContext serverCtx;
    private SSLContext cityCtx;
    private SSLContext bankingCtx;

    @Override
    public void run(T t) throws Exception {
        TestPki pki = TestPki.shared();
        char[] pw = pki.password();
        serverCtx = TlsContexts.server(pki.serverStore(), pw, pki.trustStore(), pw);
        cityCtx = TlsContexts.client(pki.clientStore("city"), pw, pki.trustStore(), pw);
        bankingCtx = TlsContexts.client(pki.clientStore("banking"), pw, pki.trustStore(), pw);

        t.test("checkpoints are stored in order with a valid witness countersignature", () -> {
            Path dir = tempDir().resolve("witness");
            WitnessStore store = store(dir);
            T.eq(-1L, store.lastIdx());
            T.eq(null, store.lastHash());
            for (long idx : new long[] {49, 99, 120}) {
                Map<String, Object> reply = Json.parseObject(store.accept(cp(idx, 'a', 1000 + idx).toJson()));
                T.eq(Boolean.TRUE, reply.get("ok"));
                T.eq(idx, reply.get("idx"));
            }
            T.eq(120L, store.lastIdx());
            T.eq(hash('a', 120), store.lastHash());
            T.eq(1120L, store.lastTs());

            List<String> lines = Files.readAllLines(dir.resolve(Checkpoint.FILE));
            T.eq(3, lines.size());
            List<Checkpoint> read = Checkpoint.readAll(dir);
            T.eq(List.of(49L, 99L, 120L), read.stream().map(Checkpoint::idx).toList());
            for (int i = 0; i < 3; i++) {
                T.check(read.get(i).verify(CITY.getPublic()), "city signature lost in storage");
                T.check(WitnessStore.countersigned(lines.get(i), WITNESS.getPublic()), "bad wsig: " + lines.get(i));
                T.check(!WitnessStore.countersigned(lines.get(i), CITY.getPublic()), "wsig verified under the wrong key");
            }
        });

        t.test("an index lower than the last stored is refused and reported", () -> {
            Path dir = tempDir();
            WitnessStore store = store(dir);
            List<String> alerts = listen(store);
            refusedOk(store.accept(cp(99, 'a', 1).toJson()), true);
            refusedOk(store.accept(cp(49, 'a', 2).toJson()), false);
            T.eq(99L, store.lastIdx());
            T.eq(1, Files.readAllLines(dir.resolve(Checkpoint.FILE)).size());
            T.eq(1, alerts.size());
        });

        t.test("a conflicting checkpoint for a stored index is refused and fires the listener", () -> {
            Path dir = tempDir();
            WitnessStore store = store(dir);
            List<String> alerts = listen(store);
            refusedOk(store.accept(cp(99, 'a', 1).toJson()), true);
            T.eq(0, alerts.size());
            String reply = store.accept(cp(99, 'b', 2).toJson());
            refusedOk(reply, false);
            T.check(Json.getString(Json.parseObject(reply), "error").contains("conflict"), reply);
            T.eq(1, alerts.size());
            T.check(alerts.get(0).contains("99") && alerts.get(0).contains(hash('a', 99))
                    && alerts.get(0).contains(hash('b', 99)), alerts.get(0));
            T.eq(hash('a', 99), store.lastHash());
            T.eq(1, Files.readAllLines(dir.resolve(Checkpoint.FILE)).size());
            // A listener that throws must not turn the refusal into an error or an acceptance.
            store.setConflictListener(s -> {
                throw new IllegalStateException("listener bug");
            });
            refusedOk(store.accept(cp(99, 'b', 3).toJson()), false);
            refusedOk(store.accept(cp(150, 'a', 4).toJson()), true);
        });

        t.test("after a restart the re-sent head is accepted once and not stored twice", () -> {
            Path dir = tempDir();
            refusedOk(store(dir).accept(cp(49, 'a', 1).toJson()), true);
            refusedOk(store(dir).accept(cp(99, 'a', 2).toJson()), true);

            WitnessStore restarted = store(dir); // the witness restarted: state comes from the file
            List<String> alerts = listen(restarted);
            T.eq(99L, restarted.lastIdx());
            T.eq(hash('a', 99), restarted.lastHash());
            T.eq(2L, restarted.lastTs());
            // The city restarted too: AuditLog attests its head again with a new timestamp.
            Map<String, Object> reply = Json.parseObject(restarted.accept(cp(99, 'a', 777).toJson()));
            T.eq(Boolean.TRUE, reply.get("ok"));
            T.eq(99L, reply.get("idx"));
            T.eq(2, Files.readAllLines(dir.resolve(Checkpoint.FILE)).size());
            T.eq(0, alerts.size());
            refusedOk(restarted.accept(cp(49, 'a', 778).toJson()), false);
            refusedOk(restarted.accept(cp(100, 'a', 779).toJson()), true);
            T.eq(3, Files.readAllLines(dir.resolve(Checkpoint.FILE)).size());
        });

        t.test("a forged city signature or a malformed message is refused and stores nothing", () -> {
            Path dir = tempDir();
            WitnessStore store = store(dir);
            Checkpoint good = cp(10, 'a', 5);
            Checkpoint otherKey = Checkpoint.create(10, hash('a', 10), 5, Crypto.newEd25519().getPrivate());
            Checkpoint movedIdx = new Checkpoint(11, good.headHash(), good.ts(), good.sig());
            Checkpoint movedHash = new Checkpoint(10, hash('b', 10), good.ts(), good.sig());
            Checkpoint notBase64 = new Checkpoint(10, good.headHash(), good.ts(), "***");
            Checkpoint notAHash = Checkpoint.create(10, "abc", 5, CITY.getPrivate());
            for (Checkpoint c : List.of(otherKey, movedIdx, movedHash, notBase64, notAHash)) {
                refusedOk(store.accept(c.toJson()), false);
            }
            for (String junk : List.of("", "hello", "[]", "{\"idx\":1}", "{\"idx\":\"1\",\"headHash\":1}")) {
                refusedOk(store.accept(junk), false);
            }
            T.eq(-1L, store.lastIdx());
            T.check(!Files.exists(dir.resolve(Checkpoint.FILE))
                    || Files.readAllLines(dir.resolve(Checkpoint.FILE)).isEmpty(), "a refused checkpoint was stored");
            refusedOk(store.accept(good.toJson()), true);
        });

        t.test("a witness file that was edited makes the store refuse to start", () -> {
            Path dir = tempDir();
            WitnessStore store = store(dir);
            store.accept(cp(49, 'a', 1).toJson());
            store.accept(cp(99, 'a', 2).toJson());
            Path file = dir.resolve(Checkpoint.FILE);
            String text = Files.readString(file);
            Files.writeString(file, text.replace(hash('a', 49), hash('b', 49)));
            T.throwsEx(IllegalStateException.class, () -> store(dir));
        });

        t.test("city log, client and witness over mTLS: the verifier passes, then catches tampering", () -> {
            Path dir = tempDir();
            Path log = dir.resolve("audit.log");
            Path wdir = dir.resolve("witness");
            WitnessStore store = store(wdir);
            LineServer server = server(store, 0);
            try {
                WitnessClient client = new WitnessClient(lineClient(cityCtx, server.port()));
                try (AuditLog audit = new AuditLog(log, CITY.getPrivate(), 50, NEVER, client)) {
                    for (int i = 0; i < 120; i++) {
                        audit.append("{\"n\":" + i + "}", false);
                    }
                }
                client.close(); // drains the queue
                T.eq(0, client.pending());
                T.eq(3L, client.delivered());
                T.eq(List.of(49L, 99L, 119L), Checkpoint.readAll(wdir).stream().map(Checkpoint::idx).toList());
                T.eq(119L, store.lastIdx());

                AuditVerifier.Result r = AuditVerifier.verify(log, wdir, CITY.getPublic());
                T.check(r.ok(), r.toString());

                List<String> lines = new ArrayList<>(Files.readAllLines(log));
                Path cut = dir.resolve("cut.log");
                Files.writeString(cut, String.join("\n", lines.subList(0, 110)) + "\n");
                T.check(!AuditVerifier.verify(cut, wdir, CITY.getPublic()).ok(), "truncation was not detected");
                lines.set(30, lines.get(30).replace("{\"n\":30}", "{\"n\":31}"));
                Files.writeString(log, String.join("\n", lines) + "\n");
                AuditVerifier.Result bad = AuditVerifier.verify(log, wdir, CITY.getPublic());
                T.check(!bad.ok(), "tampering was not detected: " + bad);
                T.eq(30L, bad.firstBadIdx());

                // Only the city may talk to the witness.
                try (LineClient intruder = lineClient(bankingCtx, server.port())) {
                    T.throwsEx(IOException.class, () -> intruder.request(cp(500, 'a', 1).toJson()));
                }
                T.eq(119L, store.lastIdx());
            } finally {
                server.stop();
            }
        });

        t.test("the city keeps appending with the witness down and catches up afterwards", () -> {
            Path dir = tempDir();
            Path log = dir.resolve("audit.log");
            Path wdir = dir.resolve("witness");
            int port = freePort();
            WitnessClient client = new WitnessClient(lineClient(cityCtx, port), 1000, 20, 100, 3000);
            LineServer server = null;
            try (AuditLog audit = new AuditLog(log, CITY.getPrivate(), 50, NEVER, client)) {
                long t0 = System.nanoTime();
                for (int i = 0; i < 200; i++) {
                    T.eq((long) i, audit.append("{\"n\":" + i + "}", false));
                }
                long ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
                System.out.println("INFO  200 appends with the witness down: " + ms + " ms");
                T.check(ms < 10_000, "appends were held up by the dead witness: " + ms + " ms");
                // The writer hands over the checkpoint just after it releases the appender.
                waitFor(() -> client.pending() == 4, "four checkpoints queued");
                T.eq(0L, client.delivered());

                server = server(store(wdir), port);
                waitFor(() -> client.pending() == 0, "queued checkpoints delivered");
                T.eq(List.of(49L, 99L, 149L, 199L), Checkpoint.readAll(wdir).stream().map(Checkpoint::idx).toList());
                for (int i = 200; i < 250; i++) {
                    audit.append("{\"n\":" + i + "}", false);
                }
                waitFor(() -> client.delivered() == 5, "checkpoint after recovery delivered");
            } catch (Throwable e) {
                closeQuietly(client); // keep the first failure, not the one close would add
                throw e;
            } finally {
                if (server != null) {
                    server.stop();
                }
            }
            client.close();
            AuditVerifier.Result r = AuditVerifier.verify(log, wdir, CITY.getPublic());
            T.check(r.ok(), r.toString());
        });

        t.test("a full queue throws so the audit log retries; close reports what was not delivered", () -> {
            WitnessClient client = new WitnessClient(lineClient(cityCtx, freePort()), 2, 20, 100, 200);
            client.accept(cp(49, 'a', 1));
            client.accept(cp(99, 'a', 2));
            T.throwsEx(IllegalStateException.class, () -> client.accept(cp(149, 'a', 3)));
            T.eq(2, client.pending());
            IllegalStateException e = T.throwsEx(IllegalStateException.class, client::close);
            T.check(e.getMessage().contains("2"), e.getMessage());
            client.close(); // a second close does nothing
            T.throwsEx(IllegalStateException.class, () -> client.accept(cp(199, 'a', 4)));
        });

        t.test("with a full queue the audit log keeps its records unattested and attests them later", () -> {
            Path dir = tempDir();
            Path log = dir.resolve("audit.log");
            Path wdir = dir.resolve("witness");
            int port = freePort();
            WitnessClient client = new WitnessClient(lineClient(cityCtx, port), 1, 20, 100, 3000);
            LineServer server = null;
            try (AuditLog audit = new AuditLog(log, CITY.getPrivate(), 10, 150, client)) {
                for (int i = 0; i < 35; i++) {
                    audit.append("{\"n\":" + i + "}", false);
                }
                Thread.sleep(200); // lets the writer offer the later checkpoints, which the full queue refuses
                T.eq(1, client.pending());
                server = server(store(wdir), port);
                waitFor(() -> client.pending() == 0 && client.delivered() >= 2, "head attested after recovery");
            } catch (Throwable e) {
                closeQuietly(client);
                throw e;
            } finally {
                if (server != null) {
                    server.stop();
                }
            }
            client.close();
            List<Checkpoint> stored = Checkpoint.readAll(wdir);
            T.eq(34L, stored.get(stored.size() - 1).idx());
            AuditVerifier.Result r = AuditVerifier.verify(log, wdir, CITY.getPublic());
            T.check(r.ok(), r.toString());
        });

        t.test("a checkpoint the witness refuses is dropped, counted and does not block later ones", () -> {
            Path wdir = tempDir();
            WitnessStore store = store(wdir);
            LineServer server = server(store, 0);
            WitnessClient client = new WitnessClient(lineClient(cityCtx, server.port()));
            try {
                client.accept(cp(99, 'a', 1));
                client.accept(cp(99, 'b', 2)); // conflict
                client.accept(cp(149, 'a', 3));
                waitFor(() -> client.pending() == 0, "queue drained");
                T.eq(2L, client.delivered());
                T.eq(1L, client.refused());
                T.eq(149L, store.lastIdx());
            } finally {
                client.close();
                server.stop();
            }
        });
    }

    private static WitnessStore store(Path dir) {
        return new WitnessStore(dir, CITY.getPublic(), WITNESS.getPrivate());
    }

    private static List<String> listen(WitnessStore store) {
        List<String> alerts = new CopyOnWriteArrayList<>();
        store.setConflictListener(alerts::add);
        return alerts;
    }

    /** A city-signed checkpoint whose hash is 64 times the given hex digit pattern for that index. */
    private static Checkpoint cp(long idx, char fill, long ts) {
        return Checkpoint.create(idx, hash(fill, idx), ts, CITY.getPrivate());
    }

    private static String hash(char fill, long idx) {
        String tail = Long.toHexString(idx);
        return String.valueOf(fill).repeat(64 - tail.length()) + tail;
    }

    private static void refusedOk(String reply, boolean wantOk) {
        T.check(reply.indexOf('\n') < 0, "reply must be one line");
        Map<String, Object> m = Json.parseObject(reply);
        T.eq(wantOk, m.get("ok"));
        if (!wantOk) {
            T.check(!Json.getString(m, "error").isEmpty(), "a refusal must say why");
        }
    }

    private LineServer server(WitnessStore store, int port) throws IOException {
        LineServer server = new LineServer("witness", serverCtx, new InetSocketAddress(LOOPBACK, port),
                true, Set.of("city"), 1, 4, WitnessStore.BUSY_REPLY, store.handler());
        server.start();
        return server;
    }

    private static LineClient lineClient(SSLContext ctx, int port) {
        return new LineClient(ctx, null, new InetSocketAddress(LOOPBACK, port), 3000);
    }

    /** A loopback port that nothing listens on right now. */
    private static int freePort() throws IOException {
        try (ServerSocket s = new ServerSocket(0, 1, LOOPBACK)) {
            return s.getLocalPort();
        }
    }

    private static void closeQuietly(WitnessClient client) {
        try {
            client.close();
        } catch (IllegalStateException e) {
            // Undelivered checkpoints are expected when the test already failed.
        }
    }

    private static Path tempDir() throws IOException {
        return Files.createTempDirectory("witness");
    }

    private static void waitFor(BooleanSupplier cond, String what) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!cond.getAsBoolean()) {
            T.check(System.nanoTime() < deadline, "timed out waiting for: " + what);
            Thread.sleep(10);
        }
    }
}
