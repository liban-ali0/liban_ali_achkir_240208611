package tr.smartcity.audit;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

import tr.smartcity.common.Crypto;
import tr.smartcity.common.JsonException;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Tests the hash-chained audit log, its signed checkpoints and the verifier:
 * tamper detection with the right index, witness comparison, priority
 * latency under load, restart, and checkpoint timing.
 */
public final class AuditLogTest implements Suite {
    private static final KeyPair KEYS = Crypto.newEd25519();
    private static final long NEVER = 600_000;

    /** A log file plus the witness directory that holds its checkpoints. */
    private record Fixture(Path log, Path witness) {
        AuditVerifier.Result verify() {
            return AuditVerifier.verify(log, witness, KEYS.getPublic());
        }
    }

    private static Path tempDir() throws Exception {
        return Files.createTempDirectory("audit");
    }

    /** Appends {@code total} normal records from {@code threads} threads and returns the indices handed out. */
    private static List<Long> appendMany(AuditLog log, int total, int threads) throws Exception {
        List<Long> indices = Collections.synchronizedList(new ArrayList<>());
        Queue<Throwable> errors = new ConcurrentLinkedQueue<>();
        Thread[] workers = new Thread[threads];
        for (int w = 0; w < threads; w++) {
            int id = w;
            workers[w] = new Thread(() -> {
                try {
                    for (int i = id; i < total; i += threads) {
                        indices.add(log.append("{\"n\":" + i + ",\"note\":\"a|b\"}", false));
                    }
                } catch (Throwable e) {
                    errors.add(e);
                }
            });
            workers[w].start();
        }
        for (Thread th : workers) {
            th.join();
        }
        T.check(errors.isEmpty(), "append failed: " + errors.peek());
        return indices;
    }

    /** Writes a log of {@code records} records whose checkpoints land in a witness directory. */
    private static Fixture build(int records, int every) throws Exception {
        Path dir = tempDir();
        Fixture f = new Fixture(dir.resolve("audit.log"), dir.resolve("witness"));
        try (AuditLog log = new AuditLog(f.log, KEYS.getPrivate(), every, NEVER, c -> c.appendTo(f.witness))) {
            appendMany(log, records, 16);
        }
        return f;
    }

    /** Copies the log, applies the edit to its lines, and pairs it with the original witness. */
    private static Fixture tampered(Fixture base, UnaryOperator<List<String>> edit) throws Exception {
        List<String> lines = edit.apply(new ArrayList<>(Files.readAllLines(base.log)));
        Path copy = tempDir().resolve("audit.log");
        Files.writeString(copy, lines.isEmpty() ? "" : String.join("\n", lines) + "\n");
        return new Fixture(copy, base.witness);
    }

    /** A copy of the log with one record removed from the middle. */
    private static Path cutMid(Fixture base) throws Exception {
        return tampered(base, l -> {
            l.remove(40);
            return l;
        }).log;
    }

    private static AuditVerifier.Result f200ok(Fixture base) {
        AuditVerifier.Result r = base.verify();
        T.check(r.ok(), r.toString());
        return r;
    }

    private static void bad(long wantIdx, AuditVerifier.Result r) {
        T.check(!r.ok(), "tampering was not detected: " + r);
        T.eq(wantIdx, r.firstBadIdx());
    }

    /** Rebuilds a whole chain with fresh hashes after changing the record at {@code victim}. */
    private static List<String> rechain(List<String> lines, int victim) {
        List<String> out = new ArrayList<>();
        String prev = AuditLog.GENESIS;
        for (int i = 0; i < lines.size(); i++) {
            String[] f = lines.get(i).split("\\|", 4);
            String json = f[3].substring(0, f[3].lastIndexOf('|'));
            if (i == victim) {
                json = "{\"n\":-1,\"note\":\"forged\"}";
            }
            String body = i + "|" + f[1] + "|" + prev + "|" + json;
            prev = AuditLog.hash(body);
            out.add(body + "|" + prev);
        }
        return out;
    }

    @Override
    public void run(T t) throws Exception {
        Fixture base = build(200, 50);

        t.test("chain verifies after 1000 appends", () -> {
            Path dir = tempDir();
            Fixture f = new Fixture(dir.resolve("audit.log"), dir.resolve("witness"));
            long t0 = System.nanoTime();
            List<Long> indices;
            try (AuditLog log = new AuditLog(f.log, KEYS.getPrivate(), 50, 2000, c -> c.appendTo(f.witness))) {
                indices = appendMany(log, 1000, 16);
            }
            long ms = (System.nanoTime() - t0) / 1_000_000;
            System.out.println("INFO  1000 appends from 16 threads: " + ms + " ms (" + 1000_000 / Math.max(1, ms) + " rec/s)");
            Collections.sort(indices);
            for (int i = 0; i < 1000; i++) {
                T.eq((long) i, indices.get(i));
            }
            T.eq(1000, Files.readAllLines(f.log).size());
            AuditVerifier.Result r = f.verify();
            T.check(r.ok(), r.toString());
            T.eq(-1L, r.firstBadIdx());
            List<Checkpoint> cps = Checkpoint.readAll(f.witness);
            T.check(cps.size() >= 10, "expected a checkpoint every 50 records, got " + cps.size());
            T.eq(999L, cps.get(cps.size() - 1).idx());
        });

        t.test("editing one byte is detected at that record", () -> {
            bad(120, tampered(base, l -> {
                l.set(120, l.get(120).replace("\"note\"", "\"nota\""));
                return l;
            }).verify());
            bad(7, tampered(base, l -> {
                String line = l.get(7);
                char last = line.charAt(line.length() - 1);
                l.set(7, line.substring(0, line.length() - 1) + (last == '0' ? '1' : '0'));
                return l;
            }).verify());
        });

        t.test("deleting a line is detected at that index", () -> {
            bad(77, tampered(base, l -> {
                l.remove(77);
                return l;
            }).verify());
            bad(0, tampered(base, l -> {
                l.remove(0);
                return l;
            }).verify());
        });

        t.test("reordering two lines is detected at the first of them", () -> {
            bad(30, tampered(base, l -> {
                Collections.swap(l, 30, 31);
                return l;
            }).verify());
        });

        t.test("truncating below a witnessed checkpoint is detected", () -> {
            AuditVerifier.Result r = tampered(base, l -> l.subList(0, 120)).verify();
            bad(120, r);
            T.check(r.detail().contains("truncated"), r.detail());
            bad(199, tampered(base, l -> l.subList(0, 199)).verify());
            bad(0, tampered(base, l -> l.subList(0, 0)).verify());
        });

        t.test("rewriting the whole file with recomputed hashes is caught by the witness", () -> {
            Fixture forged = tampered(base, l -> rechain(l, 10));
            long firstWitnessed = Checkpoint.readAll(base.witness).stream()
                    .mapToLong(Checkpoint::idx).filter(i -> i >= 10).min().orElseThrow();
            AuditVerifier.Result r = forged.verify();
            bad(firstWitnessed, r);
            T.check(r.detail().contains("checkpoint"), r.detail());
            // Without the witness the forgery is a perfectly valid chain: this is why checkpoints leave the host.
            AuditVerifier.Result chainOnly = AuditVerifier.verifyChainOnly(forged.log);
            T.check(chainOnly.ok() && chainOnly.detail().contains("NOT witnessed"), chainOnly.toString());
        });

        t.test("a checkpoint signed by another key fails verification", () -> {
            Path witness = tempDir();
            List<Checkpoint> real = Checkpoint.readAll(base.witness);
            real.get(0).appendTo(witness);
            Checkpoint.create(real.get(1).idx(), real.get(1).headHash(), 1L, Crypto.newEd25519().getPrivate())
                    .appendTo(witness);
            AuditVerifier.Result r = AuditVerifier.verify(base.log, witness, KEYS.getPublic());
            bad(real.get(1).idx(), r);
            T.check(r.detail().contains("signature"), r.detail());
        });

        t.test("priority append returns in under 50 ms with 10 000 normal records queued", () -> {
            CountDownLatch writerHeld = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            AtomicBoolean first = new AtomicBoolean(true);
            // The first checkpoint parks the writer so that all 10 000 records are queued before it resumes.
            Consumer<Checkpoint> sink = c -> {
                if (first.getAndSet(false)) {
                    writerHeld.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            };
            Path file = tempDir().resolve("audit.log");
            try (AuditLog log = new AuditLog(file, KEYS.getPrivate(), 1, NEVER, sink);
                    ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
                log.append("{\"warmup\":true}", false);
                writerHeld.await();
                for (int i = 0; i < 10_000; i++) {
                    String rec = "{\"n\":" + i + "}";
                    pool.submit(() -> log.append(rec, false));
                }
                while (log.queued() < 10_000) {
                    Thread.sleep(1);
                }
                release.countDown();
                long t0 = System.nanoTime();
                long idx = log.append("{\"emergency\":true}", true);
                long micros = (System.nanoTime() - t0) / 1000;
                int behind = log.queued();
                System.out.println("INFO  priority append: " + micros + " us, got index " + idx + ", "
                        + behind + " normal records still queued");
                T.check(micros < 50_000, "priority append took " + micros + " us");
                T.check(idx < 5000, "priority record did not jump the queue: index " + idx);
            }
            T.eq(10_002, Files.readAllLines(file).size());
            T.check(AuditVerifier.verifyChainOnly(file).ok(), "chain broken under load");
        });

        t.test("reopening continues the chain; a corrupt log refuses to open", () -> {
            Fixture f = build(20, 50);
            try (AuditLog log = new AuditLog(f.log, KEYS.getPrivate(), 50, NEVER, c -> c.appendTo(f.witness))) {
                T.eq(20L, log.append("{\"after\":\"restart\"}", false));
                T.eq(21L, log.append("{\"after\":\"restart\"}", true));
            }
            AuditVerifier.Result r = f.verify();
            T.check(r.ok(), r.toString());
            T.eq(22, Files.readAllLines(f.log).size());

            Fixture broken = tampered(f, l -> {
                l.remove(3);
                return l;
            });
            T.throwsEx(IllegalStateException.class,
                    () -> new AuditLog(broken.log, KEYS.getPrivate(), 50, NEVER, c -> { }));
        });

        t.test("a torn tail (unterminated last line) is removed at open and the chain continues", () -> {
            // A crash in the middle of the write of record 20: part of the line, no newline.
            Fixture f = build(20, 50);
            String good = Files.readString(f.log);
            Files.writeString(f.log, good + "20|1798134000000|abcdef");
            try (AuditLog log = new AuditLog(f.log, KEYS.getPrivate(), 50, NEVER, c -> c.appendTo(f.witness))) {
                T.eq(good, Files.readString(f.log));
                T.eq(19L, log.lastIdx());
                T.eq(20L, log.append("{\"after\":\"torn tail\"}", false));
            }
            T.check(f.verify().ok(), f.verify().toString());
            T.eq(21, Files.readAllLines(f.log).size());

            // The last line is complete but its newline is missing: it was not forced, so nobody was told.
            Fixture g = build(20, 50);
            String text = Files.readString(g.log);
            Files.writeString(g.log, text.substring(0, text.length() - 1));
            try (AuditLog log = new AuditLog(g.log, KEYS.getPrivate(), 50, NEVER, c -> { })) {
                T.eq(18L, log.lastIdx());
                T.eq(19L, log.append("{\"after\":\"torn tail\"}", false));
            }
            T.check(AuditVerifier.verifyChainOnly(g.log).ok(), "chain after the cut");

            // A file that is nothing but a torn first record becomes an empty log.
            Path only = tempDir().resolve("audit.log");
            Files.writeString(only, "0|17981340");
            try (AuditLog log = new AuditLog(only, KEYS.getPrivate(), 50, NEVER, c -> { })) {
                T.eq(0L, log.append("{\"first\":true}", false));
            }
            T.check(AuditVerifier.verifyChainOnly(only).ok(), "chain of the restarted log");
        });

        t.test("a torn line in the middle, or damage before a torn tail, still refuses to open", () -> {
            Fixture f = build(20, 50);
            Fixture mid = tampered(f, l -> {
                l.set(10, l.get(10).substring(0, 30));
                return l;
            });
            String before = Files.readString(mid.log);
            IllegalStateException e = T.throwsEx(IllegalStateException.class,
                    () -> new AuditLog(mid.log, KEYS.getPrivate(), 50, NEVER, c -> { }));
            T.check(e.getMessage().contains("index 10"), e.getMessage());
            T.eq(before, Files.readString(mid.log));

            Fixture both = tampered(f, l -> {
                l.remove(3);
                return l;
            });
            Files.writeString(both.log, Files.readString(both.log) + "19|1798134000000|abc");
            String untouched = Files.readString(both.log);
            T.throwsEx(IllegalStateException.class,
                    () -> new AuditLog(both.log, KEYS.getPrivate(), 50, NEVER, c -> { }));
            T.eq(untouched, Files.readString(both.log));
        });

        t.test("a torn tail that cannot be removed refuses to open and says what the operator must do", () -> {
            Fixture f = build(20, 50);
            long goodBytes = Files.size(f.log);
            Files.writeString(f.log, Files.readString(f.log) + "20|1798134000000|abcdef");
            // Stands in for an append-only file (chattr +a), which needs root: the file cannot be opened for truncation.
            Files.setPosixFilePermissions(f.log, java.nio.file.attribute.PosixFilePermissions.fromString("r--r--r--"));
            IllegalStateException e = T.throwsEx(IllegalStateException.class,
                    () -> new AuditLog(f.log, KEYS.getPrivate(), 50, NEVER, c -> { }));
            for (String part : List.of("unterminated final record", "chattr -a " + f.log,
                    "truncate -s " + goodBytes + " " + f.log, "chattr +a " + f.log)) {
                T.check(e.getMessage().contains(part), "message lacks '" + part + "': " + e.getMessage());
            }
            T.eq(goodBytes + 23, Files.size(f.log));
        });

        t.test("the verifier reports a torn tail as an unacknowledged record, not as tampering", () -> {
            Fixture f = build(20, 50);
            Files.writeString(f.log, Files.readString(f.log) + "20|1798134000000|abcdef");
            for (AuditVerifier.Result r : List.of(f.verify(), AuditVerifier.verifyChainOnly(f.log))) {
                T.check(!r.ok(), "a log with a torn tail is not reported as verified");
                T.eq(20L, r.firstBadIdx());
                T.check(r.detail().startsWith("unterminated final record, not acknowledged"), r.detail());
                T.check(r.detail().contains("20 complete records before it are consistent"), r.detail());
            }
            Path keys = tempDir();
            Crypto.saveKeyPair(keys, "audit", KEYS);
            ByteArrayOutputStream text = new ByteArrayOutputStream();
            T.eq(1, AuditVerifier.run(new String[] {f.log.toString(), f.witness.toString(),
                keys.resolve("audit.pub").toString()}, new PrintStream(text)));
            T.check(text.toString().startsWith("AUDIT INCOMPLETE at index 20: unterminated final record, not acknowledged"),
                    text.toString());
            // Once the city has opened the log (and removed the tail), it verifies again.
            new AuditLog(f.log, KEYS.getPrivate(), 50, NEVER, c -> { }).close();
            T.check(f.verify().ok(), f.verify().toString());
            // A damaged record is still reported as a failure.
            ByteArrayOutputStream failed = new ByteArrayOutputStream();
            Fixture cut = tampered(f, l -> {
                l.remove(3);
                return l;
            });
            T.eq(1, AuditVerifier.run(new String[] {"--chain-only", cut.log.toString()}, new PrintStream(failed)));
            T.check(failed.toString().startsWith("AUDIT FAILED at index 3"), failed.toString());
        });

        t.test("a log cut below a witnessed checkpoint is reported as truncated even with a partial last line", () -> {
            // 200 records, a checkpoint about every 50: the witness holds several beyond index 119.
            Fixture cut = tampered(base, l -> l.subList(0, 120));
            Files.writeString(cut.log, Files.readString(cut.log) + "120|1798134000000|abcdef");
            AuditVerifier.Result r = cut.verify();
            T.check(!r.ok(), "truncation was not detected");
            T.eq(AuditVerifier.Cause.FAILED, r.cause());
            T.eq(120L, r.firstBadIdx());
            T.check(r.detail().startsWith("log truncated") && r.detail().contains("holds a checkpoint for index 1"),
                    r.detail());
            T.check(r.detail().contains("partial last line"), r.detail());
            T.check(!r.detail().contains(AuditVerifier.TORN_TAIL), r.detail());
            Path keys = tempDir();
            Crypto.saveKeyPair(keys, "audit", KEYS);
            ByteArrayOutputStream text = new ByteArrayOutputStream();
            T.eq(1, AuditVerifier.run(new String[] {cut.log.toString(), cut.witness.toString(),
                keys.resolve("audit.pub").toString()}, new PrintStream(text)));
            T.check(text.toString().startsWith("AUDIT FAILED at index 120: log truncated"), text.toString());

            // A genuine torn tail: nothing is witnessed beyond the last complete record.
            Fixture torn = build(20, 50);
            Files.writeString(torn.log, Files.readString(torn.log) + "20|1798134000000|abcdef");
            AuditVerifier.Result t2 = torn.verify();
            T.eq(AuditVerifier.Cause.TORN_TAIL, t2.cause());
            T.check(!t2.ok() && t2.detail().startsWith(AuditVerifier.TORN_TAIL), t2.toString());
            // The chain-only check has no witness to ask and says so.
            AuditVerifier.Result alone = AuditVerifier.verifyChainOnly(cut.log);
            T.eq(AuditVerifier.Cause.TORN_TAIL, alone.cause());
            T.check(alone.detail().contains("NOT witnessed"), alone.detail());
            // A detail text that merely begins like a torn tail does not decide the verdict.
            T.eq(AuditVerifier.Cause.FAILED, new AuditVerifier.Result(false, 3, AuditVerifier.TORN_TAIL).cause());
            T.eq(AuditVerifier.Cause.OK, f200ok(base).cause());
        });

        t.test("a torn tail without any witnessed checkpoint is a failure for lack of a witness, not a torn tail", () -> {
            Fixture f = build(20, 50);
            Files.writeString(f.log, Files.readString(f.log) + "20|1798134000000|abcdef");
            Path missing = tempDir().resolve("no-such-witness");
            Path empty = tempDir();
            Files.writeString(empty.resolve(Checkpoint.FILE), "");
            for (Path witness : List.of(missing, empty)) {
                AuditVerifier.Result r = AuditVerifier.verify(f.log, witness, KEYS.getPublic());
                T.check(!r.ok(), "nothing was witnessed");
                T.eq(AuditVerifier.Cause.FAILED, r.cause());
                T.check(r.detail().startsWith("no witnessed checkpoint found"), r.detail());
                T.check(r.detail().contains("partial last line"), r.detail());
            }
            // With the real witness (one checkpoint verified against the log, none beyond): a torn tail.
            T.eq(AuditVerifier.Cause.TORN_TAIL, f.verify().cause());
        });

        t.test("checkpoint every N records and a final one at close, each signed over the head", () -> {
            Path file = tempDir().resolve("audit.log");
            List<Checkpoint> got = new CopyOnWriteArrayList<>();
            try (AuditLog log = new AuditLog(file, KEYS.getPrivate(), 10, NEVER, got::add)) {
                for (int i = 0; i < 25; i++) {
                    log.append("{\"n\":" + i + "}", false);
                }
            }
            T.eq(List.of(9L, 19L, 24L), got.stream().map(Checkpoint::idx).toList());
            List<String> lines = Files.readAllLines(file);
            for (Checkpoint c : got) {
                T.check(c.verify(KEYS.getPublic()), "bad signature on " + c);
                String line = lines.get((int) c.idx());
                T.eq(line.substring(line.lastIndexOf('|') + 1), c.headHash());
            }
        });

        t.test("checkpoint after the time limit, and none without new records", () -> {
            List<Checkpoint> got = new CopyOnWriteArrayList<>();
            try (AuditLog log = new AuditLog(tempDir().resolve("audit.log"), KEYS.getPrivate(), 1000, 150, got::add)) {
                Thread.sleep(250);
                T.eq(0, got.size());
                // The limit has already passed, so the first record is attested at once ...
                log.append("{\"n\":0}", false);
                log.append("{\"n\":1}", false);
                long deadline = System.currentTimeMillis() + 2000;
                while (got.size() < 2 && System.currentTimeMillis() < deadline) {
                    Thread.sleep(5);
                }
                // ... and the second one only when the limit has passed again.
                T.eq(List.of(0L, 1L), got.stream().map(Checkpoint::idx).toList());
                T.check(got.get(1).ts() - got.get(0).ts() >= 100, "second checkpoint came too early");
                Thread.sleep(400);
            }
            T.eq(2, got.size());
        });

        t.test("a missing or empty witness fails verification instead of passing unwitnessed", () -> {
            Path nowhere = tempDir().resolve("no-such-dir");
            for (Path witness : new Path[] {null, nowhere, tempDir()}) {
                AuditVerifier.Result r = AuditVerifier.verify(base.log, witness, KEYS.getPublic());
                T.check(!r.ok() && r.detail().contains("no witnessed checkpoint"), witness + " -> " + r);
            }
            Path emptyFile = tempDir();
            Files.writeString(emptyFile.resolve(Checkpoint.FILE), "");
            AuditVerifier.Result r = AuditVerifier.verify(base.log, emptyFile, KEYS.getPublic());
            T.check(!r.ok() && r.detail().contains("no witnessed checkpoint"), r.toString());
            // A witness file that exists but cannot be read is an error, not "no checkpoints".
            Path unreadable = tempDir();
            Files.createDirectory(unreadable.resolve(Checkpoint.FILE));
            T.throwsEx(java.io.UncheckedIOException.class, () -> Checkpoint.readAll(unreadable));
            T.check(!AuditVerifier.verify(base.log, unreadable, KEYS.getPublic()).ok(), "unreadable witness passed");
            // Lines that parse but attest nothing must not count as a witness.
            Path negative = tempDir();
            Files.writeString(negative.resolve(Checkpoint.FILE),
                    new Checkpoint(-1, "ab".repeat(32), 1L, "AAAA").toJson() + "\n");
            T.throwsEx(JsonException.class, () -> Checkpoint.readAll(negative));
            T.check(!AuditVerifier.verify(base.log, negative, KEYS.getPublic()).ok(), "negative index passed");
            Path unsigned = tempDir();
            Files.writeString(unsigned.resolve(Checkpoint.FILE),
                    new Checkpoint(5, "ab".repeat(32), 1L, "AAAA").toJson() + "\n");
            T.check(!AuditVerifier.verify(base.log, unsigned, KEYS.getPublic()).ok(), "bad signature passed");
            // An empty log has nothing a witness could attest: only the chain-only mode accepts it.
            Path emptyLog = tempDir().resolve("audit.log");
            Files.writeString(emptyLog, "");
            for (Path witness : new Path[] {null, nowhere, emptyFile}) {
                AuditVerifier.Result e = AuditVerifier.verify(emptyLog, witness, KEYS.getPublic());
                T.check(!e.ok() && e.detail().contains("no witnessed checkpoint"), witness + " -> " + e);
            }
            T.check(AuditVerifier.verifyChainOnly(emptyLog).ok(), "empty chain should pass chain-only");
            // Chain errors are still found in chain-only mode.
            bad(5, AuditVerifier.verifyChainOnly(tampered(base, l -> {
                l.remove(5);
                return l;
            }).log));
        });

        t.test("a sink that throws twice then recovers: the checkpoint is retried and covers the head", () -> {
            PrintStream realErr = System.err;
            System.setErr(new PrintStream(new ByteArrayOutputStream()));
            Path file = tempDir().resolve("audit.log");
            List<Checkpoint> got = new CopyOnWriteArrayList<>();
            AtomicInteger calls = new AtomicInteger();
            try (AuditLog log = new AuditLog(file, KEYS.getPrivate(), 3, 60, c -> {
                if (calls.incrementAndGet() <= 2) {
                    throw new IllegalStateException("witness is down");
                }
                got.add(c);
            })) {
                for (int i = 0; i < 3; i++) {
                    T.eq((long) i, log.append("{\"n\":" + i + "}", false));
                }
                long deadline = System.currentTimeMillis() + 3000;
                while (got.isEmpty() && System.currentTimeMillis() < deadline) {
                    Thread.sleep(5);
                }
            } finally {
                System.setErr(realErr);
            }
            T.eq(1, got.size());
            T.eq(3, calls.get());
            T.eq(2L, got.get(0).idx());
            String head = Files.readAllLines(file).get(2);
            T.eq(head.substring(head.lastIndexOf('|') + 1), got.get(0).headHash());
            T.check(got.get(0).verify(KEYS.getPublic()), "bad signature");
        });

        t.test("a sink that always throws does not stop the writer, and close() reports it", () -> {
            PrintStream realErr = System.err;
            ByteArrayOutputStream captured = new ByteArrayOutputStream();
            System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
            Path file = tempDir().resolve("audit.log");
            AuditLog log = new AuditLog(file, KEYS.getPrivate(), 1, NEVER, c -> {
                throw new IllegalStateException("witness is down");
            });
            try {
                for (int i = 0; i < 5; i++) {
                    T.eq((long) i, log.append("{\"n\":" + i + "}", false));
                }
                IllegalStateException e = T.throwsEx(IllegalStateException.class, log::close);
                T.check(e.getMessage().contains("checkpoint"), e.getMessage());
                log.close(); // the failure is reported once; closing again does nothing
            } finally {
                System.setErr(realErr);
            }
            T.check(captured.toString(StandardCharsets.UTF_8).contains("witness is down"), "sink failure not logged");
            T.eq(5, Files.readAllLines(file).size());
            T.check(AuditVerifier.verifyChainOnly(file).ok(), "chain broken");
        });

        t.test("records with '|' and non-ASCII text verify; bad input and use after close are refused", () -> {
            Path file = tempDir().resolve("audit.log");
            AuditLog log = new AuditLog(file, KEYS.getPrivate(), 50, NEVER, c -> { });
            String rec = "{\"device\":\"ışık|7\",\"note\":\"a|b||c\"}";
            T.eq(0L, log.append(rec, true));
            T.throwsEx(IllegalArgumentException.class, () -> log.append("{\"a\":1}\n{\"b\":2}", false));
            T.throwsEx(IllegalArgumentException.class, () -> log.append(null, false));
            log.close();
            log.close();
            T.throwsEx(IllegalStateException.class, () -> log.append("{}", false));
            String line = Files.readAllLines(file).get(0);
            T.check(line.startsWith("0|") && line.contains("|" + AuditLog.GENESIS + "|" + rec + "|"), line);
            T.check(AuditVerifier.verifyChainOnly(file).ok(), "chain broken");
        });

        t.test("Checkpoint JSON round trip, tamper checks and witness file", () -> {
            Checkpoint c = Checkpoint.create(49, "ab".repeat(32), 1234L, KEYS.getPrivate());
            T.check(c.verify(KEYS.getPublic()), "fresh checkpoint must verify");
            T.eq(c, Checkpoint.fromJson(c.toJson()));
            T.check(!c.toJson().contains("\n"), "checkpoint JSON must be one line");
            T.check(!new Checkpoint(50, c.headHash(), c.ts(), c.sig()).verify(KEYS.getPublic()), "idx is signed");
            T.check(!new Checkpoint(49, "cd".repeat(32), c.ts(), c.sig()).verify(KEYS.getPublic()), "hash is signed");
            T.check(!new Checkpoint(49, c.headHash(), 1235L, c.sig()).verify(KEYS.getPublic()), "ts is signed");
            T.check(!new Checkpoint(49, c.headHash(), c.ts(), "not base64!").verify(KEYS.getPublic()), "garbage sig");
            T.check(!c.verify(Crypto.newEd25519().getPublic()), "wrong key");
            // The witness service may add its countersignature as an extra field.
            T.eq(c, Checkpoint.fromJson(c.toJson().replace("{", "{\"witnessSig\":\"x\",")));
            T.throwsEx(JsonException.class, () -> Checkpoint.fromJson("{\"idx\":1}"));

            Path witness = tempDir().resolve("w");
            T.eq(List.of(), Checkpoint.readAll(witness));
            c.appendTo(witness);
            Checkpoint d = Checkpoint.create(99, "ef".repeat(32), 5678L, KEYS.getPrivate());
            d.appendTo(witness);
            T.eq(List.of(c, d), Checkpoint.readAll(witness));
            T.eq(2, Files.readAllLines(witness.resolve(Checkpoint.FILE)).size());
        });

        t.test("verifier command line returns 0 for a good log and 1 otherwise", () -> {
            Path keys = tempDir();
            Crypto.saveKeyPair(keys, "audit", KEYS);
            String pub = keys.resolve("audit.pub").toString();
            PrintStream quiet = new PrintStream(new ByteArrayOutputStream());
            T.eq(0, AuditVerifier.run(new String[] {base.log.toString(), base.witness.toString(), pub}, quiet));
            Fixture cut = tampered(base, l -> l.subList(0, 60));
            ByteArrayOutputStream text = new ByteArrayOutputStream();
            T.eq(1, AuditVerifier.run(new String[] {cut.log.toString(), cut.witness.toString(), pub},
                    new PrintStream(text)));
            T.check(text.toString().contains("60"), text.toString());
            T.eq(1, AuditVerifier.run(new String[] {base.log.toString()}, quiet));
            T.eq(1, AuditVerifier.run(new String[] {base.log.toString(), keys.toString(), pub}, quiet));
            ByteArrayOutputStream chainOnly = new ByteArrayOutputStream();
            T.eq(0, AuditVerifier.run(new String[] {"--chain-only", base.log.toString()}, new PrintStream(chainOnly)));
            T.check(chainOnly.toString().contains("NOT witnessed"), chainOnly.toString());
            T.eq(1, AuditVerifier.run(new String[] {"--chain-only", cutMid(base).toString()}, quiet));
            T.eq(1, AuditVerifier.run(new String[] {"/nonexistent/audit.log", base.witness.toString(), pub}, quiet));
        });
    }
}
