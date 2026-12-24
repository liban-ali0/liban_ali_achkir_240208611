package tr.smartcity.legacy;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests LegacyFileWatcher (Subject): one notification per completed change, filtering, replace, existing files. */
public final class LegacyFileWatcherTest implements Suite {
    private static final long SETTLE = 150;
    /** Long enough for a settle time plus one directory rescan: nothing more can arrive after it. */
    private static final long QUIET = 1500;

    /** Observer that records the names it was notified about. */
    private static final class Recorder implements FileEventObserver {
        final List<String> names = new CopyOnWriteArrayList<>();
        final List<Long> sizes = new CopyOnWriteArrayList<>();

        @Override
        public void onFile(Path file, long modifiedMs) {
            try {
                sizes.add(Files.size(file));
            } catch (java.io.IOException e) {
                sizes.add(-1L);
            }
            names.add(file.getFileName().toString());
        }

        void await(int count) throws InterruptedException {
            long end = System.nanoTime() + 5_000_000_000L;
            while (names.size() < count && System.nanoTime() < end) {
                Thread.sleep(20);
            }
            T.check(names.size() >= count, "expected " + count + " notifications, got " + names);
        }
    }

    @Override
    public void run(T t) throws Exception {
        t.test("create then modify BANKA.TXT yields exactly two notifications", () -> {
            Path dir = Files.createTempDirectory("legacy-watch");
            Recorder rec = new Recorder();
            LegacyFileWatcher w = started(dir, SETTLE, false, rec);
            try {
                Path f = dir.resolve("BANKA.TXT");
                Files.writeString(f, "Ali;Kaya;100\r\n");
                rec.await(1);
                Thread.sleep(QUIET);
                T.eq(1, rec.names.size());
                Files.writeString(f, "Veli;Demir;250\r\n", StandardOpenOption.APPEND);
                rec.await(2);
                Thread.sleep(QUIET);
                T.eq(List.of("BANKA.TXT", "BANKA.TXT"), List.copyOf(rec.names));
                T.eq(List.of(14L, 30L), List.copyOf(rec.sizes));
            } finally {
                w.stop();
            }
        });

        t.test("a file written in three chunks 200 ms apart yields one notification, with the full content", () -> {
            Path dir = Files.createTempDirectory("legacy-watch");
            Recorder rec = new Recorder();
            LegacyFileWatcher w = started(dir, LegacyFileWatcher.DEFAULT_SETTLE_MS, false, rec);
            try {
                Path f = dir.resolve("BANKA.TXT");
                for (int i = 0; i < 3; i++) {
                    Files.writeString(f, "chunk" + i + "\r\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
                    Thread.sleep(200);
                }
                rec.await(1);
                Thread.sleep(QUIET);
                T.eq(List.of("BANKA.TXT"), List.copyOf(rec.names));
                T.eq(List.of(24L), List.copyOf(rec.sizes));
            } finally {
                w.stop();
            }
        });

        t.test("non-matching files are ignored; lower and upper case names match", () -> {
            Path dir = Files.createTempDirectory("legacy-watch");
            Recorder rec = new Recorder();
            LegacyFileWatcher w = started(dir, SETTLE, false, rec);
            try {
                Files.writeString(dir.resolve("BANKA.DAT"), "x");
                Files.writeString(dir.resolve("notes.txt.bak"), "x");
                Files.createDirectory(dir.resolve("folder.txt"));
                Files.writeString(dir.resolve("banka.txt"), "lower");
                Files.writeString(dir.resolve("LISTE.TXT"), "upper");
                Files.writeString(dir.resolve("Mixed.TxT"), "mixed");
                rec.await(3);
                Thread.sleep(QUIET);
                T.eq(List.of("LISTE.TXT", "Mixed.TxT", "banka.txt"), rec.names.stream().sorted().toList());
            } finally {
                w.stop();
            }
        });

        t.test("replace by rename over the file yields one notification for the new content", () -> {
            Path dir = Files.createTempDirectory("legacy-watch");
            Path f = Files.writeString(dir.resolve("BANKA.TXT"), "old content\r\n");
            Recorder rec = new Recorder();
            LegacyFileWatcher w = started(dir, SETTLE, false, rec);
            try {
                Path tmp = Files.writeString(dir.resolve("BANKA.$$$"), "new and longer content\r\n");
                Files.move(tmp, f, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                rec.await(1);
                Thread.sleep(QUIET);
                T.eq(List.of("BANKA.TXT"), List.copyOf(rec.names));
                T.eq(List.of(24L), List.copyOf(rec.sizes));
                // delete and re-create, as a program does that rewrites its file from scratch
                Files.delete(f);
                Files.writeString(f, "new and longer content\r\n");
                rec.await(2);
                Thread.sleep(QUIET);
                T.eq(2, rec.names.size());
            } finally {
                w.stop();
            }
        });

        t.test("an existing file is reported at start only with sendExisting; rewriting equal content is silent", () -> {
            Path dir = Files.createTempDirectory("legacy-watch");
            Path f = Files.writeString(dir.resolve("BANKA.TXT"), "already here\r\n");
            Recorder silent = new Recorder();
            LegacyFileWatcher w1 = started(dir, SETTLE, false, silent);
            Recorder eager = new Recorder();
            LegacyFileWatcher w2 = started(dir, SETTLE, true, eager);
            try {
                eager.await(1);
                Thread.sleep(QUIET);
                T.eq(0, silent.names.size());
                T.eq(List.of("BANKA.TXT"), List.copyOf(eager.names));
                // An event without a change (same bytes, same modification time) notifies nobody.
                var time = Files.getLastModifiedTime(f);
                Files.write(f, "already here\r\n".getBytes(StandardCharsets.US_ASCII));
                Files.setLastModifiedTime(f, time);
                Thread.sleep(QUIET);
                T.eq(0, silent.names.size());
                T.eq(1, eager.names.size());
            } finally {
                w1.stop();
                w2.stop();
            }
        });

        t.test("unsubscribe stops notifications; a throwing observer does not silence the others", () -> {
            Path dir = Files.createTempDirectory("legacy-watch");
            Recorder gone = new Recorder();
            Recorder rec = new Recorder();
            LegacyFileWatcher w = new LegacyFileWatcher(dir, "*.txt", SETTLE);
            w.subscribe(gone);
            w.subscribe((file, modified) -> {
                throw new IllegalStateException("broken observer (expected in this test)");
            });
            w.subscribe(rec);
            w.unsubscribe(gone);
            w.start();
            try {
                Files.writeString(dir.resolve("BANKA.TXT"), "x");
                rec.await(1);
                T.eq(0, gone.names.size());
            } finally {
                w.stop();
            }
        });

        t.test("a burst of changes inside the quiet period is coalesced into one later call", () -> {
            Path dir = Files.createTempDirectory("legacy-coalesce");
            Path f = Files.writeString(dir.resolve("BANKA.TXT"), "1");
            Recorder rec = new Recorder();
            try (CoalescingObserver c = new CoalescingObserver(rec, 600)) {
                c.onFile(f, 1);
                rec.await(1); // the first change goes out at once
                for (int i = 0; i < 5; i++) {
                    Files.writeString(f, "burst " + i);
                    c.onFile(f, 2 + i);
                }
                Thread.sleep(300);
                T.eq(1, rec.names.size());
                rec.await(2);
                Thread.sleep(900);
                T.eq(2, rec.names.size());
                T.eq(List.of(1L, 7L), List.copyOf(rec.sizes)); // the second call saw the final content
            }
        });
    }

    private static LegacyFileWatcher started(Path dir, long settleMs, boolean sendExisting, FileEventObserver o)
            throws Exception {
        LegacyFileWatcher w = new LegacyFileWatcher(dir, "*.txt", settleMs, sendExisting);
        w.subscribe(o);
        w.start();
        return w;
    }
}
