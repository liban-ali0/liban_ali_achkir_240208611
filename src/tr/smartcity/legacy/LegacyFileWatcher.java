package tr.smartcity.legacy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.ClosedWatchServiceException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.zip.CRC32;

/**
 * Observer pattern, role Subject: watches one directory (not its sub-directories) and
 * notifies every subscribed {@link FileEventObserver} when a file whose name matches the
 * glob has been created, rewritten or replaced.
 *
 * A program saves a file in several writes, so a raw file-system event does not mean the
 * file is complete. A changed file is therefore held back until its size and modification
 * time have stayed the same for {@code settleMs}; then the observers are notified exactly
 * once. A change is recognised by size, modification time and a CRC of the content, so
 * late or duplicate events for an unchanged file notify nobody.
 *
 * Changes are found in two ways: {@link WatchService} events (immediate) and a rescan of
 * the directory every second. The rescan covers event overflow and folders where the
 * kernel reports no events, such as a folder shared with a virtual machine.
 *
 * The directory is written by an untrusted program, so links are never followed: only
 * regular files that really lie in the watched directory are examined and reported. A
 * symbolic link named BANKA.TXT (which could point at a private file) is ignored, and so
 * is a file larger than {@link TimestampedExport#MAX_BYTES}.
 */
public final class LegacyFileWatcher {
    /** Default time a file must stay unchanged before observers are told. */
    public static final long DEFAULT_SETTLE_MS = 500;
    private static final long RESCAN_MS = 1000;

    /** What a file looked like when it was last examined. */
    private record Stamp(long size, long modifiedMs, long crc) {
        boolean sameSizeAndTime(BasicFileAttributes a) {
            return a != null && size == a.size() && modifiedMs == a.lastModifiedTime().toMillis();
        }
    }

    /** A changed file that is waiting to become stable. */
    private static final class Pending {
        long size = -1;
        long modifiedMs = -1;
        long stableSince;
    }

    private Path dir; // replaced by its real path in start()
    private final Pattern namePattern;
    private final long settleMs;
    private final boolean sendExisting;
    private final CopyOnWriteArrayList<FileEventObserver> observers = new CopyOnWriteArrayList<>();
    // Both maps are used by the watcher thread only (and by start() before the thread exists).
    private final Map<Path, Pending> pending = new HashMap<>();
    private final Map<Path, Stamp> notified = new HashMap<>();
    private WatchService service;
    private Thread thread;

    /** Watches {@code dir} for names matching {@code glob}; files already present are not reported. */
    public LegacyFileWatcher(Path dir, String glob, long settleMs) {
        this(dir, glob, settleMs, false);
    }

    /**
     * @param glob         file-name pattern with {@code *} and {@code ?}, compared without regard to case
     * @param settleMs     how long size and modification time must stay unchanged
     * @param sendExisting true to report matching files that already exist at {@link #start()}
     */
    public LegacyFileWatcher(Path dir, String glob, long settleMs, boolean sendExisting) {
        if (settleMs < 0) {
            throw new IllegalArgumentException("settleMs must not be negative");
        }
        this.dir = Objects.requireNonNull(dir);
        this.namePattern = globToPattern(glob);
        this.settleMs = settleMs;
        this.sendExisting = sendExisting;
    }

    /** Adds an observer; adding the same one twice has no effect. */
    public void subscribe(FileEventObserver observer) {
        observers.addIfAbsent(Objects.requireNonNull(observer));
    }

    /** Removes an observer; it may still receive a notification that is being delivered right now. */
    public void unsubscribe(FileEventObserver observer) {
        observers.remove(observer);
    }

    /** True if the file name matches the glob (case-insensitive). */
    public boolean matches(Path file) {
        Path name = file.getFileName();
        return name != null && namePattern.matcher(name.toString()).matches();
    }

    /**
     * Registers the directory and starts the daemon watcher thread. Changes made after this
     * method returns are reported. Throws if the directory cannot be watched.
     */
    public synchronized void start() throws IOException {
        if (thread != null) {
            throw new IllegalStateException("already started");
        }
        dir = dir.toRealPath();
        WatchService ws = dir.getFileSystem().newWatchService();
        try {
            dir.register(ws, StandardWatchEventKinds.ENTRY_CREATE, StandardWatchEventKinds.ENTRY_MODIFY,
                    StandardWatchEventKinds.ENTRY_DELETE);
            long now = System.nanoTime();
            try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, this::matches)) {
                for (Path f : files) {
                    BasicFileAttributes a = attributes(f);
                    if (a == null) {
                        continue;
                    }
                    if (sendExisting) {
                        markChanged(f, now);
                    } else {
                        notified.put(f, new Stamp(a.size(), a.lastModifiedTime().toMillis(), crc(f)));
                    }
                }
            }
        } catch (IOException | RuntimeException e) {
            ws.close();
            throw e;
        }
        service = ws;
        thread = new Thread(() -> loop(ws), "legacy-file-watcher");
        thread.setDaemon(true);
        thread.start();
    }

    /** Stops the watcher thread and releases the watch; pending changes are not reported. */
    public synchronized void stop() {
        if (thread == null) {
            return;
        }
        try {
            service.close();
        } catch (IOException e) {
            // nothing more to release
        }
        thread.interrupt();
        try {
            thread.join(2000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        thread = null;
    }

    private void loop(WatchService ws) {
        long tick = Math.max(10, Math.min(100, settleMs / 4));
        long nextRescan = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(RESCAN_MS);
        try {
            while (true) {
                WatchKey key = ws.poll(tick, TimeUnit.MILLISECONDS);
                long now = System.nanoTime();
                boolean rescan = now - nextRescan >= 0;
                if (key != null) {
                    for (WatchEvent<?> ev : key.pollEvents()) {
                        if (ev.kind() == StandardWatchEventKinds.OVERFLOW) {
                            rescan = true; // events were lost: look at the directory itself
                        } else {
                            onEvent(ev.kind(), dir.resolve((Path) ev.context()), now);
                        }
                    }
                    if (!key.reset()) {
                        System.err.println("legacy watcher: directory " + dir + " is no longer accessible");
                        return;
                    }
                }
                if (rescan) {
                    rescan(now);
                    nextRescan = now + TimeUnit.MILLISECONDS.toNanos(RESCAN_MS);
                }
                settle(now);
            }
        } catch (InterruptedException | ClosedWatchServiceException e) {
            // stop() was called
        }
    }

    private void onEvent(WatchEvent.Kind<?> kind, Path file, long now) {
        if (!matches(file)) {
            return;
        }
        if (kind == StandardWatchEventKinds.ENTRY_DELETE) {
            pending.remove(file);
            notified.remove(file);
        } else {
            markChanged(file, now);
        }
    }

    /** Starts (or keeps) the settle wait of a file; an event for a file already waiting changes nothing. */
    private void markChanged(Path file, long now) {
        pending.computeIfAbsent(file, f -> {
            Pending p = new Pending();
            p.stableSince = now;
            return p;
        });
    }

    /** Finds changed files without events: any matching file that differs from what was last reported. */
    private void rescan(long now) {
        try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, this::matches)) {
            for (Path f : files) {
                Stamp last = notified.get(f);
                if (last == null || !last.sameSizeAndTime(attributes(f))) {
                    markChanged(f, now);
                }
            }
        } catch (IOException | RuntimeException e) {
            // the directory is briefly unreadable: the next rescan tries again
        }
    }

    /** Notifies for every waiting file that has stopped changing. */
    private void settle(long now) {
        for (Iterator<Map.Entry<Path, Pending>> it = pending.entrySet().iterator(); it.hasNext();) {
            Map.Entry<Path, Pending> e = it.next();
            Path file = e.getKey();
            Pending p = e.getValue();
            BasicFileAttributes a = attributes(file);
            if (a == null) {
                it.remove(); // deleted, or the name is briefly absent during a replace: a new event follows
                continue;
            }
            long size = a.size();
            long modified = a.lastModifiedTime().toMillis();
            if (size != p.size || modified != p.modifiedMs) {
                p.size = size;
                p.modifiedMs = modified;
                p.stableSince = now;
            } else if (now - p.stableSince >= TimeUnit.MILLISECONDS.toNanos(settleMs)) {
                it.remove();
                Stamp stamp;
                try {
                    stamp = new Stamp(size, modified, crc(file));
                } catch (IOException ex) {
                    markRetry(file, now); // locked by the writer: look again after another settle time
                    return;
                }
                if (!stamp.equals(notified.put(file, stamp))) {
                    notifyObservers(file, modified);
                }
            }
        }
    }

    private void markRetry(Path file, long now) {
        Pending p = new Pending();
        p.stableSince = now;
        pending.put(file, p);
    }

    private void notifyObservers(Path file, long modifiedMs) {
        for (FileEventObserver o : observers) {
            try {
                o.onFile(file, modifiedMs);
            } catch (Throwable ex) {
                // one failing observer must not silence the others or stop the watcher
                System.err.println("legacy watcher: observer failed: " + ex);
            }
        }
    }

    /**
     * Attributes of a regular file inside the watched directory, or null if it does not exist,
     * is a symbolic link or other non-regular file, is too large, or the directory was replaced.
     */
    private BasicFileAttributes attributes(Path file) {
        try {
            BasicFileAttributes a = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            boolean inside = dir.equals(file.getParent()) && dir.equals(dir.toRealPath());
            return a.isRegularFile() && a.size() <= TimestampedExport.MAX_BYTES && inside ? a : null;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    /** CRC-32 of the content, read without following a link. */
    private static long crc(Path file) throws IOException {
        CRC32 crc = new CRC32();
        byte[] buf = new byte[8192];
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            for (int n; (n = in.read(buf)) > 0;) {
                crc.update(buf, 0, n);
            }
        }
        return crc.getValue();
    }

    /** Translates a glob with {@code *} and {@code ?} into a case-insensitive regular expression. */
    private static Pattern globToPattern(String glob) {
        if (glob == null || glob.isEmpty()) {
            throw new IllegalArgumentException("glob must not be empty");
        }
        StringBuilder re = new StringBuilder();
        for (char c : glob.toCharArray()) {
            re.append(switch (c) {
                case '*' -> ".*";
                case '?' -> ".";
                default -> Pattern.quote(String.valueOf(c));
            });
        }
        return Pattern.compile(re.toString(), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.DOTALL);
    }
}
