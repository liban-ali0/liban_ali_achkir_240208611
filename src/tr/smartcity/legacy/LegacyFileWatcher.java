package tr.smartcity.legacy;

import java.io.IOException;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.ClosedWatchServiceException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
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
 * are a file with a second name (hard link) and a file larger than
 * {@link TimestampedExport#MAX_BYTES}. The directory is opened once at start; attributes and
 * content are then read relative to that handle, so replacing the directory's path by a
 * link later leads nowhere.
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

    private volatile Path dir; // replaced by its real path in start()
    /** The watched directory as opened at start; null where the platform has no such handle. */
    private volatile SecureDirectoryStream<Path> handle;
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
            // Opened once: later reads go through this handle, so the path is not trusted again.
            DirectoryStream<Path> opened = Files.newDirectoryStream(dir);
            if (opened instanceof SecureDirectoryStream<Path> secure) {
                handle = secure;
            } else {
                opened.close();
            }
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
            closeHandle();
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
        closeHandle();
    }

    private void closeHandle() {
        SecureDirectoryStream<Path> h = handle;
        handle = null;
        if (h != null) {
            try {
                h.close();
            } catch (IOException e) {
                // nothing more to release
            }
        }
    }

    /**
     * Reads a file of the watched directory for export, refusing anything that is not a
     * plain file of that directory (see the class comment). With a directory handle the
     * content is read relative to the handle and without following a link, and the file's
     * identity (file key) is compared before and after the read. Java offers no way to ask
     * an open channel which file it is, so an exchange that is undone again inside the read
     * would not be seen; running the legacy program as another OS user removes that rest.
     */
    public byte[] read(Path file) throws IOException {
        SecureDirectoryStream<Path> h = handle;
        if (h == null) {
            if (!dir.equals(file.getParent())) {
                throw new IOException("refused: " + file + " is not in the watched directory");
            }
            return TimestampedExport.readRegularFile(file); // path-based checks only
        }
        BasicFileAttributes before = attributes(file);
        if (before == null) {
            throw new IOException("refused: " + file + " is not a plain file of the watched directory");
        }
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        try (SeekableByteChannel ch = h.newByteChannel(file.getFileName(),
                Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
            ByteBuffer buf = ByteBuffer.allocate(8192);
            while (ch.read(buf) >= 0) {
                content.write(buf.array(), 0, buf.position());
                buf.clear();
                if (content.size() > TimestampedExport.MAX_BYTES) {
                    throw new IOException("refused: " + file + " is too large");
                }
            }
        }
        BasicFileAttributes after = attributes(file);
        if (after == null || !Objects.equals(before.fileKey(), after.fileKey())) {
            throw new IOException("refused: " + file + " was exchanged while it was read");
        }
        return content.toByteArray();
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
            Path name = file.getFileName();
            Path byPath = dir.resolve(name);
            if (name == null || !dir.equals(file.getParent())) {
                return null;
            }
            BasicFileAttributes a = Files.readAttributes(byPath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            SecureDirectoryStream<Path> h = handle;
            if (h != null) {
                // The handle still is the directory opened at start, whatever its path names now.
                // The link count can only be read by path, so the path must lead to the same file.
                BasicFileAttributes viaHandle = h.getFileAttributeView(name, BasicFileAttributeView.class,
                        LinkOption.NOFOLLOW_LINKS).readAttributes();
                if (viaHandle.fileKey() == null || !viaHandle.fileKey().equals(a.fileKey())) {
                    return null;
                }
                a = viaHandle;
            } else if (!dir.equals(dir.toRealPath())) {
                return null; // no handle on this platform: at least notice a replaced directory
            }
            boolean plain = a.isRegularFile() && a.size() <= TimestampedExport.MAX_BYTES;
            return plain && TimestampedExport.singleLink(byPath) ? a : null;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    /** CRC-32 of the content, read with the same checks as an export. */
    private long crc(Path file) throws IOException {
        CRC32 crc = new CRC32();
        crc.update(read(file));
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
