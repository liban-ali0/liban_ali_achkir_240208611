package tr.smartcity.legacy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Observer pattern, role ConcreteObserver, and a Decorator around another observer: a rate
 * limit. The wrapped observer is called at most once per {@code intervalMs} for each file.
 * Changes that arrive while a file is in its quiet period are merged into one call at the
 * end of the period, so a burst of saves produces one e-mail with the final content.
 *
 * The wrapped observer runs on this class's own daemon thread, so a slow SMTP server never
 * delays the watcher.
 */
public final class CoalescingObserver implements FileEventObserver, AutoCloseable {
    private final FileEventObserver delegate;
    private final long intervalMs;
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "legacy-mail");
        t.setDaemon(true);
        return t;
    });
    private final Map<Path, Long> lastRun = new HashMap<>(); // monotonic milliseconds
    private final Set<Path> scheduled = new HashSet<>();

    /** Forwards to {@code delegate}, at most once per {@code intervalMs} per file. */
    public CoalescingObserver(FileEventObserver delegate, long intervalMs) {
        this.delegate = Objects.requireNonNull(delegate);
        this.intervalMs = intervalMs;
    }

    /** Forwards the change now, or at the end of the file's quiet period if one is running. */
    @Override
    public synchronized void onFile(Path file, long modifiedMs) {
        if (!scheduled.add(file)) {
            return; // a call is already waiting: it will read the newest content
        }
        Long last = lastRun.get(file);
        long delay = last == null ? 0 : Math.max(0, last + intervalMs - nowMs());
        timer.schedule(() -> run(file, modifiedMs), delay, TimeUnit.MILLISECONDS);
    }

    private void run(Path file, long modifiedMs) {
        synchronized (this) {
            scheduled.remove(file);
            lastRun.put(file, nowMs());
        }
        long modified = modifiedMs;
        try {
            modified = Files.getLastModifiedTime(file, LinkOption.NOFOLLOW_LINKS).toMillis(); // the newest change, not the first of the burst
        } catch (IOException e) {
            // deleted meanwhile: the delegate reports that it cannot read the file
        }
        try {
            delegate.onFile(file, modified);
        } catch (RuntimeException e) {
            System.err.println("legacy mail: observer failed: " + e);
        }
    }

    /** Stops the timer; a call that is waiting is dropped. */
    @Override
    public void close() {
        timer.shutdownNow();
    }

    private static long nowMs() {
        return System.nanoTime() / 1_000_000;
    }
}
