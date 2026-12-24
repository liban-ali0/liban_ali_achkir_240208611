package tr.smartcity.gateway;

import java.io.IOException;
import java.io.Reader;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayDeque;
import java.util.BitSet;
import java.util.HashSet;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Replay protection for commands that already passed signature checks.
 * A command must pass three checks: its timestamp is inside the window, its
 * nonce is not in the cache, and its sequence number is new inside an
 * IPsec-style sliding window. Each issuer has its own state and lock.
 * The highest sequence number per issuer is saved to a file so that a
 * restarted gateway does not accept old sequence numbers again.
 */
public final class ReplayGuard {
    private static final long SAVE_INTERVAL_MS = 1000;

    /** Replay state of one issuer; guarded by its own monitor. */
    private static final class IssuerState {
        /** Highest accepted sequence number, -1 if none. Volatile so save() can read it. */
        volatile long highest = -1;
        /** Bit (seq mod seqWindow) is set if seq was accepted; covers the last seqWindow numbers. */
        final BitSet seen;
        final HashSet<String> nonces = new HashSet<>();
        /** Cached nonces in insertion order, for cheap expiry from the head. */
        final ArrayDeque<NonceEntry> expiry = new ArrayDeque<>();

        IssuerState(int seqWindow) {
            seen = new BitSet(seqWindow);
        }
    }

    /** A cached nonce and the time it may be forgotten. */
    private record NonceEntry(String nonce, long expiresAtMs) {
    }

    private final Path stateFile;
    private final long windowMs;
    private final int seqWindow;
    /** Oldest timestamp accepted; see the constructor. */
    private final long tsFloorMs;
    private final Map<String, IssuerState> issuers = new ConcurrentHashMap<>();
    private final AtomicLong lastSaveMs;
    private final Object saveLock = new Object();

    /**
     * Creates a guard and loads saved high-water marks from stateFile if it exists.
     * State-changing commands timestamped before startTimeMs are always rejected, because the
     * nonce cache from before a restart is gone. If a state file exists this is
     * a restart, and the floor moves to startTimeMs + windowMs: a command dated
     * up to one window ahead may have been accepted just before the crash, after
     * the last save, so nothing dated inside that span is accepted again.
     * The state file is written here, so only the very first start has no floor.
     * The cost: for one window after every restart no state-changing command
     * is accepted. Read-only requests are exempt, see {@link #accept(String, String, long, long, long, boolean)}.
     */
    public ReplayGuard(Path stateFile, long windowMs, int seqWindow, long startTimeMs) {
        if (windowMs <= 0 || seqWindow <= 0) {
            throw new IllegalArgumentException("windows must be positive");
        }
        this.stateFile = stateFile.toAbsolutePath();
        this.windowMs = windowMs;
        this.seqWindow = seqWindow;
        this.lastSaveMs = new AtomicLong(startTimeMs);
        this.tsFloorMs = load() ? startTimeMs + windowMs : startTimeMs;
        // Create the state file now, before any command can be accepted, so that
        // every later start is recognised as a restart. Fails construction on error.
        save();
    }

    /**
     * Accepts a state-changing command once. Runs all checks first and records
     * state only if all pass, so a rejected call changes nothing. nowMs is the
     * caller's clock.
     */
    public void accept(String issuer, String nonce, long seq, long ts, long nowMs) throws RejectedException {
        accept(issuer, nonce, seq, ts, nowMs, false);
    }

    /**
     * As above; {@code readOnly} says that the command changes no state
     * (GET_TELEMETRY, QUERY_OUTCOME). Such a request is not held to the start
     * floor, so reads are answered as soon as the city is up again.
     *
     * <p>Why that is safe. The floor exists because the nonce cache is lost in
     * a restart: a command accepted just before the stop could be accepted a
     * second time and take effect twice. A read has no effect to repeat. What
     * a replayed read returns is a fresh, signed answer to a question that its
     * sender is authorised to ask at any moment, and it goes to a peer that
     * holds that sender's TLS client key, because the certificate, token and
     * signature checks run before this method. A read still has to pass every
     * other check here (timestamp window, nonce, sequence number) and is
     * recorded like any command, so within one run it is accepted once.
     * Only the floor is skipped, and only for reads.
     */
    public void accept(String issuer, String nonce, long seq, long ts, long nowMs, boolean readOnly)
            throws RejectedException {
        if (issuer == null || nonce == null || seq < 0) {
            throw new RejectedException(Reason.BAD_INPUT, "missing issuer or nonce, or negative seq");
        }
        IssuerState s = issuers.computeIfAbsent(issuer, k -> new IssuerState(seqWindow));
        synchronized (s) {
            // Comparisons are written so that an extreme ts cannot overflow.
            if ((!readOnly && ts < tsFloorMs) || ts < nowMs - windowMs || ts > nowMs + windowMs) {
                throw new RejectedException(Reason.STALE_TIMESTAMP);
            }
            purgeExpired(s, nowMs);
            if (s.nonces.contains(nonce)) {
                throw new RejectedException(Reason.REPLAY_NONCE);
            }
            int bit = (int) (seq % seqWindow);
            if (seq <= s.highest && (s.highest - seq >= seqWindow || s.seen.get(bit))) {
                throw new RejectedException(Reason.REPLAY_SEQUENCE);
            }

            // All checks passed: record nonce and sequence number.
            s.nonces.add(nonce);
            s.expiry.addLast(new NonceEntry(nonce, nowMs + 2 * windowMs));
            if (seq > s.highest) {
                slideTo(s, seq);
            }
            s.seen.set(bit);
        }
        long last = lastSaveMs.get();
        if (nowMs - last >= SAVE_INTERVAL_MS && lastSaveMs.compareAndSet(last, nowMs)) {
            try {
                save();
            } catch (UncheckedIOException e) {
                // The command is already recorded in memory; the next save retries.
                System.err.println("ReplayGuard: cannot save state: " + e.getMessage());
            }
        }
    }

    /** Writes the high-water marks to the state file now; throws UncheckedIOException on failure. */
    public void flush() {
        save();
    }

    /** Drops nonces whose time is up. Entries are in insertion order, so only the head is examined. */
    private static void purgeExpired(IssuerState s, long nowMs) {
        NonceEntry head;
        while ((head = s.expiry.peekFirst()) != null && head.expiresAtMs() <= nowMs) {
            s.expiry.removeFirst();
            s.nonces.remove(head.nonce());
        }
    }

    /** Moves the window up to a new highest sequence number, clearing the bits it passes over. */
    private void slideTo(IssuerState s, long seq) {
        if (s.highest < 0 || seq - s.highest >= seqWindow) {
            s.seen.clear();
        } else {
            for (long q = s.highest + 1; q <= seq; q++) {
                s.seen.clear((int) (q % seqWindow));
            }
        }
        s.highest = seq;
    }

    /**
     * Reads saved marks; returns true if a state file existed. The bitmap is not saved, so every number at or below
     * a loaded mark is treated as already seen.
     */
    private boolean load() {
        if (!Files.exists(stateFile)) {
            return false;
        }
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(stateFile, StandardCharsets.UTF_8)) {
            p.load(r);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read " + stateFile, e);
        }
        for (String issuer : p.stringPropertyNames()) {
            IssuerState s = new IssuerState(seqWindow);
            try {
                s.highest = Long.parseLong(p.getProperty(issuer));
            } catch (NumberFormatException e) {
                // Fail closed: starting with no marks would reopen the replay window.
                throw new IllegalStateException("corrupt replay state file " + stateFile, e);
            }
            s.seen.set(0, seqWindow);
            issuers.put(issuer, s);
        }
        return true;
    }

    /** Writes all marks to a temporary file and moves it over the state file atomically. */
    private void save() {
        synchronized (saveLock) {
            Properties p = new Properties();
            issuers.forEach((issuer, s) -> p.setProperty(issuer, Long.toString(s.highest)));
            Path tmp = stateFile.resolveSibling(stateFile.getFileName() + ".tmp");
            try {
                Files.createDirectories(stateFile.getParent());
                try (Writer w = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
                    p.store(w, "ReplayGuard high-water marks: issuer=highest sequence number");
                }
                Files.move(tmp, stateFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException e) {
                throw new UncheckedIOException("cannot write " + stateFile, e);
            }
        }
    }
}
