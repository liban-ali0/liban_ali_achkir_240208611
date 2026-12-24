package tr.smartcity.city;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import tr.smartcity.common.Json;
import tr.smartcity.common.Receipt;

/**
 * Durable table of payment outcomes, keyed by payment id. It is what makes a
 * payment command idempotent: a payment that already has a receipt is
 * answered from here and never actuated again, also after a restart.
 *
 * <p>The file is an append-only journal with one JSON object per line:
 * {@code {"op":"BEGIN","paymentId":..,"command":..}} is written before the
 * device is touched, {@code {"op":"DONE","paymentId":..,"receipt":".."}}
 * after. A payment with a BEGIN but no DONE is <em>in doubt</em>: the city
 * stopped somewhere between the two and cannot say whether the device moved.
 *
 * <p>Both writes are on disk before the method returns. Concurrent writers
 * share one {@code force} (group commit). Callers must serialise the commands
 * of one payment id themselves (the payment processor holds a lock per id).
 */
public final class OutcomeStore implements AutoCloseable {
    /** What is known about one payment: the command that began it and, once finished, its receipt. */
    private record Entry(String command, Receipt receipt) {
    }

    private final Path file;
    private final Map<String, Entry> entries = new ConcurrentHashMap<>();
    private final FileChannel channel;
    private final Object writeLock = new Object();
    private final Object forceLock = new Object();
    private long written; // lines written; guarded by writeLock
    private long forced;  // lines known to be on disk; guarded by forceLock

    /**
     * Opens (or creates) the journal and reloads every entry. A last line
     * without newline is a write torn by a crash and is cut off; any other
     * unreadable line throws IllegalStateException, because guessing here
     * could actuate a paid device twice.
     */
    public OutcomeStore(Path file) {
        this.file = file.toAbsolutePath();
        try {
            Files.createDirectories(this.file.getParent());
            channel = FileChannel.open(this.file, StandardOpenOption.CREATE, StandardOpenOption.READ,
                    StandardOpenOption.WRITE);
            byte[] all = new byte[(int) channel.size()];
            ByteBuffer buf = ByteBuffer.wrap(all);
            while (buf.hasRemaining() && channel.read(buf) >= 0) {
                // keep reading until the buffer is full
            }
            int end = all.length;
            while (end > 0 && all[end - 1] != '\n') {
                end--;
            }
            if (end < all.length) {
                channel.truncate(end);
                channel.force(true);
            }
            channel.position(end);
            new String(all, 0, end, StandardCharsets.UTF_8).lines().forEach(this::replay);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot open outcome store " + file, e);
        }
    }

    /** Returns the stored receipt of a payment, or empty if it has none (unknown or in doubt). */
    public Optional<Receipt> find(String paymentId) {
        Entry e = entries.get(paymentId);
        return e == null ? Optional.empty() : Optional.ofNullable(e.receipt());
    }

    /** True if the payment was begun but has no receipt: its device may or may not have been actuated. */
    public boolean inDoubt(String paymentId) {
        Entry e = entries.get(paymentId);
        return e != null && e.receipt() == null;
    }

    /** Returns the command description given to {@link #begin} for this payment, or empty if it was never begun. */
    public Optional<String> command(String paymentId) {
        Entry e = entries.get(paymentId);
        return e == null ? Optional.empty() : Optional.ofNullable(e.command());
    }

    /**
     * Records durably that a command for this payment is about to actuate.
     * {@code command} describes it (type and target) so that a later command
     * reusing the id for something else can be refused. Throws
     * IllegalStateException if the payment is already known.
     */
    public void begin(String paymentId, String command) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("op", "BEGIN");
        m.put("paymentId", paymentId);
        m.put("command", command);
        long n;
        synchronized (writeLock) {
            if (entries.containsKey(paymentId)) {
                throw new IllegalStateException("payment " + paymentId + " was already begun");
            }
            n = write(Json.write(m));
            entries.put(paymentId, new Entry(command, null));
        }
        force(n);
    }

    /**
     * Stores the final receipt of a payment; it is on disk before this
     * returns. Throws IllegalStateException if the payment already has one:
     * the first receipt is never replaced.
     */
    public void put(String paymentId, Receipt r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("op", "DONE");
        m.put("paymentId", paymentId);
        m.put("receipt", r.toJson());
        long n;
        synchronized (writeLock) {
            Entry old = entries.get(paymentId);
            if (old != null && old.receipt() != null) {
                throw new IllegalStateException("payment " + paymentId + " already has a receipt");
            }
            n = write(Json.write(m));
            entries.put(paymentId, new Entry(old == null ? null : old.command(), r));
        }
        force(n);
    }

    /** Closes the journal file. Calling it again does nothing. */
    @Override
    public void close() {
        try {
            channel.close();
        } catch (IOException e) {
            throw new UncheckedIOException("cannot close outcome store " + file, e);
        }
    }

    /** Applies one journal line while loading. */
    private void replay(String line) {
        try {
            Map<String, Object> m = Json.parseObject(line);
            String id = Json.getString(m, "paymentId");
            Entry old = entries.get(id);
            switch (Json.getString(m, "op")) {
                case "BEGIN" -> entries.put(id, new Entry(Json.getString(m, "command"), null));
                case "DONE" -> entries.put(id, new Entry(old == null ? null : old.command(),
                        Receipt.fromJson(Json.getString(m, "receipt"))));
                default -> throw new IllegalStateException("unknown operation");
            }
        } catch (RuntimeException e) {
            throw new IllegalStateException("corrupt outcome store " + file + ": " + e.getMessage(), e);
        }
    }

    /** Appends one line and returns its number; called with writeLock held. */
    private long write(String json) {
        try {
            ByteBuffer buf = ByteBuffer.wrap((json + "\n").getBytes(StandardCharsets.UTF_8));
            while (buf.hasRemaining()) {
                channel.write(buf);
            }
            return ++written;
        } catch (IOException e) {
            throw new UncheckedIOException("cannot write outcome store " + file, e);
        }
    }

    /** Returns once line n is on disk. One force covers every line written before it started. */
    private void force(long n) {
        synchronized (forceLock) {
            if (forced >= n) {
                return;
            }
            long upTo;
            synchronized (writeLock) {
                upTo = written;
            }
            try {
                channel.force(false);
            } catch (IOException e) {
                throw new UncheckedIOException("cannot sync outcome store " + file, e);
            }
            forced = upTo;
        }
    }
}
