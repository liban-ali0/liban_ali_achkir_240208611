package tr.smartcity.audit;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.PrivateKey;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

import tr.smartcity.common.Crypto;

/**
 * Append-only, hash-chained audit log of the city.
 *
 * <p>Each line is {@code idx|ts|prevHashHex|recordJson|hashHex}, where the hash
 * is SHA-256 over the UTF-8 bytes of the first four fields and prevHash is the
 * hash of the line before (64 zeros for the first). Changing, removing or
 * reordering a line therefore breaks every later link.
 *
 * <p>One writer thread owns the file. Callers hand their record to one of two
 * queues and wait; the writer always takes priority records first, writes a
 * batch, calls {@code force} once for the whole batch (group commit) and only
 * then releases the callers, so a returned index means the record is on disk.
 * A batch is capped in size so a priority record never waits behind more than
 * the batch already being written.
 *
 * <p>After every {@code checkpointEvery} records, or {@code checkpointMs} after
 * the previous checkpoint if there are new records, the writer signs the head
 * of the chain and gives the {@link Checkpoint} to the sink (the witness
 * client). The sink runs on the writer thread and must return quickly; if it
 * throws, the records stay unattested and the checkpoint is retried.
 */
public final class AuditLog implements AutoCloseable {
    /** prevHash of the first record: 64 zeros. */
    static final String GENESIS = "0".repeat(64);
    /** Most records written under one force(); bounds how long a priority record can wait. */
    static final int MAX_BATCH = 256;
    /** How long the writer gathers normal records before it commits a batch that is not full. */
    private static final long BATCH_WINDOW_NANOS = TimeUnit.MILLISECONDS.toNanos(5);

    /** One queued record and the future its appender waits on. */
    private record Pending(String json, CompletableFuture<Long> done) {
    }

    private final ReentrantLock lock = new ReentrantLock();
    private final Condition wake = lock.newCondition();
    private final ArrayDeque<Pending> priority = new ArrayDeque<>();
    private final ArrayDeque<Pending> normal = new ArrayDeque<>();
    private boolean closed; // guarded by lock

    private final FileChannel channel;
    private final PrivateKey auditKey;
    private final int checkpointEvery;
    private final long checkpointNanos;
    private final Consumer<Checkpoint> sink;
    private final Thread writer;

    // Chain state below is touched by the writer thread only (count is also read by lastIdx()).
    private volatile long count;
    private String head;
    private long checkpointedCount;
    private long lastCheckpointNanos = System.nanoTime(); // last checkpoint or failed attempt
    private boolean sinkFailing;
    /** Set by the writer if the last checkpoint attempt at close failed; read by close() after join. */
    private IllegalStateException undelivered;

    /**
     * Opens (or creates) the log and starts the writer. An existing file is
     * verified from the first record and the chain continues from its head; a
     * file that does not verify makes the constructor throw
     * IllegalStateException, because appending to it would hide the damage.
     *
     * <p>One kind of damage is repaired instead: bytes after the last newline
     * when every complete record before them is good. That is a record whose
     * write was cut off by a crash. An appender is released only after its
     * whole batch is forced to disk, so nobody was ever told that this record
     * exists; the file is cut back to the end of the last complete record, a
     * warning is printed, and the chain continues from there. (Complete
     * records of the same interrupted batch stay: they are valid and only
     * lack an acknowledgement.) If the file cannot be cut, for example
     * because it is append-only at OS level, the constructor throws with the
     * commands the operator must run.
     *
     * <p>This decision is made from the local file alone. A log that was cut
     * on purpose and left with a partial last line looks the same here and is
     * also opened. That is not detected at open: it is detected by the
     * witness, which refuses the next checkpoint for an index it already
     * holds with another hash, and by {@link AuditVerifier#verify}, which
     * reports a log that ends below a witnessed checkpoint as truncated.
     */
    public AuditLog(Path file, PrivateKey auditKey, int checkpointEvery, long checkpointMs, Consumer<Checkpoint> sink) {
        if (checkpointEvery < 1 || checkpointMs < 1) {
            throw new IllegalArgumentException("checkpoint limits must be positive");
        }
        this.auditKey = auditKey;
        this.checkpointEvery = checkpointEvery;
        this.checkpointNanos = TimeUnit.MILLISECONDS.toNanos(checkpointMs);
        this.sink = sink;
        this.head = GENESIS;
        try {
            if (Files.exists(file)) {
                AuditVerifier.Chain chain = AuditVerifier.scan(file, (idx, hash) -> null);
                if (chain.tornTail()) {
                    removeTornTail(file, chain.goodBytes(), chain.count());
                } else if (!chain.result().ok()) {
                    throw new IllegalStateException("audit log " + file + " is corrupt at index "
                            + chain.result().firstBadIdx() + ": " + chain.result().detail());
                }
                // checkpointedCount stays 0, so the existing head is attested again after a restart.
                this.count = chain.count();
                this.head = chain.head();
            }
            this.channel = FileChannel.open(file,
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot open audit log " + file, e);
        }
        this.writer = new Thread(this::writeLoop, "audit-writer");
        this.writer.start();
    }

    /** Cuts the file back to {@code goodBytes}, the end of its last complete record. */
    private static void removeTornTail(Path file, long goodBytes, long records) {
        long size = -1;
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.WRITE)) {
            size = ch.size();
            ch.truncate(goodBytes);
            ch.force(true);
        } catch (IOException e) {
            throw new IllegalStateException("audit log " + file + " ends in an " + AuditVerifier.TORN_TAIL
                    + " (the write of record " + records + " was cut off by a crash), and removing it failed: " + e
                    + ". The " + records + " complete records are intact. If the file is append-only, run as root:"
                    + " chattr -a " + file + " && truncate -s " + goodBytes + " " + file + " && chattr +a " + file
                    + " and start the city again; otherwise make the file writable for the city user.", e);
        }
        System.err.println("audit: WARNING: " + file + " ended in an " + AuditVerifier.TORN_TAIL + " (" + (size - goodBytes)
                + " bytes after the last complete record, cut off by a crash); removed it, the chain continues at index "
                + records);
    }

    /**
     * Appends one single-line JSON record and blocks until it is durable.
     * Returns the record's index. Priority records overtake queued normal
     * ones. Throws IllegalArgumentException for a null or multi-line record
     * and IllegalStateException if the log is closed or the write failed.
     */
    public long append(String record, boolean priority) {
        if (record == null || record.indexOf('\n') >= 0 || record.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("audit record must be one line of JSON");
        }
        Pending p = new Pending(record, new CompletableFuture<>());
        lock.lock();
        try {
            if (closed) {
                throw new IllegalStateException("audit log is closed");
            }
            (priority ? this.priority : normal).add(p);
            wake.signal();
        } finally {
            lock.unlock();
        }
        try {
            return p.done.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while waiting for the audit record to be written", e);
        } catch (ExecutionException e) {
            throw new IllegalStateException("audit append failed", e.getCause());
        }
    }

    /** Index of the last record written, or -1 while the log is empty; a figure for metrics. */
    public long lastIdx() {
        return count - 1;
    }

    /** Number of records waiting for the writer (both queues); a load figure for metrics and tests. */
    public int queued() {
        lock.lock();
        try {
            return priority.size() + normal.size();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Writes everything still queued, emits a final checkpoint if there are
     * records without one, stops the writer and closes the file. Later
     * appends are refused. If the sink refuses that final checkpoint, the
     * file is still flushed and closed first and then IllegalStateException
     * is thrown, so the caller knows the tail of the log is not witnessed.
     * Calling it again does nothing.
     */
    @Override
    public void close() {
        lock.lock();
        try {
            closed = true;
            wake.signal();
        } finally {
            lock.unlock();
        }
        boolean interrupted = false;
        while (writer.isAlive()) {
            try {
                writer.join();
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
        IllegalStateException failure = undelivered;
        undelivered = null;
        if (failure != null) {
            throw failure;
        }
    }

    /** Returns the hex SHA-256 of a line body {@code idx|ts|prevHashHex|recordJson}. */
    static String hash(String body) {
        return Crypto.hex(Crypto.sha256(body.getBytes(StandardCharsets.UTF_8)));
    }

    /** Writer thread: take a batch (priority first), commit it, checkpoint when due; ends after close. */
    private void writeLoop() {
        List<Pending> batch = new ArrayList<>();
        boolean running = true;
        while (running) {
            lock.lock();
            try {
                running = awaitBatch(batch);
            } finally {
                lock.unlock();
            }
            if (!batch.isEmpty() && !commit(batch)) {
                running = false;
            }
            batch.clear();
            checkpointIfDue(!running);
        }
        try {
            channel.close();
        } catch (IOException e) {
            System.err.println("audit: closing the log failed: " + e);
        }
    }

    /**
     * Fills {@code batch} from the queues; called with the lock held. Waits
     * while there is nothing to do (at most until a checkpoint is due), then
     * lets normal records gather for the batch window. A priority record, a
     * full batch or close ends the window at once. Returns false when the log
     * is closed and nothing is left to write.
     */
    private boolean awaitBatch(List<Pending> batch) {
        try {
            while (priority.isEmpty() && normal.isEmpty() && !closed) {
                if (count == checkpointedCount) {
                    wake.await();
                } else {
                    long left = lastCheckpointNanos + checkpointNanos - System.nanoTime();
                    if (left <= 0) {
                        return true; // nothing to write, but a checkpoint is due
                    }
                    wake.awaitNanos(left);
                }
            }
            long left = BATCH_WINDOW_NANOS;
            while (left > 0 && priority.isEmpty() && normal.size() < MAX_BATCH && !closed) {
                left = wake.awaitNanos(left);
            }
        } catch (InterruptedException e) {
            closed = true; // nobody interrupts the writer in normal operation; treat it as shutdown
        }
        while (batch.size() < MAX_BATCH && !priority.isEmpty()) {
            batch.add(priority.poll());
        }
        while (batch.size() < MAX_BATCH && !normal.isEmpty()) {
            batch.add(normal.poll());
        }
        return !(closed && priority.isEmpty() && normal.isEmpty());
    }

    /**
     * Chains and writes the batch, forces it to disk once and releases the
     * appenders. On an I/O error the state of the file is unknown, so the log
     * shuts itself: this batch and everything queued fail, and false is returned.
     */
    private boolean commit(List<Pending> batch) {
        StringBuilder text = new StringBuilder();
        long idx = count;
        String prev = head;
        long ts = System.currentTimeMillis();
        for (Pending p : batch) {
            String body = idx++ + "|" + ts + "|" + prev + "|" + p.json;
            prev = hash(body);
            text.append(body).append('|').append(prev).append('\n');
        }
        try {
            ByteBuffer buf = ByteBuffer.wrap(text.toString().getBytes(StandardCharsets.UTF_8));
            while (buf.hasRemaining()) {
                channel.write(buf);
            }
            channel.force(true);
        } catch (IOException e) {
            System.err.println("audit: write failed, the log is now closed: " + e);
            lock.lock();
            try {
                closed = true;
                batch.addAll(priority);
                batch.addAll(normal);
                priority.clear();
                normal.clear();
            } finally {
                lock.unlock();
            }
            batch.forEach(p -> p.done.completeExceptionally(e));
            return false;
        }
        long first = count;
        count = idx;
        head = prev;
        for (int i = 0; i < batch.size(); i++) {
            batch.get(i).done.complete(first + i);
        }
        return true;
    }

    /**
     * Signs the head and passes it to the sink if the record or time limit is
     * reached (or {@code last}, the attempt made at close). Records count as
     * attested only once the sink has returned normally. If it throws they
     * stay pending and the checkpoint is retried, but not before another
     * {@code checkpointMs} has passed, so a dead witness costs the writer one
     * cheap attempt per period. A failure of the last attempt is kept for close().
     */
    private void checkpointIfDue(boolean last) {
        long fresh = count - checkpointedCount;
        long now = System.nanoTime();
        boolean due = now - lastCheckpointNanos >= checkpointNanos || (!sinkFailing && fresh >= checkpointEvery);
        if (fresh == 0 || !(last || due)) {
            return;
        }
        lastCheckpointNanos = now;
        try {
            sink.accept(Checkpoint.create(count - 1, head, System.currentTimeMillis(), auditKey));
            checkpointedCount = count;
            sinkFailing = false;
        } catch (RuntimeException e) {
            // A failing witness must never stop command processing.
            sinkFailing = true;
            System.err.println("audit: checkpoint sink failed at index " + (count - 1) + ", will retry: " + e);
            if (last) {
                undelivered = new IllegalStateException("audit log is flushed and closed, but the final checkpoint"
                        + " for index " + (count - 1) + " was not delivered: records after index "
                        + (checkpointedCount - 1) + " are not witnessed", e);
            }
        }
    }
}
