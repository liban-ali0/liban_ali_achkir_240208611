package tr.smartcity.audit;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Map;
import java.util.function.Consumer;

import tr.smartcity.common.Json;
import tr.smartcity.common.LineClient;

/**
 * Carries the city's checkpoints to the witness. It is the sink of
 * {@link AuditLog}, whose writer thread calls {@link #accept}; that call only
 * puts the checkpoint into a bounded queue, so a slow or dead witness never
 * holds up the audit writer and with it command processing. A daemon thread
 * sends the queue in order over the mTLS line and keeps retrying, with a
 * growing pause, while the witness cannot be reached.
 *
 * <p>No checkpoint is lost silently. When the queue is full, accept throws;
 * AuditLog then keeps its records unattested and offers a newer checkpoint
 * later, which covers the same records. A checkpoint the witness refuses for
 * good is counted in {@link #refused()} and logged. Checkpoints still queued
 * at {@link #close()} make it throw, and after a restart AuditLog attests its
 * head again, which covers everything that was queued before.
 */
public final class WitnessClient implements Consumer<Checkpoint>, AutoCloseable {
    /** Most checkpoints kept while the witness is down. */
    public static final int CAPACITY = 1000;

    private final LineClient client;
    private final int capacity;
    private final long retryMinMs;
    private final long retryMaxMs;
    private final long closeGraceMs;
    private final Thread sender;

    private final Object lock = new Object();
    // Guarded by lock. The checkpoint being sent stays at the head until it is settled.
    private final ArrayDeque<Checkpoint> queue = new ArrayDeque<>();
    private boolean closing;
    private boolean stopped;
    private long delivered;
    private long refused;

    /**
     * Creates the client and starts its sender thread. The LineClient must
     * dial the witness with the city's certificate; this object owns it from
     * now on and closes it in {@link #close()}.
     */
    public WitnessClient(LineClient client) {
        this(client, CAPACITY, 200, 5000, 3000);
    }

    /** As above with the queue size, the retry pause range and the drain time allowed to close(); for tests. */
    WitnessClient(LineClient client, int capacity, long retryMinMs, long retryMaxMs, long closeGraceMs) {
        this.client = client;
        this.capacity = capacity;
        this.retryMinMs = retryMinMs;
        this.retryMaxMs = retryMaxMs;
        this.closeGraceMs = closeGraceMs;
        this.sender = new Thread(this::sendLoop, "witness-sender");
        this.sender.setDaemon(true);
        this.sender.start();
    }

    /**
     * Queues one checkpoint for delivery and returns at once. Throws
     * IllegalStateException if the queue is full or the client is closed, so
     * that AuditLog keeps the records unattested and tries again later.
     */
    @Override
    public void accept(Checkpoint checkpoint) {
        synchronized (lock) {
            if (closing) {
                throw new IllegalStateException("witness client is closed");
            }
            if (queue.size() >= capacity) {
                throw new IllegalStateException("witness queue is full (" + capacity + " checkpoints waiting)");
            }
            queue.add(checkpoint);
            lock.notifyAll();
        }
    }

    /** Number of checkpoints not yet settled with the witness, the one being sent included. */
    public int pending() {
        synchronized (lock) {
            return queue.size();
        }
    }

    /** Number of checkpoints the witness has confirmed as stored. */
    public long delivered() {
        synchronized (lock) {
            return delivered;
        }
    }

    /** Number of checkpoints the witness refused for good (bad signature, conflict or stale index). */
    public long refused() {
        synchronized (lock) {
            return refused;
        }
    }

    /**
     * Stops accepting, gives the sender a few seconds to deliver what is
     * queued, then stops it and closes the connection. Throws
     * IllegalStateException if checkpoints were left undelivered. Calling it
     * again does nothing.
     */
    @Override
    public void close() {
        int left;
        boolean interrupted = false;
        synchronized (lock) {
            if (closing) {
                return;
            }
            closing = true;
            long deadline = System.nanoTime() + closeGraceMs * 1_000_000L;
            while (!queue.isEmpty() && !interrupted) {
                long ms = (deadline - System.nanoTime()) / 1_000_000L;
                if (ms <= 0) {
                    break;
                }
                try {
                    lock.wait(ms);
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
            stopped = true;
            left = queue.size();
            lock.notifyAll();
        }
        client.close(); // waits for a request in flight, at most the client's timeout
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
        if (left > 0) {
            throw new IllegalStateException(left + " checkpoints were not delivered to the witness;"
                    + " the next start of the audit log attests its head again");
        }
    }

    /** Sender thread: settle the head of the queue, pausing longer after each failed try. */
    private void sendLoop() {
        long pause = retryMinMs;
        boolean down = false;
        try {
            while (true) {
                Checkpoint head;
                synchronized (lock) {
                    while (queue.isEmpty() && !stopped) {
                        lock.wait();
                    }
                    if (stopped) {
                        return;
                    }
                    head = queue.peek();
                }
                Outcome outcome = send(head, !down);
                synchronized (lock) {
                    if (outcome == Outcome.UNKNOWN) {
                        down = true;
                        long until = System.nanoTime() + pause * 1_000_000L;
                        for (long ms = pause; ms > 0 && !stopped; ms = (until - System.nanoTime()) / 1_000_000L) {
                            lock.wait(ms);
                        }
                        pause = Math.min(pause * 2, retryMaxMs);
                        continue;
                    }
                    queue.poll();
                    if (outcome == Outcome.STORED) {
                        delivered++;
                    } else {
                        refused++;
                    }
                    lock.notifyAll();
                }
                if (down) {
                    System.err.println("witness: reachable again, delivering queued checkpoints");
                }
                down = false;
                pause = retryMinMs;
            }
        } catch (InterruptedException e) {
            // Nobody interrupts the sender in normal operation; treat it as shutdown.
        }
    }

    /** What became of one attempt to deliver a checkpoint. */
    private enum Outcome {
        /** The witness stored it (or had stored it before). */
        STORED,
        /** The witness refused it for good. */
        REFUSED,
        /** No connection, no reply, busy or an unreadable reply: it must be sent again. */
        UNKNOWN
    }

    /**
     * Sends one checkpoint and says what became of it; after
     * {@link Outcome#UNKNOWN} it must be sent again, and the witness answers
     * a repeat of a stored checkpoint with OK.
     */
    private Outcome send(Checkpoint c, boolean log) {
        String problem;
        try {
            String reply = client.request(c.toJson());
            if (!reply.equals(WitnessStore.BUSY_REPLY)) {
                Map<String, Object> m = Json.parseObject(reply);
                if (Boolean.TRUE.equals(m.get("ok")) && Long.valueOf(c.idx()).equals(m.get("idx"))) {
                    return Outcome.STORED;
                }
                if (Boolean.FALSE.equals(m.get("ok"))) {
                    System.err.println("witness: checkpoint " + c.idx() + " REFUSED: " + m.get("error"));
                    return Outcome.REFUSED;
                }
            }
            problem = "unexpected reply " + reply;
        } catch (IOException | RuntimeException e) {
            problem = e.toString();
        }
        if (log) {
            System.err.println("witness: checkpoint " + c.idx() + " not delivered, will retry: " + problem);
        }
        return Outcome.UNKNOWN;
    }
}
