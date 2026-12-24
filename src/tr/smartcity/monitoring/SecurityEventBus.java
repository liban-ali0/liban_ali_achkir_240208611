package tr.smartcity.monitoring;

import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Observer pattern, role Subject: services publish {@link SecurityEvent}s and
 * the bus notifies every subscribed {@link SecurityEventObserver}.
 *
 * Publishing never blocks the request path: events go into a bounded queue
 * and one daemon thread delivers them. When the queue is full (an attack is
 * producing events faster than observers consume them) the event is dropped
 * and counted. An observer that throws is counted and skipped; the others
 * still receive the event.
 */
public final class SecurityEventBus implements AutoCloseable {
    /** Queue length of a bus created without an explicit capacity. */
    public static final int DEFAULT_CAPACITY = 1024;

    /** Holder idiom: the process-wide bus is created on first use, thread-safely. */
    private static final class Holder {
        static final SecurityEventBus DEFAULT = new SecurityEventBus();
    }

    private final CopyOnWriteArrayList<SecurityEventObserver> observers = new CopyOnWriteArrayList<>();
    private final BlockingQueue<SecurityEvent> queue;
    private final AtomicLong dropped = new AtomicLong();
    private final AtomicLong observerErrors = new AtomicLong();
    private final Thread dispatcher;
    private volatile boolean closed;

    /** Creates a separate bus with the default queue length (tests, or a service that wants its own). */
    public SecurityEventBus() {
        this(DEFAULT_CAPACITY);
    }

    /** Creates a separate bus whose queue holds at most {@code capacity} undelivered events. */
    public SecurityEventBus(int capacity) {
        queue = new ArrayBlockingQueue<>(capacity);
        dispatcher = new Thread(this::dispatchLoop, "security-event-bus");
        dispatcher.setDaemon(true);
        dispatcher.start();
    }

    /** Returns the bus shared by all code in this process. */
    public static SecurityEventBus getDefault() {
        return Holder.DEFAULT;
    }

    /** Adds an observer; adding the same one twice has no effect. */
    public void subscribe(SecurityEventObserver observer) {
        observers.addIfAbsent(Objects.requireNonNull(observer));
    }

    /** Removes an observer; it may still receive an event that is being delivered right now. */
    public void unsubscribe(SecurityEventObserver observer) {
        observers.remove(observer);
    }

    /** Queues an event for delivery without waiting; returns false if it was dropped (queue full, closed, null). */
    public boolean publish(SecurityEvent e) {
        if (e != null && !closed && queue.offer(e)) {
            return true;
        }
        dropped.incrementAndGet();
        return false;
    }

    /** Number of events dropped so far. */
    public long dropped() {
        return dropped.get();
    }

    /** Number of exceptions thrown by observers so far. */
    public long observerErrors() {
        return observerErrors.get();
    }

    /** Stops accepting events, delivers what is queued (waiting up to two seconds) and ends the dispatcher. */
    @Override
    public void close() {
        closed = true;
        try {
            dispatcher.join(2000);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
        dispatcher.interrupt();
    }

    private void dispatchLoop() {
        try {
            while (true) {
                SecurityEvent e = queue.poll(50, TimeUnit.MILLISECONDS);
                if (e == null) {
                    if (closed) {
                        return;
                    }
                    continue;
                }
                for (SecurityEventObserver o : observers) {
                    try {
                        o.onEvent(e);
                    } catch (Throwable ex) {
                        observerErrors.incrementAndGet(); // one bad observer must not silence the rest
                    }
                }
            }
        } catch (InterruptedException ex) {
            // closed while an observer was stuck: give up
        }
    }
}
