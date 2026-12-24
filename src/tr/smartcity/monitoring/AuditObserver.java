package tr.smartcity.monitoring;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

import tr.smartcity.audit.AuditLog;
import tr.smartcity.common.Json;

/**
 * Observer pattern, role ConcreteObserver: writes security events into the
 * tamper-evident {@link AuditLog} of a process that has one (the city), as
 * records {@code {"proc","event":"SECURITY_EVENT","kind","reason","detail","ts"}}.
 *
 * <p>Two rules keep it from harming the log it writes to. Rejections can be
 * left out ({@code includeRejections} false) where the component that refused
 * the command already audits it, as the city's gateway does; writing them
 * twice would also undo that component's own limit. And at most
 * {@link #MAX_PER_SECOND} records a second are written; the rest are counted
 * and the count goes into the next record as {@code suppressed}, so a flood
 * of events cannot fill the disk and still leaves a trace.
 *
 * <p>The append waits until the record is on disk. That happens on the bus's
 * dispatcher thread, never on a request path. A log that is closed or cannot
 * be written is counted in {@link #failed()} and otherwise ignored.
 */
public final class AuditObserver implements SecurityEventObserver {
    /** Value of the {@code event} field of every record this observer writes. */
    public static final String EVENT = "SECURITY_EVENT";
    /** Most records written per second. */
    public static final int MAX_PER_SECOND = 20;

    private final AuditLog log;
    private final boolean includeRejections;
    private final AtomicLong written = new AtomicLong();
    private final AtomicLong failed = new AtomicLong();
    // Touched by the dispatcher thread only.
    private long windowStart = Long.MIN_VALUE;
    private int inWindow;
    private long suppressed;

    /** Creates an observer that writes every event, rejections included. */
    public AuditObserver(AuditLog log) {
        this(log, true);
    }

    /** Creates an observer; with {@code includeRejections} false, events that carry a reason are skipped. */
    public AuditObserver(AuditLog log, boolean includeRejections) {
        this.log = Objects.requireNonNull(log);
        this.includeRejections = includeRejections;
    }

    /** Appends the event to the audit log, subject to the two rules of the class comment. */
    @Override
    public void onEvent(SecurityEvent e) {
        if (e.reason() != null && !includeRejections) {
            return;
        }
        long second = System.nanoTime() / 1_000_000_000L;
        if (second != windowStart) {
            windowStart = second;
            inWindow = 0;
        }
        if (inWindow >= MAX_PER_SECOND) {
            suppressed++;
            return;
        }
        inWindow++;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("proc", e.proc());
        m.put("event", EVENT);
        m.put("kind", e.kind());
        m.put("reason", e.reason() == null ? null : e.reason().name());
        m.put("detail", MetricEmitter.clean(e.detail()));
        m.put("ts", e.ts());
        if (suppressed > 0) {
            m.put("suppressed", suppressed);
        }
        try {
            log.append(Json.write(m), false);
            written.incrementAndGet();
            suppressed = 0;
        } catch (RuntimeException x) {
            failed.incrementAndGet(); // closed or unwritable log: the service itself reports that
        }
    }

    /** Number of records written so far. */
    public long written() {
        return written.get();
    }

    /** Number of events that could not be written because the log refused them. */
    public long failed() {
        return failed.get();
    }
}
