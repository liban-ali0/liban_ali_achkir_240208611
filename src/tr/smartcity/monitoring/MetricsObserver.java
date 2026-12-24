package tr.smartcity.monitoring;

import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

import tr.smartcity.gateway.Reason;

/**
 * Observer pattern, role ConcreteObserver: turns security events into
 * counters. A rejection is counted as {@code reject.<reason>} (one counter per
 * {@link Reason}), any other event as {@code event.<kind>}, all lower case.
 * Counts are kept locally and, if an emitter was given, reported to the monitor.
 */
public final class MetricsObserver implements SecurityEventObserver {
    private static final int MAX_NAMES = 64;

    private final MetricEmitter emitter;
    private final Map<String, LongAdder> counts = new ConcurrentHashMap<>();

    /** Creates the observer; {@code emitter} may be null to count locally only. */
    public MetricsObserver(MetricEmitter emitter) {
        this.emitter = emitter;
    }

    /** Counts the event under its metric name. */
    @Override
    public void onEvent(SecurityEvent e) {
        String name = nameOf(e);
        LongAdder a = counts.get(name);
        if (a == null && counts.size() < MAX_NAMES) { // event kinds are code constants; the cap is a safety net
            a = counts.computeIfAbsent(name, k -> new LongAdder());
        }
        if (a != null) {
            a.increment();
        }
        if (emitter != null) {
            emitter.count(name);
        }
    }

    /** Number of rejections seen for the given reason. */
    public long count(Reason reason) {
        LongAdder a = counts.get("reject." + lower(reason.name()));
        return a == null ? 0 : a.sum();
    }

    /** Copy of all counts, keyed by metric name. */
    public Map<String, Long> counts() {
        Map<String, Long> copy = new TreeMap<>();
        counts.forEach((name, a) -> copy.put(name, a.sum()));
        return copy;
    }

    /** Metric name of an event: {@code reject.<reason>} or {@code event.<kind>}. */
    static String nameOf(SecurityEvent e) {
        return e.reason() != null ? "reject." + lower(e.reason().name()) : "event." + lower(e.kind());
    }

    /** Lower-cases and replaces every character a metric name may not contain. */
    static String lower(String s) {
        return s.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._-]", "_");
    }
}
