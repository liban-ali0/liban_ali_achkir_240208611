package tr.smartcity.monitoring;

import java.util.Objects;

import tr.smartcity.gateway.Reason;

/**
 * One security-relevant occurrence inside a service; the message carried by
 * the Observer pattern from {@link SecurityEventBus} to its observers.
 *
 * @param proc   process that raised the event, e.g. {@code city}
 * @param kind   what happened, e.g. {@link #REJECTED} or {@link #ALERT}
 * @param reason why a command was refused; null for events that are not rejections
 * @param detail short free text for the operator, never null
 * @param ts     wall-clock time in milliseconds
 */
public record SecurityEvent(String proc, String kind, Reason reason, String detail, long ts) {
    /** Kind of every event that reports a refused command. */
    public static final String REJECTED = "REJECTED";
    /** Kind of an event that must reach the operator even though no command was refused. */
    public static final String ALERT = "ALERT";

    /** Checks the mandatory fields; a null detail becomes the empty string. */
    public SecurityEvent {
        Objects.requireNonNull(proc, "proc");
        Objects.requireNonNull(kind, "kind");
        detail = detail == null ? "" : detail;
    }

    /** Creates a rejection event stamped with the current time. */
    public static SecurityEvent rejected(String proc, Reason reason, String detail) {
        return new SecurityEvent(proc, REJECTED, Objects.requireNonNull(reason, "reason"), detail,
                System.currentTimeMillis());
    }

    /** Creates an event without a rejection reason, stamped with the current time. */
    public static SecurityEvent of(String proc, String kind, String detail) {
        return new SecurityEvent(proc, kind, null, detail, System.currentTimeMillis());
    }
}
