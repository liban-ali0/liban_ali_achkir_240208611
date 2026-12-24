package tr.smartcity.monitoring;

import java.util.Objects;

/**
 * Observer pattern, role ConcreteObserver: forwards every rejection and
 * every event of kind {@link SecurityEvent#ALERT} to the monitor as an alert
 * named {@code alert.<reason>} or {@code alert.<kind>}. The emitter caps the
 * alert rate, so an attack cannot turn this observer into a flood.
 */
public final class AlertObserver implements SecurityEventObserver {
    private final MetricEmitter emitter;

    /** Creates the observer on the service's emitter. */
    public AlertObserver(MetricEmitter emitter) {
        this.emitter = Objects.requireNonNull(emitter);
    }

    /** Sends an alert for rejections and ALERT events; ignores everything else. */
    @Override
    public void onEvent(SecurityEvent e) {
        if (e.reason() != null) {
            emitter.alert("alert." + MetricsObserver.lower(e.reason().name()), e.detail());
        } else if (SecurityEvent.ALERT.equals(e.kind())) {
            emitter.alert("alert." + MetricsObserver.lower(e.kind()), e.detail());
        }
    }
}
