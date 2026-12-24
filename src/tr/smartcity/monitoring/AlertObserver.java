package tr.smartcity.monitoring;

import java.util.Objects;

/**
 * Observer pattern, role ConcreteObserver: forwards rejections and events of
 * kind {@link SecurityEvent#ALERT} to the monitor, named {@code alert.<reason>}
 * or {@code alert.<kind>}. Rejections are what an attacker can produce at
 * will, so they are coalesced (one alert per reason per second with a count);
 * genuine ALERT events use the emitter's separate budget and cannot be
 * starved by a flood of rejected commands.
 */
public final class AlertObserver implements SecurityEventObserver {
    private final MetricEmitter emitter;

    /** Creates the observer on the service's emitter. */
    public AlertObserver(MetricEmitter emitter) {
        this.emitter = Objects.requireNonNull(emitter);
    }

    /** Sends a coalesced alert for a rejection, an immediate one for an ALERT event; ignores everything else. */
    @Override
    public void onEvent(SecurityEvent e) {
        if (e.reason() != null) {
            emitter.alertCoalesced("alert." + MetricsObserver.lower(e.reason().name()), e.detail());
        } else if (SecurityEvent.ALERT.equals(e.kind())) {
            emitter.alert("alert." + MetricsObserver.lower(e.kind()), e.detail());
        }
    }
}
