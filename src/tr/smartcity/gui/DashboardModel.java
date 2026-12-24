package tr.smartcity.gui;

import java.util.List;

import tr.smartcity.monitoring.MetricCollector;

/**
 * Data source of the dashboard. The dashboard polls it once a second on the
 * event dispatch thread, so every method must return quickly and must not
 * block on the network. Keeping this an interface separates the GUI from the
 * collector, the probes and the audit witness that feed it.
 */
public interface DashboardModel {
    /**
     * Result of one availability probe, measured from outside the service.
     * {@code availability} is a percentage from 0 to 100, or NaN while there
     * are no attempts yet.
     */
    record ProbeView(String name, long attempts, long ok, long late, long failed, double availability) {
    }

    /**
     * State of the audit trail. An index below 0 and a timestamp of 0 mean
     * "not known yet"; {@code lastWitnessedTs} is wall-clock milliseconds.
     */
    record AuditView(long lastIdx, long lastWitnessedIdx, long lastWitnessedTs, String verifierStatus) {
    }

    /** Latest metric snapshot, or null if none is available yet. */
    MetricCollector.Snapshot snapshot();

    /** Current results of the availability probes; empty if none run. */
    List<ProbeView> probes();

    /** Current audit state, or null if it is not known yet. */
    AuditView audit();
}
