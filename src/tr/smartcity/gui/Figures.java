package tr.smartcity.gui;

import java.util.List;
import java.util.Locale;
import java.util.Map;

import tr.smartcity.monitoring.MetricCollector;

/**
 * The headline numbers of one refresh, derived from a collector snapshot and
 * the probe results. A value that could not be derived is NaN (or -1 for the
 * two whole-number fields) and is shown as "n/a", never as zero.
 *
 * @param p50Ms          payment latency median, milliseconds
 * @param p95Ms          payment latency 95th percentile, milliseconds
 * @param p99Ms          payment latency 99th percentile, milliseconds
 * @param offered        payment requests arriving per second
 * @param successful     payments completed per second
 * @param rejected       requests refused with 429/503 per second
 * @param errorPct       failed payments as a percentage of offered
 * @param rejectPct      429/503 refusals as a percentage of offered
 * @param emergencyAvail Emergency Override availability, percent
 * @param telemetryAvail Grid Telemetry availability, percent
 * @param cmdP95Ms       city command latency 95th percentile, milliseconds
 * @param queueDepth     banking queue depth, -1 if unknown
 * @param gatewayRejects commands refused by the city gateway in total, -1 if unknown
 */
public record Figures(double p50Ms, double p95Ms, double p99Ms, double offered, double successful, double rejected,
        double errorPct, double rejectPct, double emergencyAvail, double telemetryAvail, double cmdP95Ms,
        long queueDepth, long gatewayRejects) {
    /** Payment latency target for the 95th percentile, milliseconds. */
    public static final double LATENCY_TARGET_MS = 250.0;
    /** Availability target for the priority services, percent. */
    public static final double AVAILABILITY_TARGET = 99.5;
    /** Text shown in place of a value that is not available. */
    public static final String NA = "n/a";

    /** Derives the figures; a null snapshot or probe list gives all-missing values. */
    public static Figures of(MetricCollector.Snapshot s, List<DashboardModel.ProbeView> probes) {
        MetricCollector.ProcView bank = s == null ? null : s.proc(MetricNames.PROC_BANKING);
        MetricCollector.ProcView city = s == null ? null : s.proc(MetricNames.PROC_CITY);
        MetricCollector.Timing pay = timing(bank, MetricNames.PAY_LATENCY);
        MetricCollector.Timing cmd = timing(city, MetricNames.CMD_LATENCY);
        double offered = rate(bank, MetricNames.PAY_OFFERED);
        double err = rate(bank, MetricNames.PAY_ERR);
        double drop = rate(bank, MetricNames.RATELIMIT_DROP);
        long queue = -1;
        if (bank != null && bank.gauges().get(MetricNames.QUEUE_DEPTH) != null) {
            queue = bank.gauges().get(MetricNames.QUEUE_DEPTH);
        }
        long rejects = -1;
        if (city != null) {
            for (Map.Entry<String, Long> e : city.counters().entrySet()) {
                if (e.getKey().startsWith(MetricNames.REJECT_PREFIX)) {
                    rejects = Math.max(rejects, 0) + e.getValue();
                }
            }
        }
        return new Figures(ms(pay == null ? Double.NaN : pay.p50()), ms(pay == null ? Double.NaN : pay.p95()),
                ms(pay == null ? Double.NaN : pay.p99()), offered, rate(bank, MetricNames.PAY_OK), drop,
                share(err, offered), share(drop, offered), availability(probes, MetricNames.PROBE_EMERGENCY_KEY),
                availability(probes, MetricNames.PROBE_TELEMETRY_KEY), ms(cmd == null ? Double.NaN : cmd.p95()),
                queue, rejects);
    }

    /** The timing of a process, or null if it is missing or covers no samples. */
    private static MetricCollector.Timing timing(MetricCollector.ProcView p, String name) {
        MetricCollector.Timing t = p == null ? null : p.timings().get(name);
        return t == null || t.count() <= 0 ? null : t;
    }

    private static double rate(MetricCollector.ProcView p, String name) {
        Double r = p == null ? null : p.rates().get(name);
        return r == null ? Double.NaN : r;
    }

    private static double ms(double micros) {
        return micros / 1000.0;
    }

    /** {@code part} as a percentage of {@code whole}; NaN unless there is a positive whole. */
    private static double share(double part, double whole) {
        return whole > 0 ? 100.0 * part / whole : Double.NaN;
    }

    private static double availability(List<DashboardModel.ProbeView> probes, String key) {
        if (probes != null) {
            for (DashboardModel.ProbeView p : probes) {
                if (p != null && p.name() != null && p.name().toLowerCase(Locale.ROOT).contains(key)) {
                    return p.attempts() > 0 ? p.availability() : Double.NaN;
                }
            }
        }
        return Double.NaN;
    }

    /** Milliseconds for display: one decimal below 10, whole numbers above; "n/a" if missing. */
    public static String fmtMs(double v) {
        if (Double.isNaN(v)) {
            return NA;
        }
        return v < 10 ? String.format(Locale.ROOT, "%.1f", v) : String.format(Locale.ROOT, "%,d", Math.round(v));
    }

    /** A per-second rate as a whole number with thousands separators; "n/a" if missing. */
    public static String fmtRate(double v) {
        return Double.isNaN(v) ? NA : String.format(Locale.ROOT, "%,d", Math.round(v));
    }

    /** A percentage with the given number of decimals; "n/a" if missing. */
    public static String fmtPct(double v, int decimals) {
        return Double.isNaN(v) ? NA : String.format(Locale.ROOT, "%." + decimals + "f", v);
    }

    /** A whole number with thousands separators; "n/a" if negative (unknown). */
    public static String fmtCount(long v) {
        return v < 0 ? NA : String.format(Locale.ROOT, "%,d", v);
    }

    /** An age such as "0.4 s" or "2 min"; "n/a" if the timestamp is unknown. */
    public static String fmtAge(long ts, long now) {
        if (ts <= 0) {
            return NA;
        }
        long age = Math.max(0, now - ts);
        if (age < 10_000) {
            return String.format(Locale.ROOT, "%.1f s", age / 1000.0);
        }
        return age < 120_000 ? age / 1000 + " s" : age / 60_000 + " min";
    }
}
