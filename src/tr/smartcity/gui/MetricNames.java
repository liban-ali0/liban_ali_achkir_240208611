package tr.smartcity.gui;

/**
 * Every metric, process and probe name the dashboard reads, kept in one place
 * so they can be reconciled with the services that emit them.
 */
public final class MetricNames {
    /** Process name of the banking service (DMZ). */
    public static final String PROC_BANKING = "banking";
    /** Process name of the sandboxed crypto adapter. */
    public static final String PROC_CRYPTO = "crypto";
    /** Process name of the city controller (OT). */
    public static final String PROC_CITY = "city";
    /** Process name of the emergency service (Safety). */
    public static final String PROC_EMERGENCY = "emergency";
    /** Process name of the monitor itself (Management). */
    public static final String PROC_MONITOR = "monitor";

    /** Banking timing: end-to-end payment latency, microseconds. */
    public static final String PAY_LATENCY = "pay.latency";
    /** Banking counter: payment requests that arrived. */
    public static final String PAY_OFFERED = "pay.offered";
    /** Banking counter: payments answered with a signed receipt. */
    public static final String PAY_OK = "pay.ok";
    /** Banking counter: payments that failed. */
    public static final String PAY_ERR = "pay.err";
    /** Banking counter: requests refused by the rate limiter or a full queue (429/503). */
    public static final String RATELIMIT_DROP = "ratelimit.drop";
    /** Banking gauge: requests waiting in the worker queue. */
    public static final String QUEUE_DEPTH = "queue.depth";

    /** City timing: time to process one actuation command, microseconds. */
    public static final String CMD_LATENCY = "cmd.latency";
    /** City counter: commands executed. */
    public static final String CMD_OK = "cmd.ok";
    /** Prefix of the city counters that count refused commands per reason. */
    public static final String REJECT_PREFIX = "reject.";

    /** A probe whose name contains this text (ignoring case) measures Emergency Override. */
    public static final String PROBE_EMERGENCY_KEY = "emerg";
    /** A probe whose name contains this text (ignoring case) measures Grid Telemetry. */
    public static final String PROBE_TELEMETRY_KEY = "telem";

    private MetricNames() {
    }
}
