package tr.smartcity.monitoring;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import tr.smartcity.common.Crypto;
import tr.smartcity.common.Json;
import tr.smartcity.common.JsonException;

/**
 * Monitor side of the metrics channel: receives the UDP datagrams described
 * in {@link MetricEmitter}, authenticates each one and keeps the latest
 * figures for the dashboard.
 *
 * UDP has no sender authentication, so nothing is believed before it passes,
 * in this order: size (at most 1024 bytes), source address known, a cap of
 * 2000 datagrams a second per registered source address that bounds the
 * work done before authentication (oversize datagrams and unknown addresses
 * are dropped before it and cost nothing, so a flood from one address cannot
 * use up another's capacity), well-formed JSON, known process, source
 * address equal to the one
 * registered for the claimed process, HMAC (constant-time compare), field
 * shapes, timestamp within 5 s, the {@code crypto.} name rule, the
 * per-process name limit, a strictly increasing counter, and only then the
 * per-process budgets: 50 metric datagrams and 20 alerts a second. The
 * budgets are charged last on purpose: forged or replayed datagrams sent
 * from (or spoofing) a service's address cannot use up that service's budget
 * and silence its alerts. Every drop is counted under
 * {@code monitor.rejected} with a per-cause breakdown.
 *
 * The process {@code crypto} runs untrusted third-party code: it may only
 * report names starting with {@code crypto.} and whatever it reports is
 * flagged untrusted. Alerts are kept per process and per class: the last 50
 * genuine alerts and the last 50 coalesced rejection alerts (the ones an
 * attacker can trigger, marked by the authenticated field
 * {@code "coalesced":true}). A noisy process can therefore only push out its
 * own alerts, and a flood of rejections cannot push out a genuine alert of
 * the same process. A snapshot shows every retained alert. Alert details are
 * sanitised before they are stored for display.
 */
public final class MetricCollector {
    /** Name of the sandboxed process whose reports are restricted and flagged untrusted. */
    public static final String UNTRUSTED_PROC = "crypto";
    /** Name under which the collector reports its own counters in a snapshot. */
    public static final String SELF = "monitor";
    /** Number of alerts kept per process in each class (genuine, coalesced). */
    public static final int MAX_ALERTS_PER_KIND = 50;
    /** Number of alerts kept per process; a snapshot shows at most this many times the number of processes. */
    public static final int MAX_ALERTS_PER_PROC = 2 * MAX_ALERTS_PER_KIND;
    /** Alerts accepted per second from one process. */
    public static final int MAX_ALERTS_PER_SEC = 20;
    /** Datagrams examined per second from one registered source address, before authentication. */
    public static final int MAX_PREAUTH_PER_SOURCE = 2000;
    /** Most distinct metric names stored per process. */
    public static final int MAX_NAMES = 64;
    /** Metric (non-alert) datagrams accepted per second from one process. */
    public static final int MAX_PER_SEC = 50;
    /** Largest accepted difference between a datagram's timestamp and the collector's clock. */
    public static final long TS_WINDOW_MS = 5000;

    private static final long RATE_STALE_MS = 3000;

    /** Latency summary of one reporting interval, in microseconds. */
    public record Timing(long count, long p50, long p95, long p99) {
    }

    /**
     * One alert as shown on the dashboard; {@code time} is when the collector
     * received it, {@code coalesced} is true for a rejection alert whose
     * detail starts with a repeat count ({@code x37 ...}).
     */
    public record Alert(long time, String proc, String name, String detail, boolean trusted, boolean coalesced) {
    }

    /**
     * Latest figures of one process. {@code lastSeen} is 0 if nothing was
     * accepted from it yet; {@code rates} holds events per second for each counter.
     */
    public record ProcView(String proc, boolean trusted, long lastSeen, Map<String, Long> counters,
            Map<String, Double> rates, Map<String, Long> gauges, Map<String, Timing> timings) {
    }

    /**
     * Immutable view of everything the collector knows at one moment.
     * {@code procs} has an entry for every configured process plus
     * {@link #SELF}; {@code alerts} holds every retained alert of every
     * process, oldest first; {@code rejected} maps a
     * cause (oversize, source, flood, malformed, unknown_proc, mac, stale,
     * name, limit, replay, rate, alert_rate) to the number of datagrams
     * dropped for it.
     */
    public record Snapshot(long takenAt, Map<String, ProcView> procs, List<Alert> alerts, long accepted,
            Map<String, Long> rejected) {
        /** Returns the view of one process, or null if it is not configured. */
        public ProcView proc(String name) {
            return procs.get(name);
        }

        /** Total number of datagrams dropped. */
        public long rejectedTotal() {
            return rejected.values().stream().mapToLong(Long::longValue).sum();
        }
    }

    /** Running total of one counter and the rate derived from its last two reports. */
    private static final class Counter {
        long value;
        long ts;
        long seen;
        double rate;
    }

    /** Mutable state of one process. */
    private static final class ProcState {
        long lastCtr = Long.MIN_VALUE;
        long lastSeen;
        final Map<String, Counter> counters = new TreeMap<>();
        final Map<String, Long> gauges = new TreeMap<>();
        final Map<String, Timing> timings = new TreeMap<>();
        final Deque<Alert> genuine = new ArrayDeque<>();
        final Deque<Alert> coalesced = new ArrayDeque<>();
        final RateCap metricCap = new RateCap(MAX_PER_SEC, MAX_PER_SEC);
        final RateCap alertCap = new RateCap(MAX_ALERTS_PER_SEC, MAX_ALERTS_PER_SEC);
    }

    private final InetSocketAddress bind;
    private final Map<String, byte[]> keys = new HashMap<>();
    private final Map<String, InetAddress> sources;
    private final Map<InetAddress, RateCap> preAuth = new HashMap<>();
    private final Map<String, ProcState> procs = new TreeMap<>();
    private final Map<String, Long> rejected = new TreeMap<>();
    private long accepted;
    private volatile DatagramSocket socket;
    private Thread receiver;

    /**
     * Creates a collector that will listen on {@code bind}. {@code keys} maps
     * each process name to its metrics HMAC key, {@code sources} to the only
     * address it may send from. A process missing from either map is unknown.
     */
    public MetricCollector(InetSocketAddress bind, Map<String, byte[]> keys, Map<String, InetAddress> sources) {
        this.bind = bind;
        this.sources = Map.copyOf(sources);
        keys.forEach((proc, key) -> {
            if (this.sources.containsKey(proc)) {
                this.keys.put(proc, key.clone());
                procs.put(proc, new ProcState());
                preAuth.putIfAbsent(this.sources.get(proc),
                        new RateCap(MAX_PREAUTH_PER_SOURCE, MAX_PREAUTH_PER_SOURCE));
            }
        });
    }

    /** Binds the UDP socket and starts the daemon receiver thread. */
    public synchronized void start() throws IOException {
        if (socket != null) {
            return;
        }
        DatagramSocket s = new DatagramSocket(bind);
        socket = s;
        receiver = new Thread(() -> receiveLoop(s), "metric-collector");
        receiver.setDaemon(true);
        receiver.start();
    }

    /** Closes the socket and waits briefly for the receiver thread. Safe to call twice. */
    public void stop() {
        Thread t;
        synchronized (this) {
            if (socket == null) {
                return;
            }
            socket.close();
            socket = null;
            t = receiver;
        }
        try {
            t.join(1000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** The UDP port in use (useful when bound to port 0), or the configured port while not started. */
    public int port() {
        DatagramSocket s = socket;
        return s != null ? s.getLocalPort() : bind.getPort();
    }

    /** Returns an immutable snapshot of the current state. */
    public Snapshot current() {
        return current(System.currentTimeMillis());
    }

    /** Snapshot as seen at the given wall-clock time; lets tests control the clock. */
    synchronized Snapshot current(long nowMs) {
        Map<String, ProcView> views = new TreeMap<>();
        List<Alert> alerts = new ArrayList<>();
        procs.forEach((name, st) -> {
            alerts.addAll(st.genuine);
            alerts.addAll(st.coalesced);
            Map<String, Long> counters = new TreeMap<>();
            Map<String, Double> rates = new TreeMap<>();
            st.counters.forEach((metric, c) -> {
                counters.put(metric, c.value);
                // a process that stopped reporting has no throughput, whatever it said last
                rates.put(metric, nowMs - c.seen > RATE_STALE_MS ? 0.0 : c.rate);
            });
            views.put(name, new ProcView(name, !UNTRUSTED_PROC.equals(name), st.lastSeen,
                    Collections.unmodifiableMap(counters), Collections.unmodifiableMap(rates),
                    Collections.unmodifiableMap(new TreeMap<>(st.gauges)),
                    Collections.unmodifiableMap(new TreeMap<>(st.timings))));
        });
        Map<String, Long> own = new TreeMap<>();
        long total = 0;
        for (Map.Entry<String, Long> e : rejected.entrySet()) {
            own.put("monitor.rejected." + e.getKey(), e.getValue());
            total += e.getValue();
        }
        own.put("monitor.rejected", total);
        own.put("monitor.accepted", accepted);
        views.put(SELF, new ProcView(SELF, true, nowMs, Collections.unmodifiableMap(own), Map.of(), Map.of(),
                Map.of()));
        alerts.sort(Comparator.comparingLong(Alert::time)); // stable: equal times keep per-process order
        return new Snapshot(nowMs, Collections.unmodifiableMap(views), List.copyOf(alerts), accepted,
                Collections.unmodifiableMap(new TreeMap<>(rejected)));
    }

    /**
     * Checks one datagram and stores it if every check passes. Called by the
     * receiver thread; package-visible so tests can feed datagrams with a
     * chosen source and time.
     */
    synchronized void handle(byte[] data, int length, InetAddress source, long nowMs) {
        String cause = check(data, length, source, nowMs);
        if (cause == null) {
            accepted++;
        } else {
            rejected.merge(cause, 1L, Long::sum);
        }
    }

    /** Returns null if the datagram was accepted and stored, otherwise the cause of the drop. */
    private String check(byte[] data, int length, InetAddress source, long nowMs) {
        if (length > MetricEmitter.MAX_DATAGRAM) {
            return "oversize";
        }
        RateCap cap = preAuth.get(source);
        if (cap == null) {
            return "source"; // no process lives at this address: not worth parsing
        }
        // bounds parsing and HMAC work per address; the two checks above are free, so they charge nothing
        if (!cap.tryTake(nowMs * 1_000_000L)) {
            return "flood";
        }
        Map<String, Object> m;
        String proc;
        byte[] mac;
        try {
            m = Json.parseObject(new String(data, 0, length, StandardCharsets.UTF_8));
            proc = Json.getString(m, "proc");
            mac = decodeMac(Json.getString(m, "mac"));
        } catch (JsonException e) {
            return "malformed";
        }
        byte[] key = keys.get(proc);
        if (key == null) {
            return "unknown_proc";
        }
        if (!source.equals(sources.get(proc))) {
            return "source";
        }
        m.remove("mac");
        if (!Crypto.constantTimeEquals(Crypto.hmacSha256(key, Json.canonical(m)), mac)) {
            return "mac";
        }
        // from here on the datagram is known to come from the process it names
        try {
            return store(proc, m, nowMs);
        } catch (JsonException e) {
            return "malformed";
        }
    }

    /** Decodes the MAC field; text that is not base64 gives an empty tag, which never matches. */
    private static byte[] decodeMac(String text) {
        try {
            return Crypto.unb64(text);
        } catch (IllegalArgumentException e) {
            return new byte[0];
        }
    }

    /** Validates the fields of an authenticated datagram and applies it; returns the drop cause or null. */
    private String store(String proc, Map<String, Object> m, long nowMs) {
        String kind = Json.getString(m, "kind");
        String name = Json.getString(m, "name");
        long ts = Json.getLong(m, "ts");
        long ctr = Json.getLong(m, "ctr");
        boolean isAlert = kind.equals(MetricEmitter.ALERT);
        boolean coalesced = isAlert && m.containsKey("coalesced");
        if (coalesced) {
            Json.requireKeys(m, "proc", "kind", "name", "value", "detail", "coalesced", "ts", "ctr");
            if (!Boolean.TRUE.equals(m.get("coalesced"))) {
                return "malformed";
            }
        } else if (isAlert) {
            Json.requireKeys(m, "proc", "kind", "name", "value", "detail", "ts", "ctr");
        } else {
            Json.requireKeys(m, "proc", "kind", "name", "value", "ts", "ctr");
        }
        if (!MetricEmitter.validName(name)) {
            return "malformed";
        }
        Timing timing = null;
        long value = 0;
        if (kind.equals(MetricEmitter.TIMING)) {
            Map<String, Object> v = Json.getObject(m, "value");
            Json.requireKeys(v, "n", "p50", "p95", "p99");
            timing = new Timing(Json.getLong(v, "n"), Json.getLong(v, "p50"), Json.getLong(v, "p95"),
                    Json.getLong(v, "p99"));
        } else if (isAlert || kind.equals(MetricEmitter.COUNT) || kind.equals(MetricEmitter.GAUGE)) {
            value = Json.getLong(m, "value");
        } else {
            return "malformed";
        }
        if (Math.abs(nowMs - ts) > TS_WINDOW_MS) {
            return "stale";
        }
        boolean trusted = !UNTRUSTED_PROC.equals(proc);
        if (!trusted && !name.startsWith(UNTRUSTED_PROC + ".")) {
            return "name";
        }
        ProcState st = procs.get(proc);
        Map<String, ?> target = timing != null ? st.timings : kind.equals(MetricEmitter.GAUGE) ? st.gauges
                : st.counters;
        if (!isAlert && !target.containsKey(name)
                && st.counters.size() + st.gauges.size() + st.timings.size() >= MAX_NAMES) {
            return "limit";
        }
        if (ctr <= st.lastCtr) {
            return "replay";
        }
        // only fresh, authentic datagrams reach this point, so only they can spend the process's budget
        if (!(isAlert ? st.alertCap : st.metricCap).tryTake(nowMs * 1_000_000L)) {
            return isAlert ? "alert_rate" : "rate";
        }
        st.lastCtr = ctr;
        st.lastSeen = nowMs;
        if (timing != null) {
            st.timings.put(name, timing);
        } else if (isAlert) {
            Deque<Alert> kept = coalesced ? st.coalesced : st.genuine;
            kept.addLast(new Alert(nowMs, proc, name, MetricEmitter.clean(Json.getString(m, "detail")), trusted,
                    coalesced));
            if (kept.size() > MAX_ALERTS_PER_KIND) {
                kept.removeFirst();
            }
        } else if (kind.equals(MetricEmitter.GAUGE)) {
            st.gauges.put(name, value);
        } else {
            Counter c = st.counters.computeIfAbsent(name, k -> new Counter());
            if (c.seen != 0 && ts > c.ts) {
                c.rate = Math.max(0, value - c.value) * 1000.0 / (ts - c.ts);
            }
            c.value = value;
            c.ts = ts;
            c.seen = nowMs;
        }
        return null;
    }

    private void receiveLoop(DatagramSocket s) {
        // one byte more than the limit would do; the larger buffer keeps the true size visible in most cases
        byte[] buf = new byte[2 * MetricEmitter.MAX_DATAGRAM];
        DatagramPacket packet = new DatagramPacket(buf, buf.length);
        while (!s.isClosed()) {
            try {
                packet.setLength(buf.length);
                s.receive(packet);
                handle(buf, packet.getLength(), packet.getAddress(), System.currentTimeMillis());
            } catch (IOException e) {
                // closed by stop(), or a transient receive error: the loop condition decides
            } catch (RuntimeException e) {
                synchronized (this) {
                    rejected.merge("malformed", 1L, Long::sum); // never let a datagram kill the receiver
                }
            }
        }
    }
}
