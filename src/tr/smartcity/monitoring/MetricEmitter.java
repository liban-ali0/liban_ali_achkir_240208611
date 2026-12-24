package tr.smartcity.monitoring;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Supplier;

import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Json;

/**
 * Sends a service's metrics and alerts to the monitor as authenticated UDP
 * datagrams. The service must never suffer from its own monitoring, so every
 * method returns at once and never throws: counters, gauges and latency
 * histograms are aggregated in memory and sent once a second by a daemon
 * thread; alerts are queued and sent immediately by the same thread; any
 * error (monitor down, bad name, full queue) is swallowed, counted, and the
 * count is itself reported as the counter {@code emitter.dropped}
 * ({@code crypto.emitter.dropped} for the crypto process).
 *
 * Datagram: one line of JSON, at most 1024 bytes,
 * {@code {"proc","kind","name","value","ts","ctr","mac"}}:
 * <ul>
 * <li>{@code kind} COUNT: {@code value} is the running total since start (the
 *     collector derives the rate, so a lost datagram loses nothing);</li>
 * <li>GAUGE: {@code value} is the latest reading;</li>
 * <li>TIMING: one datagram per name with the compact value
 *     {@code {"n","p50","p95","p99"}}, sample count and percentiles in
 *     microseconds over the last interval (sent only if there were samples);</li>
 * <li>ALERT: {@code value} is 1 and an extra string field {@code detail}
 *     (at most 200 characters) describes the incident. Alerts sent through
 *     {@link #alertCoalesced} also carry {@code "coalesced":true}, covered by
 *     the MAC like every field, so the monitor can keep attacker-triggered
 *     rejection alerts apart from genuine ones.</li>
 * </ul>
 * {@code ts} is wall-clock milliseconds, {@code ctr} strictly increases per
 * process (it starts from the clock, so it keeps increasing over a restart),
 * {@code mac} is base64 HMAC-SHA256 under the process's metrics key over the
 * canonical JSON of all other fields.
 *
 * Traffic is bounded whatever the service does: at most 20 counters (plus
 * the drop counter), 4 gauges and 4 timings per second, under the collector's
 * 50 metric datagrams a second per process; and two separate alert budgets of
 * 10 a second each, together the collector's 20 alerts a second per process.
 * {@link #alert} is for genuine incidents; {@link #alertCoalesced} is for
 * events an attacker can cause at will (rejected commands) and sends at most
 * one alert per name per second, carrying a count, so a flood of rejections
 * can never use up the budget of genuine alerts.
 */
public final class MetricEmitter implements AutoCloseable {
    /** Datagram kinds. */
    static final String COUNT = "COUNT";
    static final String TIMING = "TIMING";
    static final String GAUGE = "GAUGE";
    static final String ALERT = "ALERT";
    /** Largest datagram sent or accepted, in bytes. */
    static final int MAX_DATAGRAM = 1024;
    /** Longest alert detail, in characters. */
    static final int MAX_DETAIL = 200;
    /** Longest metric name. */
    static final int MAX_NAME = 64;
    /** Most distinct names of each kind one emitter reports. */
    static final int MAX_COUNTERS = 20;
    static final int MAX_GAUGES = 4;
    static final int MAX_TIMINGS = 4;
    /** Genuine alerts per second let through, and the size of a burst. */
    static final int ALERTS_PER_SEC = 10;
    /** Coalesced alerts per second let through, and the size of a burst. */
    static final int REPEATS_PER_SEC = 10;
    /** Most distinct names accepted by {@link #alertCoalesced}. */
    static final int MAX_REPEAT_NAMES = 12;
    /** Name of the counter that reports {@link #dropped()}. */
    static final String DROPPED = "emitter.dropped";

    private static final long FLUSH_NANOS = 1_000_000_000L;

    /** Occurrences of one coalesced alert name that have not been sent yet. */
    private static final class Repeat {
        long pending;
        String last = "";
        long lastSent;
        boolean sent;
    }

    private final String proc;
    private final byte[] key;
    private final InetSocketAddress monitor;
    private final DatagramSocket socket; // null if it could not be opened: everything is then dropped
    private final Map<String, LongAdder> counters = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> gauges = new ConcurrentHashMap<>();
    private final Map<String, Histogram> timings = new ConcurrentHashMap<>();
    private final BlockingQueue<String[]> alerts = new ArrayBlockingQueue<>(64);
    private final RateCap alertCap = new RateCap(ALERTS_PER_SEC, ALERTS_PER_SEC);
    private final RateCap repeatCap = new RateCap(REPEATS_PER_SEC, REPEATS_PER_SEC);
    private final Map<String, Repeat> repeats = new HashMap<>(); // guarded by itself
    private final LongAdder dropped = new LongAdder();
    private final Thread sender;
    private long ctr = System.currentTimeMillis() * 1000; // guarded by this
    private volatile boolean closed;

    /** Creates an emitter for process {@code proc} sending from any local address. */
    public MetricEmitter(String proc, byte[] key, InetSocketAddress monitor) {
        this(proc, key, monitor, null);
    }

    /**
     * Creates an emitter that sends from the given local address (the
     * collector checks that each process uses its own address); null means any.
     */
    public MetricEmitter(String proc, byte[] key, InetSocketAddress monitor, InetAddress localBind) {
        this(proc, key, monitor, localBind, true);
    }

    /** As above; with {@code enabled} false nothing is ever sent and no thread or socket is created. */
    private MetricEmitter(String proc, byte[] key, InetSocketAddress monitor, InetAddress localBind,
            boolean enabled) {
        this.proc = proc;
        this.key = key.clone();
        this.monitor = monitor;
        DatagramSocket s = null;
        try {
            s = enabled ? new DatagramSocket(new InetSocketAddress(localBind, 0)) : null;
        } catch (IOException | RuntimeException e) {
            dropped.increment(); // the service runs on without metrics
        }
        this.socket = s;
        sender = new Thread(this::sendLoop, "metric-emitter-" + proc);
        sender.setDaemon(true);
        closed = !enabled;
        if (enabled) {
            sender.start();
        }
    }

    /**
     * Creates the emitter of a service from its profile: the monitor is at
     * {@code monitor.host}:{@code monitor.metrics.port}, datagrams leave from
     * {@code <proc>.host} (the address the collector expects for this
     * process) and are signed with the base64 key in {@code keyFile}. If
     * {@code monitor.host} is not configured, or the key or an address cannot
     * be read, the result is a switched-off emitter: every method still
     * returns at once and nothing is sent, so the service runs the same
     * without a monitor.
     */
    public static MetricEmitter forService(Config cfg, String proc, Path keyFile) {
        if (cfg.get("monitor.host", null) != null) {
            try {
                byte[] key = Crypto.unb64(Files.readString(keyFile).trim());
                return new MetricEmitter(proc, key, new InetSocketAddress(
                        InetAddress.getByName(cfg.get("monitor.host")), cfg.getInt("monitor.metrics.port")),
                        InetAddress.getByName(cfg.get(proc + ".host")));
            } catch (IOException | RuntimeException e) {
                System.err.println(proc + ": metrics are off: " + e);
            }
        }
        return new MetricEmitter(proc, new byte[0], null, null, false);
    }

    /** Adds one to the named counter. */
    public void count(String name) {
        count(name, 1);
    }

    /** Adds {@code delta} to the named counter. */
    public void count(String name, long delta) {
        try {
            LongAdder a = counters.get(name);
            if (a == null) {
                a = register(counters, name, MAX_COUNTERS, LongAdder::new);
            }
            if (a != null) {
                a.add(delta);
            }
        } catch (RuntimeException e) {
            dropped.increment();
        }
    }

    /** Records one duration in microseconds under the named timing. */
    public void timing(String name, long micros) {
        try {
            Histogram h = timings.get(name);
            if (h == null) {
                h = register(timings, name, MAX_TIMINGS, Histogram::new);
            }
            if (h != null) {
                h.record(micros);
            }
        } catch (RuntimeException e) {
            dropped.increment();
        }
    }

    /** Sets the named gauge to its latest reading. */
    public void gauge(String name, long value) {
        try {
            AtomicLong g = gauges.get(name);
            if (g == null) {
                g = register(gauges, name, MAX_GAUGES, AtomicLong::new);
            }
            if (g != null) {
                g.set(value);
            }
        } catch (RuntimeException e) {
            dropped.increment();
        }
    }

    /**
     * Queues a genuine alert for immediate sending. More than 10 a second are
     * dropped here, so a faulty service cannot flood the monitor.
     */
    public void alert(String name, String detail) {
        try {
            if (closed || !validName(name) || !alertCap.tryTake(System.nanoTime())
                    || !alerts.offer(new String[] {name, clean(detail), null})) {
                dropped.increment();
            }
        } catch (RuntimeException e) {
            dropped.increment();
        }
    }

    /**
     * Reports an event that may repeat very often, such as a rejected
     * command. The first occurrence after a quiet second is sent at once;
     * further ones are only counted and go out with the next flush as one
     * alert whose detail is {@code x<count> <latest detail>}.
     */
    public void alertCoalesced(String name, String detail) {
        try {
            String d = detail == null ? "" : detail.length() > MAX_DETAIL ? detail.substring(0, MAX_DETAIL) : detail;
            long now = System.nanoTime();
            synchronized (repeats) {
                Repeat r = repeats.get(name);
                if (r == null) {
                    if (closed || !validName(name) || repeats.size() >= MAX_REPEAT_NAMES) {
                        dropped.increment();
                        return;
                    }
                    r = new Repeat();
                    repeats.put(name, r);
                }
                boolean quiet = r.pending == 0 && (!r.sent || now - r.lastSent >= FLUSH_NANOS);
                if (quiet && repeatCap.tryTake(now) && alerts.offer(new String[] {name, clean("x1 " + d), "coalesced"})) {
                    r.sent = true;
                    r.lastSent = now;
                } else {
                    r.pending++; // nothing is lost: it is reported with the next flush
                    r.last = d;
                }
            }
        } catch (RuntimeException e) {
            dropped.increment();
        }
    }

    /**
     * Sends the aggregated counters, gauges, timings and coalesced alerts now, on the calling
     * thread. The sender thread does this every second; services only need it
     * at shutdown, tests use it to avoid waiting.
     */
    public synchronized void flush() {
        try {
            counters.forEach((name, a) -> send(COUNT, name, a.sum(), null));
            gauges.forEach((name, g) -> send(GAUGE, name, g.get(), null));
            timings.forEach((name, h) -> {
                Histogram s = h.snapshotAndReset();
                if (s.count() > 0) {
                    Map<String, Object> v = new LinkedHashMap<>();
                    v.put("n", s.count());
                    v.put("p50", s.percentile(50));
                    v.put("p95", s.percentile(95));
                    v.put("p99", s.percentile(99));
                    send(TIMING, name, v, null);
                }
            });
            // collected under the lock, sent outside it, so alertCoalesced() callers never wait for the network
            List<String[]> due = new ArrayList<>();
            synchronized (repeats) {
                long now = System.nanoTime();
                repeats.forEach((name, r) -> {
                    if (r.pending > 0 && repeatCap.tryTake(now)) {
                        due.add(new String[] {name, clean("x" + r.pending + " " + r.last)});
                        r.pending = 0;
                        r.sent = true;
                        r.lastSent = now;
                    }
                });
            }
            due.forEach(a -> send(ALERT, a[0], 1L, a[1], true));
            // last, so the figure includes drops of this flush; crypto may only use names under "crypto."
            send(COUNT, MetricCollector.UNTRUSTED_PROC.equals(proc) ? proc + "." + DROPPED : DROPPED, dropped.sum(),
                    null);
        } catch (RuntimeException e) {
            dropped.increment();
        }
    }

    /** Number of samples, alerts and datagrams given up so far (bad name, caps reached, send failure). */
    public long dropped() {
        return dropped.sum();
    }

    /** Sends a last report, then stops the sender thread and closes the socket. Safe to call twice. */
    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        sender.interrupt();
        try {
            sender.join(1000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        for (String[] a = alerts.poll(); a != null; a = alerts.poll()) {
            send(ALERT, a[0], 1L, a[1], a[2] != null); // alerts raised just before shutdown still go out
        }
        flush();
        if (socket != null) {
            socket.close();
        }
    }

    /** True for names of 1 to 64 characters from {@code a-z A-Z 0-9 . _ -}. */
    static boolean validName(String name) {
        if (name == null || name.isEmpty() || name.length() > MAX_NAME) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
                    || c == '.' || c == '_' || c == '-')) {
                return false;
            }
        }
        return true;
    }

    /** Builds one authenticated datagram that is not a coalesced alert. */
    static byte[] encode(String proc, byte[] key, String kind, String name, Object value, String detail,
            long ts, long ctr) {
        return encode(proc, key, kind, name, value, detail, ts, ctr, false);
    }

    /**
     * Builds one authenticated datagram. {@code detail} is added only when it
     * is not null, {@code "coalesced":true} only when asked for.
     * Package-visible so the tests can craft forgeries.
     */
    static byte[] encode(String proc, byte[] key, String kind, String name, Object value, String detail,
            long ts, long ctr, boolean coalesced) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("proc", proc);
        m.put("kind", kind);
        m.put("name", name);
        m.put("value", value);
        if (detail != null) {
            m.put("detail", detail);
        }
        if (coalesced) {
            m.put("coalesced", true);
        }
        m.put("ts", ts);
        m.put("ctr", ctr);
        m.put("mac", Crypto.b64(Crypto.hmacSha256(key, Json.canonical(m))));
        return Json.write(m).getBytes(StandardCharsets.UTF_8);
    }

    /** Adds a name to one of the aggregate maps unless it is invalid or the map is full. */
    private synchronized <V> V register(Map<String, V> map, String name, int cap, Supplier<V> make) {
        V existing = map.get(name);
        if (existing != null) {
            return existing;
        }
        if (!validName(name) || map.size() >= cap) {
            dropped.increment();
            return null;
        }
        V made = make.get();
        map.put(name, made);
        return made;
    }

    /**
     * Makes a detail safe to send, store and display: never null, at most
     * 200 characters without cutting a surrogate pair in half, and every
     * control, format (zero-width, bidi override), line-separator or lone
     * surrogate character replaced by '?'. Used on both ends of the channel.
     */
    static String clean(String detail) {
        if (detail == null) {
            return "";
        }
        int end = Math.min(detail.length(), MAX_DETAIL);
        if (end < detail.length() && Character.isHighSurrogate(detail.charAt(end - 1))) {
            end--;
        }
        String cut = detail.substring(0, end);
        StringBuilder sb = new StringBuilder(end);
        for (int i = 0; i < end;) {
            int cp = cut.codePointAt(i);
            i += Character.charCount(cp);
            int type = Character.getType(cp);
            boolean unsafe = Character.isISOControl(cp) || type == Character.FORMAT || type == Character.SURROGATE
                    || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR;
            sb.appendCodePoint(unsafe ? '?' : cp);
        }
        return sb.toString();
    }

    /** Signs and sends one datagram; failures are counted, never reported to the caller. */
    private void send(String kind, String name, Object value, String detail) {
        send(kind, name, value, detail, false);
    }

    /** As above; {@code coalesced} marks an alert that came through {@link #alertCoalesced}. */
    private synchronized void send(String kind, String name, Object value, String detail, boolean coalesced) {
        try {
            byte[] d = encode(proc, key, kind, name, value, detail, System.currentTimeMillis(), ++ctr, coalesced);
            if (socket == null || d.length > MAX_DATAGRAM) {
                dropped.increment();
                return;
            }
            socket.send(new DatagramPacket(d, d.length, monitor));
        } catch (IOException | RuntimeException e) {
            dropped.increment();
        }
    }

    /** Sender thread: forwards alerts as they come and flushes the aggregates once a second. */
    private void sendLoop() {
        long nextFlush = System.nanoTime() + FLUSH_NANOS;
        while (!closed) {
            try {
                long wait = nextFlush - System.nanoTime();
                if (wait <= 0) {
                    flush();
                    nextFlush = System.nanoTime() + FLUSH_NANOS;
                    continue;
                }
                String[] alert = alerts.poll(wait, TimeUnit.NANOSECONDS);
                if (alert != null) {
                    send(ALERT, alert[0], 1L, alert[1], alert[2] != null);
                }
            } catch (InterruptedException e) {
                return;
            } catch (RuntimeException e) {
                dropped.increment(); // keep the thread alive whatever happens
            }
        }
    }
}
