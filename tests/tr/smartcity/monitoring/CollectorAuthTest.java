package tr.smartcity.monitoring;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.function.BooleanSupplier;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Tests the authenticated metrics path over loopback UDP: what the collector
 * accepts, every reason it drops a datagram, and that an emitter never slows
 * or breaks its service when the monitor is away.
 */
public final class CollectorAuthTest implements Suite {
    private static final byte[] CITY_KEY = "city-metrics-key-0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final byte[] BANK_KEY = "bank-metrics-key-0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final byte[] CRYPTO_KEY = "cryp-metrics-key-0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final InetAddress LO = InetAddress.getLoopbackAddress();

    private InetAddress lo2;

    @Override
    public void run(T t) throws Exception {
        lo2 = InetAddress.getByAddress(new byte[] {127, 0, 0, 2});

        t.test("valid datagrams are counted and shown per process", () -> {
            MetricCollector c = started();
            MetricEmitter e = new MetricEmitter("city", CITY_KEY, new InetSocketAddress(LO, c.port()));
            try {
                for (int i = 0; i < 3; i++) {
                    e.count("cmd.ok");
                }
                e.count("cmd.bytes", 500);
                e.gauge("queue.depth", 7);
                for (long v = 1; v <= 100; v++) {
                    e.timing("cmd.latency", v * 100);
                }
                e.alert("alert.replay", "nonce seen twice");
                e.flush();
                await(() -> c.current().accepted() >= 6);
                MetricCollector.Snapshot s = c.current();
                MetricCollector.ProcView city = s.proc("city");
                T.eq(3L, city.counters().get("cmd.ok"));
                T.eq(500L, city.counters().get("cmd.bytes"));
                T.eq(7L, city.gauges().get("queue.depth"));
                MetricCollector.Timing lat = city.timings().get("cmd.latency");
                T.eq(100L, lat.count());
                T.check(Math.abs(lat.p50() - 5000) <= 300 && Math.abs(lat.p95() - 9500) <= 500
                        && lat.p99() >= lat.p95(), "percentiles travel: " + lat);
                T.check(city.trusted() && city.lastSeen() > 0, "city is trusted and has been seen");
                T.eq(0L, s.proc("banking").lastSeen());
                T.eq(1, s.alerts().size());
                T.eq("nonce seen twice", s.alerts().get(0).detail());
                T.check(s.alerts().get(0).trusted(), "alert from a trusted process");
                T.eq(0L, s.rejectedTotal());
                T.eq(0L, e.dropped());
            } finally {
                e.close();
                c.stop();
            }
        });
        t.test("the periodic sender delivers without an explicit flush", () -> {
            MetricCollector c = started();
            MetricEmitter e = new MetricEmitter("banking", BANK_KEY, new InetSocketAddress(LO, c.port()), LO);
            try {
                e.count("pay.ok");
                await(() -> c.current().proc("banking").counters().containsKey("pay.ok"));
                T.eq(1L, c.current().proc("banking").counters().get("pay.ok"));
            } finally {
                e.close();
                c.stop();
            }
        });
        t.test("forged or tampered MAC is dropped", () -> {
            MetricCollector c = started();
            try (DatagramSocket s = new DatagramSocket(new InetSocketAddress(LO, 0))) {
                long now = System.currentTimeMillis();
                send(s, c, MetricEmitter.encode("city", BANK_KEY, "COUNT", "cmd.ok", 999L, null, now, 1));
                String good = new String(MetricEmitter.encode("city", CITY_KEY, "COUNT", "cmd.ok", 5L, null, now, 2),
                        StandardCharsets.UTF_8);
                send(s, c, good.replace("\"value\":5", "\"value\":5000").getBytes(StandardCharsets.UTF_8));
                send(s, c, good.replaceAll("\"mac\":\"[^\"]*\"", "\"mac\":\"@@not base64@@\"")
                        .getBytes(StandardCharsets.UTF_8));
                await(() -> c.current().rejectedTotal() >= 3);
                MetricCollector.Snapshot snap = c.current();
                T.eq(3L, snap.rejected().get("mac"));
                T.eq(0L, snap.accepted());
                T.check(snap.proc("city").counters().isEmpty(), "nothing stored");
                T.eq(3L, snap.proc("monitor").counters().get("monitor.rejected"));
                T.eq(3L, snap.proc("monitor").counters().get("monitor.rejected.mac"));
            } finally {
                c.stop();
            }
        });
        t.test("replayed or older counter is dropped", () -> {
            MetricCollector c = started();
            try (DatagramSocket s = new DatagramSocket(new InetSocketAddress(LO, 0))) {
                long now = System.currentTimeMillis();
                byte[] d10 = MetricEmitter.encode("city", CITY_KEY, "COUNT", "cmd.ok", 5L, null, now, 10);
                send(s, c, d10);
                send(s, c, d10);
                send(s, c, MetricEmitter.encode("city", CITY_KEY, "COUNT", "cmd.ok", 77L, null, now, 9));
                send(s, c, MetricEmitter.encode("city", CITY_KEY, "COUNT", "cmd.ok", 6L, null, now, 11));
                // counters are per process: banking may start from 1
                send(s, c, MetricEmitter.encode("banking", BANK_KEY, "COUNT", "pay.ok", 1L, null, now, 1));
                await(() -> c.current().accepted() + c.current().rejectedTotal() >= 5);
                MetricCollector.Snapshot snap = c.current();
                T.eq(2L, snap.rejected().get("replay"));
                T.eq(3L, snap.accepted());
                T.eq(6L, snap.proc("city").counters().get("cmd.ok"));
            } finally {
                c.stop();
            }
        });
        t.test("crypto claiming to be city is dropped (source address is bound to the process)", () -> {
            MetricCollector c = started();
            try (DatagramSocket fromCrypto = new DatagramSocket(new InetSocketAddress(lo2, 0))) {
                long now = System.currentTimeMillis();
                send(fromCrypto, c, MetricEmitter.encode("city", CRYPTO_KEY, "COUNT", "cmd.ok", 1L, null, now, 1));
                // even with a stolen city key the wrong address gives it away
                send(fromCrypto, c, MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.x", 1L, "fake", now, 2));
                await(() -> c.current().rejectedTotal() >= 2);
                MetricCollector.Snapshot snap = c.current();
                T.eq(2L, snap.rejected().get("source"));
                T.eq(0L, snap.accepted());
                T.check(snap.alerts().isEmpty(), "no forged alert shown");
            } finally {
                c.stop();
            }
        });
        t.test("crypto sending city.alert is dropped; its own names are kept but flagged untrusted", () -> {
            MetricCollector c = started();
            MetricEmitter e = new MetricEmitter("crypto", CRYPTO_KEY, new InetSocketAddress(LO, c.port()), lo2);
            try {
                e.alert("city.alert", "all charging stations on fire");
                e.count("city.cmd.ok");
                e.count("crypto.quotes");
                e.alert("crypto.alert", "provider slow");
                e.flush();
                await(() -> c.current().accepted() + c.current().rejectedTotal() >= 5);
                MetricCollector.Snapshot snap = c.current();
                T.eq(2L, snap.rejected().get("name"));
                T.eq(3L, snap.accepted());
                T.check(!snap.proc("crypto").trusted(), "crypto is untrusted");
                T.eq(Map.of("crypto.quotes", 1L, "crypto.emitter.dropped", 0L), snap.proc("crypto").counters());
                T.eq(1, snap.alerts().size());
                T.eq("crypto.alert", snap.alerts().get(0).name());
                T.check(!snap.alerts().get(0).trusted(), "alert is flagged untrusted");
            } finally {
                e.close();
                c.stop();
            }
        });
        t.test("a 2000-byte datagram is dropped, also when it is otherwise valid", () -> {
            MetricCollector c = started();
            try (DatagramSocket s = new DatagramSocket(new InetSocketAddress(LO, 0))) {
                long now = System.currentTimeMillis();
                send(s, c, new byte[2000]);
                byte[] big = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.x", 1L, "x".repeat(1700), now, 1);
                T.check(big.length > 1024 && big.length < 2048, "test datagram size " + big.length);
                send(s, c, big);
                send(s, c, new byte[9000]);
                await(() -> c.current().rejectedTotal() >= 3);
                T.eq(3L, c.current().rejected().get("oversize"));
                T.eq(0L, c.current().accepted());
            } finally {
                c.stop();
            }
        });
        t.test("malformed, unknown-process, unknown-address and stale datagrams are dropped", () -> {
            MetricCollector c = started();
            try (DatagramSocket s = new DatagramSocket(new InetSocketAddress(LO, 0));
                    DatagramSocket stranger = new DatagramSocket(
                            new InetSocketAddress(InetAddress.getByAddress(new byte[] {127, 0, 0, 3}), 0))) {
                long now = System.currentTimeMillis();
                send(s, c, "not json at all".getBytes(StandardCharsets.UTF_8));
                send(s, c, "{\"proc\":\"city\"}".getBytes(StandardCharsets.UTF_8));
                send(s, c, "[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]".getBytes(StandardCharsets.UTF_8));
                send(s, c, MetricEmitter.encode("city", CITY_KEY, "DELETE", "cmd.ok", 1L, null, now, 1));
                send(s, c, MetricEmitter.encode("city", CITY_KEY, "COUNT", "bad name!", 1L, null, now, 2));
                send(s, c, MetricEmitter.encode("city", CITY_KEY, "COUNT", "cmd.ok", "many", null, now, 3));
                send(s, c, MetricEmitter.encode("city", CITY_KEY, "TIMING", "cmd.latency", 5L, null, now, 4));
                send(s, c, MetricEmitter.encode("ghost", CITY_KEY, "COUNT", "cmd.ok", 1L, null, now, 5));
                send(s, c, MetricEmitter.encode("city", CITY_KEY, "COUNT", "cmd.ok", 1L, null, now - 60_000, 6));
                send(stranger, c, MetricEmitter.encode("city", CITY_KEY, "COUNT", "cmd.ok", 1L, null, now, 7));
                await(() -> c.current().rejectedTotal() >= 10);
                MetricCollector.Snapshot snap = c.current();
                T.eq(Map.of("malformed", 7L, "unknown_proc", 1L, "stale", 1L, "source", 1L), snap.rejected());
                T.eq(0L, snap.accepted());
                // the rejected datagrams did not burn counter values: 1 is still acceptable
                send(s, c, MetricEmitter.encode("city", CITY_KEY, "COUNT", "cmd.ok", 1L, null, now, 1));
                await(() -> c.current().accepted() >= 1);
            } finally {
                c.stop();
            }
        });
        t.test("more than 50 metric datagrams a second from one process are dropped", () -> {
            MetricCollector c = collector();
            long now = 1_000_000L;
            for (int i = 1; i <= 120; i++) {
                byte[] d = MetricEmitter.encode("city", CITY_KEY, "GAUGE", "queue.depth", (long) i, null, now, i);
                c.handle(d, d.length, LO, now);
            }
            // a flood from the city address must not silence crypto on another address
            byte[] other = MetricEmitter.encode("crypto", CRYPTO_KEY, "COUNT", "crypto.quotes", 1L, null, now, 1);
            c.handle(other, other.length, lo2, now);
            MetricCollector.Snapshot snap = c.current(now);
            T.eq(51L, snap.accepted());
            T.eq(70L, snap.rejected().get("rate"));
            T.eq(50L, snap.proc("city").gauges().get("queue.depth"));
            byte[] later = MetricEmitter.encode("city", CITY_KEY, "GAUGE", "queue.depth", 3L, null, now + 1000, 500);
            c.handle(later, later.length, LO, now + 1000);
            T.eq(3L, c.current(now + 1000).proc("city").gauges().get("queue.depth"));
        });
        t.test("throughput per second is derived from successive counter reports", () -> {
            MetricCollector c = collector();
            long now = 5_000_000L;
            byte[] a = MetricEmitter.encode("banking", BANK_KEY, "COUNT", "pay.ok", 100L, null, now, 1);
            byte[] b = MetricEmitter.encode("banking", BANK_KEY, "COUNT", "pay.ok", 250L, null, now + 1000, 2);
            c.handle(a, a.length, LO, now);
            T.eq(0.0, c.current(now).proc("banking").rates().get("pay.ok"));
            c.handle(b, b.length, LO, now + 1000);
            T.eq(150.0, c.current(now + 1000).proc("banking").rates().get("pay.ok"));
            T.eq(now + 1000, c.current(now + 1000).proc("banking").lastSeen());
            T.eq(0.0, c.current(now + 20_000).proc("banking").rates().get("pay.ok")); // silent process: no rate
            // a restarted process reports a smaller total: the rate must not go negative
            byte[] r = MetricEmitter.encode("banking", BANK_KEY, "COUNT", "pay.ok", 4L, null, now + 2000, 3);
            c.handle(r, r.length, LO, now + 2000);
            T.eq(0.0, c.current(now + 2000).proc("banking").rates().get("pay.ok"));
        });
        t.test("only the last 50 genuine alerts of a process are kept, details capped, and the snapshot is immutable", () -> {
            MetricCollector c = collector();
            long now = 9_000_000L;
            for (int i = 1; i <= 250; i++) {
                long at = now + i * 100L;
                byte[] d = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.replay", 1L,
                        "#" + i + " " + "y".repeat(300), at, i);
                c.handle(d, d.length, LO, at);
            }
            MetricCollector.Snapshot snap = c.current(now + 25_000);
            T.eq(50, snap.alerts().size());
            T.check(snap.alerts().get(0).detail().startsWith("#201 "), "oldest kept is #201");
            T.check(snap.alerts().get(49).detail().startsWith("#250 "), "newest is #250");
            T.eq(200, snap.alerts().get(0).detail().length());
            T.eq(now + 20_100, snap.alerts().get(0).time());
            T.check(!snap.alerts().get(0).coalesced(), "genuine alert");
            T.throwsEx(UnsupportedOperationException.class, () -> snap.alerts().clear());
            T.throwsEx(UnsupportedOperationException.class, () -> snap.procs().clear());
            T.throwsEx(UnsupportedOperationException.class, () -> snap.rejected().put("x", 1L));
            T.throwsEx(UnsupportedOperationException.class, () -> snap.proc("city").counters().put("x", 1L));
        });
        t.test("a process cannot make the collector store names without bound", () -> {
            MetricCollector c = collector();
            long now = 1_000_000L;
            for (int i = 1; i <= 300; i++) {
                long at = now + i * 100L;
                byte[] d = MetricEmitter.encode("city", CITY_KEY, "COUNT", "name." + i, 1L, null, at, i);
                c.handle(d, d.length, LO, at);
            }
            MetricCollector.Snapshot snap = c.current(now);
            T.eq(MetricCollector.MAX_NAMES, snap.proc("city").counters().size());
            T.eq((long) (300 - MetricCollector.MAX_NAMES), snap.rejected().get("limit"));
        });
        t.test("with the monitor port closed, 100 000 count() calls return in under 1 s and nothing throws", () -> {
            int closedPort;
            try (DatagramSocket probe = new DatagramSocket(new InetSocketAddress(LO, 0))) {
                closedPort = probe.getLocalPort();
            }
            MetricEmitter e = new MetricEmitter("city", CITY_KEY, new InetSocketAddress(LO, closedPort));
            try {
                long start = System.nanoTime();
                for (int i = 0; i < 100_000; i++) {
                    e.count("cmd.ok");
                }
                long tookMs = (System.nanoTime() - start) / 1_000_000;
                T.check(tookMs < 1000, "100 000 count() calls took " + tookMs + " ms");
                for (int i = 0; i < 1000; i++) {
                    e.timing("cmd.latency", i);
                    e.gauge("queue.depth", i);
                    e.alert("alert.busy", "monitor is away");
                }
                e.flush();
                e.flush();
            } finally {
                e.close();
            }
            e.count("cmd.ok"); // harmless after close
            e.alert("alert.busy", "after close");
            e.flush();
        });
        t.test("emitter swallows bad input and unusable addresses", () -> {
            MetricEmitter e = new MetricEmitter("city", CITY_KEY, InetSocketAddress.createUnresolved("no.such.host", 9700));
            e.count(null);
            e.count("bad name!");
            e.timing(null, 5);
            e.gauge("", 1);
            e.alert(null, null);
            e.alert("alert.x", null);
            e.count("cmd.ok");
            for (int i = 0; i < 1000; i++) {
                e.count("flood." + i); // attacker-derived names must not grow memory or traffic
            }
            e.flush();
            T.check(e.dropped() >= 5 + 1000 - MetricEmitter.MAX_COUNTERS, "drops are counted: " + e.dropped());
            e.close();
            e.close();
            MetricEmitter unbound = new MetricEmitter("city", CITY_KEY, new InetSocketAddress(LO, 9),
                    InetAddress.getByAddress(new byte[] {(byte) 192, 0, 2, 1})); // not a local address
            unbound.count("cmd.ok");
            unbound.alert("alert.x", "y");
            unbound.flush();
            unbound.close();
        });
        t.test("an alert storm is capped at about 10 a second at the source", () -> {
            MetricCollector c = started();
            MetricEmitter e = new MetricEmitter("city", CITY_KEY, new InetSocketAddress(LO, c.port()));
            try {
                for (int i = 0; i < 5000; i++) {
                    e.alert("alert.replay", "attack " + i + " \u0001 line\nbreak " + "z".repeat(400));
                }
                await(() -> c.current().alerts().size() >= 10);
                Thread.sleep(150);
                MetricCollector.Snapshot snap = c.current();
                T.check(snap.alerts().size() <= 14, "alerts through: " + snap.alerts().size());
                T.eq(0L, snap.rejectedTotal());
                T.check(snap.alerts().get(0).detail().startsWith("attack 0 ? line?break zzz"), "control characters replaced");
                T.eq(200, snap.alerts().get(0).detail().length());
                T.check(e.dropped() >= 4980, "the rest is counted as dropped");
            } finally {
                e.close();
                c.stop();
            }
        });
        t.test("a spoofed unauthenticated flood from a service's address does not silence that service", () -> {
            MetricCollector c = collector();
            long now = 2_000_000L;
            for (int i = 1; i <= 1000; i++) {
                byte[] forged = MetricEmitter.encode("city", BANK_KEY, "ALERT", "alert.fake", 1L, "spoofed", now, i);
                c.handle(forged, forged.length, LO, now);
            }
            byte[] real = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.replay", 1L, "authentic", now, 1);
            byte[] gauge = MetricEmitter.encode("city", CITY_KEY, "GAUGE", "queue.depth", 9L, null, now, 2);
            c.handle(real, real.length, LO, now);
            // replaying authentic datagrams must not use up the budget either
            for (int i = 0; i < 500; i++) {
                c.handle(real, real.length, LO, now);
            }
            c.handle(gauge, gauge.length, LO, now);
            MetricCollector.Snapshot snap = c.current(now);
            T.eq(Map.of("mac", 1000L, "replay", 500L), snap.rejected());
            T.eq(2L, snap.accepted());
            T.eq(1, snap.alerts().size());
            T.eq("authentic", snap.alerts().get(0).detail());
            T.eq(9L, snap.proc("city").gauges().get("queue.depth"));
        });
        t.test("a flood from an unknown address or from crypto's address leaves city's datagrams accepted", () -> {
            MetricCollector c = collector();
            long now = 3_000_000L;
            InetAddress unknown = InetAddress.getByAddress(new byte[] {127, 0, 0, 3});
            byte[] junk = "{\"proc\":\"city\",\"mac\":\"AAAA\"}".getBytes(StandardCharsets.UTF_8);
            byte[] huge = new byte[1500];
            for (int i = 0; i < 20_000; i++) {
                c.handle(junk, junk.length, unknown, now); // unknown source: costs no budget
                c.handle(huge, huge.length, LO, now); // oversize: costs no budget either
            }
            for (int i = 0; i < MetricCollector.MAX_PREAUTH_PER_SOURCE + 3000; i++) {
                c.handle(junk, junk.length, lo2, now); // crypto's address claiming to be city
            }
            byte[] real = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.replay", 1L, "authentic", now, 1);
            byte[] bank = MetricEmitter.encode("banking", BANK_KEY, "COUNT", "pay.ok", 1L, null, now, 1);
            byte[] cry = MetricEmitter.encode("crypto", CRYPTO_KEY, "COUNT", "crypto.quotes", 1L, null, now, 1);
            c.handle(real, real.length, LO, now);
            c.handle(bank, bank.length, LO, now);
            c.handle(cry, cry.length, lo2, now); // crypto's own address is the one that is exhausted
            MetricCollector.Snapshot snap = c.current(now);
            T.eq(2L, snap.accepted());
            T.eq("authentic", snap.alerts().get(0).detail());
            T.eq(Map.of("source", 20_000L + MetricCollector.MAX_PREAUTH_PER_SOURCE, "oversize", 20_000L,
                    "flood", 3001L), snap.rejected());
            c.handle(cry, cry.length, lo2, now + 1000);
            T.eq(3L, c.current(now + 1000).accepted());
        });
        t.test("500 coalesced rejection alerts from city do not evict a genuine city alert", () -> {
            MetricCollector c = collector();
            long now = 8_000_000L;
            byte[] genuine = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.audit", 1L, "chain broken", now, 1);
            c.handle(genuine, genuine.length, LO, now);
            for (int i = 1; i <= 500; i++) {
                long at = now + i * 100L;
                byte[] d = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.replay_nonce", 1L, "x9 n" + i, at,
                        1 + i, true);
                c.handle(d, d.length, LO, at);
            }
            long end = now + 50_000;
            MetricCollector.Snapshot snap = c.current(end);
            T.eq(1 + MetricCollector.MAX_ALERTS_PER_KIND, snap.alerts().size());
            T.eq("chain broken", snap.alerts().get(0).detail());
            T.check(!snap.alerts().get(0).coalesced() && snap.alerts().get(1).coalesced(), "kinds are told apart");
            T.eq("x9 n451", snap.alerts().get(1).detail());
            // the flag is covered by the MAC: stripping it is a forgery, and it must be exactly true
            String flagged = new String(MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.replay_nonce", 1L,
                    "promote me", end, 9000, true), StandardCharsets.UTF_8);
            byte[] stripped = flagged.replace("\"coalesced\":true,", "").getBytes(StandardCharsets.UTF_8);
            T.check(stripped.length < flagged.length(), "flag present in the datagram");
            c.handle(stripped, stripped.length, LO, end);
            T.eq(1L, c.current(end).rejected().get("mac"));
        });
        t.test("1000 crypto alerts do not remove any city alert from the snapshot", () -> {
            MetricCollector c = collector();
            long now = 10_000_000L;
            for (int i = 1; i <= 30; i++) {
                byte[] d = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.audit", 1L, "city " + i, now + i * 100L, i);
                c.handle(d, d.length, LO, now + i * 100L);
            }
            for (int i = 1; i <= 1000; i++) {
                long at = now + 4000 + i * 60L;
                byte[] d = MetricEmitter.encode("crypto", CRYPTO_KEY, "ALERT", "crypto.alert", 1L, "noise", at, 2L * i);
                byte[] r = MetricEmitter.encode("crypto", CRYPTO_KEY, "ALERT", "crypto.reject", 1L, "noise", at,
                        2L * i + 1, true);
                c.handle(d, d.length, lo2, at);
                c.handle(r, r.length, lo2, at);
            }
            MetricCollector.Snapshot snap = c.current(now + 70_000);
            T.eq(30L, snap.alerts().stream().filter(a -> a.proc().equals("city")).count());
            T.eq(30 + MetricCollector.MAX_ALERTS_PER_PROC, snap.alerts().size());
            T.eq("city 1", snap.alerts().get(0).detail());
        });
        t.test("crypto flooding alerts cannot evict a city alert and is rate limited on its own", () -> {
            MetricCollector c = collector();
            long now = 4_000_000L;
            byte[] city = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.bad_signature", 1L, "real one", now, 1);
            c.handle(city, city.length, LO, now);
            for (int i = 1; i <= 2000; i++) {
                long at = now + i * 5L; // 200 alerts a second for 10 s
                byte[] d = MetricEmitter.encode("crypto", CRYPTO_KEY, "ALERT", "crypto.alert", 1L, "noise " + i, at, 2L * i);
                c.handle(d, d.length, lo2, at);
                // crypto's alert flood must not cost it (or anyone) the metric budget
                byte[] g = MetricEmitter.encode("crypto", CRYPTO_KEY, "GAUGE", "crypto.depth", (long) i, null, at, 2L * i + 1);
                if (i % 100 == 0) {
                    c.handle(g, g.length, lo2, at);
                }
            }
            MetricCollector.Snapshot snap = c.current(now + 10_000);
            T.check(snap.rejected().get("alert_rate") >= 1700, "most of the flood is dropped: " + snap.rejected());
            T.eq(null, snap.rejected().get("rate"));
            T.eq(MetricCollector.MAX_ALERTS_PER_KIND + 1, snap.alerts().size());
            T.eq("real one", snap.alerts().get(0).detail());
            T.check(snap.alerts().get(0).trusted() && !snap.alerts().get(1).trusted(), "trust flags kept");
            T.eq(2000L, snap.proc("crypto").gauges().get("crypto.depth"));
        });
        t.test("alerts of all processes are merged by time, none cut across processes", () -> {
            MetricCollector c = collector();
            long now = 6_000_000L;
            for (int i = 1; i <= 150; i++) {
                long at = now + i * 100L;
                byte[] a = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.a", 1L, "city " + i, at, i);
                byte[] b = MetricEmitter.encode("banking", BANK_KEY, "ALERT", "alert.b", 1L, "bank " + i, at + 1, i);
                byte[] x = MetricEmitter.encode("crypto", CRYPTO_KEY, "ALERT", "crypto.c", 1L, "cry " + i, at + 2, i);
                c.handle(a, a.length, LO, at);
                c.handle(b, b.length, LO, at + 1);
                c.handle(x, x.length, lo2, at + 2);
            }
            java.util.List<MetricCollector.Alert> alerts = c.current(now + 20_000).alerts();
            T.eq(150, alerts.size());
            for (int i = 1; i < alerts.size(); i++) {
                T.check(alerts.get(i - 1).time() <= alerts.get(i).time(), "oldest first");
            }
            T.eq("cry 150", alerts.get(149).detail());
            T.eq("city 101", alerts.get(0).detail());
        });
        t.test("control and format characters and a split surrogate pair in a detail are sanitised", () -> {
            MetricCollector c = collector();
            long now = 7_000_000L;
            String evil = "a\u0001b‮c​d e\u007Ff⁦g";
            String detail = evil + "p".repeat(199 - evil.length()) + "😀tail";
            byte[] d = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.x", 1L, detail, now, 1);
            c.handle(d, d.length, LO, now);
            byte[] ok = MetricEmitter.encode("city", CITY_KEY, "ALERT", "alert.x", 1L, "çarşı 😀", now, 2);
            c.handle(ok, ok.length, LO, now);
            MetricCollector.Snapshot snap = c.current(now);
            String stored = snap.alerts().get(0).detail();
            T.check(stored.startsWith("a?b?c?d?e?f?gppp"), "sanitised: " + stored.substring(0, 20));
            T.eq(199, stored.length());
            T.check(!Character.isSurrogate(stored.charAt(198)), "no half pair at the end");
            T.eq("çarşı 😀", snap.alerts().get(1).detail());
            T.eq("", MetricEmitter.clean(null));
            T.eq("x?y", MetricEmitter.clean("x\uDC00y"));
        });
        t.test("1000 rejections in a second are coalesced and still let a kind=ALERT event through", () -> {
            MetricCollector c = started();
            MetricEmitter e = new MetricEmitter("city", CITY_KEY, new InetSocketAddress(LO, c.port()));
            AlertObserver observer = new AlertObserver(e);
            try {
                for (int i = 1; i <= 1000; i++) {
                    observer.onEvent(SecurityEvent.rejected("city", tr.smartcity.gateway.Reason.REPLAY_NONCE, "nonce " + i));
                }
                observer.onEvent(SecurityEvent.of("city", SecurityEvent.ALERT, "audit chain broken"));
                e.flush();
                await(() -> coalescedTotal(c.current()) >= 1000);
                await(() -> c.current().alerts().stream().anyMatch(a -> a.detail().equals("audit chain broken")));
                MetricCollector.Snapshot snap = c.current();
                T.eq(1000L, coalescedTotal(snap));
                T.check(snap.alerts().size() <= 4, "a handful of datagrams, not a thousand: " + snap.alerts().size());
                T.check(snap.alerts().stream().anyMatch(a -> a.detail().endsWith(" nonce 1000")), "last detail kept");
                T.check(snap.alerts().stream().allMatch(
                        a -> a.coalesced() == a.name().equals("alert.replay_nonce")), "coalesced flag travels");
                T.eq(0L, snap.rejectedTotal());
                T.eq(0L, e.dropped());
            } finally {
                e.close();
                c.stop();
            }
        });
        t.test("a flood of distinct coalesced names is bounded and genuine alerts keep their own budget", () -> {
            MetricCollector c = started();
            MetricEmitter e = new MetricEmitter("city", CITY_KEY, new InetSocketAddress(LO, c.port()));
            try {
                for (int i = 0; i < 5000; i++) {
                    e.alertCoalesced("alert.r" + (i % 500), "x");
                }
                e.alertCoalesced(null, null);
                e.alert("alert.audit", "genuine");
                await(() -> c.current().alerts().stream().anyMatch(a -> a.detail().equals("genuine")));
                Thread.sleep(100);
                T.check(c.current().alerts().size() <= 1 + 2 * MetricEmitter.MAX_REPEAT_NAMES,
                        "bounded: " + c.current().alerts().size());
                T.eq(0L, c.current().rejectedTotal());
            } finally {
                e.close();
                c.stop();
            }
        });
        t.test("the emitter reports its dropped count to the monitor", () -> {
            MetricCollector c = started();
            MetricEmitter e = new MetricEmitter("city", CITY_KEY, new InetSocketAddress(LO, c.port()));
            try {
                e.count("bad name!");
                e.gauge(null, 1);
                e.alert("", "x");
                e.flush();
                await(() -> c.current().proc("city").counters().containsKey("emitter.dropped"));
                T.eq(3L, c.current().proc("city").counters().get("emitter.dropped"));
                T.eq(3L, e.dropped());
            } finally {
                e.close();
                c.stop();
            }
        });
        t.test("stop closes the socket and can be repeated", () -> {
            MetricCollector c = started();
            int port = c.port();
            T.check(port > 0, "bound to a real port");
            c.stop();
            c.stop();
            try (DatagramSocket reuse = new DatagramSocket(new InetSocketAddress(LO, port))) {
                T.eq(port, reuse.getLocalPort());
            }
        });
    }

    private MetricCollector collector() {
        return new MetricCollector(new InetSocketAddress(LO, 0),
                Map.of("city", CITY_KEY, "banking", BANK_KEY, "crypto", CRYPTO_KEY),
                Map.of("city", LO, "banking", LO, "crypto", lo2));
    }

    private MetricCollector started() throws Exception {
        MetricCollector c = collector();
        c.start();
        return c;
    }

    private static void send(DatagramSocket from, MetricCollector to, byte[] data) throws Exception {
        from.send(new DatagramPacket(data, data.length, LO, to.port()));
    }

    /** Sum of the xN counts carried by coalesced rejection alerts. */
    private static long coalescedTotal(MetricCollector.Snapshot snap) {
        long total = 0;
        for (MetricCollector.Alert a : snap.alerts()) {
            if (a.name().equals("alert.replay_nonce")) {
                total += Long.parseLong(a.detail().substring(1, a.detail().indexOf(' ')));
            }
        }
        return total;
    }

    /** Polls until the condition holds; fails after three seconds. */
    static void await(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + 3_000_000_000L;
        while (!condition.getAsBoolean()) {
            T.check(System.nanoTime() < deadline, "condition not reached within 3 s");
            Thread.sleep(5);
        }
    }
}
