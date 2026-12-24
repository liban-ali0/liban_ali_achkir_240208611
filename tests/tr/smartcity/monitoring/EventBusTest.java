package tr.smartcity.monitoring;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import tr.smartcity.gateway.Reason;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests the Observer pattern classes: the event bus (subject) and the metrics and alert observers. */
public final class EventBusTest implements Suite {
    @Override
    public void run(T t) {
        t.test("events reach every subscriber, in order, on the dispatcher thread", () -> {
            try (SecurityEventBus bus = new SecurityEventBus()) {
                List<String> a = new CopyOnWriteArrayList<>();
                List<String> threads = new CopyOnWriteArrayList<>();
                CountDownLatch done = new CountDownLatch(6);
                bus.subscribe(e -> {
                    a.add(e.detail());
                    threads.add(Thread.currentThread().getName());
                    done.countDown();
                });
                bus.subscribe(e -> done.countDown());
                for (int i = 0; i < 3; i++) {
                    T.check(bus.publish(SecurityEvent.rejected("city", Reason.REPLAY_NONCE, "n" + i)), "queued");
                }
                T.check(done.await(2, TimeUnit.SECONDS), "all deliveries made");
                T.eq(List.of("n0", "n1", "n2"), a);
                T.check(!threads.contains(Thread.currentThread().getName()), "not the publisher's thread");
            }
        });
        t.test("a throwing observer does not affect the others or later events", () -> {
            try (SecurityEventBus bus = new SecurityEventBus()) {
                CountDownLatch done = new CountDownLatch(2);
                bus.subscribe(e -> {
                    throw new IllegalStateException("broken observer");
                });
                bus.subscribe(e -> done.countDown());
                bus.publish(SecurityEvent.of("city", "STARTED", "one"));
                bus.publish(SecurityEvent.of("city", "STARTED", "two"));
                T.check(done.await(2, TimeUnit.SECONDS), "second observer saw both events");
                T.eq(2L, bus.observerErrors());
            }
        });
        t.test("unsubscribe stops delivery; duplicate subscribe is ignored", () -> {
            try (SecurityEventBus bus = new SecurityEventBus()) {
                List<String> seen = new CopyOnWriteArrayList<>();
                SecurityEventObserver o = e -> seen.add(e.detail());
                bus.subscribe(o);
                bus.subscribe(o);
                publishAndWait(bus, SecurityEvent.of("city", "X", "first"));
                bus.unsubscribe(o);
                publishAndWait(bus, SecurityEvent.of("city", "X", "second"));
                T.eq(List.of("first"), seen);
            }
        });
        t.test("a full queue drops and counts instead of blocking the publisher", () -> {
            try (SecurityEventBus bus = new SecurityEventBus(4)) {
                CountDownLatch entered = new CountDownLatch(1);
                CountDownLatch release = new CountDownLatch(1);
                CountDownLatch delivered = new CountDownLatch(5);
                bus.subscribe(e -> {
                    entered.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    }
                    delivered.countDown();
                });
                bus.publish(SecurityEvent.of("city", "X", "held"));
                T.check(entered.await(2, TimeUnit.SECONDS), "dispatcher is stuck in the observer");
                long start = System.nanoTime();
                int accepted = 0;
                for (int i = 0; i < 1000; i++) {
                    accepted += bus.publish(SecurityEvent.of("city", "X", "flood")) ? 1 : 0;
                }
                T.check(System.nanoTime() - start < 500_000_000L, "publishing never waits");
                T.eq(4, accepted);
                T.eq(996L, bus.dropped());
                release.countDown();
                T.check(delivered.await(2, TimeUnit.SECONDS), "queued events are delivered afterwards");
            }
        });
        t.test("close delivers what is queued, then refuses new events", () -> {
            SecurityEventBus bus = new SecurityEventBus();
            List<String> seen = new CopyOnWriteArrayList<>();
            bus.subscribe(e -> seen.add(e.detail()));
            for (int i = 0; i < 50; i++) {
                bus.publish(SecurityEvent.of("city", "X", "e" + i));
            }
            bus.close();
            T.eq(50, seen.size());
            T.check(!bus.publish(SecurityEvent.of("city", "X", "late")), "closed bus refuses");
            bus.close(); // idempotent
            T.check(SecurityEventBus.getDefault() == SecurityEventBus.getDefault(), "one default bus");
        });
        t.test("SecurityEvent allows a null reason and fills in defaults", () -> {
            SecurityEvent e = SecurityEvent.of("bank", "LOGIN_FAILED", null);
            T.eq(null, e.reason());
            T.eq("", e.detail());
            T.check(Math.abs(e.ts() - System.currentTimeMillis()) < 5000, "timestamp is now");
            SecurityEvent r = SecurityEvent.rejected("city", Reason.BAD_SIGNATURE, "kid=7");
            T.eq(SecurityEvent.REJECTED, r.kind());
            T.eq(Reason.BAD_SIGNATURE, r.reason());
            T.throwsEx(NullPointerException.class, () -> new SecurityEvent(null, "X", null, "", 1));
            T.throwsEx(NullPointerException.class, () -> new SecurityEvent("city", null, null, "", 1));
        });
        t.test("MetricsObserver counts per reason and per kind", () -> {
            MetricsObserver m = new MetricsObserver(null);
            m.onEvent(SecurityEvent.rejected("city", Reason.REPLAY_NONCE, "a"));
            m.onEvent(SecurityEvent.rejected("city", Reason.REPLAY_NONCE, "b"));
            m.onEvent(SecurityEvent.rejected("city", Reason.BUSY, "c"));
            m.onEvent(SecurityEvent.of("city", "Key Rotated!", "d"));
            T.eq(2L, m.count(Reason.REPLAY_NONCE));
            T.eq(1L, m.count(Reason.BUSY));
            T.eq(0L, m.count(Reason.BAD_TOKEN));
            T.eq(Map.of("reject.replay_nonce", 2L, "reject.busy", 1L, "event.key_rotated_", 1L), m.counts());
        });
        t.test("bus to observers to emitter to collector, end to end", () -> {
            InetAddress lo = InetAddress.getLoopbackAddress();
            byte[] key = "0123456789abcdef0123456789abcdef".getBytes();
            MetricCollector collector = new MetricCollector(new InetSocketAddress(lo, 0),
                    Map.of("city", key), Map.of("city", lo));
            collector.start();
            MetricEmitter emitter = new MetricEmitter("city", key, new InetSocketAddress(lo, collector.port()));
            try (SecurityEventBus bus = new SecurityEventBus()) {
                bus.subscribe(new MetricsObserver(emitter));
                bus.subscribe(new AlertObserver(emitter));
                bus.publish(SecurityEvent.rejected("city", Reason.BAD_SIGNATURE, "forged command from 10.0.0.9"));
                bus.publish(SecurityEvent.rejected("city", Reason.BAD_SIGNATURE, "again"));
                bus.publish(SecurityEvent.of("city", "STARTED", "not an alert"));
                bus.publish(SecurityEvent.of("city", SecurityEvent.ALERT, "audit chain broken"));
                publishAndWait(bus, SecurityEvent.of("city", "X", "marker"));
                emitter.flush();
                CollectorAuthTest.await(() -> collector.current().accepted() >= 8);
                MetricCollector.Snapshot s = collector.current();
                T.eq(2L, s.proc("city").counters().get("reject.bad_signature"));
                T.eq(1L, s.proc("city").counters().get("event.started"));
                T.eq(3, s.alerts().size());
                List<String> shown = s.alerts().stream().map(a -> a.name() + "|" + a.detail()).sorted().toList();
                T.eq(List.of("alert.alert|audit chain broken", "alert.bad_signature|x1 again",
                        "alert.bad_signature|x1 forged command from 10.0.0.9"), shown);
                T.eq(0L, s.rejectedTotal());
            } finally {
                emitter.close();
                collector.stop();
            }
        });
    }

    /** Publishes an event and waits until a temporary observer has seen it, so earlier events are done too. */
    private static void publishAndWait(SecurityEventBus bus, SecurityEvent event) throws InterruptedException {
        CountDownLatch seen = new CountDownLatch(1);
        SecurityEventObserver probe = e -> {
            if (e == event) {
                seen.countDown();
            }
        };
        bus.subscribe(probe);
        bus.publish(event);
        T.check(seen.await(2, TimeUnit.SECONDS), "event delivered");
        bus.unsubscribe(probe);
    }
}
