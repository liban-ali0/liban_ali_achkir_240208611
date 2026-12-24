package tr.smartcity.city;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicLong;

import tr.smartcity.common.Json;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests the CityController singleton: seeding, per-device state changes, concurrency, override, telemetry. */
public final class CityControllerTest implements Suite {

    /** Returns the state of every device, for before/after comparison. */
    static Map<String, String> snapshot(CityController c) {
        Map<String, String> m = new TreeMap<>();
        for (String id : c.deviceIds()) {
            m.put(id, c.deviceState(id));
        }
        return m;
    }

    /** Returns the ids of the devices whose state differs between two snapshots. */
    static Set<String> changed(Map<String, String> before, Map<String, String> after) {
        Set<String> ids = new HashSet<>();
        for (Map.Entry<String, String> e : before.entrySet()) {
            if (!e.getValue().equals(after.get(e.getKey()))) {
                ids.add(e.getKey());
            }
        }
        return ids;
    }

    /** Starts n threads that all begin the body at the same moment, and waits for them. */
    private static void together(int n, T.ThrowingRunnable body) throws Exception {
        CountDownLatch ready = new CountDownLatch(n);
        CountDownLatch go = new CountDownLatch(1);
        List<Throwable> errors = new ArrayList<>();
        Thread[] threads = new Thread[n];
        for (int i = 0; i < n; i++) {
            threads[i] = new Thread(() -> {
                ready.countDown();
                try {
                    go.await();
                    body.run();
                } catch (Throwable e) {
                    synchronized (errors) {
                        errors.add(e);
                    }
                }
            });
            threads[i].start();
        }
        ready.await();
        go.countDown();
        for (Thread th : threads) {
            th.join();
        }
        T.check(errors.isEmpty(), "worker threads failed: " + errors);
    }

    @Override
    public void run(T t) throws Exception {
        CityController c = CityController.getInstance();

        t.test("getInstance returns the same object on 16 threads", () -> {
            Set<CityController> seen = ConcurrentHashMap.newKeySet();
            together(16, () -> seen.add(CityController.getInstance()));
            T.eq(1, seen.size());
            T.check(seen.contains(c), "threads saw a different instance");
        });

        t.test("seeded devices exist with their initial state", () -> {
            c.resetForTests();
            T.eq(20 + 10 + 100 + 50 + 4 + 2, c.deviceIds().size());
            for (String id : List.of("charger-01", "charger-20", "gate-01", "gate-10", "meter-001", "meter-100",
                    "light-01", "light-50", "corridor-a", "corridor-d", "grid-north", "grid-south")) {
                T.check(c.hasDevice(id), id + " should exist");
            }
            for (String id : List.of("charger-00", "charger-21", "gate-11", "meter-101", "meter-01", "light-51",
                    "corridor-e", "grid-east", "", "charger-1")) {
                T.check(!c.hasDevice(id), id + " should not exist");
            }
            T.eq("LOCKED", c.deviceState("charger-01"));
            T.eq("CLOSED", c.deviceState("gate-01"));
            T.eq("LIMIT_100", c.deviceState("meter-001"));
            T.eq("OFF", c.deviceState("light-01"));
            T.eq("NORMAL", c.deviceState("corridor-a"));
        });

        t.test("each actuation changes exactly its device", () -> {
            c.resetForTests();
            Map<String, String> s0 = snapshot(c);
            T.check(c.unlockCharger("charger-07").contains("UNLOCKED"), "description names the new state");
            Map<String, String> s1 = snapshot(c);
            T.eq(Set.of("charger-07"), changed(s0, s1));
            c.openGate("gate-03");
            Map<String, String> s2 = snapshot(c);
            T.eq(Set.of("gate-03"), changed(s1, s2));
            T.eq("OPEN", s2.get("gate-03"));
            c.throttleMeter("meter-042", 40);
            Map<String, String> s3 = snapshot(c);
            T.eq(Set.of("meter-042"), changed(s2, s3));
            T.eq("LIMIT_40", s3.get("meter-042"));
            c.setStreetlight("light-09", true);
            Map<String, String> s4 = snapshot(c);
            T.eq(Set.of("light-09"), changed(s3, s4));
            T.eq("ON", s4.get("light-09"));
            c.setStreetlight("light-09", false);
            T.eq("OFF", c.deviceState("light-09"));
            T.eq(2L, c.actuations("light-09"));
            T.eq(0L, c.actuations("light-10"));
        });

        t.test("unknown device, wrong device kind and bad percent throw IllegalArgumentException", () -> {
            c.resetForTests();
            Map<String, String> before = snapshot(c);
            T.throwsEx(IllegalArgumentException.class, () -> c.unlockCharger("charger-99"));
            T.throwsEx(IllegalArgumentException.class, () -> c.unlockCharger("gate-01"));
            T.throwsEx(IllegalArgumentException.class, () -> c.openGate("charger-01"));
            T.throwsEx(IllegalArgumentException.class, () -> c.throttleMeter("light-01", 50));
            T.throwsEx(IllegalArgumentException.class, () -> c.throttleMeter("meter-001", -1));
            T.throwsEx(IllegalArgumentException.class, () -> c.throttleMeter("meter-001", 101));
            T.throwsEx(IllegalArgumentException.class, () -> c.setStreetlight("meter-001", true));
            T.throwsEx(IllegalArgumentException.class, () -> c.emergencyOverride("gate-01"));
            T.throwsEx(IllegalArgumentException.class, () -> c.emergencyOverride(null));
            T.throwsEx(IllegalArgumentException.class, () -> c.deviceState("nope"));
            T.throwsEx(IllegalArgumentException.class, () -> c.telemetry("grid-east"));
            T.throwsEx(IllegalArgumentException.class, () -> c.telemetry("meter-001"));
            T.eq(before, snapshot(c));
        });

        t.test("the rejection text for an unknown device is the same under a Turkish default locale", () -> {
            // Regression test for SpotBugs DM_CONVERT_CASE (docs/report/08-static-analysis.md, section 5).
            // In Turkish, lower-casing 'I' gives the dotless 'ı' (U+0131): "LIGHT" became "lıght".
            Locale saved = Locale.getDefault();
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            try {
                T.eq("unknown light: nope", T.throwsEx(IllegalArgumentException.class,
                        () -> c.setStreetlight("nope", true)).getMessage());
                T.eq("unknown corridor: gate-01", T.throwsEx(IllegalArgumentException.class,
                        () -> c.emergencyOverride("gate-01")).getMessage());
                T.eq("unknown charger: charger-99", T.throwsEx(IllegalArgumentException.class,
                        () -> c.unlockCharger("charger-99")).getMessage());
            } finally {
                Locale.setDefault(saved);
            }
        });

        t.test("device ids are built with ASCII digits whatever the default locale", () -> {
            // Regression test for SpotBugs FORMAT_STRING_MANIPULATION in seed(): under ar-SA,
            // String.format("charger-%02d", 1) gives Arabic-Indic digits and no id would match.
            Locale saved = Locale.getDefault();
            Locale.setDefault(Locale.forLanguageTag("ar-SA"));
            try {
                T.check(!"07".equals(String.format("%02d", 7)), "this JDK formats ar-SA numbers with ASCII digits");
                T.eq("charger-07", CityController.deviceId("charger-", 2, 7));
                T.eq("meter-100", CityController.deviceId("meter-", 3, 100));
                T.eq("meter-001", CityController.deviceId("meter-", 3, 1));
            } finally {
                Locale.setDefault(saved);
            }
        });

        t.test("1000 concurrent unlocks on 20 chargers leave consistent state", () -> {
            c.resetForTests();
            Map<String, String> before = snapshot(c);
            AtomicLong next = new AtomicLong();
            together(40, () -> {
                for (int i = 0; i < 25; i++) {
                    c.unlockCharger(String.format("charger-%02d", next.getAndIncrement() % 20 + 1));
                }
            });
            long total = 0;
            Set<String> chargers = new HashSet<>();
            for (int i = 1; i <= 20; i++) {
                String id = String.format("charger-%02d", i);
                chargers.add(id);
                T.eq("UNLOCKED", c.deviceState(id));
                T.eq(50L, c.actuations(id));
                total += c.actuations(id);
            }
            T.eq(1000L, total);
            T.eq(chargers, changed(before, snapshot(c)));
        });

        t.test("emergency override holds the corridor green and its gates open until the expiry", () -> {
            c.resetForTests();
            long[] now = {1_000_000L};
            c.setClockForTests(() -> now[0]);
            Map<String, String> before = snapshot(c);
            T.eq(List.of("gate-02", "gate-06", "gate-10"), c.corridorGates("corridor-b"));
            T.check(c.emergencyOverride("corridor-b").contains("PRIORITY_GREEN"), "description names the state");
            Map<String, String> during = snapshot(c);
            T.eq(Set.of("corridor-b", "gate-02", "gate-06", "gate-10"), changed(before, during));
            T.eq("PRIORITY_GREEN", during.get("corridor-b"));
            T.eq("HELD_OPEN", during.get("gate-06"));
            T.eq(1_000_000L + CityController.OVERRIDE_HOLD_MS, c.holdUntil("corridor-b"));
            T.eq(1_000_000L + CityController.OVERRIDE_HOLD_MS, c.holdUntil("gate-10"));
            T.eq(0L, c.holdUntil("corridor-a"));
            now[0] += CityController.OVERRIDE_HOLD_MS - 1;
            T.eq("PRIORITY_GREEN", c.deviceState("corridor-b"));
            now[0] += 1;
            T.eq(before, snapshot(c));
            // a second override extends the hold; it never shortens one
            c.emergencyOverride("corridor-b");
            now[0] += 10;
            c.emergencyOverride("corridor-b");
            T.eq(now[0] + CityController.OVERRIDE_HOLD_MS, c.holdUntil("gate-02"));
            c.resetForTests();
        });

        t.test("an override that cannot be applied to every gate changes nothing", () -> {
            c.resetForTests();
            Map<String, String> before = snapshot(c);
            T.throwsEx(IllegalStateException.class,
                    () -> c.emergencyOverride("corridor-a", List.of("gate-01", "gate-99", "gate-09")));
            T.eq(before, snapshot(c));
            T.eq(0L, c.actuations("corridor-a"));
            T.eq(0L, c.holdUntil("corridor-a"));
            T.eq(0L, c.holdUntil("gate-01"));
            // A charger is not a gate either: the kind is checked too.
            T.throwsEx(IllegalStateException.class,
                    () -> c.emergencyOverride("corridor-a", List.of("gate-01", "charger-01")));
            T.eq(before, snapshot(c));
        });

        t.test("every gate belongs to exactly one corridor", () -> {
            List<String> all = new ArrayList<>();
            for (String corridor : List.of("corridor-a", "corridor-b", "corridor-c", "corridor-d")) {
                all.addAll(c.corridorGates(corridor));
            }
            T.eq(10, all.size());
            T.eq(10, new HashSet<>(all).size());
        });

        t.test("telemetry is deterministic, near the base load and counts throttled meters per segment", () -> {
            c.resetForTests();
            c.setClockForTests(() -> 5_000_000L);
            Map<String, Object> north = c.telemetry("grid-north");
            T.eq(north, c.telemetry("grid-north"));
            T.eq("grid-north", north.get("segment"));
            T.eq(5_000_000L, north.get("ts"));
            T.eq(0L, north.get("throttledMeters"));
            long load = (Long) north.get("loadKw");
            T.check(Math.abs(load - TelemetrySource.baseLoadKw("grid-north")) <= TelemetrySource.JITTER_KW,
                    "load " + load + " too far from the base load");
            c.throttleMeter("meter-001", 30);
            c.throttleMeter("meter-050", 0);
            c.throttleMeter("meter-051", 99);
            c.throttleMeter("meter-002", 50);
            c.throttleMeter("meter-002", 100); // restored, no longer throttled
            T.eq(2L, c.telemetry("grid-north").get("throttledMeters"));
            T.eq(1L, c.telemetry("grid-south").get("throttledMeters"));
            T.eq(north, Json.parseObject(Json.write(north)));
            c.setClockForTests(() -> 5_060_000L);
            boolean varies = false;
            for (long tick = 0; tick < 20 && !varies; tick++) {
                long at = 5_060_000L + tick * 1000;
                c.setClockForTests(() -> at);
                varies = !c.telemetry("grid-north").get("loadKw").equals(north.get("loadKw"));
            }
            T.check(varies, "load never changed over 20 seconds");
            c.resetForTests();
        });

        t.test("resetForTests restores the seeded state and the real clock", () -> {
            c.setClockForTests(() -> 42L);
            c.unlockCharger("charger-01");
            c.throttleMeter("meter-001", 10);
            c.emergencyOverride("corridor-a");
            c.resetForTests();
            T.eq("LOCKED", c.deviceState("charger-01"));
            T.eq("LIMIT_100", c.deviceState("meter-001"));
            T.eq("NORMAL", c.deviceState("corridor-a"));
            T.eq(0L, c.actuations("charger-01"));
            T.eq(0L, c.holdUntil("gate-01"));
            T.check((Long) c.telemetry("grid-south").get("ts") > 1_600_000_000_000L, "clock is the wall clock again");
        });
    }
}
