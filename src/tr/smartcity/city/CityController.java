package tr.smartcity.city;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * The one controller of the simulated city devices.
 *
 * <p>Singleton pattern: the single instance, reached through
 * {@link #getInstance()}. Command pattern: the Receiver, on which every
 * {@link ActuationCommand} acts.
 *
 * <p>Thread safety: the device table is built once and never changes. Each
 * device is its own lock, held only for the state change or read of that
 * device; no method holds two device locks at once, so there is no lock order
 * to get wrong and a slow caller on one device never delays another.
 */
public final class CityController {
    /** How long an emergency override keeps a corridor green and its gates open. */
    public static final long OVERRIDE_HOLD_MS = 60_000;

    private static final String CORRIDORS = "abcd";
    private static final int GATES = 10;
    private static final int METERS = 100;

    /** What a device is; decides which commands may address it. */
    private enum Kind { CHARGER, GATE, METER, LIGHT, CORRIDOR, GRID }

    /** One simulated device; its monitor is the device lock and guards every mutable field. */
    private static final class Device {
        final Kind kind;
        boolean on;       // charger unlocked, gate open, light on
        int percent;      // meter supply limit, 100 = not throttled
        long holdUntil;   // corridor or gate: end of an emergency hold, epoch ms
        long actuations;  // commands applied to this device

        Device(Kind kind) {
            this.kind = kind;
            reset();
        }

        void reset() {
            on = false;
            percent = 100;
            holdUntil = 0;
            actuations = 0;
        }
    }

    /** Initialization-on-demand holder: the JVM creates the instance once, lazily and thread-safely. */
    private static final class Holder {
        static final CityController INSTANCE = new CityController();
    }

    private final Map<String, Device> devices;
    private final TelemetrySource telemetry = new TelemetrySource();
    private volatile LongSupplier clock = System::currentTimeMillis;

    private CityController() {
        Map<String, Device> m = new LinkedHashMap<>();
        seed(m, Kind.CHARGER, "charger-", 2, 20);
        seed(m, Kind.GATE, "gate-", 2, GATES);
        seed(m, Kind.METER, "meter-", 3, METERS);
        seed(m, Kind.LIGHT, "light-", 2, 50);
        for (char c : CORRIDORS.toCharArray()) {
            m.put("corridor-" + c, new Device(Kind.CORRIDOR));
        }
        for (String segment : TelemetrySource.SEGMENTS) {
            m.put(segment, new Device(Kind.GRID));
        }
        devices = Collections.unmodifiableMap(m);
    }

    private static void seed(Map<String, Device> m, Kind kind, String prefix, int digits, int count) {
        for (int i = 1; i <= count; i++) {
            m.put(deviceId(prefix, digits, i), new Device(kind));
        }
    }

    /**
     * The id of device {@code n} of a kind: the prefix and the number padded
     * with zeros to {@code digits} places, e.g. {@code charger-07}. Always
     * ASCII digits: {@code String.format("%02d")} would use the digits of the
     * host's default locale (Arabic-Indic on an ar-SA host), and no id a
     * client sends would match the table.
     */
    static String deviceId(String prefix, int digits, int n) {
        String number = Integer.toString(n);
        return prefix + "0".repeat(Math.max(0, digits - number.length())) + number;
    }

    /** Returns the single controller instance. */
    public static CityController getInstance() {
        return Holder.INSTANCE;
    }

    /** Unlocks an EV charger and returns its new state; throws IllegalArgumentException for an unknown charger. */
    public String unlockCharger(String id) {
        Device d = device(id, Kind.CHARGER);
        synchronized (d) {
            d.on = true;
            d.actuations++;
        }
        return id + " UNLOCKED";
    }

    /** Opens a transit gate and returns its new state; throws IllegalArgumentException for an unknown gate. */
    public String openGate(String id) {
        Device d = device(id, Kind.GATE);
        synchronized (d) {
            d.on = true;
            d.actuations++;
        }
        return id + " OPEN";
    }

    /**
     * Limits a smart meter to {@code percent} of its supply (100 lifts the
     * limit) and returns its new state; throws IllegalArgumentException for an
     * unknown meter or a percent outside 0..100.
     */
    public String throttleMeter(String id, int percent) {
        Device d = device(id, Kind.METER);
        if (percent < 0 || percent > 100) {
            throw new IllegalArgumentException("percent must be 0..100");
        }
        synchronized (d) {
            d.percent = percent;
            d.actuations++;
        }
        return id + " LIMIT_" + percent;
    }

    /** Switches a streetlight and returns its new state; throws IllegalArgumentException for an unknown light. */
    public String setStreetlight(String id, boolean on) {
        Device d = device(id, Kind.LIGHT);
        synchronized (d) {
            d.on = on;
            d.actuations++;
        }
        return id + (on ? " ON" : " OFF");
    }

    /**
     * Sets the corridor's signals to priority green and holds its gates open
     * for {@link #OVERRIDE_HOLD_MS}. Only an expiry time is stored (no timer
     * thread); a hold is over once the clock passes it. A repeated override
     * extends the hold. Throws IllegalArgumentException for an unknown corridor.
     */
    public String emergencyOverride(String corridor) {
        return emergencyOverride(corridor, corridorGates(corridor));
    }

    /**
     * The override for a corridor with the given gates; separate so that a
     * test can name a gate that does not exist. Every device is looked up and
     * checked before any state changes, so an override is applied to the
     * corridor and all its gates or, if one of them is missing, to nothing:
     * IllegalStateException then, because the gate list comes from this class
     * and not from the caller. After the checks nothing can fail.
     */
    String emergencyOverride(String corridor, List<String> gateIds) {
        Device c = device(corridor, Kind.CORRIDOR);
        List<Device> gates = new ArrayList<>();
        for (String id : gateIds) {
            Device g = devices.get(id);
            if (g == null || g.kind != Kind.GATE) {
                throw new IllegalStateException("gate " + id + " of " + corridor + " is not in the device table");
            }
            gates.add(g);
        }
        long until = clock.getAsLong() + OVERRIDE_HOLD_MS;
        synchronized (c) {
            c.holdUntil = Math.max(c.holdUntil, until);
            c.actuations++;
        }
        for (Device g : gates) {
            synchronized (g) {
                g.holdUntil = Math.max(g.holdUntil, until);
            }
        }
        return corridor + " PRIORITY_GREEN until " + until;
    }

    /**
     * Returns the current readings of a grid segment ({@code grid-north} or
     * {@code grid-south}) as a map that Json can write; throws
     * IllegalArgumentException for anything else.
     */
    public Map<String, Object> telemetry(String segment) {
        device(segment, Kind.GRID);
        boolean north = segment.equals(TelemetrySource.SEGMENTS.get(0));
        int first = north ? 1 : METERS / 2 + 1;
        int throttled = 0;
        for (int i = first; i < first + METERS / 2; i++) {
            Device m = devices.get(deviceId("meter-", 3, i));
            synchronized (m) {
                if (m.percent < 100) {
                    throttled++;
                }
            }
        }
        return telemetry.read(segment, throttled, clock.getAsLong());
    }

    /** Returns the gates on a corridor (gates are dealt to corridors a..d in turn); throws for an unknown corridor. */
    public List<String> corridorGates(String corridor) {
        device(corridor, Kind.CORRIDOR);
        int offset = CORRIDORS.indexOf(corridor.charAt(corridor.length() - 1));
        List<String> gates = new ArrayList<>();
        for (int i = offset + 1; i <= GATES; i += CORRIDORS.length()) {
            gates.add(deviceId("gate-", 2, i));
        }
        return gates;
    }

    /** True if a device (or grid segment) with this id exists. */
    public boolean hasDevice(String id) {
        return id != null && devices.containsKey(id);
    }

    /** Returns the ids of all devices, in seeding order. */
    public Set<String> deviceIds() {
        return devices.keySet();
    }

    /**
     * Returns the device's current state: LOCKED/UNLOCKED, CLOSED/OPEN/HELD_OPEN,
     * LIMIT_n, OFF/ON, NORMAL/PRIORITY_GREEN or ONLINE. Throws
     * IllegalArgumentException for an unknown device.
     */
    public String deviceState(String id) {
        Device d = device(id, null);
        long now = clock.getAsLong();
        synchronized (d) {
            boolean held = now < d.holdUntil;
            return switch (d.kind) {
                case CHARGER -> d.on ? "UNLOCKED" : "LOCKED";
                case GATE -> held ? "HELD_OPEN" : d.on ? "OPEN" : "CLOSED";
                case METER -> "LIMIT_" + d.percent;
                case LIGHT -> d.on ? "ON" : "OFF";
                case CORRIDOR -> held ? "PRIORITY_GREEN" : "NORMAL";
                case GRID -> "ONLINE";
            };
        }
    }

    /** Returns how many commands have been applied to the device; throws for an unknown device. */
    public long actuations(String id) {
        Device d = device(id, null);
        synchronized (d) {
            return d.actuations;
        }
    }

    /** Returns when the device's emergency hold ends in epoch ms, 0 if it never had one; throws for an unknown device. */
    public long holdUntil(String id) {
        Device d = device(id, null);
        synchronized (d) {
            return d.holdUntil;
        }
    }

    /**
     * TEST SUPPORT ONLY: puts every device back in its seeded state and
     * restores the wall clock, so that test suites sharing the singleton do
     * not leak state into each other. Never called by a running service.
     */
    public void resetForTests() {
        clock = System::currentTimeMillis;
        for (Device d : devices.values()) {
            synchronized (d) {
                d.reset();
            }
        }
    }

    /** TEST SUPPORT ONLY: replaces the clock used for hold expiry and telemetry. */
    void setClockForTests(LongSupplier clock) {
        this.clock = clock;
    }

    /** Looks a device up and checks its kind (null = any); the single place that rejects unknown ids. */
    private Device device(String id, Kind kind) {
        Device d = id == null ? null : devices.get(id);
        if (d == null || (kind != null && d.kind != kind)) {
            // Locale.ROOT: with the default locale a Turkish host would turn LIGHT into "lıght" (dotless i).
            String what = kind == null ? "device" : kind.name().toLowerCase(Locale.ROOT);
            throw new IllegalArgumentException("unknown " + what + ": " + id);
        }
        return d;
    }
}
