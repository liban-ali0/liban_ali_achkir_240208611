package tr.smartcity.city;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;

/**
 * Simulated smart-meter and grid readings for one grid segment. Readings are
 * pseudo-random around a base load but deterministic: the same segment and
 * second always give the same values, so tests and repeated probes agree.
 * Stateless, hence safe to share between threads.
 */
public final class TelemetrySource {
    /** The grid segments, north first. */
    public static final List<String> SEGMENTS = List.of("grid-north", "grid-south");
    /** Largest distance of a load reading from the segment's base load, in kW. */
    public static final long JITTER_KW = 250;

    private static final Map<String, Long> BASE_LOAD_KW = Map.of("grid-north", 4200L, "grid-south", 3600L);

    /** Returns the base load of a segment in kW; throws IllegalArgumentException for an unknown segment. */
    public static long baseLoadKw(String segment) {
        Long base = segment == null ? null : BASE_LOAD_KW.get(segment);
        if (base == null) {
            throw new IllegalArgumentException("unknown grid segment: " + segment);
        }
        return base;
    }

    /**
     * Returns the readings of a segment at {@code nowMs}: load, voltage and
     * frequency, plus the number of throttled meters supplied by the caller.
     * All values are strings or integers, so the map goes straight into Json.
     * Throws IllegalArgumentException for an unknown segment.
     */
    public Map<String, Object> read(String segment, int throttledMeters, long nowMs) {
        long base = baseLoadKw(segment);
        SplittableRandom rnd = new SplittableRandom(segment.hashCode() * 31L + nowMs / 1000);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("segment", segment);
        m.put("ts", nowMs);
        m.put("loadKw", base + rnd.nextLong(-JITTER_KW, JITTER_KW + 1));
        m.put("voltageV", 230 + rnd.nextLong(-5, 6));
        m.put("frequencyMhz", 50_000 + rnd.nextLong(-50, 51));
        m.put("throttledMeters", (long) throttledMeters);
        return m;
    }
}
