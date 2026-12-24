package tr.smartcity.city;

import java.util.Map;
import java.util.Set;

import tr.smartcity.common.Envelope;
import tr.smartcity.gateway.Reason;
import tr.smartcity.gateway.RejectedException;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests that CommandFactory maps envelopes to commands and rejects everything else as BAD_INPUT. */
public final class CommandFactoryTest implements Suite {

    /** An unsigned envelope; the factory looks only at type, target and params. */
    private static Envelope env(String type, String target, Map<String, Object> params) {
        return new Envelope(Envelope.VERSION, type, target, params, "banking", "banking-1", "cap", "nonce", 1, 1,
                "sig");
    }

    /** Asserts that the factory refuses the envelope as BAD_INPUT and that no device changed. */
    private static void badInput(String type, String target, Map<String, Object> params) {
        CityController c = CityController.getInstance();
        Map<String, String> before = CityControllerTest.snapshot(c);
        RejectedException e = T.throwsEx(RejectedException.class, () -> CommandFactory.from(env(type, target, params)));
        T.eq(Reason.BAD_INPUT, e.reason());
        T.eq(before, CityControllerTest.snapshot(c));
    }

    /** Builds the command, checks its type and target, executes it and returns the ids of the changed devices. */
    private static Set<String> run(String type, String target, Map<String, Object> params, Class<?> expected)
            throws RejectedException {
        CityController c = CityController.getInstance();
        ActuationCommand cmd = CommandFactory.from(env(type, target, params));
        T.eq(expected, cmd.getClass());
        T.eq(type, cmd.type());
        T.eq(target, cmd.target());
        Map<String, String> before = CityControllerTest.snapshot(c);
        String description = cmd.execute(c);
        T.check(description != null && !description.isBlank(), "execute returns a state description");
        return CityControllerTest.changed(before, CityControllerTest.snapshot(c));
    }

    @Override
    public void run(T t) throws Exception {
        CityController c = CityController.getInstance();

        t.test("every actuation type gives its command, which changes exactly its device", () -> {
            c.resetForTests();
            T.eq(Set.of("charger-07"),
                    run("UNLOCK_CHARGER", "charger-07", Map.of("paymentId", "p-1"), UnlockChargerCommand.class));
            T.eq("UNLOCKED", c.deviceState("charger-07"));
            T.eq(Set.of("gate-04"),
                    run("OPEN_TRANSIT_GATE", "gate-04", Map.of("paymentId", "p-2"), OpenTransitGateCommand.class));
            T.eq("OPEN", c.deviceState("gate-04"));
            T.eq(Set.of("meter-077"),
                    run("THROTTLE_METER", "meter-077", Map.of("percent", 25L), ThrottleMeterCommand.class));
            T.eq("LIMIT_25", c.deviceState("meter-077"));
            T.eq(Set.of("light-33"),
                    run("TOGGLE_STREETLIGHT", "light-33", Map.of("on", true), ToggleStreetlightCommand.class));
            T.eq("ON", c.deviceState("light-33"));
            T.eq(Set.of("light-33"),
                    run("TOGGLE_STREETLIGHT", "light-33", Map.of("on", false), ToggleStreetlightCommand.class));
            T.eq(Set.of("corridor-c", "gate-03", "gate-07"),
                    run("EMERGENCY_OVERRIDE", "corridor-c", Map.of(), EmergencyOverrideCommand.class));
            T.eq("PRIORITY_GREEN", c.deviceState("corridor-c"));
            c.resetForTests();
        });

        t.test("percent bounds 0 and 100 are accepted", () -> {
            c.resetForTests();
            CommandFactory.from(env("THROTTLE_METER", "meter-001", Map.of("percent", 0L))).execute(c);
            T.eq("LIMIT_0", c.deviceState("meter-001"));
            CommandFactory.from(env("THROTTLE_METER", "meter-001", Map.of("percent", 100L))).execute(c);
            T.eq("LIMIT_100", c.deviceState("meter-001"));
        });

        t.test("unknown and non-actuation types are rejected", () -> {
            c.resetForTests();
            badInput("SELF_DESTRUCT", "charger-01", Map.of());
            badInput("GET_TELEMETRY", "grid-north", Map.of());
            badInput("QUERY_OUTCOME", "charger-01", Map.of("paymentId", "p-1"));
            badInput("unlock_charger", "charger-01", Map.of());
            badInput("", "charger-01", Map.of());
        });

        t.test("bad or missing percent is rejected", () -> {
            c.resetForTests();
            badInput("THROTTLE_METER", "meter-001", Map.of("percent", -1L));
            badInput("THROTTLE_METER", "meter-001", Map.of("percent", 101L));
            badInput("THROTTLE_METER", "meter-001", Map.of("percent", Long.MAX_VALUE));
            badInput("THROTTLE_METER", "meter-001", Map.of("percent", 4294967346L)); // 50 after an int overflow
            badInput("THROTTLE_METER", "meter-001", Map.of("percent", 50.5));
            badInput("THROTTLE_METER", "meter-001", Map.of("percent", "50"));
            badInput("THROTTLE_METER", "meter-001", Map.of());
        });

        t.test("bad or missing 'on' is rejected", () -> {
            c.resetForTests();
            badInput("TOGGLE_STREETLIGHT", "light-01", Map.of());
            badInput("TOGGLE_STREETLIGHT", "light-01", Map.of("on", "true"));
            badInput("TOGGLE_STREETLIGHT", "light-01", Map.of("on", 1L));
        });

        t.test("unknown target and target of the wrong kind are rejected", () -> {
            c.resetForTests();
            badInput("UNLOCK_CHARGER", "charger-21", Map.of());
            badInput("UNLOCK_CHARGER", "gate-01", Map.of());
            badInput("OPEN_TRANSIT_GATE", "charger-01", Map.of());
            badInput("THROTTLE_METER", "light-01", Map.of("percent", 50L));
            badInput("TOGGLE_STREETLIGHT", "meter-001", Map.of("on", true));
            badInput("EMERGENCY_OVERRIDE", "gate-01", Map.of());
            badInput("EMERGENCY_OVERRIDE", "grid-north", Map.of());
        });
    }
}
