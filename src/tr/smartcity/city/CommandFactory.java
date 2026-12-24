package tr.smartcity.city;

import tr.smartcity.common.Envelope;
import tr.smartcity.gateway.Reason;
import tr.smartcity.gateway.RejectedException;

/**
 * Command pattern: builds the ConcreteCommand for a verified envelope (a
 * simple factory, so invokers never name the concrete classes).
 *
 * <p>Design choice: the target is validated here, at creation. A command that
 * this factory returns names an existing device of the right kind with
 * parameters in range, so its {@code execute} cannot fail on bad input and
 * needs no checked exception. Everything else is refused as
 * {@code BAD_INPUT} before any device is touched. {@code GET_TELEMETRY} and
 * {@code QUERY_OUTCOME} are read-only requests, not actuation commands, and
 * are refused here too; the processors answer them directly.
 */
public final class CommandFactory {
    private CommandFactory() {
    }

    /**
     * Returns the command for the envelope's type, target and parameters.
     * Throws RejectedException(BAD_INPUT) for an unknown type, an unknown
     * target or one of the wrong kind, and a missing or out-of-range
     * parameter. Extra parameters such as {@code paymentId} are ignored.
     */
    public static ActuationCommand from(Envelope e) throws RejectedException {
        return switch (e.type()) {
            case "UNLOCK_CHARGER" -> new UnlockChargerCommand(target(e, "charger-"));
            case "OPEN_TRANSIT_GATE" -> new OpenTransitGateCommand(target(e, "gate-"));
            case "THROTTLE_METER" -> new ThrottleMeterCommand(target(e, "meter-"), percent(e));
            case "TOGGLE_STREETLIGHT" -> new ToggleStreetlightCommand(target(e, "light-"), on(e));
            case "EMERGENCY_OVERRIDE" -> new EmergencyOverrideCommand(target(e, "corridor-"));
            default -> throw new RejectedException(Reason.BAD_INPUT, "not an actuation command: " + e.type());
        };
    }

    /** The target, provided it is an existing device whose id has the prefix of the expected kind. */
    private static String target(Envelope e, String prefix) throws RejectedException {
        String id = e.target();
        if (id == null || !id.startsWith(prefix) || !CityController.getInstance().hasDevice(id)) {
            throw new RejectedException(Reason.BAD_INPUT, "no such " + prefix + "device: " + id);
        }
        return id;
    }

    /** The integer parameter {@code percent}, 0..100. */
    private static int percent(Envelope e) throws RejectedException {
        Object v = e.params().get("percent");
        if ((v instanceof Long || v instanceof Integer) && ((Number) v).longValue() >= 0
                && ((Number) v).longValue() <= 100) {
            return ((Number) v).intValue();
        }
        throw new RejectedException(Reason.BAD_INPUT, "percent must be an integer 0..100");
    }

    /** The boolean parameter {@code on}. */
    private static boolean on(Envelope e) throws RejectedException {
        if (e.params().get("on") instanceof Boolean b) {
            return b;
        }
        throw new RejectedException(Reason.BAD_INPUT, "on must be true or false");
    }
}
