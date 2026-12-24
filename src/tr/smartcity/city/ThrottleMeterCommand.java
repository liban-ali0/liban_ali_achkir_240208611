package tr.smartcity.city;

/** Command pattern: ConcreteCommand. Limits a smart meter to a percentage (0..100) of its supply. Receiver: {@link CityController}. */
public record ThrottleMeterCommand(String target, int percent) implements ActuationCommand {
    /** The envelope type {@code THROTTLE_METER}. */
    @Override
    public String type() {
        return "THROTTLE_METER";
    }

    /** Limits a smart meter to a percentage (0..100) of its supply. */
    @Override
    public String execute(CityController c) {
        return c.throttleMeter(target, percent);
    }
}
