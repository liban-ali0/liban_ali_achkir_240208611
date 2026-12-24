package tr.smartcity.city;

/** Command pattern: ConcreteCommand. Switches a streetlight on or off. Receiver: {@link CityController}. */
public record ToggleStreetlightCommand(String target, boolean on) implements ActuationCommand {
    /** The envelope type {@code TOGGLE_STREETLIGHT}. */
    @Override
    public String type() {
        return "TOGGLE_STREETLIGHT";
    }

    /** Switches a streetlight on or off. */
    @Override
    public String execute(CityController c) {
        return c.setStreetlight(target, on);
    }
}
