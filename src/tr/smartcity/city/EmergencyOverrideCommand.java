package tr.smartcity.city;

/** Command pattern: ConcreteCommand. Gives a corridor priority green and holds its gates open. Receiver: {@link CityController}. */
public record EmergencyOverrideCommand(String target) implements ActuationCommand {
    /** The envelope type {@code EMERGENCY_OVERRIDE}. */
    @Override
    public String type() {
        return "EMERGENCY_OVERRIDE";
    }

    /** Gives a corridor priority green and holds its gates open. */
    @Override
    public String execute(CityController c) {
        return c.emergencyOverride(target);
    }
}
