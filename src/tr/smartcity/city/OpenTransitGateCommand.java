package tr.smartcity.city;

/** Command pattern: ConcreteCommand. Opens a transit gate after a payment. Receiver: {@link CityController}. */
public record OpenTransitGateCommand(String target) implements ActuationCommand {
    /** The envelope type {@code OPEN_TRANSIT_GATE}. */
    @Override
    public String type() {
        return "OPEN_TRANSIT_GATE";
    }

    /** Opens a transit gate after a payment. */
    @Override
    public String execute(CityController c) {
        return c.openGate(target);
    }
}
