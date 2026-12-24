package tr.smartcity.city;

/** Command pattern: ConcreteCommand. Unlocks an EV charger after a payment. Receiver: {@link CityController}. */
public record UnlockChargerCommand(String target) implements ActuationCommand {
    /** The envelope type {@code UNLOCK_CHARGER}. */
    @Override
    public String type() {
        return "UNLOCK_CHARGER";
    }

    /** Unlocks an EV charger after a payment. */
    @Override
    public String execute(CityController c) {
        return c.unlockCharger(target);
    }
}
