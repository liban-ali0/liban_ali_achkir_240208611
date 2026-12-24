package tr.smartcity.city;

/**
 * Command pattern: the Command interface. One verified request to change a
 * device, decoupled from the code that received and checked it. The Receiver
 * is {@link CityController}; the gateway's processors are the Invokers.
 */
public interface ActuationCommand {
    /** The envelope type this command was built from, e.g. {@code UNLOCK_CHARGER}. */
    String type();

    /** The id of the device (or corridor) the command acts on. */
    String target();

    /** Applies the command to the receiver and returns a short description of the new state. */
    String execute(CityController c);
}
