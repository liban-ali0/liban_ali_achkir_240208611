package tr.smartcity.monitoring;

/**
 * Observer pattern, role Observer: anything that wants to react to security
 * events subscribes to a {@link SecurityEventBus} through this interface.
 */
@FunctionalInterface
public interface SecurityEventObserver {
    /** Called on the bus's dispatcher thread for every published event; should return quickly. */
    void onEvent(SecurityEvent e);
}
