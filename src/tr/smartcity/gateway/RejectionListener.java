package tr.smartcity.gateway;

import tr.smartcity.common.PeerInfo;

/**
 * Hook through which a processor reports every refused command, so that the
 * monitoring side can count and alert without the gateway knowing about it.
 * Implementations must return quickly and must not block: they run on the
 * worker thread that handles the command.
 */
@FunctionalInterface
public interface RejectionListener {
    /**
     * Called once per refused command. {@code processor} is the processor's
     * name ({@code payment} or {@code emergency}), {@code detail} a short
     * explanation for operators (never sent to the remote caller) and
     * {@code peer} the connection the command came from.
     */
    void onRejected(String processor, Reason reason, String detail, PeerInfo peer);
}
