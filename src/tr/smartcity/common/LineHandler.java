package tr.smartcity.common;

/** Application logic behind a {@link LineServer}: one request line in, one reply line out. */
@FunctionalInterface
public interface LineHandler {
    /**
     * Handles one request line from an authenticated peer and returns the reply
     * (without newline). Returning null or throwing closes the connection.
     */
    String handle(String line, PeerInfo peer);
}
