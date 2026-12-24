package tr.smartcity.banking;

/**
 * Thrown when a login or a session check fails. It deliberately says nothing
 * about why (unknown user, wrong password, lockout, bad or expired token), so
 * a caller cannot leak that detail to a client.
 */
public final class AuthException extends Exception {
    private static final long serialVersionUID = 1L;

    /** Creates the one generic failure. */
    public AuthException() {
        super("authentication failed");
    }
}
