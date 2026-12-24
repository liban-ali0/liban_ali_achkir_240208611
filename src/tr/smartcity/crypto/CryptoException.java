package tr.smartcity.crypto;

/**
 * The only failure a crypto payment call can end in. It carries a fixed code
 * and a short detail written by this package, never text from the provider.
 */
public final class CryptoException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** Why a crypto call failed. */
    public enum Code {
        /** The caller's own arguments were invalid; nothing was sent. */
        BAD_REQUEST,
        /** The other side answered with something that failed validation. */
        BAD_REPLY,
        /** The other side answered with a well-formed refusal. */
        REMOTE_ERROR,
        /** No answer within the time limit. */
        TIMEOUT,
        /** The link could not be set up or was closed (refused, handshake rejected, EOF). */
        UNAVAILABLE,
        /** The circuit breaker is open; nothing was sent. */
        OPEN
    }

    private final Code code;

    /** Creates a failure with a code and a short, trusted detail. */
    public CryptoException(Code code, String detail) {
        super(code + ": " + detail);
        this.code = code;
    }

    /** The failure code. */
    public Code code() {
        return code;
    }
}
