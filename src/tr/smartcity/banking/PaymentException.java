package tr.smartcity.banking;

/**
 * A payment request that was refused before any command was sent. It carries
 * the HTTP status and the short error code the API returns; neither ever
 * contains SQL text or internal detail.
 */
public final class PaymentException extends Exception {
    private static final long serialVersionUID = 1L;

    private final int status;
    private final String code;

    /** Creates a refusal with its HTTP status (4xx or 5xx) and error code. */
    public PaymentException(int status, String code) {
        super(code);
        this.status = status;
        this.code = code;
    }

    /** The HTTP status to answer with. */
    public int status() {
        return status;
    }

    /** The error code for the JSON body, such as {@code insufficient_funds}. */
    public String code() {
        return code;
    }
}
