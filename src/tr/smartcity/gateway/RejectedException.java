package tr.smartcity.gateway;

/** Thrown when a command fails a security check; carries the reason for the refusal. */
public final class RejectedException extends Exception {
    private static final long serialVersionUID = 1L;

    private final Reason reason;

    /** Rejection with the reason name as its message. */
    public RejectedException(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }

    /** Rejection with extra detail for logs; the detail is not meant for the remote caller. */
    public RejectedException(Reason reason, String detail) {
        super(reason.name() + ": " + detail);
        this.reason = reason;
    }

    /** The check that failed. */
    public Reason reason() {
        return reason;
    }
}
