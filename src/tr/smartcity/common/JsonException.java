package tr.smartcity.common;

/** Thrown when text is not acceptable JSON or a message lacks the expected shape. */
public final class JsonException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** Creates the exception with a description of what was wrong. */
    public JsonException(String message) {
        super(message);
    }
}
