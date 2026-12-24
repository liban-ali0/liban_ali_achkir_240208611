package tr.smartcity.gateway;

/** Why the security gateway refused a command; sent back to the caller and written to the audit log. */
public enum Reason {
    BAD_SESSION, BAD_TOKEN, OUT_OF_SCOPE, BAD_SIGNATURE, STALE_TIMESTAMP,
    REPLAY_NONCE, REPLAY_SEQUENCE, BAD_INPUT, BUSY, INTERNAL
}
