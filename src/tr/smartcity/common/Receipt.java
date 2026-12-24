package tr.smartcity.common;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The city's signed answer to one command. It binds the command id, the
 * payment and the outcome together, so the bank can prove what the city did.
 * {@code paymentId} is null for commands without a payment and {@code reason}
 * is null when there is nothing to explain; both are written as JSON null.
 */
public record Receipt(String cmdId, String paymentId, String cmdHash, String status, String reason,
        long auditIdx, long ts, String sig) {

    private static final Pattern STATUS = Pattern.compile("[A-Z_]{3,32}");

    /** Builds a receipt and signs it with the city's private key. */
    public static Receipt create(String cmdId, String paymentId, String cmdHash, String status, String reason,
            long auditIdx, long ts, PrivateKey key) {
        Receipt unsigned = new Receipt(cmdId, paymentId, cmdHash, status, reason, auditIdx, ts, "");
        String sig = Crypto.b64(Crypto.sign(key, unsigned.canonicalBytes()));
        return new Receipt(cmdId, paymentId, cmdHash, status, reason, auditIdx, ts, sig);
    }

    /** Checks the signature against the city's public key; false for a null key or a malformed signature. */
    public boolean verify(PublicKey key) {
        try {
            return Crypto.verify(key, canonicalBytes(), Crypto.unb64(sig));
        } catch (IllegalArgumentException e) {
            return false; // sig is not base64
        }
    }

    /** Serialises the receipt as one line of JSON. */
    public String toJson() {
        return Json.write(toMap());
    }

    /** Parses a receipt; throws JsonException on missing, extra or wrongly typed fields. */
    public static Receipt fromJson(String json) {
        Map<String, Object> m = Json.parseObject(json);
        Json.requireKeys(m, "cmdId", "paymentId", "cmdHash", "status", "reason", "auditIdx", "ts", "sig");
        String status = Json.getString(m, "status");
        if (!STATUS.matcher(status).matches()) {
            throw new JsonException("field 'status' has an invalid format");
        }
        return new Receipt(Json.getString(m, "cmdId"), nullable(m, "paymentId"), Json.getString(m, "cmdHash"),
                status, nullable(m, "reason"), Json.getLong(m, "auditIdx"), Json.getLong(m, "ts"),
                Json.getString(m, "sig"));
    }

    /** The signed bytes: canonical JSON of all fields except {@code sig}. */
    private byte[] canonicalBytes() {
        Map<String, Object> m = toMap();
        m.remove("sig");
        return Json.canonical(m);
    }

    private Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("cmdId", cmdId);
        m.put("paymentId", paymentId);
        m.put("cmdHash", cmdHash);
        m.put("status", status);
        m.put("reason", reason);
        m.put("auditIdx", auditIdx);
        m.put("ts", ts);
        m.put("sig", sig);
        return m;
    }

    private static String nullable(Map<String, Object> m, String key) {
        return m.get(key) == null ? null : Json.getString(m, key);
    }
}
