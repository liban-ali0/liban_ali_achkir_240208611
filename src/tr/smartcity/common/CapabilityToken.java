package tr.smartcity.common;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * States what one machine identity may ask the city to do. Tokens are signed
 * by the offline authority key at provisioning time, so a service cannot
 * widen its own rights. {@code subject} is the key id the token is bound to,
 * {@code exp} the expiry in epoch milliseconds, and each scope has the form
 * {@code TYPE:pattern}, where the pattern is a target name that may end in
 * {@code *} (for example {@code UNLOCK_CHARGER:charger-*}).
 */
public record CapabilityToken(String id, String subject, String role, List<String> scopes, long exp, String sig) {

    /** Copies the scopes so an issued token can no longer change. */
    public CapabilityToken {
        scopes = List.copyOf(scopes);
    }

    /** Builds a token and signs it with the authority's private key. */
    public static CapabilityToken issue(String id, String subject, String role, List<String> scopes, long exp,
            PrivateKey authority) {
        CapabilityToken unsigned = new CapabilityToken(id, subject, role, scopes, exp, "");
        String sig = Crypto.b64(Crypto.sign(authority, unsigned.canonicalBytes()));
        return new CapabilityToken(id, subject, role, scopes, exp, sig);
    }

    /**
     * Checks the signature against the authority's public key; false for a
     * null key or a malformed signature. Expiry and the subject-to-key
     * binding are checked by the caller, which knows the time and the sender.
     */
    public boolean verify(PublicKey authority) {
        try {
            return Crypto.verify(authority, canonicalBytes(), Crypto.unb64(sig));
        } catch (IllegalArgumentException e) {
            return false; // sig is not base64
        }
    }

    /**
     * Returns true if some scope grants this command type on this target.
     * The type must match exactly; a {@code *} is honoured only as the last
     * character of the target pattern, anywhere else the scope matches nothing.
     */
    public boolean permits(String type, String target) {
        if (type == null || type.isEmpty() || target == null) {
            return false;
        }
        for (String scope : scopes) {
            int colon = scope.indexOf(':');
            if (colon < 0 || !scope.substring(0, colon).equals(type)) {
                continue;
            }
            String pattern = scope.substring(colon + 1);
            int star = pattern.indexOf('*');
            if (star < 0 ? pattern.equals(target)
                    : star == pattern.length() - 1 && target.startsWith(pattern.substring(0, star))) {
                return true;
            }
        }
        return false;
    }

    /** Encodes the token as base64 of its JSON, ready for the {@code cap} field of an envelope. */
    public String encode() {
        return Crypto.b64(Json.write(toMap()).getBytes(StandardCharsets.UTF_8));
    }

    /** Decodes a token; throws JsonException if it is not base64 JSON with exactly the expected fields. */
    public static CapabilityToken decode(String encoded) {
        if (encoded == null) {
            throw new JsonException("capability token is missing");
        }
        byte[] raw;
        try {
            raw = Crypto.unb64(encoded);
        } catch (IllegalArgumentException e) {
            throw new JsonException("capability token is not base64");
        }
        Map<String, Object> m = Json.parseObject(new String(raw, StandardCharsets.UTF_8));
        Json.requireKeys(m, "id", "subject", "role", "scopes", "exp", "sig");
        List<String> scopes = new ArrayList<>();
        for (Object s : Json.getList(m, "scopes")) {
            if (!(s instanceof String scope)) {
                throw new JsonException("field 'scopes' must hold strings");
            }
            scopes.add(scope);
        }
        return new CapabilityToken(Json.getString(m, "id"), Json.getString(m, "subject"), Json.getString(m, "role"),
                scopes, Json.getLong(m, "exp"), Json.getString(m, "sig"));
    }

    /** The signed bytes: canonical JSON of all fields except {@code sig}. */
    private byte[] canonicalBytes() {
        Map<String, Object> m = toMap();
        m.remove("sig");
        return Json.canonical(m);
    }

    private Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("subject", subject);
        m.put("role", role);
        m.put("scopes", scopes);
        m.put("exp", exp);
        m.put("sig", sig);
        return m;
    }
}
