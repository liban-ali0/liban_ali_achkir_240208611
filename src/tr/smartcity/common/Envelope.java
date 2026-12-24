package tr.smartcity.common;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A signed command sent by banking or emergency to the city. The signature
 * covers the canonical JSON of every field except {@code sig}; {@code ts} is
 * in epoch milliseconds, {@code nonce} is 16 random bytes in base64 and
 * {@code cap} is an encoded {@link CapabilityToken}.
 */
public record Envelope(int v, String type, String target, Map<String, Object> params, String issuer,
        String keyId, String cap, String nonce, long seq, long ts, String sig) {

    /** The only protocol version accepted. */
    public static final int VERSION = 1;

    private static final Pattern TYPE = Pattern.compile("[A-Z_]{3,32}");
    /** Shape of target, issuer and key id: nothing that could carry SQL, a path or a shell command. */
    private static final Pattern IDENT = Pattern.compile("[a-z0-9-]{1,40}");

    /** Copies the parameters so a signed envelope can no longer change. */
    public Envelope {
        params = Collections.unmodifiableMap(new LinkedHashMap<>(params));
    }

    /** Builds an envelope with a fresh nonce and signs it with the issuer's private key. */
    public static Envelope create(String type, String target, Map<String, Object> params, String issuer,
            String keyId, String cap, long seq, long ts, PrivateKey key) {
        Envelope unsigned = new Envelope(VERSION, type, target, params, issuer, keyId, cap, Crypto.newNonce(),
                seq, ts, "");
        String sig = Crypto.b64(Crypto.sign(key, unsigned.canonicalBytes()));
        return new Envelope(VERSION, type, target, params, issuer, keyId, cap, unsigned.nonce(), seq, ts, sig);
    }

    /** Returns the bytes that are signed: canonical JSON of all fields except {@code sig}. */
    public byte[] canonicalBytes() {
        Map<String, Object> m = toMap();
        m.remove("sig");
        return Json.canonical(m);
    }

    /** Returns the command id: hex SHA-256 of the canonical bytes. */
    public String cmdId() {
        return Crypto.hex(Crypto.sha256(canonicalBytes()));
    }

    /** Checks the signature against the issuer's public key; false for a null key or a malformed signature. */
    public boolean verify(PublicKey key) {
        try {
            return Crypto.verify(key, canonicalBytes(), Crypto.unb64(sig));
        } catch (IllegalArgumentException e) {
            return false; // sig is not base64
        }
    }

    /** Serialises the envelope as one line of JSON. */
    public String toJson() {
        return Json.write(toMap());
    }

    /**
     * Parses and validates an envelope. Throws JsonException on malformed
     * JSON, on missing, extra or wrongly typed fields and on identifiers that
     * do not match their strict patterns. The signature is not checked here.
     */
    public static Envelope fromJson(String json) {
        Map<String, Object> m = Json.parseObject(json);
        Json.requireKeys(m, "v", "type", "target", "params", "issuer", "keyId", "cap", "nonce", "seq", "ts", "sig");
        long v = Json.getLong(m, "v");
        if (v != VERSION) {
            throw new JsonException("unsupported envelope version " + v);
        }
        long seq = Json.getLong(m, "seq");
        long ts = Json.getLong(m, "ts");
        if (seq < 0 || ts < 0) {
            throw new JsonException("seq and ts must not be negative");
        }
        return new Envelope(VERSION, matching(m, "type", TYPE), matching(m, "target", IDENT),
                Json.getObject(m, "params"), matching(m, "issuer", IDENT), matching(m, "keyId", IDENT),
                Json.getString(m, "cap"), nonce(m), seq, ts, Json.getString(m, "sig"));
    }

    private Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("v", v);
        m.put("type", type);
        m.put("target", target);
        m.put("params", params);
        m.put("issuer", issuer);
        m.put("keyId", keyId);
        m.put("cap", cap);
        m.put("nonce", nonce);
        m.put("seq", seq);
        m.put("ts", ts);
        m.put("sig", sig);
        return m;
    }

    private static String matching(Map<String, Object> m, String key, Pattern pattern) {
        String s = Json.getString(m, key);
        if (!pattern.matcher(s).matches()) {
            throw new JsonException("field '" + key + "' has an invalid format");
        }
        return s;
    }

    /** A nonce must be exactly 16 bytes, which also bounds the memory of the replay cache. */
    private static String nonce(Map<String, Object> m) {
        String s = Json.getString(m, "nonce");
        try {
            if (Crypto.unb64(s).length == 16) {
                return s;
            }
        } catch (IllegalArgumentException e) {
            // not base64: rejected below
        }
        throw new JsonException("field 'nonce' must be 16 bytes in base64");
    }
}
