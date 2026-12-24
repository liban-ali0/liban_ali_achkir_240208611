package tr.smartcity.gateway;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import tr.smartcity.common.Crypto;
import tr.smartcity.common.Json;
import tr.smartcity.common.JsonException;

/**
 * The city's signed answer to a {@code GET_TELEMETRY} command: a receipt that
 * carries the readings instead of a payment. One line of JSON:
 * {@code {"cmdId":..,"cmdHash":..,"status":"EXECUTED","readings":{segment,ts,
 * loadKw,voltageV,frequencyMhz,throttledMeters},"auditIdx":n,"ts":..,"sig":..}}.
 * The signature is Ed25519 by the {@code city-receipt} key over the canonical
 * JSON of every field except {@code sig}, so the readings cannot be changed
 * or attached to another request. A refused request is answered with an
 * ordinary REJECTED {@link tr.smartcity.common.Receipt} instead; the two are
 * told apart by the {@code readings} field.
 */
public record TelemetryReply(String cmdId, String cmdHash, String status, Map<String, Object> readings,
        long auditIdx, long ts, String sig) {

    /** Copies the readings so a signed reply can no longer change. */
    public TelemetryReply {
        readings = Collections.unmodifiableMap(new LinkedHashMap<>(readings));
    }

    /** Builds a reply and signs it with the city's receipt key. */
    public static TelemetryReply create(String cmdId, String cmdHash, String status, Map<String, Object> readings,
            long auditIdx, long ts, PrivateKey key) {
        TelemetryReply unsigned = new TelemetryReply(cmdId, cmdHash, status, readings, auditIdx, ts, "");
        String sig = Crypto.b64(Crypto.sign(key, unsigned.canonicalBytes()));
        return new TelemetryReply(cmdId, cmdHash, status, readings, auditIdx, ts, sig);
    }

    /** Checks the signature against the city's public receipt key; false for a null key or a malformed signature. */
    public boolean verify(PublicKey key) {
        try {
            return Crypto.verify(key, canonicalBytes(), Crypto.unb64(sig));
        } catch (IllegalArgumentException | JsonException e) {
            return false; // sig is not base64, or the readings cannot be encoded
        }
    }

    /** Serialises the reply as one line of JSON. */
    public String toJson() {
        return Json.write(toMap());
    }

    /** Parses a reply; throws JsonException if it is not a telemetry reply (for example a REJECTED receipt). */
    public static TelemetryReply fromJson(String json) {
        Map<String, Object> m = Json.parseObject(json);
        Json.requireKeys(m, "cmdId", "cmdHash", "status", "readings", "auditIdx", "ts", "sig");
        return new TelemetryReply(Json.getString(m, "cmdId"), Json.getString(m, "cmdHash"),
                Json.getString(m, "status"), Json.getObject(m, "readings"), Json.getLong(m, "auditIdx"),
                Json.getLong(m, "ts"), Json.getString(m, "sig"));
    }

    private byte[] canonicalBytes() {
        Map<String, Object> m = toMap();
        m.remove("sig");
        return Json.canonical(m);
    }

    private Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("cmdId", cmdId);
        m.put("cmdHash", cmdHash);
        m.put("status", status);
        m.put("readings", readings);
        m.put("auditIdx", auditIdx);
        m.put("ts", ts);
        m.put("sig", sig);
        return m;
    }
}
