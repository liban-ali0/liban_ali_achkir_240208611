package tr.smartcity.common;

import java.security.KeyPair;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests command envelopes and receipts: signing, tamper detection and strict parsing. */
public final class EnvelopeTest implements Suite {
    private static final long TS = 1798113600123L;

    /** Returns the envelope JSON with one field replaced (the signature is left as it was). */
    private static String with(Envelope e, String field, Object value) {
        Map<String, Object> m = Json.parseObject(e.toJson());
        m.put(field, value);
        return Json.write(m);
    }

    private static String without(String json, String field) {
        Map<String, Object> m = Json.parseObject(json);
        m.remove(field);
        return Json.write(m);
    }

    @Override
    public void run(T t) {
        KeyPair bank = Crypto.newEd25519();
        KeyPair city = Crypto.newEd25519();
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("paymentId", "pay-42");
        params.put("minutes", 30L);
        Envelope env = Envelope.create("UNLOCK_CHARGER", "charger-07", params, "banking", "banking-1",
                "cap-token", 18231L, TS, bank.getPrivate());

        t.test("create fills version, nonce and a signature that verifies", () -> {
            T.eq(1, env.v());
            T.eq(16, Crypto.unb64(env.nonce()).length);
            T.check(env.verify(bank.getPublic()), "signature verifies");
            T.check(!env.verify(city.getPublic()), "wrong key");
            T.check(!env.verify(null), "unknown key");
            Envelope other = Envelope.create("UNLOCK_CHARGER", "charger-07", params, "banking", "banking-1",
                    "cap-token", 18231L, TS, bank.getPrivate());
            T.check(!env.nonce().equals(other.nonce()), "fresh nonce per envelope");
        });
        t.test("JSON round trip keeps every field and the signature", () -> {
            String json = env.toJson();
            T.check(!json.contains("\n"), "single line");
            Envelope back = Envelope.fromJson(json);
            T.eq(env, back);
            T.check(back.verify(bank.getPublic()), "still verifies");
            T.eq(env.cmdId(), back.cmdId());
        });
        t.test("cmdId is the hex SHA-256 of the canonical bytes and excludes the signature", () -> {
            T.eq(Crypto.hex(Crypto.sha256(env.canonicalBytes())), env.cmdId());
            T.eq(64, env.cmdId().length());
            String canon = new String(env.canonicalBytes(), java.nio.charset.StandardCharsets.UTF_8);
            T.check(!canon.contains("\"sig\""), canon);
            T.check(canon.startsWith("{\"cap\":"), "keys sorted: " + canon);
        });
        t.test("signature fails after changing any single field", () -> {
            Map<String, Object> changes = new LinkedHashMap<>();
            changes.put("type", "OPEN_TRANSIT_GATE");
            changes.put("target", "charger-08");
            changes.put("params", Map.of("paymentId", "pay-43", "minutes", 30L));
            changes.put("issuer", "emergency");
            changes.put("keyId", "banking-2");
            changes.put("cap", "other-token");
            changes.put("nonce", Crypto.newNonce());
            changes.put("seq", 18232L);
            changes.put("ts", TS + 1);
            for (Map.Entry<String, Object> c : changes.entrySet()) {
                Envelope forged = Envelope.fromJson(with(env, c.getKey(), c.getValue()));
                T.check(!forged.verify(bank.getPublic()), "changed " + c.getKey() + " must not verify");
                T.check(!forged.cmdId().equals(env.cmdId()), "changed " + c.getKey() + " changes cmdId");
            }
            byte[] sig = Crypto.unb64(env.sig());
            sig[0] ^= 1;
            T.check(!Envelope.fromJson(with(env, "sig", Crypto.b64(sig))).verify(bank.getPublic()), "changed sig");
            T.check(!Envelope.fromJson(with(env, "sig", "not base64!")).verify(bank.getPublic()), "garbage sig");
        });
        t.test("fromJson rejects injection attempts in target", () -> {
            for (String bad : List.of("charger-07; rm -rf /", "' OR 1=1--", "", "Charger-07", "charger_07",
                    "../etc/passwd", "a".repeat(41), "charger-07\n")) {
                Envelope evil = Envelope.create("UNLOCK_CHARGER", bad, params, "banking", "banking-1",
                        "cap-token", 1L, TS, bank.getPrivate());
                T.throwsEx(JsonException.class, () -> Envelope.fromJson(evil.toJson()));
            }
        });
        t.test("fromJson rejects a type outside [A-Z_]{3,32}", () -> {
            for (String bad : List.of("unlock_charger", "AB", "A".repeat(33), "UNLOCK CHARGER", "DROP;TABLE", "")) {
                T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "type", bad)));
            }
        });
        t.test("fromJson rejects missing, extra and wrongly typed fields", () -> {
            for (String f : List.of("v", "type", "target", "params", "issuer", "keyId", "cap", "nonce", "seq",
                    "ts", "sig")) {
                T.throwsEx(JsonException.class, () -> Envelope.fromJson(without(env.toJson(), f)));
            }
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "admin", true)));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "seq", "18231")));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "seq", 1.5)));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "seq", -1L)));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "ts", "now")));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "params", "x")));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "params", List.of())));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "target", 7L)));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "v", 2L)));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "v", "1")));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "issuer", "bank; drop")));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "keyId", "../city-1")));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "nonce", "short")));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(with(env, "nonce", Crypto.b64(new byte[32]))));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson("[1,2]"));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson("not json"));
            T.throwsEx(JsonException.class, () -> Envelope.fromJson(null));
        });
        t.test("params of an envelope cannot be modified after signing", () -> {
            T.throwsEx(UnsupportedOperationException.class, () -> env.params().put("minutes", 9999L));
            params.put("minutes", 9999L);
            T.eq(30L, env.params().get("minutes"));
            T.check(env.verify(bank.getPublic()), "still verifies");
        });

        Receipt rec = Receipt.create(env.cmdId(), "pay-42", env.cmdId(), "EXECUTED", null, 17L, TS + 5,
                city.getPrivate());
        t.test("receipt verifies with the city key and round trips", () -> {
            T.check(rec.verify(city.getPublic()), "verifies");
            T.check(!rec.verify(bank.getPublic()), "wrong key");
            Receipt back = Receipt.fromJson(rec.toJson());
            T.eq(rec, back);
            T.check(back.verify(city.getPublic()), "still verifies");
            Receipt rejected = Receipt.create(env.cmdId(), null, env.cmdId(), "REJECTED", "REPLAY", -1L, TS,
                    city.getPrivate());
            T.eq(rejected, Receipt.fromJson(rejected.toJson()));
            T.check(Receipt.fromJson(rejected.toJson()).verify(city.getPublic()), "nulls survive");
        });
        t.test("receipt signature fails after changing any single field", () -> {
            Map<String, Object> changes = new LinkedHashMap<>();
            changes.put("cmdId", "0".repeat(64));
            changes.put("paymentId", "pay-43");
            changes.put("cmdHash", "f".repeat(64));
            changes.put("status", "REJECTED");
            changes.put("reason", "REPLAY");
            changes.put("auditIdx", 18L);
            changes.put("ts", TS + 6);
            for (Map.Entry<String, Object> c : changes.entrySet()) {
                Map<String, Object> m = Json.parseObject(rec.toJson());
                m.put(c.getKey(), c.getValue());
                T.check(!Receipt.fromJson(Json.write(m)).verify(city.getPublic()),
                        "changed " + c.getKey() + " must not verify");
            }
        });
        t.test("Receipt.fromJson rejects missing, extra and wrongly typed fields", () -> {
            for (String f : List.of("cmdId", "paymentId", "cmdHash", "status", "reason", "auditIdx", "ts", "sig")) {
                T.throwsEx(JsonException.class, () -> Receipt.fromJson(without(rec.toJson(), f)));
            }
            Map<String, Object> m = Json.parseObject(rec.toJson());
            m.put("extra", 1L);
            T.throwsEx(JsonException.class, () -> Receipt.fromJson(Json.write(m)));
            m.remove("extra");
            m.put("auditIdx", "17");
            T.throwsEx(JsonException.class, () -> Receipt.fromJson(Json.write(m)));
            m.put("auditIdx", 17L);
            m.put("status", "executed; drop");
            T.throwsEx(JsonException.class, () -> Receipt.fromJson(Json.write(m)));
            m.put("status", "EXECUTED");
            m.put("paymentId", 42L);
            T.throwsEx(JsonException.class, () -> Receipt.fromJson(Json.write(m)));
            T.throwsEx(JsonException.class, () -> Receipt.fromJson("{}"));
        });
    }
}
