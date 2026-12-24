package tr.smartcity.common;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests capability tokens: authority signature, scope matching and strict decoding. */
public final class CapabilityTokenTest implements Suite {
    private static final long EXP = 1798113600000L;

    /** Re-encodes a token with one field replaced, keeping the old signature. */
    private static String with(CapabilityToken tok, String field, Object value) {
        Map<String, Object> m = fields(tok);
        if (value == null) {
            m.remove(field);
        } else {
            m.put(field, value);
        }
        return Crypto.b64(Json.write(m).getBytes(StandardCharsets.UTF_8));
    }

    private static Map<String, Object> fields(CapabilityToken tok) {
        return new LinkedHashMap<>(Json.parseObject(new String(Crypto.unb64(tok.encode()), StandardCharsets.UTF_8)));
    }

    @Override
    public void run(T t) {
        KeyPair authority = Crypto.newEd25519();
        KeyPair bank = Crypto.newEd25519();
        CapabilityToken tok = CapabilityToken.issue("cap-001", "banking-payments", "PAYMENTS",
                List.of("UNLOCK_CHARGER:charger-*", "OPEN_TRANSIT_GATE:gate-01"), EXP, authority.getPrivate());

        t.test("a token issued by the authority verifies; a self-minted one does not", () -> {
            T.check(tok.verify(authority.getPublic()), "authority signature");
            T.check(!tok.verify(bank.getPublic()), "wrong key");
            T.check(!tok.verify(null), "unknown key");
            CapabilityToken selfMinted = CapabilityToken.issue("cap-666", "banking-payments", "PAYMENTS",
                    List.of("EMERGENCY_OVERRIDE:*"), EXP, bank.getPrivate());
            T.check(!selfMinted.verify(authority.getPublic()), "services cannot mint their own");
        });
        t.test("encode and decode round trip and the result fits in a JSON string", () -> {
            String enc = tok.encode();
            T.eq(enc, Json.parse(Json.write(enc)));
            T.check(enc.matches("[A-Za-z0-9+/=]+"), enc);
            CapabilityToken back = CapabilityToken.decode(enc);
            T.eq(tok, back);
            T.check(back.verify(authority.getPublic()), "still verifies");
        });
        t.test("signature fails after changing any single field", () -> {
            Map<String, Object> changes = new LinkedHashMap<>();
            changes.put("id", "cap-002");
            changes.put("subject", "emergency");
            changes.put("role", "SAFETY");
            changes.put("scopes", List.of("UNLOCK_CHARGER:charger-*", "EMERGENCY_OVERRIDE:*"));
            changes.put("exp", EXP + 1);
            for (Map.Entry<String, Object> c : changes.entrySet()) {
                CapabilityToken forged = CapabilityToken.decode(with(tok, c.getKey(), c.getValue()));
                T.check(!forged.verify(authority.getPublic()), "changed " + c.getKey() + " must not verify");
            }
            T.check(!CapabilityToken.decode(with(tok, "sig", "AAAA")).verify(authority.getPublic()), "changed sig");
            CapabilityToken reordered = CapabilityToken.decode(with(tok, "scopes",
                    List.of("OPEN_TRANSIT_GATE:gate-01", "UNLOCK_CHARGER:charger-*")));
            T.check(!reordered.verify(authority.getPublic()), "scope order is signed too");
        });
        t.test("permits matches type exactly and target by trailing wildcard", () -> {
            T.check(tok.permits("UNLOCK_CHARGER", "charger-07"), "charger-07 in charger-*");
            T.check(tok.permits("UNLOCK_CHARGER", "charger-"), "empty suffix");
            T.check(!tok.permits("UNLOCK_CHARGER", "gate-01"), "gate-01 is not a charger");
            T.check(!tok.permits("EMERGENCY_OVERRIDE", "charger-07"), "type not granted");
            T.check(!tok.permits("UNLOCK_CHARGER", "charger"), "prefix must match fully");
            T.check(tok.permits("OPEN_TRANSIT_GATE", "gate-01"), "exact target");
            T.check(!tok.permits("OPEN_TRANSIT_GATE", "gate-011"), "exact scope is not a prefix");
            T.check(!tok.permits("OPEN_TRANSIT_GATE", "charger-07"), "scopes do not mix");
            T.check(!tok.permits("UNLOCK", "charger-07"), "type is not a prefix match");
            T.check(!tok.permits(null, "charger-07") && !tok.permits("UNLOCK_CHARGER", null), "nulls");
        });
        t.test("a wildcard anywhere but the end of the target pattern matches nothing", () -> {
            CapabilityToken odd = CapabilityToken.issue("cap-003", "x", "R",
                    List.of("UNLOCK_CHARGER:*-07", "UNLOCK_CHARGER:ch*ger-07", "*:charger-07", "UNLOCK_*:gate-01",
                            "UNLOCK_CHARGER", ":charger-07", "TOGGLE_STREETLIGHT:**"),
                    EXP, authority.getPrivate());
            T.check(!odd.permits("UNLOCK_CHARGER", "charger-07"), "leading or inner wildcard");
            T.check(!odd.permits("UNLOCK_CHARGER", "gate-01"), "wildcard in type");
            T.check(!odd.permits("UNLOCK_CHARGER", ""), "scope without a colon");
            T.check(!odd.permits("", "charger-07"), "empty type");
            T.check(!odd.permits("TOGGLE_STREETLIGHT", "light-1"), "double wildcard");
            CapabilityToken all = CapabilityToken.issue("cap-004", "emergency", "SAFETY",
                    List.of("EMERGENCY_OVERRIDE:*"), EXP, authority.getPrivate());
            T.check(all.permits("EMERGENCY_OVERRIDE", "gate-01"), "bare * matches every target");
            T.check(!all.permits("UNLOCK_CHARGER", "gate-01"), "but only for its type");
        });
        t.test("scopes cannot be modified after issue", () -> {
            List<String> scopes = new ArrayList<>(List.of("UNLOCK_CHARGER:charger-01"));
            CapabilityToken c = CapabilityToken.issue("cap-005", "x", "R", scopes, EXP, authority.getPrivate());
            scopes.add("EMERGENCY_OVERRIDE:*");
            T.check(!c.permits("EMERGENCY_OVERRIDE", "x"), "defensive copy");
            T.throwsEx(UnsupportedOperationException.class, () -> c.scopes().add("EMERGENCY_OVERRIDE:*"));
        });
        t.test("decode rejects malformed tokens with JsonException", () -> {
            for (String f : List.of("id", "subject", "role", "scopes", "exp", "sig")) {
                T.throwsEx(JsonException.class, () -> CapabilityToken.decode(with(tok, f, null)));
            }
            T.throwsEx(JsonException.class, () -> CapabilityToken.decode(with(tok, "admin", true)));
            T.throwsEx(JsonException.class, () -> CapabilityToken.decode(with(tok, "exp", "never")));
            T.throwsEx(JsonException.class, () -> CapabilityToken.decode(with(tok, "scopes", "UNLOCK_CHARGER:*")));
            T.throwsEx(JsonException.class, () -> CapabilityToken.decode(with(tok, "scopes", List.of(1L))));
            T.throwsEx(JsonException.class, () -> CapabilityToken.decode("not base64!"));
            T.throwsEx(JsonException.class, () -> CapabilityToken.decode(Crypto.b64(new byte[] {(byte) 0xff, 0})));
            T.throwsEx(JsonException.class, () -> CapabilityToken.decode(Crypto.b64("[1]".getBytes(StandardCharsets.UTF_8))));
            T.throwsEx(JsonException.class, () -> CapabilityToken.decode(""));
            T.throwsEx(JsonException.class, () -> CapabilityToken.decode(null));
        });
    }
}
