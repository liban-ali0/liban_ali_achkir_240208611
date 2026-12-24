package tr.smartcity.common;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests the strict JSON codec: round trips, every rejection rule, canonical form, fuzzing. */
public final class JsonTest implements Suite {
    @Override
    public void run(T t) {
        t.test("round trip of a nested object keeps values, types and key order", () -> {
            Map<String, Object> inner = new LinkedHashMap<>();
            inner.put("z", List.of(1L, 2.5, "x", true));
            inner.put("a", null);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", "charger-07 \"quoted\" \\ \n\t \u00e7\u011f \ud83d\ude00");
            m.put("n", -42L);
            m.put("big", Long.MAX_VALUE);
            m.put("d", 1.0E-5);
            m.put("inner", inner);
            String text = Json.write(m);
            T.check(!text.contains("\n") && !text.contains(" \"n\""), "single line, no padding: " + text);
            Object back = Json.parse(text);
            T.eq(m, back);
            T.eq(text, Json.write(back));
            T.eq(List.of("name", "n", "big", "d", "inner"), new ArrayList<>(Json.parseObject(text).keySet()));
        });
        t.test("parse maps JSON types to Long, Double, Boolean, String, List and null", () -> {
            T.eq(7L, Json.parse(" 7 "));
            T.eq(-0.5, Json.parse("-0.5"));
            T.eq(100.0, Json.parse("1e2"));
            T.eq(Boolean.FALSE, Json.parse("false"));
            T.eq(null, Json.parse("null"));
            T.eq("a/b\u00e9", Json.parse("\"a\\/b\\u00e9\""));
            T.eq("\ud83d\ude00", Json.parse("\"\\ud83d\\ude00\""));
            T.eq(List.of(), Json.parse("[ ]"));
            T.eq(Map.of(), Json.parse("{}"));
        });
        t.test("rejects input over 4096 bytes, counted in UTF-8", () -> {
            T.eq("a".repeat(4094), Json.parse("\"" + "a".repeat(4094) + "\""));
            T.throwsEx(JsonException.class, () -> Json.parse("\"" + "a".repeat(4095) + "\""));
            Json.parse("\"" + "\u00e9".repeat(2047) + "\"");
            T.throwsEx(JsonException.class, () -> Json.parse("\"" + "\u00e9".repeat(2048) + "\""));
        });
        t.test("accepts nesting depth 8 and rejects depth 9", () -> {
            Json.parse("[".repeat(8) + "]".repeat(8));
            Json.parse("{\"a\":".repeat(8) + "1" + "}".repeat(8));
            T.throwsEx(JsonException.class, () -> Json.parse("[".repeat(9) + "]".repeat(9)));
            T.throwsEx(JsonException.class, () -> Json.parse("{\"a\":".repeat(9) + "1" + "}".repeat(9)));
            T.throwsEx(JsonException.class, () -> Json.parse("[".repeat(4000)));
        });
        t.test("rejects duplicate keys", () -> {
            T.throwsEx(JsonException.class, () -> Json.parse("{\"a\":1,\"a\":2}"));
            T.throwsEx(JsonException.class, () -> Json.parse("{\"a\":1,\"\\u0061\":2}"));
        });
        t.test("rejects trailing text", () -> {
            T.throwsEx(JsonException.class, () -> Json.parse("{} x"));
            T.throwsEx(JsonException.class, () -> Json.parse("1 2"));
            T.throwsEx(JsonException.class, () -> Json.parse("{}{}"));
        });
        t.test("rejects unescaped control characters in strings", () -> {
            T.throwsEx(JsonException.class, () -> Json.parse("\"a\nb\""));
            T.throwsEx(JsonException.class, () -> Json.parse("\"a\u0000b\""));
            T.throwsEx(JsonException.class, () -> Json.parse("\"a\u001fb\""));
            T.eq("a\nb", Json.parse("\"a\\nb\""));
        });
        t.test("rejects lone surrogates, raw or escaped", () -> {
            T.throwsEx(JsonException.class, () -> Json.parse("\"\\ud83d\""));
            T.throwsEx(JsonException.class, () -> Json.parse("\"\\ude00\\ud83d\""));
            T.throwsEx(JsonException.class, () -> Json.parse("\"\ud83d\""));
            T.throwsEx(JsonException.class, () -> Json.parse("{\"\\udc00\":1}"));
            T.throwsEx(JsonException.class, () -> Json.write("\ud83d"));
        });
        t.test("rejects numbers with leading zeros and other malformed numbers", () -> {
            for (String bad : List.of("01", "-01", "00", "1.", ".5", "+1", "1e", "0x10", "-", "1.e3",
                    "99999999999999999999", "1e999")) {
                T.throwsEx(JsonException.class, () -> Json.parse(bad));
                T.throwsEx(JsonException.class, () -> Json.parse("[" + bad + "]"));
            }
            T.eq(0L, Json.parse("0"));
            T.eq(0.5, Json.parse("0.5"));
        });
        t.test("rejects NaN, Infinity and other non-JSON literals", () -> {
            for (String bad : List.of("NaN", "Infinity", "-Infinity", "True", "nul", "undefined", "'a'", "",
                    "{a:1}", "[1,]", "{\"a\":1,}", "\"\\x41\"", "\"\\u00g1\"", "\"abc", "{\"a\" 1}")) {
                T.throwsEx(JsonException.class, () -> Json.parse(bad));
            }
            T.throwsEx(JsonException.class, () -> Json.parse(null));
            T.throwsEx(JsonException.class, () -> Json.write(Double.NaN));
            T.throwsEx(JsonException.class, () -> Json.write(Double.POSITIVE_INFINITY));
            T.throwsEx(JsonException.class, () -> Json.write(new Object()));
        });
        t.test("canonical sorts keys recursively and writes no whitespace", () -> {
            T.eq("{\"a\":2,\"b\":1}", new String(Json.canonical(Json.parseObject("{\"b\":1,\"a\":2}")),
                    StandardCharsets.UTF_8));
            Map<String, Object> m = Json.parseObject("{ \"z\" : [ {\"y\":1, \"x\":\"\u00e9\"} ], \"a\" : {\"c\":null,\"b\":true} }");
            T.eq("{\"a\":{\"b\":true,\"c\":null},\"z\":[{\"x\":\"\u00e9\",\"y\":1}]}",
                    new String(Json.canonical(m), StandardCharsets.UTF_8));
            T.eq(new String(Json.canonical(Json.parseObject("{\"a\":2,\"b\":1}")), StandardCharsets.UTF_8),
                    new String(Json.canonical(Json.parseObject("{\"b\":1,\"a\":2}")), StandardCharsets.UTF_8));
        });
        t.test("typed accessors reject missing, wrongly typed and extra fields", () -> {
            Map<String, Object> m = Json.parseObject("{\"s\":\"x\",\"n\":5,\"o\":{\"k\":1},\"l\":[1],\"d\":1.5}");
            T.eq("x", Json.getString(m, "s"));
            T.eq(5L, Json.getLong(m, "n"));
            T.eq(Map.of("k", 1L), Json.getObject(m, "o"));
            T.eq(List.of(1L), Json.getList(m, "l"));
            T.throwsEx(JsonException.class, () -> Json.getString(m, "n"));
            T.throwsEx(JsonException.class, () -> Json.getString(m, "missing"));
            T.throwsEx(JsonException.class, () -> Json.getLong(m, "d"));
            T.throwsEx(JsonException.class, () -> Json.getObject(m, "l"));
            T.throwsEx(JsonException.class, () -> Json.getList(m, "o"));
            Json.requireKeys(m, "s", "n", "o", "l", "d");
            T.throwsEx(JsonException.class, () -> Json.requireKeys(m, "s", "n", "o", "l"));
            T.throwsEx(JsonException.class, () -> Json.requireKeys(m, "s", "n", "o", "l", "d", "e"));
            T.throwsEx(JsonException.class, () -> Json.parseObject("[1]"));
        });
        t.test("10 000 random byte strings never throw anything but JsonException", () -> {
            Random rnd = new Random(501);
            String alphabet = "{}[]\",:\\u0123456789truefalsn-+.eE \t";
            int parsed = 0;
            for (int i = 0; i < 10_000; i++) {
                String text;
                if (i % 2 == 0) {
                    byte[] raw = new byte[rnd.nextInt(64)];
                    rnd.nextBytes(raw);
                    text = new String(raw, i % 4 == 0 ? StandardCharsets.ISO_8859_1 : StandardCharsets.UTF_8);
                } else {
                    StringBuilder sb = new StringBuilder();
                    int len = rnd.nextInt(24);
                    for (int k = 0; k < len; k++) {
                        sb.append(alphabet.charAt(rnd.nextInt(alphabet.length())));
                    }
                    text = sb.toString();
                }
                try {
                    Json.write(Json.parse(text));
                    parsed++;
                } catch (JsonException expected) {
                    // the only failure a caller ever has to handle
                }
            }
            T.check(parsed > 0, "the fuzzer should produce at least some valid documents");
        });
    }
}
