package tr.smartcity.common;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Strict JSON codec for the single-line messages exchanged between services.
 * The parser is a small recursive-descent parser that refuses anything
 * doubtful (oversized or deeply nested input, duplicate keys, trailing text,
 * malformed numbers or strings), so every later check works on clean data.
 * Its only failure mode is {@link JsonException}.
 */
public final class Json {
    /** Largest accepted message, in UTF-8 bytes. */
    public static final int MAX_BYTES = 4096;
    /** Deepest accepted nesting of objects and arrays. */
    public static final int MAX_DEPTH = 8;

    private Json() {
    }

    /**
     * Parses one JSON value. Objects become insertion-ordered maps, arrays
     * lists, integers Long, other numbers Double.
     */
    public static Object parse(String text) {
        Parser p = new Parser(text);
        Object value = p.value();
        p.end();
        return value;
    }

    /** Parses text that must be a JSON object. */
    public static Map<String, Object> parseObject(String text) {
        Parser p = new Parser(text);
        p.skipSpace();
        if (p.peek() != '{') {
            throw new JsonException("expected a JSON object");
        }
        Map<String, Object> map = p.object();
        p.end();
        return map;
    }

    /** Writes a value (Map, List, String, integer, Double, Boolean or null) as one line of JSON. */
    public static String write(Object value) {
        StringBuilder sb = new StringBuilder();
        write(sb, value, false, 0);
        return sb.toString();
    }

    /**
     * Returns the canonical UTF-8 form used for hashing and signing: keys
     * sorted recursively, no whitespace. Equal maps always give equal bytes.
     */
    public static byte[] canonical(Map<String, Object> map) {
        StringBuilder sb = new StringBuilder();
        write(sb, map, true, 0);
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    /** Returns the string field {@code key}; throws if it is missing or not a string. */
    public static String getString(Map<String, Object> map, String key) {
        if (map.get(key) instanceof String s) {
            return s;
        }
        throw new JsonException("field '" + key + "' must be a string");
    }

    /** Returns the integer field {@code key}; throws if it is missing or not an integer. */
    public static long getLong(Map<String, Object> map, String key) {
        if (map.get(key) instanceof Long n) {
            return n;
        }
        throw new JsonException("field '" + key + "' must be an integer");
    }

    /** Returns a copy of the object field {@code key}; throws if it is missing or not an object. */
    public static Map<String, Object> getObject(Map<String, Object> map, String key) {
        if (!(map.get(key) instanceof Map<?, ?> m)) {
            throw new JsonException("field '" + key + "' must be an object");
        }
        Map<String, Object> copy = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : m.entrySet()) {
            if (!(e.getKey() instanceof String k)) {
                throw new JsonException("field '" + key + "' has a non-string key");
            }
            copy.put(k, e.getValue());
        }
        return copy;
    }

    /** Returns a copy of the array field {@code key}; throws if it is missing or not an array. */
    public static List<Object> getList(Map<String, Object> map, String key) {
        if (map.get(key) instanceof List<?> l) {
            return new ArrayList<>(l);
        }
        throw new JsonException("field '" + key + "' must be an array");
    }

    /** Throws unless the map has exactly the given keys: none missing, none extra. */
    public static void requireKeys(Map<String, Object> map, String... keys) {
        Set<String> expected = Set.of(keys);
        if (!map.keySet().equals(expected)) {
            throw new JsonException("expected exactly the fields " + List.of(keys) + " but got " + map.keySet());
        }
    }

    private static void write(StringBuilder sb, Object value, boolean sorted, int depth) {
        if (value == null || value instanceof Boolean) {
            sb.append(value);
        } else if (value instanceof String s) {
            writeString(sb, s);
        } else if (value instanceof Long || value instanceof Integer || value instanceof Short
                || value instanceof Byte) {
            sb.append(((Number) value).longValue());
        } else if (value instanceof Double || value instanceof Float) {
            double d = ((Number) value).doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d)) {
                throw new JsonException("cannot write a non-finite number");
            }
            sb.append(d);
        } else if (depth >= MAX_DEPTH) {
            // also stops a structure that contains itself
            throw new JsonException("nesting deeper than " + MAX_DEPTH);
        } else if (value instanceof Map<?, ?> m) {
            sb.append('{');
            String sep = "";
            for (Map.Entry<?, ?> e : (sorted ? new TreeMap<Object, Object>(checkKeys(m)) : m).entrySet()) {
                if (!(e.getKey() instanceof String key)) {
                    throw new JsonException("object keys must be strings");
                }
                sb.append(sep);
                writeString(sb, key);
                sb.append(':');
                write(sb, e.getValue(), sorted, depth + 1);
                sep = ",";
            }
            sb.append('}');
        } else if (value instanceof List<?> l) {
            sb.append('[');
            String sep = "";
            for (Object item : l) {
                sb.append(sep);
                write(sb, item, sorted, depth + 1);
                sep = ",";
            }
            sb.append(']');
        } else {
            throw new JsonException("cannot write a " + value.getClass().getSimpleName());
        }
    }

    /** Makes sure every key is a string before a TreeMap tries to compare them. */
    private static Map<?, ?> checkKeys(Map<?, ?> m) {
        for (Object k : m.keySet()) {
            if (!(k instanceof String)) {
                throw new JsonException("object keys must be strings");
            }
        }
        return m;
    }

    private static void writeString(StringBuilder sb, String s) {
        checkSurrogates(s);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    /** Rejects strings that are not valid UTF-16, which could not be encoded faithfully. */
    private static void checkSurrogates(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                i++;
            } else if (Character.isSurrogate(c)) {
                throw new JsonException("lone surrogate in string");
            }
        }
    }

    /** Recursive-descent parser over one input text. */
    private static final class Parser {
        private final String s;
        private int pos;
        private int depth;

        Parser(String text) {
            if (text == null) {
                throw new JsonException("no input");
            }
            // each char is at least one byte, so the cheap length test comes first
            if (text.length() > MAX_BYTES || text.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
                throw new JsonException("input larger than " + MAX_BYTES + " bytes");
            }
            this.s = text;
        }

        /** Returns the current character, or 0 at the end of input. */
        char peek() {
            return pos < s.length() ? s.charAt(pos) : 0;
        }

        void skipSpace() {
            while (pos < s.length() && " \t\n\r".indexOf(s.charAt(pos)) >= 0) {
                pos++;
            }
        }

        /** Fails unless only whitespace remains. */
        void end() {
            skipSpace();
            if (pos != s.length()) {
                throw error("unexpected trailing text");
            }
        }

        Object value() {
            skipSpace();
            char c = peek();
            if (c == '{') {
                return object();
            } else if (c == '[') {
                return array();
            } else if (c == '"') {
                return string();
            } else if (c == '-' || (c >= '0' && c <= '9')) {
                return number();
            } else if (literal("true")) {
                return Boolean.TRUE;
            } else if (literal("false")) {
                return Boolean.FALSE;
            } else if (literal("null")) {
                return null;
            }
            throw error("unexpected character");
        }

        Map<String, Object> object() {
            enter();
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipSpace();
            if (peek() == '}') {
                pos++;
            } else {
                do {
                    skipSpace();
                    if (peek() != '"') {
                        throw error("expected a string key");
                    }
                    String key = string();
                    skipSpace();
                    expect(':');
                    if (map.containsKey(key)) {
                        throw error("duplicate key '" + key + "'");
                    }
                    map.put(key, value());
                    skipSpace();
                } while (accept(','));
                expect('}');
            }
            depth--;
            return map;
        }

        private List<Object> array() {
            enter();
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipSpace();
            if (peek() == ']') {
                pos++;
            } else {
                do {
                    list.add(value());
                    skipSpace();
                } while (accept(','));
                expect(']');
            }
            depth--;
            return list;
        }

        private void enter() {
            if (++depth > MAX_DEPTH) {
                throw error("nesting deeper than " + MAX_DEPTH);
            }
        }

        private String string() {
            pos++; // opening quote
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (pos >= s.length()) {
                    throw error("unterminated string");
                }
                char c = s.charAt(pos++);
                if (c == '"') {
                    break;
                } else if (c < 0x20) {
                    throw error("unescaped control character");
                } else if (c == '\\') {
                    sb.append(escape());
                } else {
                    sb.append(c);
                }
            }
            String out = sb.toString();
            checkSurrogates(out);
            return out;
        }

        private char escape() {
            char c = pos < s.length() ? s.charAt(pos++) : 0;
            switch (c) {
                case '"', '\\', '/':
                    return c;
                case 'b':
                    return '\b';
                case 'f':
                    return '\f';
                case 'n':
                    return '\n';
                case 'r':
                    return '\r';
                case 't':
                    return '\t';
                case 'u':
                    if (pos + 4 > s.length()) {
                        throw error("truncated \\u escape");
                    }
                    int code = 0;
                    for (int i = 0; i < 4; i++) {
                        code = code * 16 + hex(s.charAt(pos++));
                    }
                    return (char) code;
                default:
                    throw error("bad escape");
            }
        }

        private int hex(char c) {
            if (c >= '0' && c <= '9') {
                return c - '0';
            } else if (c >= 'a' && c <= 'f') {
                return c - 'a' + 10;
            } else if (c >= 'A' && c <= 'F') {
                return c - 'A' + 10;
            }
            throw error("bad hex digit");
        }

        /** Grammar: -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)? */
        private Object number() {
            int start = pos;
            boolean integer = true;
            accept('-');
            if (!accept('0')) {
                digits();
            } else if (peek() >= '0' && peek() <= '9') {
                throw error("leading zero");
            }
            if (accept('.')) {
                integer = false;
                digits();
            }
            if (accept('e') || accept('E')) {
                integer = false;
                if (!accept('+')) {
                    accept('-');
                }
                digits();
            }
            String text = s.substring(start, pos);
            try {
                if (integer) {
                    return Long.parseLong(text);
                }
                double d = Double.parseDouble(text);
                if (Double.isInfinite(d)) {
                    throw error("number out of range");
                }
                return d;
            } catch (NumberFormatException e) {
                throw error("number out of range");
            }
        }

        private void digits() {
            int start = pos;
            while (peek() >= '0' && peek() <= '9') {
                pos++;
            }
            if (pos == start) {
                throw error("expected a digit");
            }
        }

        private boolean literal(String word) {
            if (s.startsWith(word, pos)) {
                pos += word.length();
                return true;
            }
            return false;
        }

        private boolean accept(char c) {
            if (pos < s.length() && s.charAt(pos) == c) {
                pos++;
                return true;
            }
            return false;
        }

        private void expect(char c) {
            if (!accept(c)) {
                throw error("expected '" + c + "'");
            }
        }

        private JsonException error(String what) {
            return new JsonException(what + " at position " + pos);
        }
    }
}
