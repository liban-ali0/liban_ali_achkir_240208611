package tr.smartcity.common;

import java.io.IOException;
import java.io.Reader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

/** Read-only settings of one deployment profile, loaded from a .properties file. */
public final class Config {
    private final Map<String, String> values;

    private Config(Map<String, String> values) {
        this.values = values;
    }

    /** Loads a UTF-8 properties file; throws UncheckedIOException if it cannot be read. */
    public static Config load(Path file) {
        Properties props = new Properties();
        try (Reader in = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            props.load(in);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read config " + file, e);
        }
        Map<String, String> values = new HashMap<>();
        for (String key : props.stringPropertyNames()) {
            values.put(key, props.getProperty(key).trim());
        }
        return new Config(values);
    }

    /** Builds a config from in-memory values (used by tests and tools). */
    public static Config of(Map<String, String> values) {
        return new Config(new HashMap<>(values));
    }

    /** Returns the value of a required key; throws IllegalArgumentException if it is missing. */
    public String get(String key) {
        String v = values.get(key);
        if (v == null) {
            throw new IllegalArgumentException("missing config key: " + key);
        }
        return v;
    }

    /** Returns the value of an optional key, or the default if it is missing. */
    public String get(String key, String dflt) {
        return values.getOrDefault(key, dflt);
    }

    /** Returns a required key as an int; throws IllegalArgumentException if it is missing or not a number. */
    public int getInt(String key) {
        try {
            return Integer.parseInt(get(key));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("config key " + key + " is not an integer: " + get(key));
        }
    }

    /** Returns a required key as a boolean; only the words true and false are accepted. */
    public boolean getBool(String key) {
        String v = get(key);
        if (!v.equals("true") && !v.equals("false")) {
            throw new IllegalArgumentException("config key " + key + " must be true or false: " + v);
        }
        return v.equals("true");
    }
}
