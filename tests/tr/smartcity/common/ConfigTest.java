package tr.smartcity.common;

import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests the properties-file configuration reader. */
public final class ConfigTest implements Suite {
    @Override
    public void run(T t) throws Exception {
        Path file = Files.createTempFile("smartcity-config", ".properties");
        Files.writeString(file, """
                # profile used by the test
                city.port = 9443
                profile=hardened
                dos.enabled=true
                audit.enabled = false
                bad.int=12x
                bad.bool=yes
                """);
        try {
            Config c = Config.load(file);
            t.test("get returns trimmed values and throws for a missing key", () -> {
                T.eq("hardened", c.get("profile"));
                T.eq("9443", c.get("city.port"));
                IllegalArgumentException e = T.throwsEx(IllegalArgumentException.class, () -> c.get("nope"));
                T.check(e.getMessage().contains("nope"), e.getMessage());
            });
            t.test("get with a default falls back only when the key is missing", () -> {
                T.eq("hardened", c.get("profile", "baseline"));
                T.eq("fallback", c.get("nope", "fallback"));
            });
            t.test("getInt parses integers and rejects anything else", () -> {
                T.eq(9443, c.getInt("city.port"));
                T.throwsEx(IllegalArgumentException.class, () -> c.getInt("bad.int"));
                T.throwsEx(IllegalArgumentException.class, () -> c.getInt("nope"));
            });
            t.test("getBool accepts only true and false", () -> {
                T.eq(true, c.getBool("dos.enabled"));
                T.eq(false, c.getBool("audit.enabled"));
                T.throwsEx(IllegalArgumentException.class, () -> c.getBool("bad.bool"));
                T.throwsEx(IllegalArgumentException.class, () -> c.getBool("nope"));
            });
            t.test("of builds a config from a map", () -> {
                Config m = Config.of(Map.of("a", "1", "b", "true"));
                T.eq(1, m.getInt("a"));
                T.eq(true, m.getBool("b"));
            });
            t.test("load of a missing file throws UncheckedIOException", () ->
                    T.throwsEx(UncheckedIOException.class, () -> Config.load(Path.of("no-such-dir", "x.properties"))));
        } finally {
            Files.deleteIfExists(file);
        }
    }
}
