package tr.smartcity.common;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Guards the profile files against settings that nothing reads. A key that
 * looks like a control but has no effect is misleading in a security project,
 * so every key of {@code config/hardened.properties} must be named somewhere
 * in the sources, the network scripts or {@code run.sh}, and all profile
 * files of one kind must define the same keys.
 */
public final class ConfigKeysTest implements Suite {
    /**
     * Keys that no Java code reads, on purpose. {@code defence.cpuPinning} is read by
     * {@code network/sandbox-run.sh}. {@code defence.nftLimits} and {@code defence.tcPriority}
     * only record what {@code network/netns-up.sh} does for the profile, which it chooses by
     * the profile's name; they are kept so that the profile file lists every DoS defence.
     */
    private static final Set<String> NETWORK_ONLY =
            Set.of("defence.nftLimits", "defence.tcPriority", "defence.cpuPinning");

    private static Set<String> keys(String file) throws IOException {
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(Path.of(file))) {
            p.load(r);
        }
        return new TreeSet<>(p.stringPropertyNames());
    }

    /** The text of every file that may legitimately read a profile key. */
    private static String readers() throws IOException {
        StringBuilder all = new StringBuilder(Files.readString(Path.of("run.sh")));
        for (String root : List.of("src", "network")) {
            try (Stream<Path> s = Files.walk(Path.of(root))) {
                for (Path f : s.filter(Files::isRegularFile).filter(ConfigKeysTest::isCode).toList()) {
                    all.append('\n').append(Files.readString(f));
                }
            }
        }
        return all.toString();
    }

    private static boolean isCode(Path f) {
        String name = f.getFileName().toString();
        return name.endsWith(".java") || name.endsWith(".sh") || name.endsWith(".py");
    }

    @Override
    public void run(T t) {
        t.test("config: every key of the hardened profile is read by the code, a network script or run.sh", () -> {
            String text = readers();
            List<String> unread = new ArrayList<>();
            for (String key : keys("config/hardened.properties")) {
                // Java reads a key as a string literal; the shell scripts name it as a word after "cfg".
                boolean read = text.contains("\"" + key + "\"") || text.contains("cfg " + key)
                        || text.contains(" " + key + ")");
                if (!read && !NETWORK_ONLY.contains(key)) {
                    unread.add(key);
                }
            }
            T.check(unread.isEmpty(), "keys that nothing reads: " + unread);
        });

        t.test("config: the allow-listed network-only keys are really not read by Java code", () -> {
            StringBuilder java = new StringBuilder();
            try (Stream<Path> s = Files.walk(Path.of("src"))) {
                for (Path f : s.filter(p -> p.toString().endsWith(".java")).toList()) {
                    java.append(Files.readString(f));
                }
            }
            for (String key : NETWORK_ONLY) {
                T.check(!java.toString().contains("\"" + key + "\""), key + " is read now: take it off the list");
            }
        });

        t.test("config: the two dev profiles define the same keys, and so do the two netns profiles", () -> {
            T.eq(keys("config/hardened.properties"), keys("config/baseline.properties"));
            T.eq(keys("config/netns.properties"), keys("config/netns-baseline.properties"));
            // The netns files leave some optional banking keys to their defaults, so they are a subset.
            Set<String> extra = keys("config/netns.properties");
            extra.removeAll(keys("config/hardened.properties"));
            T.check(extra.isEmpty(), "netns keys the dev profile does not have: " + extra);
        });
    }
}
