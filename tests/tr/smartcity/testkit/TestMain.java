package tr.smartcity.testkit;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

/**
 * Test runner: finds every compiled class named *Test under out/test,
 * runs it, and exits 1 if any test failed. Arguments are name filters.
 */
public final class TestMain {
    private TestMain() {
    }

    public static void main(String[] filters) throws Exception {
        Path root = Path.of("out", "test");
        List<String> classes = find(root);
        T t = new T(System.out);
        int suites = 0;
        for (String cn : classes) {
            if (!matches(cn, filters)) {
                continue;
            }
            Class<?> c = Class.forName(cn);
            if (!Suite.class.isAssignableFrom(c)) {
                continue;
            }
            suites++;
            System.out.println("== " + cn);
            try {
                ((Suite) c.getDeclaredConstructor().newInstance()).run(t);
            } catch (Throwable e) {
                // A suite that dies outside a test() call still counts as a failure.
                t.test(cn + " (suite setup)", () -> {
                    throw e;
                });
            }
        }
        System.out.println();
        System.out.println(suites + " suites, " + t.passed() + " passed, " + t.failed() + " failed");
        // Suites may leave non-daemon threads behind; exit explicitly.
        System.exit(t.failed() == 0 && suites > 0 ? 0 : 1);
    }

    private static boolean matches(String className, String[] filters) {
        if (filters.length == 0) {
            return true;
        }
        for (String f : filters) {
            if (className.contains(f)) {
                return true;
            }
        }
        return false;
    }

    private static List<String> find(Path root) throws IOException {
        try (Stream<Path> s = Files.walk(root)) {
            return s.filter(p -> p.getFileName().toString().endsWith("Test.class"))
                    .map(p -> root.relativize(p).toString())
                    .map(n -> n.substring(0, n.length() - ".class".length()).replace('/', '.'))
                    .sorted()
                    .toList();
        }
    }
}
