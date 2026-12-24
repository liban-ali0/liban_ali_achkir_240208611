package tr.smartcity.common;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Tests that no JVM of the project turns an address into a name: the
 * resolver provider is installed, the call the JDK's HTTPS server makes for
 * every client returns at once with the literal address, and the project's
 * own sources ask for no host name either.
 */
public final class NoReverseLookupTest implements Suite {
    @Override
    public void run(T t) {
        t.test("no reverse lookup: getHostName gives the literal address, at once, for addresses without a name",
                () -> {
            // Without the provider 127.0.0.1 comes back as "localhost" (from /etc/hosts), which shows it is active.
            T.eq("127.0.0.1", InetAddress.getByAddress(new byte[] {127, 0, 0, 1}).getHostName());
            long start = System.nanoTime();
            for (int i = 101; i <= 150; i++) {
                // Lab addresses with no reverse entry; this is the call sun.net.httpserver makes per connection.
                InetSocketAddress client = new InetSocketAddress(
                        InetAddress.getByAddress(new byte[] {10, 50, 0, (byte) i}), 40_000 + i);
                T.eq("10.50.0." + i, client.getHostName());
                T.eq("10.50.0." + i, client.getAddress().getCanonicalHostName());
            }
            long ms = (System.nanoTime() - start) / 1_000_000;
            T.check(ms < 500, "100 lookups took " + ms + " ms: something still asks a name service");
        });

        t.test("no reverse lookup: names are still resolved forwards, and literals need no lookup", () -> {
            T.check(InetAddress.getByName("localhost").isLoopbackAddress(), "localhost must still resolve");
            T.eq("10.50.10.2", InetAddress.getByName("10.50.10.2").getHostAddress());
        });

        t.test("no reverse lookup: the provider is registered beside the compiled classes", () -> {
            Path service = Path.of("out", "main", "META-INF", "services",
                    "java.net.spi.InetAddressResolverProvider");
            T.eq(NoReverseLookup.class.getName(), Files.readString(service).trim());
        });

        t.test("no reverse lookup: the sources never ask for a host name", () -> {
            List<String> found = new ArrayList<>();
            try (Stream<Path> s = Files.walk(Path.of("src"))) {
                for (Path f : s.filter(p -> p.toString().endsWith(".java")).toList()) {
                    if (f.endsWith("NoReverseLookup.java")) {
                        continue; // its comment names the calls
                    }
                    int n = 0;
                    for (String line : read(f)) {
                        n++;
                        if (line.contains(".getHostName(") || line.contains(".getCanonicalHostName(")) {
                            found.add(f + ":" + n);
                        }
                    }
                }
            }
            T.check(found.isEmpty(), "reverse lookups in " + found);
        });
    }

    private static List<String> read(Path f) throws IOException {
        return Files.readAllLines(f);
    }
}
