package tr.smartcity.tools;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.util.ArrayDeque;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Json;
import tr.smartcity.common.LineServer;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * The officer probe call against a stand-in emergency service that answers
 * with receipts chosen by the test: only a receipt the city signed for this
 * very request may count as a success.
 */
public final class OfficerOverrideCallTest implements Suite {
    private static String reply(Receipt r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", true);
        m.put("receipt", Json.parseObject(r.toJson()));
        return Json.write(m);
    }

    @Override
    public void run(T t) throws Exception {
        Path tmp = Files.createTempDirectory("smartcity-officercall");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try (Stream<Path> s = Files.walk(tmp)) {
                s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            } catch (java.io.IOException e) {
                // best effort
            }
        }));
        Path run = tmp.resolve("run");
        Provision.provision(run);
        Path em = run.resolve("emergency");
        Files.writeString(em.resolve("seed-officers.txt"), "off01 some-password-123\n");
        PrivateKey cityKey = Crypto.loadPrivate(run.resolve("city").resolve("city-receipt.key"));
        char[] pass = Files.readString(em.resolve("tls.pass")).trim().toCharArray();

        // A compromised emergency service: it answers every OVERRIDE with the next receipt the test queued.
        Deque<Receipt> answers = new ArrayDeque<>();
        LineServer fake = new LineServer("fake-emergency",
                TlsContexts.server(em.resolve("tls.p12"), pass, em.resolve("trust.p12"), pass),
                new InetSocketAddress(InetAddress.getByName("127.0.20.1"), 0), true, Set.of("officer-01"), 2, 4,
                "{\"ok\":false,\"error\":\"busy\"}", (line, peer) -> {
                    if (line.contains("\"LOGIN\"")) {
                        return "{\"ok\":true,\"token\":\"" + "A".repeat(43) + "\"}";
                    }
                    synchronized (answers) {
                        return reply(answers.removeFirst());
                    }
                });
        fake.start();
        try (OfficerOverrideCall call = new OfficerOverrideCall(Config.of(Map.of("runDir", run.toString(),
                "emergency.host", "127.0.20.1", "emergency.port", Integer.toString(fake.port()))))) {
            t.test("officer probe: a fresh receipt counts once; the same receipt replayed does not", () -> {
                Receipt fresh = Receipt.create("a".repeat(64), null, "b".repeat(64), "EXECUTED", null, 7,
                        System.currentTimeMillis(), cityKey);
                synchronized (answers) {
                    answers.add(fresh);
                    answers.add(fresh);
                }
                T.eq(true, call.call());
                T.eq(false, call.call());
            });

            t.test("officer probe: an old EXECUTED receipt replayed by the service is not a success", () -> {
                Receipt old = Receipt.create("c".repeat(64), null, "d".repeat(64), "EXECUTED", null, 8,
                        System.currentTimeMillis() - 10_000, cityKey);
                Receipt next = Receipt.create("e".repeat(64), null, "f".repeat(64), "EXECUTED", null, 9,
                        System.currentTimeMillis() + 50, cityKey);
                synchronized (answers) {
                    answers.add(old);
                    answers.add(next);
                }
                T.eq(false, call.call());
                T.eq(true, call.call()); // and a genuine one is accepted again afterwards
            });
        } finally {
            fake.stop();
        }
    }
}
