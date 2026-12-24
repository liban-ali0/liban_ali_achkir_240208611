package tr.smartcity.tools;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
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
import tr.smartcity.common.Envelope;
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
    private PrivateKey cityKey;
    private PrivateKey emergencyKey;
    private long seq;

    /** What a genuine emergency service answers: the city's receipt and the command line it was given for. */
    private String genuine(String type, String target, long ts) {
        Envelope e = Envelope.create(type, target, Map.of(), "emergency", "emergency", "cap", ++seq, ts, emergencyKey);
        String line = e.toJson();
        Receipt r = Receipt.create(e.cmdId(), null, Crypto.hex(Crypto.sha256(line.getBytes(StandardCharsets.UTF_8))),
                "EXECUTED", null, seq, ts, cityKey);
        return reply(r, line);
    }

    private static String reply(Receipt r, String command) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", true);
        m.put("receipt", Json.parseObject(r.toJson()));
        if (command != null) {
            m.put("command", command);
        }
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
        cityKey = Crypto.loadPrivate(run.resolve("city").resolve("city-receipt.key"));
        emergencyKey = Crypto.loadPrivate(em.resolve("emergency.key"));
        char[] pass = Files.readString(em.resolve("tls.pass")).trim().toCharArray();

        // A compromised emergency service: it answers every OVERRIDE with the next receipt the test queued.
        Deque<String> answers = new ArrayDeque<>();
        LineServer fake = new LineServer("fake-emergency",
                TlsContexts.server(em.resolve("tls.p12"), pass, em.resolve("trust.p12"), pass),
                new InetSocketAddress(InetAddress.getByName("127.0.20.1"), 0), true, Set.of("officer-01"), 2, 4,
                "{\"ok\":false,\"error\":\"busy\"}", (line, peer) -> {
                    if (line.contains("\"LOGIN\"")) {
                        return "{\"ok\":true,\"token\":\"" + "A".repeat(43) + "\"}";
                    }
                    synchronized (answers) {
                        return answers.removeFirst();
                    }
                });
        fake.start();
        try (OfficerOverrideCall call = new OfficerOverrideCall(Config.of(Map.of("runDir", run.toString(),
                "emergency.host", "127.0.20.1", "emergency.port", Integer.toString(fake.port()))))) {
            t.test("officer station: binds probe.host when this host owns it, otherwise no source is forced", () -> {
                InetSocketAddress station = OfficerOverrideCall.stationAddress(
                        Config.of(Map.of("probe.host", "127.0.20.9")));
                T.eq("127.0.20.9", station.getAddress().getHostAddress());
                T.eq(0, station.getPort());
                // 192.0.2.0/24 is reserved for documentation: no host owns an address in it.
                T.eq(null, OfficerOverrideCall.stationAddress(Config.of(Map.of("probe.host", "192.0.2.77"))));
                T.eq(null, OfficerOverrideCall.stationAddress(Config.of(Map.of("runDir", "x"))));
            });

            t.test("officer probe: a fresh receipt counts once; the same reply replayed does not", () -> {
                String fresh = genuine("EMERGENCY_OVERRIDE", "corridor-a", System.currentTimeMillis());
                synchronized (answers) {
                    answers.add(fresh);
                    answers.add(fresh);
                }
                T.eq(true, call.call());
                T.eq(false, call.call());
            });

            t.test("officer probe: an old EXECUTED receipt replayed by the service is not a success", () -> {
                synchronized (answers) {
                    answers.add(genuine("EMERGENCY_OVERRIDE", "corridor-a", System.currentTimeMillis() - 10_000));
                    answers.add(genuine("EMERGENCY_OVERRIDE", "corridor-a", System.currentTimeMillis() + 50));
                }
                T.eq(false, call.call());
                T.eq(true, call.call()); // and a genuine one is accepted again afterwards
            });

            t.test("officer probe: a fresh receipt for another operation is not a success", () -> {
                long now = System.currentTimeMillis() + 100;
                Envelope other = Envelope.create("EMERGENCY_OVERRIDE", "corridor-a", Map.of(), "emergency",
                        "emergency", "cap", ++seq, now, emergencyKey);
                Receipt unrelated = Receipt.create("a".repeat(64), null, "b".repeat(64), "EXECUTED", null, 99, now,
                        cityKey);
                synchronized (answers) {
                    answers.add(genuine("TOGGLE_STREETLIGHT", "light-07", now)); // a cheaper command, really executed
                    answers.add(genuine("EMERGENCY_OVERRIDE", "corridor-b", now)); // another corridor
                    answers.add(reply(unrelated, null));                           // no command line at all
                    answers.add(reply(unrelated, other.toJson()));                 // a command the receipt is not for
                    answers.add(genuine("EMERGENCY_OVERRIDE", "corridor-a", now));
                }
                for (int i = 0; i < 4; i++) {
                    T.eq(false, call.call());
                }
                T.eq(true, call.call());
            });
        } finally {
            fake.stop();
        }
    }
}
