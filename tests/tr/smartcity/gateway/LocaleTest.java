package tr.smartcity.gateway;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import tr.smartcity.banking.AuthService;
import tr.smartcity.banking.Db;
import tr.smartcity.city.CityController;
import tr.smartcity.common.Envelope;
import tr.smartcity.emergency.OfficerAuth;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Runs the behaviours that build or compare identifiers under default
 * locales that change formatting: tr-TR (dotless i in case mapping), ar-SA
 * and fa-IR (their own digits in {@code %d}). Device ids, seeded user names
 * and protocol fields must be the same ASCII text on every host. The default
 * locale is restored after each test.
 */
public final class LocaleTest implements Suite {
    private static final List<String> LOCALES = List.of("tr-TR", "ar-SA", "fa-IR");

    private static void under(String tag, T.ThrowingRunnable body) throws Throwable {
        Locale before = Locale.getDefault();
        Locale.setDefault(Locale.forLanguageTag(tag));
        try {
            body.run();
        } finally {
            Locale.setDefault(before);
        }
    }

    private static Map<String, String> passwords(Path seedFile, String linePattern) throws Exception {
        Map<String, String> pw = new HashMap<>();
        for (String line : Files.readAllLines(seedFile)) {
            T.check(line.matches(linePattern), "seed line is not plain ASCII: " + line);
            pw.put(line.substring(0, line.indexOf(' ')), line.substring(line.indexOf(' ') + 1));
        }
        return pw;
    }

    @Override
    public void run(T t) throws Exception {
        CityController city = CityController.getInstance();
        for (String tag : LOCALES) {
            t.test("locale " + tag + ": gate ids of every corridor are ASCII ids of existing devices", () -> under(tag, () -> {
                int gates = 0;
                for (String corridor : List.of("corridor-a", "corridor-b", "corridor-c", "corridor-d")) {
                    for (String gate : city.corridorGates(corridor)) {
                        T.check(gate.matches("gate-[0-9]{2}"), "gate id is not ASCII: " + gate);
                        T.check(city.hasDevice(gate), "no such device: " + gate);
                        gates++;
                    }
                }
                T.eq(10, gates);
                T.eq(List.of("gate-01", "gate-05", "gate-09"), city.corridorGates("corridor-a"));
            }));

            t.test("locale " + tag + ": telemetry is answered for both grid segments", () -> under(tag, () -> {
                city.resetForTests();
                city.throttleMeter("meter-007", 50);
                city.throttleMeter("meter-100", 50);
                T.eq(1L, city.telemetry("grid-north").get("throttledMeters"));
                T.eq(1L, city.telemetry("grid-south").get("throttledMeters"));
            }));

            t.test("locale " + tag + ": emergency override holds the gates of each corridor", () -> under(tag, () -> {
                city.resetForTests();
                for (String corridor : List.of("corridor-a", "corridor-b", "corridor-c", "corridor-d")) {
                    T.check(city.emergencyOverride(corridor).startsWith(corridor + " PRIORITY_GREEN until "), "reply");
                    T.eq("PRIORITY_GREEN", city.deviceState(corridor));
                    for (String gate : city.corridorGates(corridor)) {
                        T.eq("HELD_OPEN", city.deviceState(gate));
                    }
                }
            }));

            t.test("locale " + tag + ": seeded residents and merchants have ASCII names and can log in", () -> under(tag, () -> {
                Path dir = Files.createTempDirectory("smartcity-locale-seed");
                Path file = dir.resolve("seed-users.txt");
                String url = "jdbc:h2:mem:locale" + tag.replace("-", "") + System.nanoTime() + ";DB_CLOSE_DELAY=-1";
                try (Db db = new Db(url, 2)) {
                    db.migrate();
                    AuthService auth = new AuthService(db, System::currentTimeMillis);
                    auth.seed(file);
                    Map<String, String> pw = passwords(file, "(res[0-9]{3}|mer[0-9]{2}) \\S{12}");
                    T.eq(205, pw.size());
                    T.eq("RESIDENT", auth.require(auth.login("res001", pw.get("res001"))).role());
                    T.eq("MERCHANT", auth.require(auth.login("mer05", pw.get("mer05"))).role());
                } finally {
                    Files.deleteIfExists(file);
                    Files.deleteIfExists(dir);
                }
            }));

            t.test("locale " + tag + ": seeded officers have ASCII names and can log in", () -> under(tag, () -> {
                Path dir = Files.createTempDirectory("smartcity-locale-officers");
                OfficerAuth auth = new OfficerAuth(dir, System::currentTimeMillis);
                Map<String, String> pw = passwords(dir.resolve("seed-officers.txt"), "off[0-9]{2} \\S+");
                T.eq(List.of("off01", "off02", "off03"), pw.keySet().stream().sorted().toList());
                String token = auth.login("off01", pw.get("off01"), "test");
                T.check(token != null, "off01 must be able to log in");
                T.eq("off01", auth.officer(token));
            }));

            t.test("locale " + tag + ": signed commands run end to end through both processors", () -> under(tag, () -> {
                city.resetForTests();
                try (ProcessorTest.Fixture f = new ProcessorTest.Fixture()) {
                    Envelope unlock = f.env("banking-payments", "UNLOCK_CHARGER", "charger-07",
                            Map.of("paymentId", "pay-locale-1"));
                    f.executed(f.payment, unlock, f.banking);
                    T.eq("UNLOCKED", city.deviceState("charger-07"));

                    Envelope override = f.env("emergency", "EMERGENCY_OVERRIDE", "corridor-b", Map.of());
                    f.executed(f.priority, override, f.emergency);
                    T.eq("PRIORITY_GREEN", city.deviceState("corridor-b"));
                    T.eq("HELD_OPEN", city.deviceState("gate-02"));

                    for (String segment : List.of("grid-north", "grid-south")) {
                        Envelope read = f.env("monitor", "GET_TELEMETRY", segment, Map.of());
                        TelemetryReply reply = TelemetryReply.fromJson(f.priority.process(read.toJson(), f.monitor));
                        T.check(reply.verify(f.receiptKey.getPublic()), "telemetry signature");
                        T.eq("EXECUTED", reply.status());
                        T.eq(segment, reply.readings().get("segment"));
                    }
                }
            }));
        }
        city.resetForTests();
    }
}
