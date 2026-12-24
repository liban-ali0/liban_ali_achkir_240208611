package tr.smartcity.emergency;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import javax.net.ssl.SSLContext;

import tr.smartcity.city.CityController;
import tr.smartcity.city.CityMain;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.Json;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.gateway.TelemetryReply;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;
import tr.smartcity.tools.Provision;

/**
 * The emergency service end to end: an in-process city and an in-process
 * EmergencyMain over provisioned key material and real mutual TLS, driven by
 * an officer client, plus unit tests of OfficerAuth with a test clock.
 */
public final class EmergencyTest implements Suite {
    private static final String MADE_UP_TOKEN = "A".repeat(43);

    private Path run;
    private EmergencyMain em;
    private long seq = 1_000_000; // far above anything the emergency service itself uses

    /** A mutual-TLS client holding the given directory's certificate, dialling from the given address. */
    private LineClient client(String dir, String from, InetAddress host, int port) throws Exception {
        Path d = run.resolve(dir);
        char[] pass = Files.readString(d.resolve("tls.pass")).toCharArray();
        SSLContext ctx = TlsContexts.client(d.resolve("tls.p12"), pass, d.resolve("trust.p12"), pass);
        return new LineClient(ctx, new InetSocketAddress(InetAddress.getByName(from), 0),
                new InetSocketAddress(host, port), 3000);
    }

    /** The officer's client: certificate officer-01, from the Safety LAN (loopback in dev). */
    private LineClient officer() throws Exception {
        return client("officer", "127.0.0.1", em.host(), em.port());
    }

    private static Map<String, Object> call(LineClient c, Map<String, Object> request) throws IOException {
        return Json.parseObject(c.request(Json.write(request)));
    }

    private static void refused(String code, Map<String, Object> reply) {
        T.eq(Map.of("ok", false, "error", code), reply);
    }

    private static String login(LineClient c, String user, String password) throws IOException {
        Map<String, Object> reply = call(c, Map.of("op", "LOGIN", "user", user, "password", password));
        T.eq(true, reply.get("ok"));
        return Json.getString(reply, "token");
    }

    /** A signed envelope from a provisioned identity, carrying its provisioned capability token. */
    private Envelope env(String service, String type, String target) throws IOException {
        PrivateKey key = Crypto.loadPrivate(run.resolve(service).resolve(service + ".key"));
        String cap = Files.readString(run.resolve(service).resolve("cap-" + service + ".token")).trim();
        return Envelope.create(type, target, Map.of(), service, service, cap, ++seq, System.currentTimeMillis(), key);
    }

    /** The JSON record of the audit line with the given index ({@code idx|ts|prev|record|hash}). */
    private static Map<String, Object> auditRecord(Path log, long idx) throws IOException {
        String line = Files.readAllLines(log).get((int) idx);
        String[] head = line.split("\\|", 4);
        T.eq(Long.toString(idx), head[0]);
        return Json.parseObject(head[3].substring(0, head[3].lastIndexOf('|')));
    }

    @Override
    public void run(T t) throws Exception {
        Path tmp = Files.createTempDirectory("smartcity-emergency");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> deleteTree(tmp)));
        run = tmp.resolve("run");
        Provision.provision(run);
        PublicKey receiptKey = Crypto.loadPublic(run.resolve("pub").resolve("city-receipt.pub"));
        Path dir = run.resolve("emergency");

        CityController controller = CityController.getInstance();
        controller.resetForTests();
        CityMain city = CityMain.loopback(run, Map.of());
        city.start();
        em = EmergencyMain.loopback(run, city.host(), city.priorityPort(), Map.of());
        em.start();
        Map<String, String> passwords = new HashMap<>();
        try {
            t.test("emergency: first start seeds three officers; only hashes are kept in officers.txt", () -> {
                Path seed = dir.resolve("seed-officers.txt");
                for (String line : Files.readAllLines(seed)) {
                    passwords.put(line.split(" ")[0], line.split(" ")[1]);
                }
                T.eq(List.of("off01", "off02", "off03"), passwords.keySet().stream().sorted().toList());
                T.eq("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(seed)));
                String stored = Files.readString(dir.resolve("officers.txt"));
                T.eq(3, stored.split("\n").length);
                for (String pw : passwords.values()) {
                    T.check(pw.length() >= 12 && !stored.contains(pw), "no clear password is stored");
                }
            });

            t.test("emergency: an officer's override turns corridor-a green and is audited as priority", () -> {
                try (LineClient c = officer()) {
                    String token = login(c, "off01", passwords.get("off01"));
                    Map<String, Object> reply = call(c, Map.of("op", "OVERRIDE", "token", token,
                            "corridor", "corridor-a"));
                    T.eq(true, reply.get("ok"));
                    Receipt r = Receipt.fromJson(Json.write(reply.get("receipt")));
                    T.check(r.verify(receiptKey), "the receipt is signed by city-receipt");
                    // The reply carries the command line the service sent, so the station can bind the receipt to it.
                    String command = Json.getString(reply, "command");
                    T.eq(r.cmdHash(), Crypto.hex(Crypto.sha256(
                            command.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
                    Envelope sent = Envelope.fromJson(command);
                    T.eq("EMERGENCY_OVERRIDE", sent.type());
                    T.eq("corridor-a", sent.target());
                    T.eq(r.cmdId(), sent.cmdId());
                    T.eq("EXECUTED", r.status());
                    T.eq("PRIORITY_GREEN", controller.deviceState("corridor-a"));

                    Map<String, Object> record = auditRecord(city.auditLog(), r.auditIdx());
                    T.eq("emergency", record.get("proc"));
                    T.eq("EMERGENCY_OVERRIDE", record.get("type"));
                    T.eq("corridor-a", record.get("target"));
                    T.eq(r.cmdId(), record.get("cmdId"));
                    T.eq(true, record.get("priority"));

                    // Idempotent for the officer: a repeat during the hold succeeds and only extends it.
                    long held = controller.holdUntil("corridor-a");
                    Map<String, Object> again = call(c, Map.of("op", "OVERRIDE", "token", token,
                            "corridor", "corridor-a"));
                    T.eq(true, again.get("ok"));
                    T.eq(2L, controller.actuations("corridor-a"));
                    T.check(controller.holdUntil("corridor-a") >= held, "the hold never shrinks");
                }
            });

            t.test("emergency: streetlight switching, then logout ends the session", () -> {
                try (LineClient c = officer()) {
                    String token = login(c, "off01", passwords.get("off01"));
                    Map<String, Object> reply = call(c, Map.of("op", "STREETLIGHT", "token", token,
                            "light", "light-07", "on", true));
                    T.eq(true, reply.get("ok"));
                    T.eq("ON", controller.deviceState("light-07"));
                    T.eq(Map.of("ok", true), call(c, Map.of("op", "LOGOUT", "token", token)));
                    refused("unauthorized", call(c, Map.of("op", "STREETLIGHT", "token", token,
                            "light", "light-07", "on", false)));
                    T.eq("ON", controller.deviceState("light-07"));
                }
            });

            t.test("emergency: a wrong password and a made-up token are refused", () -> {
                try (LineClient c = officer()) {
                    refused("unauthorized", call(c, Map.of("op", "LOGIN", "user", "off01",
                            "password", "not-the-password")));
                    refused("unauthorized", call(c, Map.of("op", "LOGIN", "user", "nobody",
                            "password", passwords.get("off01"))));
                    refused("unauthorized", call(c, Map.of("op", "OVERRIDE", "token", MADE_UP_TOKEN,
                            "corridor", "corridor-b")));
                    refused("unauthorized", call(c, Map.of("op", "STREETLIGHT", "token", MADE_UP_TOKEN,
                            "light", "light-08", "on", true)));
                    T.eq("NORMAL", controller.deviceState("corridor-b"));
                    T.eq("OFF", controller.deviceState("light-08"));
                }
            });

            t.test("emergency: every field is validated strictly", () -> {
                try (LineClient c = officer()) {
                    String token = login(c, "off01", passwords.get("off01"));
                    refused("bad_request", call(c, Map.of("op", "OVERRIDE", "token", token)));
                    refused("bad_request", call(c, Map.of("op", "OVERRIDE", "token", token,
                            "corridor", "corridor-b", "extra", 1L)));
                    refused("bad_request", call(c, Map.of("op", "OVERRIDE", "token", token,
                            "corridor", "corridor-b'; DROP TABLE x;--")));
                    refused("bad_request", call(c, Map.of("op", "OVERRIDE", "token", token,
                            "corridor", "charger-01")));
                    refused("bad_request", call(c, Map.of("op", "STREETLIGHT", "token", token,
                            "light", "light-08", "on", "true")));
                    refused("bad_request", call(c, Map.of("op", "LOGIN", "user", 7L, "password", "x")));
                    refused("bad_request", call(c, Map.of("op", "UNLOCK", "token", token)));
                    refused("bad_request", Json.parseObject(c.request("[not an object")));
                    // Well formed, but the city knows no such corridor: its signed refusal is passed on.
                    refused("city_rejected", call(c, Map.of("op", "OVERRIDE", "token", token,
                            "corridor", "corridor-z")));
                    T.eq("NORMAL", controller.deviceState("corridor-b"));
                }
            });

            t.test("emergency: the emergency key cannot issue UNLOCK_CHARGER", () -> {
                try (LineClient direct = client("emergency", "127.0.20.1", city.host(), city.priorityPort())) {
                    Receipt r = Receipt.fromJson(direct.request(
                            env("emergency", "UNLOCK_CHARGER", "charger-03").toJson()));
                    T.check(r.verify(receiptKey), "the refusal is signed");
                    T.eq("REJECTED", r.status());
                    T.eq("OUT_OF_SCOPE", r.reason());
                    T.eq("LOCKED", controller.deviceState("charger-03"));
                }
            });

            t.test("emergency: a client certificate other than officer-01 is refused", () -> {
                String line = Json.write(Map.of("op", "LOGIN", "user", "off01", "password", passwords.get("off01")));
                for (String other : List.of("monitor", "banking")) {
                    try (LineClient c = client(other, "127.0.0.1", em.host(), em.port())) {
                        T.throwsEx(IOException.class, () -> c.request(line));
                    }
                }
            });

            t.test("emergency: five wrong passwords lock the officer out, others are unaffected", () -> {
                try (LineClient c = officer()) {
                    for (int i = 0; i < OfficerAuth.MAX_FAILURES; i++) {
                        refused("unauthorized", call(c, Map.of("op", "LOGIN", "user", "off02",
                                "password", "wrong-guess-" + i)));
                    }
                    refused("unauthorized", call(c, Map.of("op", "LOGIN", "user", "off02",
                            "password", passwords.get("off02"))));
                    login(c, "off03", passwords.get("off03"));
                }
            });

            t.test("emergency: GET_TELEMETRY with the monitor identity returns readings signed by city-receipt", () -> {
                try (LineClient mon = client("monitor", "127.0.50.1", city.host(), city.priorityPort())) {
                    Envelope e = env("monitor", "GET_TELEMETRY", "grid-north");
                    TelemetryReply reply = TelemetryReply.fromJson(mon.request(e.toJson()));
                    T.check(reply.verify(receiptKey), "telemetry verifies under city-receipt.pub");
                    T.eq(e.cmdId(), reply.cmdId());
                    T.eq("grid-north", reply.readings().get("segment"));
                    // The emergency identity holds no telemetry scope.
                    try (LineClient direct = client("emergency", "127.0.20.1", city.host(), city.priorityPort())) {
                        T.eq("OUT_OF_SCOPE", Receipt.fromJson(direct.request(
                                env("emergency", "GET_TELEMETRY", "grid-north").toJson())).reason());
                    }
                }
            });

            t.test("emergency: after a restart sessions are gone and the sequence counter continues", () -> {
                String old;
                try (LineClient c = officer()) {
                    old = login(c, "off01", passwords.get("off01"));
                }
                em.stop();
                em = EmergencyMain.loopback(run, city.host(), city.priorityPort(), Map.of());
                em.start();
                try (LineClient c = officer()) {
                    refused("unauthorized", call(c, Map.of("op", "OVERRIDE", "token", old, "corridor", "corridor-c")));
                    String token = login(c, "off01", passwords.get("off01"));
                    // A counter restarting at 1 would be refused by the city as REPLAY_SEQUENCE.
                    T.eq(true, call(c, Map.of("op", "OVERRIDE", "token", token, "corridor", "corridor-c")).get("ok"));
                    T.eq("PRIORITY_GREEN", controller.deviceState("corridor-c"));
                }
            });
        } finally {
            em.stop();
            city.stop();
        }

        t.test("OfficerAuth: locks run out, sessions expire after 15 minutes, logout ends one", () -> {
            AtomicLong clock = new AtomicLong(1_000_000);
            OfficerAuth auth = new OfficerAuth(dir, clock::get); // loads the officers seeded above
            String good = passwords.get("off03");
            for (int i = 0; i < OfficerAuth.MAX_FAILURES; i++) {
                T.eq(null, auth.login("off03", "wrong-guess-" + i, "peer-a"));
            }
            T.eq(null, auth.login("off03", good, "peer-a"));
            T.check(auth.login("off03", good, "peer-b") != null, "the lock is per (user, peer)");
            clock.addAndGet(OfficerAuth.LOCK_MS);
            String token = auth.login("off03", good, "peer-a");
            T.check(token != null && token.matches("[A-Za-z0-9_-]{43}"), "a session token after the lock ran out");

            T.eq("off03", auth.officer(token));
            T.eq(null, auth.officer(MADE_UP_TOKEN));
            T.eq(null, auth.officer(null));
            T.eq(null, auth.officer("x"));
            clock.addAndGet(OfficerAuth.SESSION_MS - 1);
            T.eq("off03", auth.officer(token));
            clock.addAndGet(1);
            T.eq(null, auth.officer(token));

            // session.lifetimeMin: with a configured lifetime of one minute the session ends after one minute.
            OfficerAuth shortLived = new OfficerAuth(dir, clock::get, 60_000L);
            String brief = shortLived.login("off03", good, "peer-c");
            clock.addAndGet(59_999);
            T.eq("off03", shortLived.officer(brief));
            clock.addAndGet(1);
            T.eq(null, shortLived.officer(brief));
            T.throwsEx(IllegalArgumentException.class, () -> new OfficerAuth(dir, clock::get, 0));

            String second = auth.login("off03", good, "peer-a");
            auth.logout(second);
            T.eq(null, auth.officer(second));
            T.eq(null, auth.login("OFF03", good, "peer-a"));
            T.eq(null, auth.login("off03", null, "peer-a"));
        });

        t.test("OfficerAuth: a damaged officers file stops the service instead of opening it", () -> {
            Path broken = tmp.resolve("broken");
            Files.createDirectories(broken);
            Files.writeString(broken.resolve("officers.txt"), "off01 zz not-hex\n");
            T.throwsEx(IllegalStateException.class, () -> new OfficerAuth(broken, System::currentTimeMillis));
        });
        controller.resetForTests();
    }

    private static void deleteTree(Path dir) {
        try (Stream<Path> s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException e) {
            // Best effort: the directory is in the system temp area anyway.
        }
    }
}
