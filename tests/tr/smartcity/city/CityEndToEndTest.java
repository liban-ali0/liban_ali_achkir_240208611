package tr.smartcity.city;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Comparator;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import javax.net.ssl.SSLContext;

import tr.smartcity.audit.AuditVerifier;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.gateway.TelemetryReply;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;
import tr.smartcity.tools.Provision;

/**
 * First end-to-end run: CityMain in-process on loopback with provisioned key
 * material, commands sent over real mutual TLS, receipts checked, and the
 * audit log verified against the checkpoints the test collected as witness.
 */
public final class CityEndToEndTest implements Suite {
    private Path run;
    private long seq;

    /** A mutual-TLS client of the given service, dialling from that service's dev address. */
    private LineClient client(String service, String fromAddress, CityMain city, int port) throws Exception {
        Path dir = run.resolve(service);
        char[] pass = Files.readString(dir.resolve("tls.pass")).toCharArray();
        SSLContext ctx = TlsContexts.client(dir.resolve("tls.p12"), pass, dir.resolve("trust.p12"), pass);
        return new LineClient(ctx, new InetSocketAddress(InetAddress.getByName(fromAddress), 0),
                new InetSocketAddress(city.host(), port), 3000);
    }

    /** A signed envelope from a provisioned identity, carrying its provisioned capability token. */
    private Envelope env(String service, String keyId, String type, String target, Map<String, Object> params)
            throws IOException {
        PrivateKey key = Crypto.loadPrivate(run.resolve(service).resolve(keyId + ".key"));
        String cap = Files.readString(run.resolve(service).resolve("cap-" + keyId + ".token")).trim();
        return Envelope.create(type, target, params, service, keyId, cap, ++seq, System.currentTimeMillis(), key);
    }

    @Override
    public void run(T t) throws Exception {
        Path tmp = Files.createTempDirectory("smartcity-e2e");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> deleteTree(tmp)));
        run = tmp.resolve("run");
        Provision.provision(run);
        PublicKey receiptKey = Crypto.loadPublic(run.resolve("pub").resolve("city-receipt.pub"));
        Path witness = tmp.resolve("witness");
        AtomicInteger rejections = new AtomicInteger();

        CityController controller = CityController.getInstance();
        controller.resetForTests();
        CityMain city = CityMain.loopback(run, Map.of());
        city.setCheckpointSink(c -> c.appendTo(witness)); // the test plays the witness
        city.setRejectionListener((proc, reason, detail, peer) -> rejections.incrementAndGet());
        city.start();
        try {
            t.test("e2e: a signed command over mTLS is executed, receipted and audited", () -> {
                try (LineClient bank = client("banking", "127.0.10.1", city, city.normalPort())) {
                    Envelope e = env("banking", "banking-payments", "UNLOCK_CHARGER", "charger-07",
                            Map.of("paymentId", "pay-e2e-1"));
                    Receipt r = Receipt.fromJson(bank.request(e.toJson()));
                    T.check(r.verify(receiptKey), "receipt verifies under city-receipt.pub");
                    T.eq("EXECUTED", r.status());
                    T.eq(e.cmdId(), r.cmdId());
                    T.eq("pay-e2e-1", r.paymentId());
                    T.eq("UNLOCKED", controller.deviceState("charger-07"));

                    // Same connection: the reconciler's query returns the very same receipt.
                    Envelope q = env("banking", "banking-payments", "QUERY_OUTCOME", "outcome",
                            Map.of("paymentId", "pay-e2e-1"));
                    T.eq(r, Receipt.fromJson(bank.request(q.toJson())));
                }
            });

            t.test("e2e: a forged command is refused with a signed receipt and nothing moves", () -> {
                try (LineClient bank = client("banking", "127.0.10.1", city, city.normalPort())) {
                    Envelope e = env("banking", "banking-payments", "UNLOCK_CHARGER", "charger-08",
                            Map.of("paymentId", "pay-e2e-2"));
                    Envelope forged = new Envelope(e.v(), e.type(), "charger-09", e.params(), e.issuer(), e.keyId(),
                            e.cap(), e.nonce(), e.seq(), e.ts(), e.sig());
                    int before = rejections.get();
                    Receipt r = Receipt.fromJson(bank.request(forged.toJson()));
                    T.check(r.verify(receiptKey), "the rejection is signed too");
                    T.eq("REJECTED", r.status());
                    T.eq("BAD_SIGNATURE", r.reason());
                    T.check(r.auditIdx() >= 0, "the rejection is audited");
                    T.eq("LOCKED", controller.deviceState("charger-08"));
                    T.eq("LOCKED", controller.deviceState("charger-09"));
                    T.eq(before + 1, rejections.get());
                }
            });

            t.test("e2e: emergency override and telemetry on the priority listener", () -> {
                try (LineClient em = client("emergency", "127.0.20.1", city, city.priorityPort());
                        LineClient mon = client("monitor", "127.0.50.1", city, city.priorityPort())) {
                    Receipt r = Receipt.fromJson(em.request(
                            env("emergency", "emergency", "EMERGENCY_OVERRIDE", "corridor-a", Map.of()).toJson()));
                    T.check(r.verify(receiptKey), "receipt verifies");
                    T.eq("EXECUTED", r.status());
                    T.eq("PRIORITY_GREEN", controller.deviceState("corridor-a"));

                    TelemetryReply tr = TelemetryReply.fromJson(mon.request(
                            env("monitor", "monitor", "GET_TELEMETRY", "grid-south", Map.of()).toJson()));
                    T.check(tr.verify(receiptKey), "telemetry verifies");
                    T.eq("grid-south", tr.readings().get("segment"));
                }
            });

            t.test("e2e: zones are enforced: banking cannot use the priority listener, nor a foreign address", () -> {
                String line = env("banking", "banking-payments", "UNLOCK_CHARGER", "charger-10",
                        Map.of("paymentId", "pay-e2e-3")).toJson();
                try (LineClient wrongPort = client("banking", "127.0.10.1", city, city.priorityPort())) {
                    T.throwsEx(IOException.class, () -> wrongPort.request(line)); // certificate CN not allowed there
                }
                try (LineClient wrongAddress = client("banking", "127.0.30.1", city, city.normalPort())) {
                    Receipt r = Receipt.fromJson(wrongAddress.request(line));
                    T.eq("BAD_SESSION", r.reason());
                }
                T.eq("LOCKED", controller.deviceState("charger-10"));
            });

            t.test("e2e: the busy reply is a signed REJECTED receipt with reason BUSY", () -> {
                PrivateKey key = Crypto.loadPrivate(run.resolve("city").resolve("city-receipt.key"));
                Receipt r = Receipt.fromJson(CityMain.busyReply(key));
                T.check(r.verify(receiptKey), "busy receipt verifies");
                T.eq("REJECTED", r.status());
                T.eq("BUSY", r.reason());
                T.eq(-1L, r.auditIdx());
            });
        } finally {
            city.stop();
        }

        t.test("e2e: AuditVerifier accepts the log against the witnessed checkpoints", () -> {
            Path log = city.auditLog();
            T.eq(run.resolve("city").resolve("audit.log").toAbsolutePath(), log.toAbsolutePath());
            T.check(Files.readAllLines(log).size() >= 6, "every outcome left a record");
            AuditVerifier.Result res = AuditVerifier.verify(log, witness,
                    Crypto.loadPublic(run.resolve("pub").resolve("city-audit.pub")));
            T.check(res.ok(), res.detail());
        });

        t.test("e2e: after a restart the outcome is still known, reads are answered and new commands wait one window", () -> {
            controller.resetForTests();
            CityMain again = CityMain.loopback(run, Map.of());
            again.setCheckpointSink(c -> c.appendTo(witness));
            again.start();
            try (LineClient bank = client("banking", "127.0.10.1", again, again.normalPort())) {
                Envelope q = env("banking", "banking-payments", "QUERY_OUTCOME", "outcome",
                        Map.of("paymentId", "pay-e2e-1"));
                // A read-only query is answered at once although it is dated inside the restart floor...
                Receipt known = Receipt.fromJson(bank.request(q.toJson()));
                T.eq("EXECUTED", known.status());
                T.eq("pay-e2e-1", known.paymentId());
                // ...a new state-changing command dated inside the floor is refused...
                Envelope fresh = env("banking", "banking-payments", "UNLOCK_CHARGER", "charger-08",
                        Map.of("paymentId", "pay-e2e-in-floor"));
                T.eq("STALE_TIMESTAMP", Receipt.fromJson(bank.request(fresh.toJson())).reason());
                T.eq(0L, controller.actuations("charger-08"));
                // ...and a resend of the payment is answered from the outcome table without touching replay state.
                Envelope resend = env("banking", "banking-payments", "UNLOCK_CHARGER", "charger-07",
                        Map.of("paymentId", "pay-e2e-1"));
                Receipt r = Receipt.fromJson(bank.request(resend.toJson()));
                T.eq("EXECUTED", r.status());
                T.eq("pay-e2e-1", r.paymentId());
                T.eq(0L, controller.actuations("charger-07")); // devices were reset above: no new actuation
            } finally {
                again.stop();
            }
            AuditVerifier.Result res = AuditVerifier.verify(again.auditLog(), witness,
                    Crypto.loadPublic(run.resolve("pub").resolve("city-audit.pub")));
            T.check(res.ok(), res.detail());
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
