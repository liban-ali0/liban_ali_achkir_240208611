package tr.smartcity.gateway;

import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import tr.smartcity.audit.AuditLog;
import tr.smartcity.audit.AuditVerifier;
import tr.smartcity.city.CityController;
import tr.smartcity.city.OutcomeStore;
import tr.smartcity.common.CapabilityToken;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.KeyRegistry;
import tr.smartcity.common.PeerInfo;
import tr.smartcity.common.Receipt;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Tests of the Template Method pipeline and its two concrete processors: one
 * test per rejection reason, the order of signature and replay checks,
 * idempotent payments, the read-only operations and the audit trail.
 */
public final class ProcessorTest implements Suite {
    private static final long HOUR_MS = 3_600_000;

    /** Keys, tokens, stores and both processors over one temp directory; the test plays the witness. */
    static final class Fixture implements AutoCloseable {
        final Path dir = Files.createTempDirectory("smartcity-proc");
        final Path witness = dir.resolve("witness");
        final Path logFile = dir.resolve("audit.log");
        final KeyPair authority = Crypto.newEd25519();
        final KeyPair receiptKey = Crypto.newEd25519();
        final KeyPair auditKey = Crypto.newEd25519();
        final Map<String, KeyPair> keys = Map.of("banking-payments", Crypto.newEd25519(),
                "banking-delinquency", Crypto.newEd25519(), "emergency", Crypto.newEd25519(),
                "monitor", Crypto.newEd25519());
        final Map<String, List<String>> scopes = Map.of(
                "banking-payments", List.of("UNLOCK_CHARGER:charger-*", "OPEN_TRANSIT_GATE:gate-*"),
                "banking-delinquency", List.of("THROTTLE_METER:meter-*"),
                "emergency", List.of("EMERGENCY_OVERRIDE:corridor-*", "TOGGLE_STREETLIGHT:light-*"),
                "monitor", List.of("GET_TELEMETRY:grid-*"));
        final PeerInfo banking = new PeerInfo(InetAddress.getByName("127.0.10.1"), "banking");
        final PeerInfo emergency = new PeerInfo(InetAddress.getByName("127.0.20.1"), "emergency");
        final PeerInfo monitor = new PeerInfo(InetAddress.getByName("127.0.50.1"), "monitor");
        final AtomicLong seq = new AtomicLong();
        final AuditLog log;
        final OutcomeStore outcomes;
        final PaymentCommandProcessor payment;
        final EmergencyCommandProcessor priority;

        Fixture() throws Exception {
            Map<String, java.security.PublicKey> pub = new java.util.HashMap<>();
            keys.forEach((id, pair) -> pub.put(id, pair.getPublic()));
            SecurityGateway.getInstance().init(KeyRegistry.of(pub), authority.getPublic());
            long start = System.currentTimeMillis();
            log = new AuditLog(logFile, auditKey.getPrivate(), 50, 2000, c -> c.appendTo(witness));
            outcomes = new OutcomeStore(dir.resolve("outcomes.log"));
            payment = new PaymentCommandProcessor(new ReplayGuard(dir.resolve("replay-n.state"), 5000, 1024, start),
                    log, receiptKey.getPrivate(), Set.of(banking.address()), outcomes);
            priority = new EmergencyCommandProcessor(new ReplayGuard(dir.resolve("replay-p.state"), 5000, 1024, start),
                    log, receiptKey.getPrivate(), Set.of(emergency.address(), monitor.address()));
        }

        /** The capability token of an identity, as provisioned. */
        String cap(String keyId) {
            return CapabilityToken.issue("t-" + keyId, keyId, "SERVICE", scopes.get(keyId),
                    System.currentTimeMillis() + HOUR_MS, authority.getPrivate()).encode();
        }

        /** A correctly signed envelope with the identity's own token, a fresh nonce and the next sequence number. */
        Envelope env(String keyId, String type, String target, Map<String, Object> params) {
            return env(keyId, type, target, params, cap(keyId), System.currentTimeMillis());
        }

        Envelope env(String keyId, String type, String target, Map<String, Object> params, String cap, long ts) {
            String issuer = keyId.startsWith("banking") ? "banking" : keyId;
            return Envelope.create(type, target, params, issuer, keyId, cap, seq.incrementAndGet(), ts,
                    keys.get(keyId).getPrivate());
        }

        /** Sends a line and returns the reply as a receipt whose signature has been checked. */
        Receipt send(SecureCommandProcessor p, String line, PeerInfo peer) {
            Receipt r = Receipt.fromJson(p.process(line, peer));
            T.check(r.verify(receiptKey.getPublic()), "receipt must verify under the city receipt key");
            return r;
        }

        /** Sends a command that must be refused for the given reason, with an audit record. */
        Receipt refused(Reason reason, SecureCommandProcessor p, Envelope e, PeerInfo peer) {
            Receipt r = send(p, e.toJson(), peer);
            T.eq("REJECTED", r.status());
            T.eq(reason.name(), r.reason());
            T.eq(e.cmdId(), r.cmdId());
            T.check(r.auditIdx() >= 0, "a rejection is audited before the reply");
            return r;
        }

        Receipt executed(SecureCommandProcessor p, Envelope e, PeerInfo peer) {
            Receipt r = send(p, e.toJson(), peer);
            T.eq("EXECUTED", r.status());
            T.eq(null, r.reason());
            return r;
        }

        @Override
        public void close() {
            log.close();
            outcomes.close();
        }
    }

    private static String sha256(String line) {
        return Crypto.hex(Crypto.sha256(line.getBytes(StandardCharsets.UTF_8)));
    }

    /** The same envelope with one byte of its signature flipped. */
    private static Envelope forged(Envelope e) {
        byte[] sig = Crypto.unb64(e.sig());
        sig[7] ^= 1;
        return new Envelope(e.v(), e.type(), e.target(), e.params(), e.issuer(), e.keyId(), e.cap(), e.nonce(),
                e.seq(), e.ts(), Crypto.b64(sig));
    }

    @Override
    public void run(T t) throws Exception {
        CityController city = CityController.getInstance();
        city.resetForTests();
        Fixture f = new Fixture();

        t.test("processor: process() is final and the concrete processors cannot be subclassed", () -> {
            int mod = SecureCommandProcessor.class.getMethod("process", String.class, PeerInfo.class).getModifiers();
            T.check(Modifier.isFinal(mod) && Modifier.isPublic(mod), "process must be public final");
            T.check(Modifier.isAbstract(SecureCommandProcessor.class.getModifiers()), "template class is abstract");
            T.check(Modifier.isFinal(PaymentCommandProcessor.class.getModifiers()), "payment processor is final");
            T.check(Modifier.isFinal(EmergencyCommandProcessor.class.getModifiers()), "emergency processor is final");
        });

        t.test("processor: a valid command is executed, receipted and audited", () -> {
            Envelope e = f.env("banking-payments", "UNLOCK_CHARGER", "charger-01", Map.of("paymentId", "pay-1"));
            Receipt r = f.executed(f.payment, e, f.banking);
            T.eq(e.cmdId(), r.cmdId());
            T.eq("pay-1", r.paymentId());
            T.eq(sha256(e.toJson()), r.cmdHash());
            T.eq("UNLOCKED", city.deviceState("charger-01"));
            String line = Files.readAllLines(f.logFile).get((int) r.auditIdx());
            T.check(line.startsWith(r.auditIdx() + "|") && line.contains(e.cmdId()) && line.contains("EXECUTED"),
                    "audit record at auditIdx names the command: " + line);
        });

        t.test("processor: BAD_SESSION for a wrong or missing peer CN, and for the right CN from a wrong address", () -> {
            for (PeerInfo peer : List.of(new PeerInfo(f.banking.address(), "crypto"),
                    new PeerInfo(f.banking.address(), null), new PeerInfo(InetAddress.getByName("127.0.30.1"), "banking"),
                    f.emergency)) {
                Envelope e = f.env("banking-payments", "UNLOCK_CHARGER", "charger-02", Map.of("paymentId", "pay-2"));
                Receipt r = f.send(f.payment, e.toJson(), peer);
                T.eq("REJECTED", r.status());
                T.eq("BAD_SESSION", r.reason());
            }
            T.eq("LOCKED", city.deviceState("charger-02"));
        });

        t.test("processor: BAD_TOKEN for a token signed by another key, for another subject, or expired", () -> {
            KeyPair rogue = Crypto.newEd25519();
            long now = System.currentTimeMillis();
            List<String> scope = f.scopes.get("banking-payments");
            for (String cap : List.of(
                    CapabilityToken.issue("x", "banking-payments", "SERVICE", scope, now + HOUR_MS, rogue.getPrivate())
                            .encode(),
                    f.cap("banking-delinquency"),
                    CapabilityToken.issue("x", "banking-payments", "SERVICE", scope, now - 1, f.authority.getPrivate())
                            .encode())) {
                f.refused(Reason.BAD_TOKEN, f.payment, f.env("banking-payments", "UNLOCK_CHARGER", "charger-02",
                        Map.of("paymentId", "pay-2"), cap, now), f.banking);
            }
            T.eq("LOCKED", city.deviceState("charger-02"));
        });

        t.test("processor: OUT_OF_SCOPE for EMERGENCY_OVERRIDE with the banking token", () -> {
            f.refused(Reason.OUT_OF_SCOPE, f.payment,
                    f.env("banking-payments", "EMERGENCY_OVERRIDE", "corridor-a", Map.of()), f.banking);
            T.eq("NORMAL", city.deviceState("corridor-a"));
        });

        t.test("processor: OUT_OF_SCOPE for THROTTLE_METER with the payments key; the delinquency key may", () -> {
            f.refused(Reason.OUT_OF_SCOPE, f.payment,
                    f.env("banking-payments", "THROTTLE_METER", "meter-001", Map.of("percent", 10L)), f.banking);
            T.eq("LIMIT_100", city.deviceState("meter-001"));
            f.executed(f.payment, f.env("banking-delinquency", "THROTTLE_METER", "meter-001", Map.of("percent", 10L)),
                    f.banking);
            T.eq("LIMIT_10", city.deviceState("meter-001"));
        });

        t.test("processor: OUT_OF_SCOPE when the emergency key asks for a payment command", () -> {
            List<String> wide = List.of("UNLOCK_CHARGER:charger-*");
            String cap = CapabilityToken.issue("x", "emergency", "SERVICE", wide, System.currentTimeMillis() + HOUR_MS,
                    f.authority.getPrivate()).encode();
            // Even a (hypothetical) token with the scope is refused: the type is not served on this listener.
            f.refused(Reason.OUT_OF_SCOPE, f.priority, f.env("emergency", "UNLOCK_CHARGER", "charger-02",
                    Map.of("paymentId", "pay-2"), cap, System.currentTimeMillis()), f.emergency);
            f.refused(Reason.OUT_OF_SCOPE, f.priority,
                    f.env("emergency", "UNLOCK_CHARGER", "charger-02", Map.of("paymentId", "pay-2")), f.emergency);
            T.eq("LOCKED", city.deviceState("charger-02"));
        });

        t.test("processor: BAD_SIGNATURE for a flipped signature byte, and the nonce is not consumed", () -> {
            Envelope genuine = f.env("banking-payments", "OPEN_TRANSIT_GATE", "gate-01", Map.of("paymentId", "pay-3"));
            f.refused(Reason.BAD_SIGNATURE, f.payment, forged(genuine), f.banking);
            T.eq("CLOSED", city.deviceState("gate-01"));
            f.executed(f.payment, genuine, f.banking);
            T.eq("OPEN", city.deviceState("gate-01"));
        });

        t.test("processor: STALE_TIMESTAMP for a command 6 s old or 6 s ahead", () -> {
            for (long offset : new long[] {-6000, 6000}) {
                f.refused(Reason.STALE_TIMESTAMP, f.priority, f.env("emergency", "TOGGLE_STREETLIGHT", "light-01",
                        Map.of("on", true), f.cap("emergency"), System.currentTimeMillis() + offset), f.emergency);
            }
            T.eq("OFF", city.deviceState("light-01"));
        });

        t.test("processor: REPLAY_NONCE for a replayed line", () -> {
            Envelope e = f.env("emergency", "EMERGENCY_OVERRIDE", "corridor-b", Map.of());
            f.executed(f.priority, e, f.emergency);
            f.refused(Reason.REPLAY_NONCE, f.priority, e, f.emergency);
            T.eq(1L, city.actuations("corridor-b"));
        });

        t.test("processor: REPLAY_SEQUENCE for a fresh nonce on a used sequence number", () -> {
            Envelope first = f.env("emergency", "TOGGLE_STREETLIGHT", "light-02", Map.of("on", true));
            f.executed(f.priority, first, f.emergency);
            Envelope again = Envelope.create("TOGGLE_STREETLIGHT", "light-02", Map.of("on", false), "emergency",
                    "emergency", f.cap("emergency"), first.seq(), System.currentTimeMillis(),
                    f.keys.get("emergency").getPrivate());
            f.refused(Reason.REPLAY_SEQUENCE, f.priority, again, f.emergency);
            T.eq("ON", city.deviceState("light-02"));
        });

        t.test("processor: BAD_INPUT for an unparsable line, an unknown device and a missing paymentId", () -> {
            String garbage = "{\"type\":\"UNLOCK_CHARGER\"; DROP TABLE";
            Receipt r = f.send(f.payment, garbage, f.banking);
            T.eq("REJECTED", r.status());
            T.eq("BAD_INPUT", r.reason());
            T.eq(sha256(garbage), r.cmdId());
            T.eq(sha256(garbage), r.cmdHash());
            T.eq(null, r.paymentId());
            T.check(r.auditIdx() >= 0, "audited");
            f.refused(Reason.BAD_INPUT, f.payment,
                    f.env("banking-payments", "UNLOCK_CHARGER", "charger-99", Map.of("paymentId", "pay-4")), f.banking);
            f.refused(Reason.BAD_INPUT, f.payment,
                    f.env("banking-payments", "UNLOCK_CHARGER", "charger-02", Map.of()), f.banking);
            f.refused(Reason.BAD_INPUT, f.payment, f.env("banking-payments", "UNLOCK_CHARGER", "charger-02",
                    Map.of("paymentId", "x' OR '1'='1")), f.banking);
            T.eq("LOCKED", city.deviceState("charger-02"));
        });

        t.test("processor: INTERNAL when the gateway has no keys (fails closed), nothing actuated", () -> {
            SecurityGateway gw = SecurityGateway.getInstance();
            Envelope e = f.env("banking-payments", "UNLOCK_CHARGER", "charger-02", Map.of("paymentId", "pay-5"));
            Map<String, java.security.PublicKey> pub = new java.util.HashMap<>();
            f.keys.forEach((id, pair) -> pub.put(id, pair.getPublic()));
            gw.resetForTests();
            try {
                f.refused(Reason.INTERNAL, f.payment, e, f.banking);
            } finally {
                gw.init(KeyRegistry.of(pub), f.authority.getPublic());
            }
            T.eq("LOCKED", city.deviceState("charger-02"));
        });

        t.test("processor: the same paymentId twice actuates once and returns identical receipts", () -> {
            String first = f.payment.process(
                    f.env("banking-payments", "UNLOCK_CHARGER", "charger-03", Map.of("paymentId", "pay-6")).toJson(),
                    f.banking);
            Envelope retry = f.env("banking-payments", "UNLOCK_CHARGER", "charger-03", Map.of("paymentId", "pay-6"));
            T.eq(first, f.payment.process(retry.toJson(), f.banking));
            T.eq(first, f.payment.process(retry.toJson(), f.banking)); // even the very same line again
            T.eq("EXECUTED", Receipt.fromJson(first).status());
            T.eq(1L, city.actuations("charger-03"));
            // The payment id cannot be reused to open something else.
            f.refused(Reason.BAD_INPUT, f.payment,
                    f.env("banking-payments", "UNLOCK_CHARGER", "charger-04", Map.of("paymentId", "pay-6")), f.banking);
            T.eq("LOCKED", city.deviceState("charger-04"));
            // A retry must still be genuine: a forged one does not get the receipt.
            f.refused(Reason.BAD_SIGNATURE, f.payment, forged(
                    f.env("banking-payments", "UNLOCK_CHARGER", "charger-03", Map.of("paymentId", "pay-6"))), f.banking);
        });

        t.test("processor: 16 concurrent commands for one paymentId actuate once", () -> {
            int n = 16;
            List<String> replies = java.util.Collections.synchronizedList(new ArrayList<>());
            CountDownLatch go = new CountDownLatch(1);
            Thread[] threads = new Thread[n];
            for (int i = 0; i < n; i++) {
                String line = f.env("banking-payments", "UNLOCK_CHARGER", "charger-05", Map.of("paymentId", "pay-7"))
                        .toJson();
                threads[i] = new Thread(() -> {
                    try {
                        go.await();
                    } catch (InterruptedException e) {
                        return;
                    }
                    replies.add(f.payment.process(line, f.banking));
                });
                threads[i].start();
            }
            go.countDown();
            for (Thread th : threads) {
                th.join();
            }
            T.eq(n, replies.size());
            T.eq(1, new HashSet<>(replies).size());
            T.eq("EXECUTED", Receipt.fromJson(replies.get(0)).status());
            T.eq(1L, city.actuations("charger-05"));
        });

        t.test("processor: QUERY_OUTCOME returns the stored receipt, or UNKNOWN_PAYMENT", () -> {
            String stored = f.payment.process(
                    f.env("banking-payments", "OPEN_TRANSIT_GATE", "gate-02", Map.of("paymentId", "pay-8")).toJson(),
                    f.banking);
            Envelope q = f.env("banking-payments", "QUERY_OUTCOME", "outcome", Map.of("paymentId", "pay-8"));
            T.eq(stored, f.payment.process(q.toJson(), f.banking));
            // The delinquency identity may query too: any issuer of this listener may.
            T.eq(stored, f.payment.process(f.env("banking-delinquency", "QUERY_OUTCOME", "outcome",
                    Map.of("paymentId", "pay-8")).toJson(), f.banking));

            Envelope unknown = f.env("banking-payments", "QUERY_OUTCOME", "outcome", Map.of("paymentId", "pay-none"));
            Receipt r = f.send(f.payment, unknown.toJson(), f.banking);
            T.eq("UNKNOWN_PAYMENT", r.status());
            T.eq("pay-none", r.paymentId());
            T.eq(unknown.cmdId(), r.cmdId());
            T.check(r.auditIdx() >= 0, "queries are audited");
            // A query is a signed command like any other.
            f.refused(Reason.REPLAY_NONCE, f.payment, unknown, f.banking);
            f.refused(Reason.BAD_SIGNATURE, f.payment, forged(q), f.banking);
            f.refused(Reason.BAD_INPUT, f.payment, f.env("banking-payments", "QUERY_OUTCOME", "outcome", Map.of()),
                    f.banking);
            // A rejected command leaves no outcome behind, so the bank may resend it.
            f.refused(Reason.BAD_INPUT, f.payment,
                    f.env("banking-payments", "UNLOCK_CHARGER", "charger-77", Map.of("paymentId", "pay-9")), f.banking);
            T.eq("UNKNOWN_PAYMENT", f.send(f.payment, f.env("banking-payments", "QUERY_OUTCOME", "outcome",
                    Map.of("paymentId", "pay-9")).toJson(), f.banking).status());
        });

        t.test("processor: a payment interrupted between marker and receipt is IN_DOUBT, never actuated again", () -> {
            f.outcomes.begin("pay-crash", "UNLOCK_CHARGER charger-06"); // what a crash right after the marker leaves
            Receipt q = f.send(f.payment, f.env("banking-payments", "QUERY_OUTCOME", "outcome",
                    Map.of("paymentId", "pay-crash")).toJson(), f.banking);
            T.eq("IN_DOUBT", q.status());
            T.eq("pay-crash", q.paymentId());
            Receipt resend = f.send(f.payment, f.env("banking-payments", "UNLOCK_CHARGER", "charger-06",
                    Map.of("paymentId", "pay-crash")).toJson(), f.banking);
            T.eq("IN_DOUBT", resend.status());
            T.eq("LOCKED", city.deviceState("charger-06"));
        });

        t.test("processor: GET_TELEMETRY needs the monitor's scope and returns signed readings", () -> {
            Envelope e = f.env("monitor", "GET_TELEMETRY", "grid-north", Map.of());
            TelemetryReply reply = TelemetryReply.fromJson(f.priority.process(e.toJson(), f.monitor));
            T.check(reply.verify(f.receiptKey.getPublic()), "telemetry is signed by the city receipt key");
            T.eq(e.cmdId(), reply.cmdId());
            T.eq("EXECUTED", reply.status());
            T.eq("grid-north", reply.readings().get("segment"));
            T.check(reply.readings().get("loadKw") instanceof Long, "readings carry the load");
            T.check(reply.auditIdx() >= 0, "telemetry reads are audited");
            Map<String, Object> tampered = new java.util.LinkedHashMap<>(reply.readings());
            tampered.put("loadKw", 1L);
            T.check(!new TelemetryReply(reply.cmdId(), reply.cmdHash(), reply.status(), tampered, reply.auditIdx(),
                    reply.ts(), reply.sig()).verify(f.receiptKey.getPublic()), "changed readings must not verify");

            f.refused(Reason.OUT_OF_SCOPE, f.priority, f.env("emergency", "GET_TELEMETRY", "grid-north", Map.of()),
                    f.emergency);
            f.refused(Reason.OUT_OF_SCOPE, f.priority, f.env("monitor", "EMERGENCY_OVERRIDE", "corridor-c", Map.of()),
                    f.monitor);
            T.eq("NORMAL", city.deviceState("corridor-c"));
            // The monitor's key from the emergency host: the key does not belong to that peer.
            f.refused(Reason.BAD_TOKEN, f.priority, f.env("monitor", "GET_TELEMETRY", "grid-north", Map.of()),
                    f.emergency);
        });

        f.close();
        t.test("processor: the audit log of the whole run verifies against the witnessed checkpoints", () -> {
            AuditVerifier.Result res = AuditVerifier.verify(f.logFile, f.witness, f.auditKey.getPublic());
            T.check(res.ok(), res.detail());
            T.check(!Files.readString(f.logFile).contains("DROP TABLE"), "raw rejected input is not copied to the log");
        });

        t.test("processor: unauthenticated rejects are audited at most 50 times a second, the rest counted", () -> {
            Fixture g = new Fixture();
            try {
                AtomicLong clock = new AtomicLong(System.currentTimeMillis());
                AtomicInteger events = new AtomicInteger();
                g.payment.setClockForTests(clock::get);
                g.payment.setRejectionListener((proc, reason, detail, peer) -> {
                    T.eq("payment", proc);
                    T.eq(Reason.BAD_INPUT, reason);
                    events.incrementAndGet();
                });
                int audited = 0;
                for (int i = 0; i < 80; i++) {
                    Receipt r = g.send(g.payment, "garbage " + i, g.banking);
                    T.eq("BAD_INPUT", r.reason());
                    T.eq(i < 50, r.auditIdx() >= 0);
                    audited += r.auditIdx() >= 0 ? 1 : 0;
                }
                T.eq(50, audited);
                T.eq(30L, g.payment.suppressedRejects());
                T.eq(80, events.get());
                // A genuine command is unaffected by the cap, and so is its rejection after authentication.
                clock.set(System.currentTimeMillis());
                g.executed(g.payment, g.env("banking-delinquency", "THROTTLE_METER", "meter-002",
                        Map.of("percent", 50L)), g.banking);
                g.refused(Reason.BAD_INPUT, g.payment, g.env("banking-delinquency", "THROTTLE_METER", "meter-002",
                        Map.of("percent", 500L)), g.banking);
                // The next second: audited again, and the record says how many were left out.
                clock.addAndGet(1000);
                Receipt next = g.send(g.payment, "garbage again", g.banking);
                T.check(next.auditIdx() >= 0, "audited again after the window");
                g.close();
                String line = Files.readAllLines(g.logFile).get((int) next.auditIdx());
                T.check(line.contains("\"suppressed\":30"), "summary of suppressed records: " + line);
                T.eq(53, Files.readAllLines(g.logFile).size());
            } finally {
                g.close();
            }
        });

        t.test("processor: after a restart reads are answered at once, state-changing commands wait one window", () -> {
            Fixture g = new Fixture();
            try {
                g.executed(g.payment, g.env("banking-payments", "UNLOCK_CHARGER", "charger-11",
                        Map.of("paymentId", "pay-before-restart")), g.banking);
                // The city restarts: new guards over the same state files, so each has the post-restart floor.
                AtomicLong clock = new AtomicLong(System.currentTimeMillis());
                long start = clock.get();
                PaymentCommandProcessor payment = new PaymentCommandProcessor(
                        new ReplayGuard(g.dir.resolve("replay-n.state"), 5000, 1024, start), g.log,
                        g.receiptKey.getPrivate(), Set.of(g.banking.address()), g.outcomes);
                EmergencyCommandProcessor priority = new EmergencyCommandProcessor(
                        new ReplayGuard(g.dir.resolve("replay-p.state"), 5000, 1024, start), g.log,
                        g.receiptKey.getPrivate(), Set.of(g.emergency.address(), g.monitor.address()));
                payment.setClockForTests(clock::get);
                priority.setClockForTests(clock::get);
                clock.addAndGet(10);

                for (String segment : List.of("grid-north", "grid-south")) {
                    Envelope read = g.env("monitor", "GET_TELEMETRY", segment, Map.of(), g.cap("monitor"), clock.get());
                    TelemetryReply reply = TelemetryReply.fromJson(priority.process(read.toJson(), g.monitor));
                    T.eq("EXECUTED", reply.status());
                    T.eq(segment, reply.readings().get("segment"));
                }
                Envelope known = g.env("banking-payments", "QUERY_OUTCOME", "outcome",
                        Map.of("paymentId", "pay-before-restart"), g.cap("banking-payments"), clock.get());
                T.eq("EXECUTED", g.send(payment, known.toJson(), g.banking).status());
                Envelope unknown = g.env("banking-payments", "QUERY_OUTCOME", "outcome",
                        Map.of("paymentId", "pay-never"), g.cap("banking-payments"), clock.get());
                T.eq("UNKNOWN_PAYMENT", g.send(payment, unknown.toJson(), g.banking).status());
                // A replayed read is still refused: the nonce and sequence checks apply to reads too.
                T.eq("REPLAY_NONCE", g.send(payment, unknown.toJson(), g.banking).reason());

                Envelope unlock = g.env("banking-payments", "UNLOCK_CHARGER", "charger-12",
                        Map.of("paymentId", "pay-in-floor"), g.cap("banking-payments"), clock.get());
                g.refused(Reason.STALE_TIMESTAMP, payment, unlock, g.banking);
                T.eq("LOCKED", city.deviceState("charger-12"));
                Envelope override = g.env("emergency", "EMERGENCY_OVERRIDE", "corridor-d", Map.of(), g.cap("emergency"),
                        clock.get());
                g.refused(Reason.STALE_TIMESTAMP, priority, override, g.emergency);
                T.eq("NORMAL", city.deviceState("corridor-d"));

                // One window after the restart, state-changing commands are served again.
                clock.set(start + 5000);
                g.executed(payment, g.env("banking-payments", "UNLOCK_CHARGER", "charger-12",
                        Map.of("paymentId", "pay-after-floor"), g.cap("banking-payments"), clock.get()), g.banking);
                g.executed(priority, g.env("emergency", "EMERGENCY_OVERRIDE", "corridor-d", Map.of(), g.cap("emergency"),
                        clock.get()), g.emergency);
            } finally {
                g.close();
            }
        });

        t.test("processor: token expiry is judged by the processor's clock, not the wall clock", () -> {
            Fixture g = new Fixture();
            try {
                long exp = 1_900_000_000_000L; // a fixed instant; the test does not depend on the current time
                String cap = CapabilityToken.issue("t-clock", "banking-delinquency", "SERVICE",
                        List.of("THROTTLE_METER:meter-*"), exp, g.authority.getPrivate()).encode();
                AtomicLong clock = new AtomicLong(exp - 1);
                g.payment.setClockForTests(clock::get);
                g.executed(g.payment, g.env("banking-delinquency", "THROTTLE_METER", "meter-020", Map.of("percent", 40L),
                        cap, clock.get()), g.banking);
                T.eq("LIMIT_40", city.deviceState("meter-020"));
                clock.set(exp);
                Receipt r = g.refused(Reason.BAD_TOKEN, g.payment, g.env("banking-delinquency", "THROTTLE_METER",
                        "meter-020", Map.of("percent", 10L), cap, clock.get()), g.banking);
                T.eq("REJECTED", r.status());
                T.eq("LIMIT_40", city.deviceState("meter-020"));
            } finally {
                g.close();
            }
        });

        t.test("processor: a throwing rejection listener does not disturb the reply", () -> {
            try (Fixture g = new Fixture()) {
                g.priority.setRejectionListener((proc, reason, detail, peer) -> {
                    throw new IllegalStateException("observer failure");
                });
                Receipt r = g.send(g.priority, "nonsense", g.emergency);
                T.eq("BAD_INPUT", r.reason());
            }
        });

        SecurityGateway.getInstance().resetForTests();
        city.resetForTests();
    }
}
