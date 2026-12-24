package tr.smartcity.tools;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.net.ssl.SSLContext;

import tr.smartcity.audit.AuditVerifier;
import tr.smartcity.city.CityController;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.LineServer;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Runs every attack of {@link AttackClient} against the five services
 * started in-process and requires each to be reported BLOCKED for the right
 * reason; then proves the harness can say NOT BLOCKED, by pointing one case
 * at a stub city that executes whatever it is sent.
 */
public final class AttackClientTest implements Suite {
    /** The defence each case must name in its reply. */
    private static final Map<String, String> EXPECTED = Map.ofEntries(
            Map.entry("forged-signature", "BAD_SIGNATURE"), Map.entry("replay", "REPLAY_NONCE"),
            Map.entry("stale-timestamp", "STALE_TIMESTAMP"), Map.entry("future-timestamp", "STALE_TIMESTAMP"),
            Map.entry("sequence-rewind", "REPLAY_SEQUENCE"), Map.entry("out-of-scope", "OUT_OF_SCOPE"),
            Map.entry("stolen-token-other-key", "BAD_TOKEN"), Map.entry("resident-as-officer", "TLS handshake"),
            Map.entry("resident-reads-other", "HTTP 404"), Map.entry("sqli-login", "HTTP 401"),
            Map.entry("sqli-target", "HTTP 400"), Map.entry("command-injection-target", "BAD_INPUT"),
            Map.entry("oversize-body", "HTTP 413"), Map.entry("xsrf-origin", "HTTP 403"),
            Map.entry("crypto-to-city", "connection dropped"), Map.entry("crypto-forged-metrics", "rose by 3"),
            Map.entry("audit-tamper", "against the witness FAILED"), Map.entry("double-spend-retry", "1 payment"),
            Map.entry("crypto-txref-reuse", "tx_ref_reused"));
    /** Cases whose rejection the city writes to its audit log: the line must carry the index. */
    private static final Set<String> AUDITED = Set.of("forged-signature", "replay", "stale-timestamp",
            "future-timestamp", "sequence-rewind", "out-of-scope", "stolen-token-other-key",
            "command-injection-target", "audit-tamper");

    @Override
    public void run(T t) throws Exception {
        Deployment d = Deployment.shared();
        CityController city = CityController.getInstance();
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        List<AttackClient.Result> results = new AttackClient(d.config(Map.of()))
                .runAll(new PrintStream(buf, true, StandardCharsets.UTF_8));
        String report = buf.toString(StandardCharsets.UTF_8);

        t.test("attack: all 19 cases run, in the listed order, one report line each", () -> {
            T.eq(19, AttackClient.cases().size());
            T.eq(AttackClient.cases(), results.stream().map(AttackClient.Result::name).toList());
            T.eq(19, report.split("\n").length);
            T.eq(EXPECTED.keySet(), Set.copyOf(AttackClient.cases()));
        });
        for (AttackClient.Result r : results) {
            t.test("attack: " + r.name() + " is BLOCKED (" + EXPECTED.get(r.name()) + ")", () -> {
                T.check(r.blocked(), r.line());
                T.check(r.line().startsWith("BLOCKED "), r.line());
                T.check(r.reply().contains(EXPECTED.get(r.name())), r.line());
                if (AUDITED.contains(r.name())) {
                    T.check(r.auditIdx() >= 0 && r.line().contains("[audit #" + r.auditIdx() + "]"), r.line());
                }
            });
        }
        t.test("attack: nothing was actuated, nobody else was charged, and the live audit log still verifies", () -> {
            T.eq("LOCKED", city.deviceState("charger-12"));
            T.eq("LOCKED", city.deviceState("charger-13"));
            T.eq("LOCKED", city.deviceState("charger-17")); // the forged cross-site payment
            T.eq("LOCKED", city.deviceState("charger-01"));
            T.eq("UNLOCKED", city.deviceState("charger-16")); // the one payment of double-spend-retry
            T.check(!city.deviceState("corridor-a").contains("PRIORITY_GREEN"), city.deviceState("corridor-a"));
            AuditVerifier.Result live = AuditVerifier.verify(d.city.auditLog(), d.monitor.witnessDir(),
                    Crypto.loadPublic(d.run.resolve("pub").resolve("city-audit.pub")));
            T.check(live.ok(), live.detail()); // audit-tamper worked on a copy
        });
        t.test("attack: the harness reports NOT BLOCKED when a (stub) city executes a forged command", () -> {
            Path dir = d.run.resolve("city");
            char[] pass = Files.readString(dir.resolve("tls.pass")).trim().toCharArray();
            SSLContext tls = TlsContexts.server(dir.resolve("tls.p12"), pass, dir.resolve("trust.p12"), pass);
            PrivateKey receiptKey = Crypto.loadPrivate(dir.resolve("city-receipt.key"));
            // A city without a security gateway: every line is "executed" and properly receipted.
            LineServer weak = new LineServer("weak-city", tls, new InetSocketAddress(
                    InetAddress.getByName("127.0.40.1"), 0), true, Set.of("banking"), 2, 4, "{}", (line, peer) -> {
                        String hash = Crypto.hex(Crypto.sha256(line.getBytes(StandardCharsets.UTF_8)));
                        return Receipt.create(hash, null, hash, "EXECUTED", null, 7, System.currentTimeMillis(),
                                receiptKey).toJson();
                    });
            weak.start();
            try {
                Map<String, String> m = new HashMap<>();
                m.put("city.normal.port", Integer.toString(weak.port()));
                AttackClient.Result r = new AttackClient(d.config(m)).run("forged-signature");
                T.check(!r.blocked(), r.line());
                T.check(r.line().startsWith("NOT BLOCKED") && r.reply().contains("EXECUTED"), r.line());
            } finally {
                weak.stop();
            }
        });
        t.test("attack: a case that cannot be carried out is not claimed as blocked", () -> {
            AttackClient.Result r = new AttackClient(d.config(Map.of("city.normal.port", "1"))).run("replay");
            T.check(!r.blocked() && r.reply().startsWith("ERROR"), r.line());
            T.throwsEx(IllegalArgumentException.class, () -> new AttackClient(d.config(Map.of())).run("no-such-case"));
        });
    }
}
