package tr.smartcity.monitoring;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;

import javax.net.ssl.SSLContext;

import tr.smartcity.audit.AuditVerifier;
import tr.smartcity.audit.Checkpoint;
import tr.smartcity.audit.WitnessStore;
import tr.smartcity.city.CityController;
import tr.smartcity.city.CityMain;
import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.Json;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.emergency.EmergencyMain;
import tr.smartcity.gui.DashboardModel.AuditView;
import tr.smartcity.gui.DashboardModel.ProbeView;
import tr.smartcity.monitoring.MetricCollector.Alert;
import tr.smartcity.monitoring.MetricCollector.ProcView;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;
import tr.smartcity.tools.AvailabilityProbe;
import tr.smartcity.tools.Provision;

/**
 * The monitor tied to real services: MonitorMain, CityMain and EmergencyMain
 * in-process on the dev loopback addresses over provisioned key material.
 * Metrics travel as real UDP datagrams from each service's own address,
 * checkpoints over real mutual TLS, and the probes make real requests.
 */
public final class MonitorIntegrationTest implements Suite {
    private Path run;
    private CityMain city;
    private long seq;

    /** A mutual-TLS client holding the given directory's certificate, dialling from the given address. */
    private LineClient client(String dir, String from, InetAddress host, int port) throws Exception {
        Path d = run.resolve(dir);
        char[] pass = Files.readString(d.resolve("tls.pass")).toCharArray();
        SSLContext ctx = TlsContexts.client(d.resolve("tls.p12"), pass, d.resolve("trust.p12"), pass);
        return new LineClient(ctx, new InetSocketAddress(InetAddress.getByName(from), 0),
                new InetSocketAddress(host, port), 3000);
    }

    /** A signed UNLOCK_CHARGER from the bank's payment identity. */
    private Envelope unlock(String charger, String paymentId) throws IOException {
        Path dir = run.resolve("banking");
        PrivateKey key = Crypto.loadPrivate(dir.resolve("banking-payments.key"));
        String cap = Files.readString(dir.resolve("cap-banking-payments.token")).trim();
        return Envelope.create("UNLOCK_CHARGER", charger, Map.of("paymentId", paymentId), "banking",
                "banking-payments", cap, ++seq, System.currentTimeMillis(), key);
    }

    /** Polls until the condition holds; fails with the message after the given time. */
    private static void await(long ms, String what, BooleanSupplier cond) throws InterruptedException {
        long end = System.nanoTime() + ms * 1_000_000L;
        while (!cond.getAsBoolean()) {
            T.check(System.nanoTime() < end, "not within " + ms + " ms: " + what);
            Thread.sleep(20);
        }
    }

    private static boolean hasAlert(MonitorMain monitor, String proc, String name) {
        for (Alert a : monitor.snapshot().alerts()) {
            if (a.proc().equals(proc) && a.name().equals(name)) {
                return true;
            }
        }
        return false;
    }

    private static ProbeView probe(MonitorMain monitor, String name) {
        return monitor.probes().stream().filter(p -> p.name().equals(name)).findFirst().orElse(null);
    }

    private static int freePort(String address) throws IOException {
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName(address))) {
            return s.getLocalPort();
        }
    }

    @Override
    public void run(T t) throws Exception {
        Path tmp = Files.createTempDirectory("smartcity-monitor");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> deleteTree(tmp)));
        run = tmp.resolve("run");
        Provision.provision(run);
        PublicKey receiptKey = Crypto.loadPublic(run.resolve("pub").resolve("city-receipt.pub"));
        PublicKey auditKey = Crypto.loadPublic(run.resolve("pub").resolve("city-audit.pub"));

        // The monitor starts first, as in ./run.sh all; the city's priority port is fixed beforehand for its probe.
        int priorityPort = freePort("127.0.40.1");
        MonitorMain monitor = MonitorMain.loopback(run, priorityPort, Map.of());
        monitor.start();
        Map<String, String> toMonitor = Map.of("monitor.host", "127.0.50.1",
                "monitor.metrics.port", Integer.toString(monitor.metricsPort()),
                "monitor.checkpoint.port", Integer.toString(monitor.checkpointPort()));
        CityController controller = CityController.getInstance();
        controller.resetForTests();
        Map<String, String> cityConf = new HashMap<>(toMonitor);
        cityConf.put("city.priority.port", Integer.toString(priorityPort));
        cityConf.put("audit.checkpointMs", "300");
        city = CityMain.loopback(run, cityConf);
        city.start();
        EmergencyMain em = EmergencyMain.loopback(run, city.host(), priorityPort, toMonitor);
        em.start();
        try {
            t.test("monitor: the city reports as trusted, counts the valid command and alerts on the forged one", () -> {
                try (LineClient bank = client("banking", "127.0.10.1", city.host(), city.normalPort())) {
                    Receipt ok = Receipt.fromJson(bank.request(unlock("charger-11", "pay-mon-1").toJson()));
                    T.eq("EXECUTED", ok.status());
                    Envelope e = unlock("charger-12", "pay-mon-2");
                    Envelope forged = new Envelope(e.v(), e.type(), "charger-13", e.params(), e.issuer(), e.keyId(),
                            e.cap(), e.nonce(), e.seq(), e.ts(), e.sig());
                    T.eq("BAD_SIGNATURE", Receipt.fromJson(bank.request(forged.toJson())).reason());
                }
                await(3000, "alert for the forged command", () -> hasAlert(monitor, "city", "alert.bad_signature"));
                await(3000, "cmd.ok and reject.bad_signature from the city", () -> {
                    ProcView v = monitor.snapshot().proc("city");
                    return v.counters().getOrDefault("cmd.ok", 0L) > 0
                            && v.counters().getOrDefault("reject.bad_signature", 0L) == 1;
                });
                ProcView v = monitor.snapshot().proc("city");
                T.check(v.trusted(), "the city is a trusted reporter");
                T.check(v.lastSeen() > 0, "the city was heard from");
                Alert alert = monitor.snapshot().alerts().stream()
                        .filter(a -> a.name().equals("alert.bad_signature")).findFirst().orElseThrow();
                T.check(alert.trusted() && alert.coalesced(), alert.toString());
                T.check(alert.detail().contains("payment") && alert.detail().contains("127.0.10.1"), alert.detail());
                T.eq(0L, monitor.snapshot().rejectedTotal()); // every datagram came from the right address and key
            });

            t.test("monitor: checkpoints reach the witness and the audit log verifies against its directory", () -> {
                await(3000, "a witnessed checkpoint", () -> monitor.witness().lastIdx() >= 1);
                AuditVerifier.Result res = AuditVerifier.verify(city.auditLog(), monitor.witnessDir(), auditKey);
                T.check(res.ok(), res.detail());
                T.check(!Files.exists(run.resolve("city").resolve("witness-local")), "no local fallback was used");
                String stored = Files.readAllLines(monitor.witnessDir().resolve(Checkpoint.FILE)).get(0);
                T.check(countersigned(stored), "stored checkpoints carry the witness signature");
                await(3000, "the city's audit.lastIdx gauge", () -> monitor.audit().lastIdx() >= 1);
                AuditView a = monitor.audit();
                T.check(a.lastWitnessedIdx() >= 1 && a.lastWitnessedTs() > 0, a.toString());
                T.eq("OK", a.verifierStatus());
            });

            t.test("monitor: the telemetry probe reads the city's priority port and reports availability", () -> {
                await(3000, "telemetry probes that succeeded", () -> {
                    ProbeView p = probe(monitor, "telemetry");
                    return p != null && p.ok() >= 5;
                });
                ProbeView p = probe(monitor, "telemetry");
                T.check(p.availability() > 0 && p.availability() <= 100, p.toString());
                T.eq(p.attempts(), p.ok() + p.late() + p.failed());
            });

            t.test("monitor: a failed officer login raises an alert from the emergency service", () -> {
                try (LineClient officer = client("officer", "127.0.0.1", em.host(), em.port())) {
                    Map<String, Object> reply = Json.parseObject(officer.request(Json.write(
                            Map.of("op", "LOGIN", "user", "off01", "password", "not-the-password"))));
                    T.eq(Map.of("ok", false, "error", "unauthorized"), reply);
                }
                await(3000, "alert for the failed login", () -> hasAlert(monitor, "emergency", "alert.bad_session"));
            });

            t.test("monitor: a login alert names the peer first and never repeats attacker-chosen text", () -> {
                try (LineClient officer = client("officer", "127.0.0.1", em.host(), em.port())) {
                    Map<String, Object> reply = Json.parseObject(officer.request(Json.write(
                            Map.of("op", "LOGIN", "user", "x'; DROP", "password", "not-the-password"))));
                    T.eq(Map.of("ok", false, "error", "unauthorized"), reply);
                }
                await(3000, "alert for the unknown user", () -> monitor.snapshot().alerts().stream()
                        .anyMatch(a -> a.proc().equals("emergency") && a.detail().contains("<unknown user>")));
                for (Alert a : monitor.snapshot().alerts()) {
                    if (a.proc().equals("emergency")) {
                        T.check(!a.detail().contains("DROP") && !a.detail().contains("x'"), a.detail());
                        T.check(a.detail().matches("x\\d+ from 127\\.0\\.0\\.1: .*"), a.detail());
                    }
                }
                // A known officer's name is safe to show and useful to the operator.
                T.check(monitor.snapshot().alerts().stream().anyMatch(a -> a.detail().contains("user off01")),
                        "the earlier failed login of off01 names the officer");
            });

            t.test("monitor: Emergency Override availability comes from the external probe, not from the service",
                    () -> {
                T.eq(null, probe(monitor, "emergency")); // nothing is shown before the probe has reported
                Map<String, String> conf = new HashMap<>(toMonitor);
                conf.put("runDir", run.toString());
                conf.put("emergency.host", em.host().getHostAddress());
                conf.put("emergency.port", Integer.toString(em.port()));
                conf.put("city.host", "127.0.40.1");
                conf.put("city.priority.port", Integer.toString(priorityPort));
                conf.put("probe.host", "127.0.20.9");
                conf.put("probe.hz", "10");
                conf.put("probe.deadlineMs", "250");
                ByteArrayOutputStream buf = new ByteArrayOutputStream();
                Path csvDir = tmp.resolve("probe-csv");
                List<AvailabilityProbe.Result> results = AvailabilityProbe.probeServices(Config.of(conf),
                        Duration.ofMillis(2200), csvDir, true, new PrintStream(buf, true, StandardCharsets.UTF_8));
                String out = buf.toString(StandardCharsets.UTF_8);
                T.eq(List.of("emergency", "telemetry"), results.stream().map(AvailabilityProbe.Result::name).toList());
                AvailabilityProbe.Result r = results.get(0);
                T.check(r.attempts() >= 20 && r.ok() >= r.attempts() - 3, out);
                T.check(results.get(1).ok() >= results.get(1).attempts() - 3, out);
                T.check(out.contains("SUMMARY emergency") && out.contains("SUMMARY telemetry"), out);
                T.check(Files.readAllLines(csvDir.resolve("emergency.csv")).size() > 20, "per-probe CSV rows");
                T.eq("PRIORITY_GREEN", controller.deviceState("corridor-a"));

                await(3000, "the probe's final totals at the monitor", () -> {
                    ProbeView p = probe(monitor, "emergency");
                    return p != null && p.attempts() == r.attempts();
                });
                ProbeView p = probe(monitor, "emergency");
                T.eq(r.ok(), p.ok());
                T.eq(r.late(), p.late());
                T.eq(r.failed(), p.failed());
                T.eq(100.0 * r.ok() / r.attempts(), p.availability());
                T.check(monitor.snapshot().proc("probe").trusted(), "the probe is a trusted reporter");
                // The service's own figures are there too, but they are not what availability is built from.
                await(3000, "override.ok from the emergency service", () -> monitor.snapshot().proc("emergency")
                        .counters().getOrDefault("override.ok", 0L) >= r.ok());
            });

            t.test("monitor: a conflicting checkpoint raises a local alert and turns the verifier status", () -> {
                PrivateKey cityAudit = Crypto.loadPrivate(run.resolve("city").resolve("city-audit.key"));
                long idx = monitor.witness().lastIdx();
                String reply = monitor.witness().accept(
                        Checkpoint.create(idx, "f".repeat(64), System.currentTimeMillis(), cityAudit).toJson());
                T.check(reply.contains("\"ok\":false"), reply);
                T.check(hasAlert(monitor, "monitor", MonitorMain.WITNESS_ALERT), "local alert is in the snapshot");
                T.check(monitor.audit().verifierStatus().startsWith("MISMATCH"), monitor.audit().verifierStatus());
            });

            t.test("monitor: headless mode appends the key figures to metrics.csv once a second", () -> {
                await(3000, "two rows in metrics.csv", () -> {
                    try {
                        return Files.readAllLines(monitor.metricsCsv()).size() >= 3;
                    } catch (IOException e) {
                        return false;
                    }
                });
                List<String> lines = Files.readAllLines(monitor.metricsCsv());
                T.eq(MonitorMain.CSV_HEADER, lines.get(0));
                int columns = MonitorMain.CSV_HEADER.split(",").length;
                String[] last = lines.get(lines.size() - 1).split(",", -1);
                T.eq(columns, last.length);
                T.check(Math.abs(System.currentTimeMillis() - Long.parseLong(last[0])) < 5000, "fresh timestamp");
                T.check(Double.parseDouble(last[8]) > 0, "city command p95: " + lines.get(lines.size() - 1));
                T.check(Double.parseDouble(last[10]) > 0, "telemetry availability: " + lines.get(lines.size() - 1));
                T.check(Integer.parseInt(last[11]) >= 2, "alerts: " + lines.get(lines.size() - 1));
            });

            t.test("monitor: with the monitor stopped the city keeps executing commands at once", () -> {
                monitor.stop();
                try (LineClient bank = client("banking", "127.0.10.1", city.host(), city.normalPort())) {
                    for (int i = 0; i < 20; i++) {
                        long start = System.nanoTime();
                        Receipt r = Receipt.fromJson(bank.request(unlock("charger-0" + (1 + i % 9), "pay-down-" + i).toJson()));
                        long ms = (System.nanoTime() - start) / 1_000_000;
                        T.check(r.verify(receiptKey), "receipt verifies");
                        T.eq("EXECUTED", r.status());
                        T.check(ms < 500, "command " + i + " took " + ms + " ms with the monitor down");
                    }
                    // Long enough for a checkpoint to be due and its delivery to fail: commands still go through.
                    Thread.sleep(700);
                    T.eq("EXECUTED", Receipt.fromJson(bank.request(unlock("charger-20", "pay-down-x").toJson())).status());
                }
                T.eq("UNLOCKED", controller.deviceState("charger-20"));
            });

            t.test("monitor: a witnessed conflict survives a restart of the monitor", () -> {
                MonitorMain again = MonitorMain.loopback(run, priorityPort, Map.of());
                again.start();
                try {
                    T.check(again.audit().verifierStatus().startsWith("MISMATCH"), again.audit().verifierStatus());
                    T.check(hasAlert(again, "monitor", MonitorMain.WITNESS_ALERT), "the conflict is alerted again");
                } finally {
                    again.stop();
                }
                String record = Files.readAllLines(monitor.witnessDir().resolve(WitnessStore.CONFLICT_FILE)).get(0);
                Map<String, Object> m = Json.parseObject(record);
                T.check(Json.getString(m, "detail").startsWith("conflict at index"), record);
                T.eq("f".repeat(64), Checkpoint.fromJson(Json.getString(m, "checkpoint")).headHash());

                // Only an operator's acknowledgement clears it, and the record is kept under another name.
                Path kept = WitnessStore.acknowledgeConflicts(monitor.witnessDir());
                T.eq(record, Files.readAllLines(kept).get(0));
                T.eq(null, WitnessStore.acknowledgeConflicts(monitor.witnessDir()));
                MonitorMain cleared = MonitorMain.loopback(run, priorityPort, Map.of());
                cleared.start();
                try {
                    T.eq("OK", cleared.audit().verifierStatus());
                    T.check(!hasAlert(cleared, "monitor", MonitorMain.WITNESS_ALERT), "no alert after the ack");
                } finally {
                    cleared.stop();
                }
            });
        } finally {
            monitor.stop();
            em.stop();
            city.stop();
            controller.resetForTests();
        }
    }

    private boolean countersigned(String storedLine) {
        return WitnessStore.countersigned(storedLine,
                Crypto.loadPublic(run.resolve("pub").resolve("witness.pub")));
    }

    private static void deleteTree(Path dir) {
        try (Stream<Path> s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException e) {
            // Best effort: the directory is in the system temp area anyway.
        }
    }
}
