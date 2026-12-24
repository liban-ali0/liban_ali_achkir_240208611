package tr.smartcity.monitoring;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import tr.smartcity.audit.AuditLog;
import tr.smartcity.audit.AuditVerifier;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Json;
import tr.smartcity.gateway.Reason;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** AuditObserver: security events become audit records, within the two limits the class promises. */
public final class AuditObserverTest implements Suite {
    /** The JSON record of every line of an audit log ({@code idx|ts|prev|record|hash}). */
    private static List<Map<String, Object>> records(Path log) throws Exception {
        return Files.readAllLines(log).stream().map(line -> {
            String rest = line.split("\\|", 4)[3];
            return Json.parseObject(rest.substring(0, rest.lastIndexOf('|')));
        }).toList();
    }

    @Override
    public void run(T t) throws Exception {
        Path dir = Files.createTempDirectory("smartcity-auditobs");

        t.test("audit observer: events published on the bus are appended to the audit log", () -> {
            Path file = dir.resolve("a.log");
            AuditObserver observer;
            try (AuditLog log = new AuditLog(file, Crypto.newEd25519().getPrivate(), 50, 2000, c -> { });
                    SecurityEventBus bus = new SecurityEventBus()) {
                observer = new AuditObserver(log);
                bus.subscribe(observer);
                bus.publish(SecurityEvent.rejected("city", Reason.BAD_SIGNATURE, "forged\ncommand"));
                bus.publish(SecurityEvent.of("city", SecurityEvent.ALERT, "witness refused a checkpoint"));
            } // the bus closes first and delivers what is queued while the log is still open
            T.eq(2L, observer.written());
            List<Map<String, Object>> records = records(file);
            T.eq(2, records.size());
            T.eq("city", records.get(0).get("proc"));
            T.eq(AuditObserver.EVENT, records.get(0).get("event"));
            T.eq("REJECTED", records.get(0).get("kind"));
            T.eq("BAD_SIGNATURE", records.get(0).get("reason"));
            T.eq("forged?command", records.get(0).get("detail"));
            T.eq("ALERT", records.get(1).get("kind"));
            T.eq(null, records.get(1).get("reason"));
            T.check(AuditVerifier.verifyChainOnly(file).ok(), "the chain still verifies");
        });

        t.test("audit observer: rejections can be left to the component that audits them itself", () -> {
            Path file = dir.resolve("b.log");
            try (AuditLog log = new AuditLog(file, Crypto.newEd25519().getPrivate(), 50, 2000, c -> { })) {
                AuditObserver observer = new AuditObserver(log, false);
                observer.onEvent(SecurityEvent.rejected("city", Reason.REPLAY_NONCE, "seen before"));
                observer.onEvent(SecurityEvent.of("city", SecurityEvent.ALERT, "kept"));
                T.eq(1L, observer.written());
            }
            T.eq("kept", records(file).get(0).get("detail"));
        });

        t.test("audit observer: a flood writes at most 20 records a second and reports the rest as suppressed", () -> {
            Path file = dir.resolve("c.log");
            try (AuditLog log = new AuditLog(file, Crypto.newEd25519().getPrivate(), 1000, 60_000, c -> { })) {
                AuditObserver observer = new AuditObserver(log);
                for (int i = 0; i < 500; i++) {
                    observer.onEvent(SecurityEvent.of("city", SecurityEvent.ALERT, "flood " + i));
                }
                T.check(observer.written() <= 2L * AuditObserver.MAX_PER_SECOND, "wrote " + observer.written());
                Thread.sleep(1100);
                observer.onEvent(SecurityEvent.of("city", SecurityEvent.ALERT, "after the flood"));
                long written = observer.written();
                List<Map<String, Object>> records = records(file);
                T.eq(written, (long) records.size());
                Map<String, Object> last = records.get(records.size() - 1);
                T.eq("after the flood", last.get("detail"));
                T.eq(500L - (written - 1), last.get("suppressed"));
            }
        });

        t.test("audit observer: a closed log is counted, never thrown at the bus", () -> {
            AuditLog log = new AuditLog(dir.resolve("d.log"), Crypto.newEd25519().getPrivate(), 50, 2000, c -> { });
            log.close();
            AuditObserver observer = new AuditObserver(log);
            observer.onEvent(SecurityEvent.of("city", SecurityEvent.ALERT, "too late"));
            T.eq(0L, observer.written());
            T.eq(1L, observer.failed());
        });
    }
}
