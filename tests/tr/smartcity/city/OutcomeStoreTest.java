package tr.smartcity.city;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.util.Optional;

import tr.smartcity.common.Crypto;
import tr.smartcity.common.Receipt;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests of the durable payment outcome table: markers, receipts, reload, torn and corrupt files. */
public final class OutcomeStoreTest implements Suite {
    private final KeyPair key = Crypto.newEd25519();

    private Receipt receipt(String paymentId) {
        return Receipt.create("c".repeat(64), paymentId, "h".repeat(64), "EXECUTED", null, 7, 1234, key.getPrivate());
    }

    @Override
    public void run(T t) throws Exception {
        Path dir = Files.createTempDirectory("smartcity-outcomes");

        t.test("outcomes: unknown, in progress, then stored", () -> {
            try (OutcomeStore s = new OutcomeStore(dir.resolve("a.log"))) {
                T.eq(Optional.empty(), s.find("pay-1"));
                T.check(!s.inDoubt("pay-1"), "an unknown payment is not in doubt");
                T.eq(Optional.empty(), s.command("pay-1"));
                s.begin("pay-1", "UNLOCK_CHARGER charger-01");
                T.check(s.inDoubt("pay-1"), "a begun payment without receipt is in doubt");
                T.eq(Optional.of("UNLOCK_CHARGER charger-01"), s.command("pay-1"));
                T.eq(Optional.empty(), s.find("pay-1"));
                Receipt r = receipt("pay-1");
                s.put("pay-1", r);
                T.eq(Optional.of(r), s.find("pay-1"));
                T.check(!s.inDoubt("pay-1"), "a stored payment is settled");
            }
        });

        t.test("outcomes: the first receipt of a payment is never replaced", () -> {
            try (OutcomeStore s = new OutcomeStore(dir.resolve("b.log"))) {
                Receipt first = receipt("pay-1");
                s.put("pay-1", first);
                T.throwsEx(IllegalStateException.class, () -> s.put("pay-1", receipt("pay-1")));
                T.throwsEx(IllegalStateException.class, () -> s.begin("pay-1", "UNLOCK_CHARGER charger-01"));
                T.eq(Optional.of(first), s.find("pay-1"));
            }
        });

        t.test("outcomes: receipts and markers survive a restart", () -> {
            Path file = dir.resolve("c.log");
            Receipt r = receipt("pay-1");
            try (OutcomeStore s = new OutcomeStore(file)) {
                s.begin("pay-1", "UNLOCK_CHARGER charger-01");
                s.put("pay-1", r);
                s.begin("pay-2", "OPEN_TRANSIT_GATE gate-01");
            }
            try (OutcomeStore s = new OutcomeStore(file)) {
                T.eq(Optional.of(r), s.find("pay-1"));
                T.check(s.find("pay-1").get().verify(key.getPublic()), "the reloaded receipt still verifies");
                T.eq(Optional.of("UNLOCK_CHARGER charger-01"), s.command("pay-1"));
                T.check(s.inDoubt("pay-2"), "the marker without receipt is still in doubt");
                T.eq(Optional.empty(), s.find("pay-3"));
            }
        });

        t.test("outcomes: a torn last line is dropped, a corrupt complete line refuses to load", () -> {
            Path file = dir.resolve("d.log");
            try (OutcomeStore s = new OutcomeStore(file)) {
                s.begin("pay-1", "UNLOCK_CHARGER charger-01");
            }
            Files.writeString(file, "{\"op\":\"DONE\",\"paymentId\":\"pay-1\",\"rec", StandardCharsets.UTF_8,
                    StandardOpenOption.APPEND);
            try (OutcomeStore s = new OutcomeStore(file)) {
                T.check(s.inDoubt("pay-1"), "the torn receipt does not count");
                s.begin("pay-2", "OPEN_TRANSIT_GATE gate-01"); // appended on a clean line
            }
            try (OutcomeStore s = new OutcomeStore(file)) {
                T.check(s.inDoubt("pay-1") && s.inDoubt("pay-2"), "both markers reload after the repair");
            }
            Files.writeString(file, "not json\n", StandardCharsets.UTF_8, StandardOpenOption.APPEND);
            T.throwsEx(IllegalStateException.class, () -> new OutcomeStore(file));
        });

        t.test("outcomes: 8 threads storing 50 payments each lose nothing", () -> {
            Path file = dir.resolve("e.log");
            try (OutcomeStore s = new OutcomeStore(file)) {
                Thread[] threads = new Thread[8];
                for (int i = 0; i < threads.length; i++) {
                    int n = i;
                    threads[i] = new Thread(() -> {
                        for (int j = 0; j < 50; j++) {
                            String id = "pay-" + n + "-" + j;
                            s.begin(id, "UNLOCK_CHARGER charger-01");
                            s.put(id, receipt(id));
                        }
                    });
                    threads[i].start();
                }
                for (Thread th : threads) {
                    th.join();
                }
            }
            try (OutcomeStore s = new OutcomeStore(file)) {
                for (int i = 0; i < 8; i++) {
                    for (int j = 0; j < 50; j++) {
                        T.check(s.find("pay-" + i + "-" + j).isPresent(), "missing pay-" + i + "-" + j);
                    }
                }
            }
        });
    }
}
