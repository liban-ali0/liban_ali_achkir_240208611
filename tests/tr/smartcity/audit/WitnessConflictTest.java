package tr.smartcity.audit;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;

import tr.smartcity.common.Crypto;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** How the witness keeps conflicts on record: bounded, deduplicated, and never silently lost. */
public final class WitnessConflictTest implements Suite {
    private static String hash(int n) {
        return String.format("%064x", n);
    }

    @Override
    public void run(T t) throws Exception {
        KeyPair city = Crypto.newEd25519();
        KeyPair witness = Crypto.newEd25519();
        Path tmp = Files.createTempDirectory("smartcity-conflicts");

        t.test("conflicts: the same conflicting checkpoint is recorded once, however often it is sent", () -> {
            Path dir = tmp.resolve("a");
            WitnessStore w = new WitnessStore(dir, city.getPublic(), witness.getPrivate());
            w.accept(Checkpoint.create(5, hash(1), 1000, city.getPrivate()).toJson());
            String bad = Checkpoint.create(5, hash(2), 1001, city.getPrivate()).toJson();
            for (int i = 0; i < 10; i++) {
                T.check(w.accept(bad).contains("\"ok\":false"), "refused every time");
            }
            T.eq(1L, w.conflictCount());
            T.eq(1, Files.readAllLines(dir.resolve(WitnessStore.CONFLICT_FILE)).size());
            T.check(w.firstConflict().startsWith("conflict at index 5"), w.firstConflict());
            T.eq(w.firstConflict(), w.lastConflict());
        });

        t.test("conflicts: at most 100 are recorded; the rest are counted, so the file stays small", () -> {
            Path dir = tmp.resolve("b");
            WitnessStore w = new WitnessStore(dir, city.getPublic(), witness.getPrivate());
            w.accept(Checkpoint.create(5, hash(1), 1000, city.getPrivate()).toJson());
            for (int i = 0; i < 130; i++) {
                w.accept(Checkpoint.create(5, hash(100 + i), 2000 + i, city.getPrivate()).toJson());
            }
            T.eq(130L, w.conflictCount());
            T.eq(WitnessStore.MAX_CONFLICTS, Files.readAllLines(dir.resolve(WitnessStore.CONFLICT_FILE)).size());
            T.check(w.firstConflict().contains(hash(100)), w.firstConflict());
            T.check(w.lastConflict().contains(hash(229)), w.lastConflict());
            // After a restart the recorded ones are still there and still deduplicated.
            WitnessStore again = new WitnessStore(dir, city.getPublic(), witness.getPrivate());
            T.eq((long) WitnessStore.MAX_CONFLICTS, again.conflictCount());
            again.accept(Checkpoint.create(5, hash(100), 2000, city.getPrivate()).toJson());
            T.eq(WitnessStore.MAX_CONFLICTS, Files.readAllLines(dir.resolve(WitnessStore.CONFLICT_FILE)).size());
        });

        t.test("conflicts: a torn record still counts as an unacknowledged conflict and the witness starts", () -> {
            Path dir = Files.createDirectories(tmp.resolve("c"));
            Files.writeString(dir.resolve(WitnessStore.CONFLICT_FILE), "{\"ts\":17981,\"detail\":\"conflict at ind");
            WitnessStore w = new WitnessStore(dir, city.getPublic(), witness.getPrivate());
            T.eq(1L, w.conflictCount());
            T.check(w.lastConflict().contains("unreadable conflict record")
                    && w.lastConflict().contains(WitnessStore.CONFLICT_FILE), w.lastConflict());
            T.check(w.accept(Checkpoint.create(0, hash(1), 1000, city.getPrivate()).toJson()).contains("\"ok\":true"),
                    "checkpoints are still stored");
        });

        t.test("conflicts: if the record cannot be written the conflict still shows and a second alert says so", () -> {
            Path dir = tmp.resolve("d");
            WitnessStore w = new WitnessStore(dir, city.getPublic(), witness.getPrivate());
            List<String> alerts = new ArrayList<>();
            w.setConflictListener(alerts::add);
            w.accept(Checkpoint.create(5, hash(1), 1000, city.getPrivate()).toJson());
            Files.createDirectory(dir.resolve(WitnessStore.CONFLICT_FILE)); // makes every write to it fail
            String reply = w.accept(Checkpoint.create(5, hash(2), 1001, city.getPrivate()).toJson());
            T.check(reply.contains("\"ok\":false"), reply);
            T.eq(1L, w.conflictCount());
            T.eq(2, alerts.size());
            T.check(alerts.get(0).startsWith("conflict at index 5"), alerts.get(0));
            T.check(alerts.get(1).contains("cannot record") && alerts.get(1).contains(WitnessStore.CONFLICT_FILE),
                    alerts.get(1));
        });
    }
}
