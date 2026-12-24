package tr.smartcity.audit;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;

import tr.smartcity.common.Crypto;
import tr.smartcity.common.Json;
import tr.smartcity.common.LineHandler;

/**
 * The audit witness: keeps the city's signed checkpoints in a directory of
 * its own (in the monitor process, under another OS user than the city), so
 * that a later rewrite or truncation of the city's log can be proved.
 *
 * <p>A checkpoint is stored only if the city's signature is valid and its
 * index is higher than the last stored one. The same index with the same hash
 * is answered with OK and not stored again: the city attests its head again
 * after a restart, and re-sends a checkpoint whose reply was lost. The same
 * index with another hash, or a lower index, means the city's log was changed
 * after it had been witnessed; both are refused and reported to the conflict
 * listener.
 *
 * <p>Each stored line is the checkpoint JSON plus {@code wsig}, the witness's
 * Ed25519 signature over {@code idx|headHash|ts}. The line is forced to disk
 * before the reply is given, so an OK means the checkpoint survives a crash.
 */
public final class WitnessStore {
    /** Reply for a {@link tr.smartcity.common.LineServer} whose queue is full; {@link WitnessClient} retries on it. */
    public static final String BUSY_REPLY = "{\"ok\":false,\"error\":\"busy\"}";

    private final Path file;
    private final PublicKey cityAudit;
    private final PrivateKey witnessKey;
    private final FileChannel channel;

    // Guarded by this.
    private long lastIdx = -1;
    private String lastHash;
    private long lastTs;
    private Consumer<String> conflictListener = detail -> { };

    /**
     * Opens the witness directory (created if missing) and reloads the last
     * stored checkpoint. Every stored line must carry a valid city signature
     * and a higher index than the line before; otherwise the file was damaged
     * or edited and the constructor throws IllegalStateException.
     */
    public WitnessStore(Path dir, PublicKey cityAudit, PrivateKey witnessKey) {
        this.file = dir.resolve(Checkpoint.FILE);
        this.cityAudit = cityAudit;
        this.witnessKey = witnessKey;
        try {
            Files.createDirectories(dir);
            for (Checkpoint c : Checkpoint.readAll(dir)) {
                if (!c.verify(cityAudit) || c.idx() <= lastIdx) {
                    throw new IllegalStateException("witness file " + file + " is damaged at checkpoint " + c.idx());
                }
                remember(c);
            }
            this.channel = FileChannel.open(file,
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND);
        } catch (IOException | UncheckedIOException e) {
            throw new IllegalStateException("cannot open witness file " + file, e);
        } catch (IllegalStateException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new IllegalStateException("witness file " + file + " is damaged: " + e.getMessage(), e);
        }
    }

    /**
     * Handler for the checkpoint listener (port 9701). The LineServer it is
     * given to must require a client certificate and allow only CN {@code city}.
     */
    public LineHandler handler() {
        return (line, peer) -> accept(line);
    }

    /**
     * Checks one checkpoint message and stores it if it is new. Returns the
     * single-line JSON reply: {@code {"ok":true,"idx":n}} when the checkpoint
     * is (or already was) stored, {@code {"ok":false,"error":"..."}} when it is
     * refused for good. Throws UncheckedIOException if the file cannot be
     * written; the LineServer then drops the connection without a reply and
     * the client tries again.
     */
    public synchronized String accept(String checkpointJson) {
        Checkpoint c;
        try {
            c = Checkpoint.fromJson(checkpointJson);
        } catch (RuntimeException e) {
            return refuse("malformed checkpoint");
        }
        if (c.idx() < 0 || !c.headHash().matches("[0-9a-f]{64}")) {
            return refuse("malformed checkpoint");
        }
        if (!c.verify(cityAudit)) {
            return refuse("invalid city signature");
        }
        if (c.idx() == lastIdx && c.headHash().equals(lastHash)) {
            return ok(c.idx()); // re-sent after a restart or a lost reply: already stored
        }
        if (c.idx() == lastIdx) {
            alert("conflict at index " + c.idx() + ": witness holds " + lastHash + ", city now sends " + c.headHash());
            return refuse("conflict: another hash is already witnessed for index " + c.idx());
        }
        if (c.idx() < lastIdx) {
            alert("rollback: city sent index " + c.idx() + " after index " + lastIdx + " was witnessed");
            return refuse("stale: index " + lastIdx + " is already witnessed");
        }
        store(c);
        remember(c);
        return ok(c.idx());
    }

    /** Sets who is told (with a one-line description) when a conflicting or rolled-back checkpoint is refused. */
    public synchronized void setConflictListener(Consumer<String> listener) {
        this.conflictListener = listener;
    }

    /** Index of the last stored checkpoint, or -1 if there is none. */
    public synchronized long lastIdx() {
        return lastIdx;
    }

    /** Head hash of the last stored checkpoint, or null if there is none. */
    public synchronized String lastHash() {
        return lastHash;
    }

    /** City timestamp (epoch ms) of the last stored checkpoint, or 0 if there is none. */
    public synchronized long lastTs() {
        return lastTs;
    }

    /** True if a stored line carries a valid {@code wsig} of the given witness key over its checkpoint. */
    public static boolean countersigned(String storedLine, PublicKey witnessKey) {
        try {
            Checkpoint c = Checkpoint.fromJson(storedLine);
            byte[] wsig = Crypto.unb64(Json.getString(Json.parseObject(storedLine), "wsig"));
            return Crypto.verify(witnessKey, signedText(c), wsig);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Appends the countersigned checkpoint and forces it to disk. */
    private void store(Checkpoint c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("idx", c.idx());
        m.put("headHash", c.headHash());
        m.put("ts", c.ts());
        m.put("sig", c.sig());
        m.put("wsig", Crypto.b64(Crypto.sign(witnessKey, signedText(c))));
        try {
            ByteBuffer buf = ByteBuffer.wrap((Json.write(m) + "\n").getBytes(StandardCharsets.UTF_8));
            while (buf.hasRemaining()) {
                channel.write(buf);
            }
            channel.force(true);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot store checkpoint " + c.idx() + " in " + file, e);
        }
    }

    private void remember(Checkpoint c) {
        lastIdx = c.idx();
        lastHash = c.headHash();
        lastTs = c.ts();
    }

    /** Tells the listener; a listener that throws must not change the reply. */
    private void alert(String detail) {
        try {
            conflictListener.accept(detail);
        } catch (RuntimeException e) {
            System.err.println("witness: conflict listener failed: " + e);
        }
    }

    /** The text both the city and the witness sign: {@code idx|headHash|ts}. */
    private static byte[] signedText(Checkpoint c) {
        return (c.idx() + "|" + c.headHash() + "|" + c.ts()).getBytes(StandardCharsets.UTF_8);
    }

    private static String ok(long idx) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", true);
        m.put("idx", idx);
        return Json.write(m);
    }

    private static String refuse(String error) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", false);
        m.put("error", error);
        return Json.write(m);
    }
}
