package tr.smartcity.audit;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import tr.smartcity.common.Crypto;
import tr.smartcity.common.Json;
import tr.smartcity.common.JsonException;

/**
 * A signed statement by the city that the audit record at {@code idx} has hash
 * {@code headHash}. Because every record carries the hash of the one before
 * it, this fixes the whole log up to {@code idx}. Checkpoints are stored away
 * from the city host (by the witness) so that a later rewrite of the log can
 * be noticed. The signature is Ed25519 over the text {@code idx|headHash|ts},
 * base64 encoded.
 */
public record Checkpoint(long idx, String headHash, long ts, String sig) {
    /** Name of the file inside a witness directory: one checkpoint JSON per line. */
    public static final String FILE = "checkpoints.log";

    /** Builds and signs a checkpoint for the record at {@code idx}. */
    public static Checkpoint create(long idx, String headHash, long ts, PrivateKey key) {
        return new Checkpoint(idx, headHash, ts, Crypto.b64(Crypto.sign(key, signedText(idx, headHash, ts))));
    }

    /** True if the signature is a valid signature of this checkpoint by the given audit key. */
    public boolean verify(PublicKey auditKey) {
        if (sig == null) {
            return false; // no signature at all
        }
        try {
            return Crypto.verify(auditKey, signedText(idx, headHash, ts), Crypto.unb64(sig));
        } catch (IllegalArgumentException e) {
            return false; // signature text is not base64
        }
    }

    /** Returns the checkpoint as one line of JSON. */
    public String toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("idx", idx);
        m.put("headHash", headHash);
        m.put("ts", ts);
        m.put("sig", sig);
        return Json.write(m);
    }

    /**
     * Parses the JSON form. Extra fields are ignored so that the witness can
     * store its countersignature on the same line; a missing or mistyped field
     * or a negative index throws JsonException.
     */
    public static Checkpoint fromJson(String json) {
        Map<String, Object> m = Json.parseObject(json);
        long idx = Json.getLong(m, "idx");
        if (idx < 0) {
            throw new JsonException("checkpoint index must not be negative");
        }
        return new Checkpoint(idx, Json.getString(m, "headHash"), Json.getLong(m, "ts"), Json.getString(m, "sig"));
    }

    /** Appends this checkpoint to {@code checkpoints.log} in the witness directory, creating both if needed. */
    public void appendTo(Path witnessDir) {
        try {
            Files.createDirectories(witnessDir);
            Files.writeString(witnessDir.resolve(FILE), toJson() + "\n",
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot store checkpoint in " + witnessDir, e);
        }
    }

    /**
     * Reads every checkpoint stored in the witness directory, in file order.
     * Only a file that is confirmed absent (or a null directory) gives an
     * empty list; any other read error throws UncheckedIOException so that
     * "cannot read the witness" is never mistaken for "nothing witnessed".
     */
    public static List<Checkpoint> readAll(Path witnessDir) {
        List<Checkpoint> all = new ArrayList<>();
        if (witnessDir == null) {
            return all;
        }
        try {
            for (String line : Files.readAllLines(witnessDir.resolve(FILE))) {
                if (!line.isBlank()) {
                    all.add(fromJson(line));
                }
            }
        } catch (NoSuchFileException e) {
            return all;
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read checkpoints in " + witnessDir, e);
        }
        return all;
    }

    private static byte[] signedText(long idx, String headHash, long ts) {
        return (idx + "|" + headHash + "|" + ts).getBytes(StandardCharsets.UTF_8);
    }
}
