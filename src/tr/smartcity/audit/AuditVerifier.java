package tr.smartcity.audit;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.function.BiFunction;

import tr.smartcity.common.Crypto;

/**
 * Offline check of an audit log. It recomputes the hash chain (index
 * continuity, link to the previous hash, record hash) and compares the log
 * with the checkpoints held by the witness: each must carry a valid city
 * signature and name the hash the log really has at that index. A chain that
 * is consistent but was rewritten, or cut below a witnessed index, fails here.
 * Records newer than the last witnessed checkpoint are protected by the chain
 * only (a stated limitation of the design).
 */
public final class AuditVerifier {
    /** Outcome of a verification; {@code firstBadIdx} is -1 when the log is good or no index applies. */
    public record Result(boolean ok, long firstBadIdx, String detail, Cause cause) {
        /** A result whose cause follows from {@code ok}: OK or FAILED. */
        public Result(boolean ok, long firstBadIdx, String detail) {
            this(ok, firstBadIdx, detail, ok ? Cause.OK : Cause.FAILED);
        }
    }

    /** Why a result is what it is; the command line chooses its verdict word from this, never from the text. */
    public enum Cause { OK, FAILED, TORN_TAIL }

    /**
     * Start of the detail text for a log whose last line has no newline: a
     * record whose write was cut off by a crash. The writer releases an
     * appender only after the whole batch, newline included, is forced to
     * disk, so such a record was never acknowledged to anyone.
     */
    public static final String TORN_TAIL = "unterminated final record, not acknowledged";

    /**
     * What a chain scan found: the result, the number of good records, the
     * hash of the last one, the number of bytes those records occupy, and
     * whether the only problem is an unterminated last line after them.
     */
    record Chain(Result result, long count, String head, long goodBytes, boolean tornTail) {
    }

    private AuditVerifier() {
    }

    /**
     * Checks the hash chain alone, without any witness. A passing result only
     * says the file is internally consistent: whoever controls the city host
     * can rewrite or shorten the log and recompute the chain, so the detail
     * states that the result is NOT witnessed.
     */
    public static Result verifyChainOnly(Path log) {
        if (!Files.isRegularFile(log)) {
            return new Result(false, 0, "log file is missing: " + log);
        }
        Chain chain = scan(log, (idx, hash) -> null);
        if (chain.tornTail) {
            // Without a witness nobody can tell a crash from a log that was cut and given a partial line.
            return new Result(false, chain.result.firstBadIdx, chain.result.detail
                    + "; NOT witnessed: a log truncated on purpose and left with a partial line looks the same",
                    Cause.TORN_TAIL);
        }
        return !chain.result.ok ? chain.result : new Result(true, -1, chain.count
                + " records, chain consistent, NOT witnessed: a rewritten or truncated log would also pass");
    }

    /**
     * Verifies the log against the witness directory. Never throws for bad
     * input. It passes only if at least one checkpoint was actually
     * checked (signature and head hash) against a log record, so a missing
     * directory, a missing or empty file, or an empty log all fail: an absent
     * witness must not look like a verified log. Use {@link #verifyChainOnly} to check the
     * chain alone.
     */
    public static Result verify(Path log, Path witnessDir, PublicKey auditKey) {
        TreeMap<Long, List<Checkpoint>> witnessed = new TreeMap<>();
        int[] verified = {0}; // checkpoints whose signature and head hash matched a log record
        try {
            for (Checkpoint c : Checkpoint.readAll(witnessDir)) {
                witnessed.computeIfAbsent(c.idx(), k -> new ArrayList<>()).add(c);
            }
        } catch (RuntimeException e) {
            return new Result(false, -1, "cannot read witness checkpoints: " + e.getMessage());
        }
        if (!Files.isRegularFile(log)) {
            return new Result(false, 0, "log file is missing: " + log);
        }
        Chain chain = scan(log, (idx, hash) -> {
            for (Checkpoint c : witnessed.getOrDefault(idx, List.of())) {
                if (!c.verify(auditKey)) {
                    return "checkpoint " + idx + " has an invalid signature";
                }
                if (!c.headHash().equals(hash)) {
                    return "log differs from witnessed checkpoint " + idx + ": witness has " + c.headHash()
                            + ", log has " + hash;
                }
                verified[0]++;
            }
            return null;
        });
        if (!chain.result.ok && !chain.tornTail) {
            return chain.result;
        }
        // Checkpoints for indices the log no longer has: genuine ones prove truncation. This runs for a
        // log with a torn tail too, before that milder verdict is given: a log cut below a witnessed index
        // and left with a partial last line must not pass as a crash artefact. (After a real crash the
        // witness cannot hold such a checkpoint, because a head is signed only once its record is on disk.)
        Result beyond = null;
        for (List<Checkpoint> list : witnessed.tailMap(chain.count).values()) {
            for (Checkpoint c : list) {
                if (c.verify(auditKey)) {
                    return new Result(false, chain.count, "log truncated: it ends at index " + (chain.count - 1)
                            + " but the witness holds a checkpoint for index " + c.idx()
                            + (chain.tornTail ? " (the partial last line does not make this a crash artefact)" : ""));
                }
                if (beyond == null) {
                    beyond = new Result(false, c.idx(), "checkpoint " + c.idx() + " has an invalid signature");
                }
            }
        }
        // The witness gate comes before any mild verdict: with no checkpoint checked against the log,
        // nothing here is witnessed, whether the file ends cleanly or in a partial line.
        if (beyond == null && verified[0] == 0) {
            return new Result(false, -1, "no witnessed checkpoint found in " + witnessDir + " for a log of "
                    + chain.count + " records" + (chain.tornTail ? " and a partial last line" : "")
                    + "; the chain alone proves nothing (see --chain-only)");
        }
        if (beyond != null) {
            return beyond;
        }
        // A torn tail is reported as such only here: at least one checkpoint matched the log and none lies beyond it.
        return chain.tornTail ? chain.result
                : new Result(true, -1, chain.count + " records, " + verified[0] + " checkpoints verified");
    }

    /**
     * Walks the log once and checks every line; {@code extra} can add a check
     * per good record (index, hash) by returning a problem text or null.
     * Lines end with a newline byte and nothing else. Each line is decoded as
     * ISO-8859-1 so that each char is exactly one byte on disk: hashes are
     * then computed over the stored bytes, and a damaged byte is reported at
     * its own record instead of as a decoding error.
     *
     * <p>Bytes after the last newline are a torn tail (see {@link #TORN_TAIL}).
     * They are reported only if every complete line before them is good; any
     * other damage, including a cut-off line in the middle, is reported as
     * such and takes precedence. A torn tail is still a failed result: the
     * log verifies again once the city has opened it and removed the tail.
     * The scan sees the file alone; {@link #verify} decides with the witness
     * whether a torn tail is a crash artefact or the end of a truncated log.
     */
    static Chain scan(Path log, BiFunction<Long, String, String> extra) {
        long idx = 0;
        long goodBytes = 0;
        String prev = AuditLog.GENESIS;
        try (InputStream in = new BufferedInputStream(Files.newInputStream(log))) {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            for (int b = in.read(); ; b = in.read()) {
                if (b >= 0 && b != '\n') {
                    buf.write(b);
                    continue;
                }
                if (b < 0 && buf.size() == 0) {
                    break; // the file ends after a newline (or is empty)
                }
                if (b < 0) {
                    // Bytes after the last newline. Everything before them has been checked and is good.
                    return new Chain(new Result(false, idx, TORN_TAIL + ": the last " + buf.size()
                            + " bytes of the log are a record whose write was cut off; the " + idx
                            + " complete records before it are consistent, and the city removes the"
                            + " unfinished one at its next start", Cause.TORN_TAIL), idx, prev, goodBytes, true);
                }
                String line = buf.toString(StandardCharsets.ISO_8859_1);
                String problem = checkLine(line, idx, prev);
                String hash = line.substring(line.lastIndexOf('|') + 1);
                if (problem == null) {
                    problem = extra.apply(idx, hash);
                }
                if (problem != null) {
                    return new Chain(new Result(false, idx, problem), idx, prev, goodBytes, false);
                }
                prev = hash;
                goodBytes += buf.size() + 1;
                buf.reset();
                idx++;
            }
        } catch (IOException e) {
            return new Chain(new Result(false, idx, "cannot read log: " + e), idx, prev, goodBytes, false);
        }
        return new Chain(new Result(true, -1, idx + " records"), idx, prev, goodBytes, false);
    }

    /** Checks one line {@code idx|ts|prevHash|recordJson|hash}; the JSON may itself contain '|'. */
    private static String checkLine(String line, long idx, String prev) {
        int a = line.indexOf('|');
        int b = line.indexOf('|', a + 1);
        int c = line.indexOf('|', b + 1);
        int d = line.lastIndexOf('|');
        if (a < 0 || b < 0 || c < 0 || d <= c) {
            return "malformed record line";
        }
        byte[] body = line.substring(0, d).getBytes(StandardCharsets.ISO_8859_1);
        if (!Crypto.hex(Crypto.sha256(body)).equals(line.substring(d + 1))) {
            return "record hash does not match its content";
        }
        try {
            long found = Long.parseLong(line.substring(0, a));
            Long.parseLong(line.substring(a + 1, b));
            if (found != idx) {
                return "index out of sequence: expected " + idx + ", found " + found;
            }
        } catch (NumberFormatException e) {
            return "malformed index or timestamp";
        }
        return line.substring(b + 1, c).equals(prev) ? null : "prevHash does not link to record " + (idx - 1);
    }

    /** Runs the command line and returns the exit code: 0 if the log verifies, 1 otherwise. */
    static int run(String[] args, PrintStream out) {
        boolean chainOnly = args.length == 2 && args[0].equals("--chain-only");
        if (!chainOnly && args.length != 3) {
            out.println("usage: AuditVerifier <audit.log> <witnessDir> <auditPublicKeyFile>");
            out.println("       AuditVerifier --chain-only <audit.log>   (no witness: consistency only)");
            return 1;
        }
        Result r;
        try {
            r = chainOnly ? verifyChainOnly(Path.of(args[1]))
                    : verify(Path.of(args[0]), Path.of(args[1]), Crypto.loadPublic(Path.of(args[2])));
        } catch (RuntimeException e) {
            r = new Result(false, -1, e.getMessage());
        }
        // A torn tail is a crash artefact, not evidence of tampering: it gets its own word, but still exit code 1.
        String verdict = r.ok ? "AUDIT OK: " : r.cause == Cause.TORN_TAIL
                ? "AUDIT INCOMPLETE at index " + r.firstBadIdx + ": " : "AUDIT FAILED at index " + r.firstBadIdx + ": ";
        out.println(verdict + r.detail);
        return r.ok ? 0 : 1;
    }

    /**
     * Command line: {@code AuditVerifier <audit.log> <witnessDir> <auditPublicKeyFile>}, or
     * {@code AuditVerifier --chain-only <audit.log>} for the unwitnessed consistency check; exits 0 or 1.
     */
    public static void main(String[] args) {
        System.exit(run(args, System.out));
    }
}
