package tr.smartcity.emergency;

import java.io.Closeable;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;

import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.JsonException;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.Receipt;

/**
 * Issues the emergency zone's commands to the city's priority listener. Each
 * command is an envelope signed with the {@code emergency} key and carrying
 * its capability token (EMERGENCY_OVERRIDE on corridors, TOGGLE_STREETLIGHT
 * on lights; the city refuses anything else from this key).
 *
 * <p>The service owns a small pool of kept-alive connections that nothing
 * else uses, so an override never waits behind other traffic. A reply counts
 * only if it is signed by {@code city-receipt} and names the command that
 * was sent; the city's fixed BUSY receipt is the one exception.
 *
 * <p>Both commands set an absolute state (a hold that only ever extends, a
 * light that is on or off), so repeating one is harmless. That is why a
 * command whose reply was lost in transport is issued once more as a new
 * envelope, and why an officer may repeat an override at will.
 *
 * <p>Sequence numbers survive restarts: {@code seq.state} holds a number
 * above every one handed out so far. It is advanced a block at a time and
 * forced to disk before the first number of the block is used, so a restart
 * skips at most one block and never reuses a number.
 */
public final class OverrideService implements Closeable {
    private static final String KEY_ID = "emergency";
    private static final int SEQ_BLOCK = 1000;
    private static final String BUSY_ID = "0".repeat(64);

    /**
     * The city's verified receipt together with {@code command}, the signed
     * envelope line the receipt answers (the receipt's {@code cmdHash} is
     * the SHA-256 of that line). Handing both to the officer's station lets
     * it check which operation the receipt is for.
     */
    public record Sent(Receipt receipt, String command) {
    }

    private final PrivateKey key;
    private final String cap;
    private final PublicKey cityReceiptKey;
    private final int timeoutMs;
    private final BlockingQueue<LineClient> pool;
    private final Path seqFile;
    private long nextSeq;     // guarded by this
    private long reservedSeq; // guarded by this: numbers below it are safe to use

    /**
     * Creates the service. {@code dir} is {@code <runDir>/emergency} with
     * {@code emergency.key}, {@code cap-emergency.token} and the counter file;
     * {@code tls} and {@code local} are the client context and source address
     * of the link to {@code city}'s priority listener; {@code poolSize}
     * connections are kept, each request waiting at most {@code timeoutMs}.
     * Throws IllegalStateException for missing keys or a damaged counter file.
     */
    public OverrideService(Path dir, PublicKey cityReceiptKey, SSLContext tls, InetSocketAddress local,
            InetSocketAddress city, int poolSize, int timeoutMs) throws IOException {
        this.key = Crypto.loadPrivate(dir.resolve(KEY_ID + ".key"));
        this.cap = Files.readString(dir.resolve("cap-" + KEY_ID + ".token")).trim();
        this.cityReceiptKey = cityReceiptKey;
        this.timeoutMs = timeoutMs;
        this.pool = new ArrayBlockingQueue<>(poolSize);
        for (int i = 0; i < poolSize; i++) {
            pool.add(new LineClient(tls, local, city, timeoutMs));
        }
        this.seqFile = dir.resolve("seq.state");
        if (Files.exists(seqFile)) {
            try {
                nextSeq = Long.parseLong(Files.readString(seqFile, StandardCharsets.US_ASCII).trim());
            } catch (NumberFormatException e) {
                // Fail closed: guessing a number could reuse one the city has already seen.
                throw new IllegalStateException("damaged sequence file " + seqFile, e);
            }
        } else {
            nextSeq = 1;
        }
        reservedSeq = nextSeq;
    }

    /**
     * Sends EMERGENCY_OVERRIDE for a corridor and returns the city's verified
     * receipt: EXECUTED, a REJECTED one with its reason (BUSY included), or
     * IN_DOUBT. Throws IOException if the city cannot be reached or its reply
     * cannot be trusted. The result also carries the command line that was sent.
     */
    public Sent override(String corridor) throws IOException {
        return send("EMERGENCY_OVERRIDE", corridor, Map.of());
    }

    /** Sends TOGGLE_STREETLIGHT for a light; result and failures as for {@link #override}. */
    public Sent streetlight(String id, boolean on) throws IOException {
        return send("TOGGLE_STREETLIGHT", id, Map.of("on", on));
    }

    /** Closes the pooled connections. */
    @Override
    public void close() {
        pool.forEach(LineClient::close);
    }

    private Sent send(String type, String target, Map<String, Object> params) throws IOException {
        LineClient client = borrow();
        try {
            Envelope e = envelope(type, target, params);
            String reply;
            try {
                reply = client.request(e.toJson());
            } catch (IOException lost) {
                // The first one may or may not have arrived; a second, new command is safe (see class comment).
                e = envelope(type, target, params);
                reply = client.request(e.toJson());
            }
            return new Sent(verified(reply, e), e.toJson());
        } finally {
            pool.add(client);
        }
    }

    private Envelope envelope(String type, String target, Map<String, Object> params) {
        return Envelope.create(type, target, params, KEY_ID, KEY_ID, cap, nextSeq(), System.currentTimeMillis(), key);
    }

    /** Accepts a reply only if the city signed it for exactly this command (or it is the signed BUSY receipt). */
    private Receipt verified(String reply, Envelope e) throws IOException {
        Receipt r;
        try {
            r = Receipt.fromJson(reply);
        } catch (JsonException x) {
            throw new IOException("the city's reply is not a receipt");
        }
        if (!r.verify(cityReceiptKey)) {
            throw new IOException("the reply is not signed by the city");
        }
        boolean busy = BUSY_ID.equals(r.cmdId()) && "REJECTED".equals(r.status()) && "BUSY".equals(r.reason());
        if (!busy && !e.cmdId().equals(r.cmdId())) {
            throw new IOException("the receipt belongs to another command");
        }
        return r;
    }

    private LineClient borrow() throws IOException {
        try {
            LineClient c = pool.poll(timeoutMs, TimeUnit.MILLISECONDS);
            if (c != null) {
                return c;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        throw new IOException("no free connection to the city");
    }

    /** The next sequence number; reserves a new block on disk first when the current one is used up. */
    private synchronized long nextSeq() {
        if (nextSeq == reservedSeq) {
            long upTo = reservedSeq + SEQ_BLOCK;
            Path tmp = seqFile.resolveSibling(seqFile.getFileName() + ".tmp");
            try {
                try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                        StandardOpenOption.TRUNCATE_EXISTING)) {
                    ch.write(ByteBuffer.wrap((upTo + "\n").getBytes(StandardCharsets.US_ASCII)));
                    ch.force(true);
                }
                Files.move(tmp, seqFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException e) {
                throw new UncheckedIOException("cannot reserve sequence numbers in " + seqFile, e);
            }
            reservedSeq = upTo;
        }
        return nextSeq++;
    }
}
