package tr.smartcity.banking;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingDeque;
import java.util.concurrent.LinkedBlockingDeque;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;

import tr.smartcity.common.Envelope;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.Receipt;

/**
 * The bank's signed command channel to the city for one machine identity
 * (one key, one capability token, one sequence counter). Two instances
 * exist: {@code banking-payments} and {@code banking-delinquency}; neither
 * can use the other's scopes, because the city checks the token of the key
 * that signed.
 *
 * <p>Every reply is checked before a caller sees it: it must be a receipt
 * signed by the city's receipt key and it must be <em>bound</em> to what was
 * sent, that is, carry the command id of the envelope just sent, or be the
 * stored EXECUTED receipt of the same payment id. A reply that fails either
 * check is thrown as {@link UnverifiedReplyException}; like any other
 * IOException it means "outcome unknown" and never "rejected".
 *
 * <p>Sequence numbers come from a counter persisted in blocks of
 * {@value #SEQ_BLOCK}: the file always holds a number above every sequence
 * number handed out, so a restarted bank continues above its old numbers
 * without a disk write per command. If the city refuses a command of this
 * link with REPLAY_SEQUENCE, the counter has fallen behind what the city has
 * seen (a counter file restored from an old copy, say); the link then moves
 * on to a fresh block, so the retry that follows is accepted.
 */
public final class CityLink implements Closeable {
    /** Sequence numbers reserved on disk at a time. */
    public static final int SEQ_BLOCK = 1000;
    /** Issuer name in every envelope: the certificate CN of the bank. */
    public static final String ISSUER = "banking";
    /** Receipt status of a command that was carried out. */
    public static final String EXECUTED = "EXECUTED";
    /** Receipt status of a command that was refused. */
    public static final String REJECTED = "REJECTED";
    /** Receipt status of an outcome query for a payment the city has no record of. */
    public static final String UNKNOWN_PAYMENT = "UNKNOWN_PAYMENT";
    /** Receipt status when the city cannot say whether the device moved. */
    public static final String IN_DOUBT = "IN_DOUBT";

    private static final String QUERY_OUTCOME = "QUERY_OUTCOME";
    private static final String QUERY_TARGET = "outcome";

    /**
     * Carries one request line to the city and returns the reply line. A
     * request is written at most once; an IOException means the outcome is
     * unknown. Tests wrap a transport to lose requests or replies.
     */
    public interface Transport extends Closeable {
        /** Sends one line and returns the reply line. */
        String request(String line) throws IOException;

        /** Closes the underlying connections. */
        @Override
        void close();
    }

    /** A reply that is not a receipt signed by the city, or that belongs to another command. */
    public static final class UnverifiedReplyException extends IOException {
        private static final long serialVersionUID = 1L;

        /** Creates the failure with a short reason (never the reply text). */
        public UnverifiedReplyException(String message) {
            super(message);
        }
    }

    private final Transport transport;
    private final PrivateKey key;
    private final String keyId;
    private final String capToken;
    private final Path seqFile;
    private final PublicKey receiptKey;
    private long nextSeq;      // guarded by this
    private long reservedTo;   // guarded by this: first sequence number not yet reserved on disk

    /**
     * Creates a link for one identity.
     *
     * @param transport how lines reach the city (see {@link #pool})
     * @param key the Ed25519 private key of {@code keyId}
     * @param capToken the encoded capability token issued to {@code keyId}
     * @param seqFile where the sequence counter is persisted (created if missing)
     * @param receiptKey the city's public receipt key
     * @throws IllegalStateException if the counter file exists but cannot be read or reserved
     */
    public CityLink(Transport transport, PrivateKey key, String keyId, String capToken, Path seqFile,
            PublicKey receiptKey) {
        this.transport = transport;
        this.key = key;
        this.keyId = keyId;
        this.capToken = capToken;
        this.seqFile = seqFile.toAbsolutePath();
        this.receiptKey = receiptKey;
        this.nextSeq = loadSeq();
        this.reservedTo = nextSeq;
        reserve();
    }

    /**
     * A transport over {@code size} kept-alive mutual-TLS connections. A city
     * worker serves one connection at a time, so {@code size} must not
     * exceed the city's worker count. A caller waits at most
     * {@code timeoutMs} for a free connection and then fails.
     */
    public static Transport pool(SSLContext ctx, InetSocketAddress local, InetSocketAddress remote, int timeoutMs,
            int size) {
        if (size < 1) {
            throw new IllegalArgumentException("pool size must be at least 1");
        }
        List<LineClient> all = new ArrayList<>();
        // Last in, first out: at low load the same warm connection is reused instead of
        // rotating through all of them and finding each one idle for too long.
        BlockingDeque<LineClient> idle = new LinkedBlockingDeque<>(size);
        for (int i = 0; i < size; i++) {
            LineClient c = new LineClient(ctx, local, remote, timeoutMs);
            all.add(c);
            idle.add(c);
        }
        return new Transport() {
            @Override
            public String request(String line) throws IOException {
                LineClient c;
                try {
                    c = idle.pollFirst(timeoutMs, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted while waiting for a city connection");
                }
                if (c == null) {
                    throw new IOException("no free city connection");
                }
                try {
                    return c.request(line);
                } finally {
                    idle.addFirst(c);
                }
            }

            @Override
            public void close() {
                all.forEach(LineClient::close);
            }
        };
    }

    /** The key id this link signs with. */
    public String keyId() {
        return keyId;
    }

    /** The city's public receipt key, for callers that re-check a stored receipt. */
    public PublicKey receiptKey() {
        return receiptKey;
    }

    /**
     * Builds and signs a new command: fresh nonce, next sequence number,
     * current time. Nothing is sent; the caller can persist the envelope
     * first and then pass it to {@link #send(Envelope)}.
     */
    public Envelope command(String type, String target, Map<String, Object> params) {
        return Envelope.create(type, target, params, ISSUER, keyId, capToken, takeSeq(), System.currentTimeMillis(),
                key);
    }

    /**
     * Sends a command built by {@link #command} and returns the city's
     * verified receipt. The receipt carries this command's id, or is the
     * stored EXECUTED receipt of the command's payment id (the city answers a
     * repeated payment with the receipt of the attempt that executed).
     *
     * @throws UnverifiedReplyException if the reply is not such a receipt
     * @throws IOException if the outcome is unknown for any other reason
     */
    public Receipt send(Envelope command) throws IOException {
        Receipt r = verified(transport.request(command.toJson()));
        Object paymentId = command.params().get("paymentId");
        if (!r.cmdId().equals(command.cmdId()) && !isStoredOutcome(r, paymentId)) {
            throw new UnverifiedReplyException("receipt belongs to another command");
        }
        catchUp(r);
        return r;
    }

    /** Builds, signs and sends a command in one step; see {@link #send(Envelope)}. */
    public Receipt send(String type, String target, Map<String, Object> params) throws IOException {
        return send(command(type, target, params));
    }

    /**
     * Asks the city what happened to a payment. The verified answer has
     * status EXECUTED (the stored receipt of that payment),
     * UNKNOWN_PAYMENT (no command for it was ever accepted), IN_DOUBT, or
     * REJECTED when the query itself was refused; the last three are bound
     * to the query, never to the payment's command.
     *
     * @throws IOException if no verified answer was obtained
     */
    public Receipt queryOutcome(String paymentId) throws IOException {
        Envelope query = command(QUERY_OUTCOME, QUERY_TARGET, Map.of("paymentId", paymentId));
        Receipt r = verified(transport.request(query.toJson()));
        boolean aboutQuery = r.cmdId().equals(query.cmdId()) && !EXECUTED.equals(r.status());
        if (!aboutQuery && !isStoredOutcome(r, paymentId)) {
            throw new UnverifiedReplyException("answer belongs to another query");
        }
        catchUp(r);
        return r;
    }

    /** Closes the transport. */
    @Override
    public void close() {
        transport.close();
    }

    private static boolean isStoredOutcome(Receipt r, Object paymentId) {
        return EXECUTED.equals(r.status()) && paymentId != null && paymentId.equals(r.paymentId());
    }

    private Receipt verified(String reply) throws UnverifiedReplyException {
        Receipt r;
        try {
            r = Receipt.fromJson(reply);
        } catch (RuntimeException e) {
            throw new UnverifiedReplyException("reply is not a receipt");
        }
        if (!r.verify(receiptKey)) {
            throw new UnverifiedReplyException("receipt signature is invalid");
        }
        return r;
    }

    /** After a verified REPLAY_SEQUENCE rejection of our own command: continue in a fresh block. */
    private synchronized void catchUp(Receipt r) {
        if (REJECTED.equals(r.status()) && "REPLAY_SEQUENCE".equals(r.reason())) {
            reservedTo = Math.max(reservedTo, loadSeq());
            nextSeq = reservedTo;
            reserve();
        }
    }

    private synchronized long takeSeq() {
        if (nextSeq >= reservedTo) {
            reserve();
        }
        return nextSeq++;
    }

    /** Reads the persisted counter: every number below it may have been used already. */
    private long loadSeq() {
        if (!Files.exists(seqFile)) {
            return 1;
        }
        try {
            long v = Long.parseLong(Files.readString(seqFile, StandardCharsets.US_ASCII).trim());
            if (v < 1) {
                throw new NumberFormatException();
            }
            return v;
        } catch (IOException | NumberFormatException e) {
            throw new IllegalStateException("unreadable sequence counter " + seqFile, e);
        }
    }

    /** Moves the persisted counter one block ahead; it is on disk before any number of the block is used. */
    private synchronized void reserve() {
        long to = reservedTo + SEQ_BLOCK;
        try {
            if (seqFile.getParent() != null) {
                Files.createDirectories(seqFile.getParent());
            }
            Path tmp = seqFile.resolveSibling(seqFile.getFileName() + ".tmp");
            Files.writeString(tmp, Long.toString(to), StandardCharsets.US_ASCII, StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE, StandardOpenOption.SYNC);
            Files.move(tmp, seqFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            throw new IllegalStateException("cannot persist sequence counter " + seqFile, e);
        }
        reservedTo = to;
    }
}
