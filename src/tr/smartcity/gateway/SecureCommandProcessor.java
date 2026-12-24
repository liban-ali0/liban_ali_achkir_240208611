package tr.smartcity.gateway;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

import tr.smartcity.audit.AuditLog;
import tr.smartcity.city.ActuationCommand;
import tr.smartcity.city.CityController;
import tr.smartcity.city.CommandFactory;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.PeerInfo;
import tr.smartcity.common.Receipt;

/**
 * Verifies one command line and, only if every check passes, runs it.
 *
 * <p>Template Method pattern: this is the AbstractClass. {@link #process} is
 * the template method; it is final and fixes the order of the steps
 * {@link #verifyTransportSession}, parse, {@link #checkRBAC},
 * {@link #validateNonceAndSignature} and {@link #executeAndAudit}, so no
 * listener can skip a check or run one late. The ConcreteClasses
 * ({@link PaymentCommandProcessor}, {@link EmergencyCommandProcessor}) supply
 * only what differs between listeners, through the primitive operations and
 * hooks declared at the end of this class. Command pattern: this class is
 * also the Invoker of the {@link ActuationCommand} it builds.
 *
 * <p>Every reply is signed with the city's receipt key and every outcome,
 * executed or refused, is written to the audit log before the reply is
 * returned; the receipt's {@code auditIdx} is the index of that record.
 * Receipt fields: {@code cmdId} is the envelope's command id and
 * {@code cmdHash} the SHA-256 of the request line as received; for a line
 * that is not a valid envelope both are that hash.
 *
 * <p>Thread safety: one instance serves all workers of its listener. It
 * shares nothing with the other listener's instance except the gateway,
 * the device table and the audit log's writer.
 */
public abstract class SecureCommandProcessor {
    /** Receipt status of a command that was carried out. */
    public static final String EXECUTED = "EXECUTED";
    /** Receipt status of a command that was refused; the receipt's reason names the {@link Reason}. */
    public static final String REJECTED = "REJECTED";
    /**
     * Receipt status when the city cannot say whether the device was
     * actuated (a failure or crash after actuation began and before the
     * outcome was on record). The caller must treat it like a lost reply:
     * keep the funds reserved, do not resend, and leave it to a manual,
     * audited decision.
     */
    public static final String IN_DOUBT = "IN_DOUBT";
    /** Most audit records per second written for rejects of unauthenticated input; the rest are only counted. */
    public static final int MAX_REJECT_AUDITS_PER_SECOND = 50;

    private static final int LOCK_STRIPES = 256;
    private static final int MAX_DETAIL = 160;
    private static final Pattern PAYMENT_ID = Pattern.compile("[A-Za-z0-9_-]{1,64}");
    /** Reasons that can only arise before the command's signature was verified. */
    private static final Set<Reason> BEFORE_AUTHENTICATION = EnumSet.of(Reason.BAD_SESSION, Reason.BAD_TOKEN,
            Reason.OUT_OF_SCOPE, Reason.BAD_SIGNATURE, Reason.INTERNAL);

    /** Fixed-window limiter for audit records of unauthenticated rejects. */
    private static final class RejectLimiter {
        private long windowStart = Long.MIN_VALUE;
        private int inWindow;
        private long unreported;
        private long total;

        /** Returns -1 if this reject must not be audited, else the number left out since the last audited one. */
        synchronized long admit(long nowMs) {
            if (windowStart == Long.MIN_VALUE || nowMs < windowStart || nowMs - windowStart >= 1000) {
                windowStart = nowMs;
                inWindow = 0;
            }
            if (inWindow >= MAX_REJECT_AUDITS_PER_SECOND) {
                unreported++;
                total++;
                return -1;
            }
            inWindow++;
            long report = unreported;
            unreported = 0;
            return report;
        }

        synchronized long total() {
            return total;
        }
    }

    private final String name;
    private final ReplayGuard replay;
    private final AuditLog audit;
    private final PrivateKey receiptKey;
    private final Set<InetAddress> allowedPeers;
    private final Lock[] stripes = new Lock[LOCK_STRIPES];
    private final RejectLimiter limiter = new RejectLimiter();
    private volatile RejectionListener listener = (processor, reason, detail, peer) -> { };
    private volatile LongSupplier clock = System::currentTimeMillis;
    /** Set when an audit append failed; from then on nothing is actuated (fail closed). */
    private volatile boolean auditFailed;

    /**
     * Creates a processor. {@code name} labels its audit records and events,
     * {@code receiptKey} signs its replies and {@code allowedPeers} are the
     * source addresses its listener serves (the transport does not check them).
     */
    protected SecureCommandProcessor(String name, ReplayGuard replay, AuditLog audit, PrivateKey receiptKey,
            Set<InetAddress> allowedPeers) {
        this.name = name;
        this.replay = replay;
        this.audit = audit;
        this.receiptKey = receiptKey;
        this.allowedPeers = Set.copyOf(allowedPeers);
        for (int i = 0; i < LOCK_STRIPES; i++) {
            stripes[i] = new ReentrantLock();
        }
    }

    /**
     * Template method: checks and runs one request line and returns the reply
     * line, always a signed receipt (or signed telemetry). It never throws and
     * never returns null. The order of the steps is fixed here:
     * transport session, parse, RBAC, signature then replay, execute and audit.
     */
    public final String process(String line, PeerInfo peer) {
        String cmdHash = Crypto.hex(Crypto.sha256(line.getBytes(StandardCharsets.UTF_8)));
        Envelope e = null;
        try {
            verifyTransportSession(peer);                 // step 1: who is connected
            e = parse(line);                              // step 2: strict format, nothing trusted yet
            checkRBAC(e, peer);                           // step 3: capability token and scope
            String key = idempotencyKey(e);
            Lock lock = key == null ? null : stripes[Math.floorMod(key.hashCode(), LOCK_STRIPES)];
            if (lock != null) {
                lock.lock(); // commands of one payment run one at a time through steps 4 and 5
            }
            try {
                validateNonceAndSignature(e);             // step 4: signature first, then replay state
                return executeAndAudit(e, cmdHash, peer); // step 5: actuate, audit, sign the receipt
            } finally {
                if (lock != null) {
                    lock.unlock();
                }
            }
        } catch (RejectedException x) {
            return reject(x.reason(), x.getMessage(), e, cmdHash, peer);
        } catch (RuntimeException x) {
            return reject(Reason.INTERNAL, x.toString(), e, cmdHash, peer);
        }
    }

    /** Sets the hook that is told about every refused command (default: nobody). */
    public final void setRejectionListener(RejectionListener listener) {
        this.listener = listener == null ? (processor, reason, detail, peer) -> { } : listener;
    }

    /** Number of reject audit records left out so far by the per-second cap. */
    public final long suppressedRejects() {
        return limiter.total();
    }

    /** TEST SUPPORT ONLY: replaces the clock used for token expiry, replay checks, receipts and the reject cap. */
    final void setClockForTests(LongSupplier clock) {
        this.clock = clock;
    }

    // ---- the steps of the template method ----

    /**
     * Step 1. The peer must hold a client certificate whose CN this listener
     * serves and must connect from one of its allowed addresses; throws
     * BAD_SESSION otherwise.
     */
    protected void verifyTransportSession(PeerInfo peer) throws RejectedException {
        if (peer == null || peer.certCn() == null || !allowedPeerCns().contains(peer.certCn())) {
            throw new RejectedException(Reason.BAD_SESSION, "certificate CN is not served here");
        }
        if (peer.address() == null || !allowedPeers.contains(peer.address())) {
            throw new RejectedException(Reason.BAD_SESSION, "peer address is not allowed");
        }
    }

    /**
     * Step 3. The capability token must be genuine, belong to the sender and
     * grant this type on this target, and the type must be one this listener
     * serves; throws BAD_TOKEN or OUT_OF_SCOPE.
     */
    protected void checkRBAC(Envelope e, PeerInfo peer) throws RejectedException {
        SecurityGateway.getInstance().checkToken(e, peer, now());
        if (!allowedTypes().contains(e.type())) {
            throw new RejectedException(Reason.OUT_OF_SCOPE, e.type() + " is not served on this listener");
        }
    }

    /**
     * Step 4. Verifies the signature and only then touches replay state, so a
     * sender without the key cannot burn a nonce or move a sequence window.
     * A command for which {@link #hasRecordedOutcome} holds is a retry that
     * will be answered from the record; it skips the replay check, because
     * the retry legitimately arrives with a new nonce or as the same line.
     * Replay state is kept per key id, the authenticated identity.
     * A {@link #readOnly} request is checked like any other, except that it
     * is not held to the floor that follows a restart (see {@link ReplayGuard}).
     */
    protected void validateNonceAndSignature(Envelope e) throws RejectedException {
        SecurityGateway.getInstance().checkSignature(e);
        if (!hasRecordedOutcome(e)) {
            replay.accept(e.keyId(), e.nonce(), e.seq(), e.ts(), now(), readOnly(e));
        }
    }

    /**
     * Step 5. Answers a request that needs no actuation (see
     * {@link #answerWithoutActuation}); otherwise builds the command, runs it
     * on the controller, audits the outcome and returns the signed receipt.
     * If anything fails after the device may have moved, the reply is an
     * IN_DOUBT receipt, never a rejection.
     */
    protected String executeAndAudit(Envelope e, String cmdHash, PeerInfo peer) throws RejectedException {
        String reply = answerWithoutActuation(e, cmdHash, peer);
        if (reply != null) {
            return reply;
        }
        ActuationCommand command = CommandFactory.from(e);
        if (auditFailed) {
            throw new RejectedException(Reason.INTERNAL, "audit log is unavailable, nothing is actuated");
        }
        beforeActuation(e, command);
        try {
            String state = command.execute(CityController.getInstance());
            long idx = audit(EXECUTED, e, cmdHash, peer, null, state);
            Receipt receipt = receipt(e, cmdHash, receiptPaymentId(e), EXECUTED, null, idx);
            afterActuation(e, receipt);
            return receipt.toJson();
        } catch (RuntimeException x) {
            System.err.println(name + ": outcome of " + cmdId(e, cmdHash) + " is in doubt: " + x);
            return receipt(e, cmdHash, receiptPaymentId(e), IN_DOUBT, Reason.INTERNAL.name(), -1).toJson();
        }
    }

    // ---- primitive operations and hooks supplied by the concrete processors ----

    /** The certificate CNs this listener serves. */
    protected abstract Set<String> allowedPeerCns();

    /** The command types this listener serves. */
    protected abstract Set<String> allowedTypes();

    /** Hook: true if this processor's audit records overtake normal ones (default false). */
    protected boolean auditPriority() {
        return false;
    }

    /**
     * Hook: a key under which commands must run one at a time, or null
     * (default). Called before the signature is verified, so it must only
     * read the envelope.
     */
    protected String idempotencyKey(Envelope e) {
        return null;
    }

    /**
     * Hook (idempotency lookup): true if this verified command repeats one
     * whose outcome is already on record, so it must not go through the
     * replay check (default false).
     */
    protected boolean hasRecordedOutcome(Envelope e) throws RejectedException {
        return false;
    }

    /**
     * Hook: true if a command of this type never changes state, whatever its
     * other fields are (default false). A processor that returns true must
     * answer every such command in {@link #answerWithoutActuation}. Called
     * after the signature is verified.
     */
    protected boolean readOnly(Envelope e) {
        return false;
    }

    /**
     * Hook: the reply to a verified command that must not actuate anything (a
     * read-only operation or a repeated payment), or null if the command is
     * to be executed (default).
     */
    protected String answerWithoutActuation(Envelope e, String cmdHash, PeerInfo peer) throws RejectedException {
        return null;
    }

    /** Hook: the payment id to put into the receipts of this command, or null (default). */
    protected String receiptPaymentId(Envelope e) {
        return null;
    }

    /** Hook: called after all checks, just before the device is actuated (default: nothing). */
    protected void beforeActuation(Envelope e, ActuationCommand command) {
    }

    /** Hook: called with the signed EXECUTED receipt before it is returned (default: nothing). */
    protected void afterActuation(Envelope e, Receipt receipt) {
    }

    // ---- services for the concrete processors ----

    /** The time used for token expiry, replay checks and receipts, in epoch milliseconds. */
    protected final long now() {
        return clock.getAsLong();
    }

    /** The key that signs replies. */
    protected final PrivateKey receiptKey() {
        return receiptKey;
    }

    /** The command id for receipts: the envelope's id, or the line hash if there is no usable envelope. */
    protected static String cmdId(Envelope e, String cmdHash) {
        try {
            return e == null ? cmdHash : e.cmdId();
        } catch (RuntimeException x) {
            return cmdHash;
        }
    }

    /**
     * The {@code paymentId} parameter as text, or null if it is absent or not
     * a plain identifier (letters, digits, {@code -} and {@code _}, at most
     * 64) or non-negative integer.
     */
    protected static String paymentId(Envelope e) {
        Object v = e == null ? null : e.params().get("paymentId");
        if (v instanceof Long n && n >= 0) {
            return n.toString();
        }
        return v instanceof String s && PAYMENT_ID.matcher(s).matches() ? s : null;
    }

    /** Builds and signs a receipt for this command. */
    protected final Receipt receipt(Envelope e, String cmdHash, String paymentId, String status, String reason,
            long auditIdx) {
        return Receipt.create(cmdId(e, cmdHash), paymentId, cmdHash, status, reason, auditIdx, now(), receiptKey);
    }

    /**
     * Appends one outcome record to the audit log and returns its index once
     * it is on disk. Throws IllegalStateException if the log cannot be
     * written; from then on the processor actuates nothing.
     */
    protected final long audit(String event, Envelope e, String cmdHash, PeerInfo peer, String reason, String detail) {
        return audit(event, e, cmdHash, peer, reason, detail, 0);
    }

    private long audit(String event, Envelope e, String cmdHash, PeerInfo peer, String reason, String detail,
            long suppressed) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("proc", name);
        if (auditPriority()) {
            m.put("priority", true); // written ahead of queued normal records (safety-critical listener)
        }
        m.put("event", event);
        m.put("cmdId", cmdId(e, cmdHash));
        m.put("cmdHash", cmdHash);
        if (e != null) { // these fields passed the envelope's strict patterns
            m.put("type", e.type());
            m.put("target", e.target());
            m.put("keyId", e.keyId());
            m.put("seq", e.seq());
            m.put("paymentId", paymentId(e));
        }
        m.put("reason", reason);
        m.put("detail", clean(detail));
        if (peer != null) {
            m.put("peer", (peer.address() == null ? "?" : peer.address().getHostAddress()) + "/" + clean(peer.certCn()));
        }
        if (suppressed > 0) {
            m.put("suppressed", suppressed); // rejects left out by the cap since the last audited one
        }
        try {
            return audit.append(tr.smartcity.common.Json.write(m), auditPriority());
        } catch (RuntimeException x) {
            auditFailed = true;
            throw x;
        }
    }

    /**
     * Turns a refusal into the reply: tells the listener, audits it and signs
     * a REJECTED receipt. Rejects of input that was never authenticated are
     * audited at most {@link #MAX_REJECT_AUDITS_PER_SECOND} times a second so
     * that a flood of them cannot fill the disk; the ones left out are counted
     * and the count is written with the next audited one. Their receipts
     * carry {@code auditIdx} -1.
     */
    private String reject(Reason reason, String detail, Envelope e, String cmdHash, PeerInfo peer) {
        try {
            listener.onRejected(name, reason, clean(detail), peer);
        } catch (RuntimeException x) {
            // An observer's failure must never change the outcome of a command.
        }
        long idx = -1;
        boolean unauthenticated = e == null || BEFORE_AUTHENTICATION.contains(reason);
        long suppressed = unauthenticated ? limiter.admit(now()) : 0;
        if (suppressed >= 0) {
            try {
                idx = audit(REJECTED, e, cmdHash, peer, reason.name(), detail, suppressed);
            } catch (RuntimeException x) {
                System.err.println(name + ": cannot audit a rejection: " + x);
            }
        }
        String paymentId = e == null ? null : receiptPaymentId(e);
        return receipt(e, cmdHash, paymentId, REJECTED, reason.name(), idx).toJson();
    }

    /** Step 2: strict parsing; any malformed input is BAD_INPUT. */
    private static Envelope parse(String line) throws RejectedException {
        try {
            return Envelope.fromJson(line);
        } catch (RuntimeException x) {
            throw new RejectedException(Reason.BAD_INPUT, "not a valid envelope");
        }
    }

    /** Keeps log text short and printable, whatever the input was. */
    private static String clean(String s) {
        if (s == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length() && i < MAX_DETAIL; i++) {
            char c = s.charAt(i);
            sb.append(c >= 0x20 && c < 0x7f ? c : '?');
        }
        return sb.toString();
    }
}
