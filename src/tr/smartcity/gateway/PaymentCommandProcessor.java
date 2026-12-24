package tr.smartcity.gateway;

import java.net.InetAddress;
import java.security.PrivateKey;
import java.util.Optional;
import java.util.Set;

import tr.smartcity.audit.AuditLog;
import tr.smartcity.city.ActuationCommand;
import tr.smartcity.city.OutcomeStore;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.PeerInfo;
import tr.smartcity.common.Receipt;

/**
 * Processor of the normal listener (9443): payment-driven commands from the bank.
 *
 * <p>Template Method pattern: a ConcreteClass of {@link SecureCommandProcessor}.
 * It serves peers with CN {@code banking} and the types UNLOCK_CHARGER,
 * OPEN_TRANSIT_GATE, THROTTLE_METER and QUERY_OUTCOME, and adds idempotency:
 * a payment id is actuated at most once.
 *
 * <p>Idempotency. For a payment id without record the order is: replay check,
 * durable in-progress marker, actuation, audit record, durable receipt, reply.
 * A later correctly signed command with the same payment id, type and target
 * gets the stored receipt back unchanged and nothing is actuated; it skips
 * the replay check (the bank's reconciler resends with a new nonce). Only
 * EXECUTED outcomes are stored: a rejected command leaves no record, so it
 * can be corrected and sent again.
 *
 * <p>{@code QUERY_OUTCOME} is a normally signed envelope with params
 * {@code {"paymentId":..}} and any well-formed target ({@code outcome} by
 * convention). No token scope exists for it: every authenticated identity of
 * this listener may ask. The reply is the stored receipt, or a receipt bound
 * to the query with status {@code UNKNOWN_PAYMENT} (no command for this
 * payment was ever accepted: safe to resend) or {@code IN_DOUBT} (the city
 * stopped between marker and receipt: keep the funds reserved, do not resend,
 * resolve by hand). A <em>rejected</em> query carries no payment id, so it can
 * never be mistaken for the rejection of the payment itself.
 */
public final class PaymentCommandProcessor extends SecureCommandProcessor {
    /** Type of the read-only request for the outcome of a payment. */
    public static final String QUERY_OUTCOME = "QUERY_OUTCOME";
    /** Receipt status of a query for a payment the city never accepted a command for. */
    public static final String UNKNOWN_PAYMENT = "UNKNOWN_PAYMENT";

    private static final Set<String> PEER_CNS = Set.of("banking");
    private static final Set<String> TYPES = Set.of("UNLOCK_CHARGER", "OPEN_TRANSIT_GATE", "THROTTLE_METER",
            QUERY_OUTCOME);
    /** Types that are refused without a payment id (THROTTLE_METER comes from a scheduled job and may have none). */
    private static final Set<String> NEED_PAYMENT_ID = Set.of("UNLOCK_CHARGER", "OPEN_TRANSIT_GATE", QUERY_OUTCOME);

    private final OutcomeStore outcomes;

    /** Creates the processor; {@code outcomes} is the durable payment table it answers repeats from. */
    public PaymentCommandProcessor(ReplayGuard replay, AuditLog audit, PrivateKey receiptKey,
            Set<InetAddress> allowedPeers, OutcomeStore outcomes) {
        super("payment", replay, audit, receiptKey, allowedPeers);
        this.outcomes = outcomes;
    }

    /** The certificate CNs served on this listener. */
    @Override
    protected Set<String> allowedPeerCns() {
        return PEER_CNS;
    }

    /** The command types served on this listener. */
    @Override
    protected Set<String> allowedTypes() {
        return TYPES;
    }

    /** QUERY_OUTCOME is authorised by rule (a genuine token of this peer); everything else by token scope. */
    @Override
    protected void checkRBAC(Envelope e, PeerInfo peer) throws RejectedException {
        if (QUERY_OUTCOME.equals(e.type())) {
            SecurityGateway.getInstance().verifyToken(e, peer, now());
        } else {
            super.checkRBAC(e, peer);
        }
    }

    /** Commands and queries of one payment id run one at a time. */
    @Override
    protected String idempotencyKey(Envelope e) {
        return paymentId(e);
    }

    /** Receipts name the payment, except those of queries (see the class comment). */
    @Override
    protected String receiptPaymentId(Envelope e) {
        return QUERY_OUTCOME.equals(e.type()) ? null : paymentId(e);
    }

    /** A command for a payment that has a receipt or an in-progress marker is a retry. */
    @Override
    protected boolean hasRecordedOutcome(Envelope e) throws RejectedException {
        String id = checkedPaymentId(e);
        return id != null && !QUERY_OUTCOME.equals(e.type())
                && (outcomes.find(id).isPresent() || outcomes.inDoubt(id));
    }

    /** QUERY_OUTCOME only reads the outcome table; {@link #answerWithoutActuation} answers every one of them. */
    @Override
    protected boolean readOnly(Envelope e) {
        return QUERY_OUTCOME.equals(e.type());
    }

    /** Answers QUERY_OUTCOME and repeated payments from the outcome table. */
    @Override
    protected String answerWithoutActuation(Envelope e, String cmdHash, PeerInfo peer) throws RejectedException {
        String id = checkedPaymentId(e);
        if (id == null) {
            return null;
        }
        Optional<Receipt> stored = outcomes.find(id);
        boolean inDoubt = outcomes.inDoubt(id);
        if (QUERY_OUTCOME.equals(e.type())) {
            String status = stored.isPresent() ? "FOUND" : inDoubt ? IN_DOUBT : UNKNOWN_PAYMENT;
            long idx = audit("QUERY", e, cmdHash, peer, null, status);
            return stored.isPresent() ? stored.get().toJson() : receipt(e, cmdHash, id, status, null, idx).toJson();
        }
        if (stored.isPresent()) {
            String begun = outcomes.command(id).orElse(null);
            if (begun != null && !begun.equals(describe(e.type(), e.target()))) {
                throw new RejectedException(Reason.BAD_INPUT, "payment id was used for another command: " + begun);
            }
            audit("DUPLICATE", e, cmdHash, peer, null, "stored receipt returned, nothing actuated");
            return stored.get().toJson();
        }
        if (inDoubt) {
            long idx = audit(IN_DOUBT, e, cmdHash, peer, null, "earlier attempt did not finish, nothing actuated");
            return receipt(e, cmdHash, id, IN_DOUBT, null, idx).toJson();
        }
        return null;
    }

    /** Durable marker before the device moves: from here on the payment is never actuated again. */
    @Override
    protected void beforeActuation(Envelope e, ActuationCommand command) {
        String id = paymentId(e);
        if (id != null) {
            outcomes.begin(id, describe(command.type(), command.target()));
        }
    }

    /** Durable receipt before the reply leaves. */
    @Override
    protected void afterActuation(Envelope e, Receipt receipt) {
        String id = paymentId(e);
        if (id != null) {
            outcomes.put(id, receipt);
        }
    }

    /** The payment id, or null where it is optional and absent; BAD_INPUT if required or malformed. */
    private static String checkedPaymentId(Envelope e) throws RejectedException {
        String id = paymentId(e);
        if (id == null && (e.params().containsKey("paymentId") || NEED_PAYMENT_ID.contains(e.type()))) {
            throw new RejectedException(Reason.BAD_INPUT, "missing or malformed paymentId");
        }
        return id;
    }

    private static String describe(String type, String target) {
        return type + " " + target;
    }
}
