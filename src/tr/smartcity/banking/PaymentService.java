package tr.smartcity.banking;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.Receipt;
import tr.smartcity.crypto.CryptoException;
import tr.smartcity.crypto.CryptoPaymentProvider;
import tr.smartcity.crypto.Sanitizer;

/**
 * Takes payments and keeps money and city actuation consistent.
 *
 * <p>Lifecycle (also in docs/report/03-transaction-consistency.md). {@code RESERVED}: the amount is reserved on
 * the account and the payment row exists, in one transaction that locks the
 * account row ({@code SELECT ... FOR UPDATE}), so concurrent payments can
 * never reserve more than the balance. {@code SENT}: the signed command, its
 * id and its exact text are stored <em>before</em> the command leaves, so a
 * restarted bank knows what it sent. Then exactly one of:
 * <ul>
 * <li>{@code COMMITTED}: a receipt signed by the city says EXECUTED for this
 *     payment id; balance and reservation both go down by the amount;</li>
 * <li>{@code RELEASED}: a receipt signed by the city says REJECTED with a
 *     definitive reason, and it carries the command id and the hash of the
 *     very command stored for this payment; only the reservation goes down;</li>
 * <li>{@code PENDING_RECONCILE}: anything else (no reply, timeout, an
 *     unverifiable reply, a retryable or unbound rejection, IN_DOUBT). The
 *     funds stay reserved and the {@link Reconciler} finds out what happened.</li>
 * </ul>
 * There is no path that releases funds without such a receipt.
 *
 * <p>Definitive rejection reasons are {@link #FINAL_REASONS}: the city
 * refused the command on a deterministic check before touching any device,
 * and the same command can never be accepted later (the bank writes a
 * command at most once). Every other reason (STALE_TIMESTAMP, BUSY, INTERNAL,
 * REPLAY_NONCE, REPLAY_SEQUENCE, BAD_SESSION, or one this code does not know)
 * keeps the funds reserved.
 *
 * <p>Utility payments actuate nothing: they reduce the account's utility
 * debt and commit locally in one transaction.
 *
 * <p>Crypto payments never touch the fiat account: nothing is credited,
 * reserved or debited, so a crypto payment can never leave spendable fiat
 * behind, whatever happens to it. The customer's transfer reference
 * ({@code txRef}, required) is claimed first, by inserting the payment row
 * with a database-wide UNIQUE reference <em>before</em> the provider is
 * called; a reference therefore pays for one payment only, for any user.
 * Until the provider confirms, the row is inert (state RESERVED with
 * {@code refund_state} UNCONFIRMED): no command is ever built for it. Then
 * one quote is requested and settled once.
 * <ul>
 * <li>Confirmed: the row becomes an ordinary payment and follows the
 *     lifecycle above. If it ends RELEASED (or a utility payment finds the
 *     debt already paid) the customer paid for nothing:
 *     {@code refund_state} becomes DUE.</li>
 * <li>No quote, or the provider says "not confirmed": nothing was paid; the
 *     row is deleted and the reference is free again (502 or 402).</li>
 * <li>The settle call fails without an answer: the provider may have
 *     settled. The row ends RELEASED with {@code refund_state} UNCONFIRMED
 *     and the reference stays used (502).</li>
 * </ul>
 * The simulated provider has no refund or settlement-query call, so DUE and
 * UNCONFIRMED are records for an operator, shown by {@code /api/payment};
 * nothing is paid out automatically. A real provider would need exactly
 * those two calls, and the same holds for a bank that stops between the
 * provider's confirmation and recording it (the row then stays RESERVED and
 * UNCONFIRMED).
 */
public final class PaymentService {
    /** Lifecycle states, as stored in {@code payments.state}. */
    public static final String RESERVED = "RESERVED";
    public static final String SENT = "SENT";
    public static final String COMMITTED = "COMMITTED";
    public static final String RELEASED = "RELEASED";
    public static final String PENDING_RECONCILE = "PENDING_RECONCILE";

    /** Largest single payment: 10 000.00 in minor units. */
    public static final long MAX_AMOUNT_MINOR = 10_000_00L;
    /** The only rejection reasons that release reserved funds (see the class comment). */
    public static final Set<String> FINAL_REASONS = Set.of("BAD_INPUT", "OUT_OF_SCOPE", "BAD_TOKEN", "BAD_SIGNATURE");
    /** Asset used for a crypto payment that names none. */
    public static final String DEFAULT_ASSET = "USDT";
    /** {@code refund_state}: the provider settled but no service was delivered; it owes the amount back. */
    public static final String REFUND_DUE = "DUE";
    /** {@code refund_state}: it is not known whether the provider settled; an operator must find out. */
    public static final String REFUND_UNCONFIRMED = "UNCONFIRMED";

    /** Services and the city command each one triggers (none for UTILITY). */
    private static final Map<String, String> COMMAND = Map.of("EV_CHARGE", "UNLOCK_CHARGER", "TRANSIT_PASS",
            "OPEN_TRANSIT_GATE");
    private static final Map<String, Pattern> TARGET = Map.of("EV_CHARGE", Pattern.compile("charger-[0-9]{2}"),
            "TRANSIT_PASS", Pattern.compile("gate-[0-9]{2}"), "UTILITY", Pattern.compile("meter-[0-9]{3}"));
    private static final Set<String> METHODS = Set.of("FIAT", "CRYPTO");
    private static final Pattern IDEM_KEY = Pattern.compile("[A-Za-z0-9-]{8,64}");
    private static final Pattern TX_REF = Pattern.compile("[A-Za-z0-9]{8,64}");
    private static final Pattern PAYMENT_ID = Pattern.compile("[0-9a-f]{32}");
    private static final String DUPLICATE_KEY = "23505";
    private static final int HISTORY_ROWS = 50;

    private static final String LOCK_ACCOUNT = "SELECT balance_minor, reserved_minor, utility_due_minor "
            + "FROM accounts WHERE user_id = ? FOR UPDATE";
    private static final String READ_ACCOUNT = "SELECT balance_minor, reserved_minor, utility_due_minor "
            + "FROM accounts WHERE user_id = ?";
    private static final String RESERVE = "UPDATE accounts SET reserved_minor = reserved_minor + ? WHERE user_id = ?";
    private static final String COMMIT_FUNDS = "UPDATE accounts SET balance_minor = balance_minor - ?, "
            + "reserved_minor = reserved_minor - ? WHERE user_id = ?";
    private static final String RELEASE_FUNDS = "UPDATE accounts SET reserved_minor = reserved_minor - ? "
            + "WHERE user_id = ?";
    private static final String PAY_UTILITY = "UPDATE accounts SET balance_minor = balance_minor - ?, "
            + "utility_due_minor = utility_due_minor - ?, utility_due_since_ts = "
            + "CASE WHEN utility_due_minor = ? THEN NULL ELSE utility_due_since_ts END WHERE user_id = ?";
    private static final String ADD_UTILITY_DUE = "UPDATE accounts SET utility_due_minor = utility_due_minor + ?, "
            + "utility_due_since_ts = COALESCE(utility_due_since_ts, ?) WHERE user_id = ?";
    private static final String SEED_UTILITY_DUE = "UPDATE accounts SET utility_due_minor = ?, "
            + "utility_due_since_ts = ? WHERE utility_due_minor = 0 AND user_id IN "
            + "(SELECT id FROM users WHERE role = 'RESIDENT')";
    private static final String SETTLE_DEBT = "UPDATE accounts SET utility_due_minor = utility_due_minor - ?, "
            + "utility_due_since_ts = CASE WHEN utility_due_minor = ? THEN NULL ELSE utility_due_since_ts END "
            + "WHERE user_id = ?";
    private static final String INSERT_PAYMENT = "INSERT INTO payments(id, user_id, service, target, amount_minor, "
            + "method, state, idem_key, tx_ref, refund_state, next_attempt_ts, created_ts, updated_ts) "
            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    private static final String CONFIRM = "UPDATE payments SET state = ?, refund_state = NULL, next_attempt_ts = ?, "
            + "updated_ts = ? WHERE id = ? AND state = 'RESERVED' AND refund_state = 'UNCONFIRMED'";
    private static final String ABANDON = "UPDATE payments SET state = 'RELEASED', refund_state = ?, updated_ts = ? "
            + "WHERE id = ? AND state = 'RESERVED' AND refund_state = 'UNCONFIRMED'";
    private static final String UNCLAIM = "DELETE FROM payments WHERE id = ? AND state = 'RESERVED' "
            + "AND refund_state = 'UNCONFIRMED'";
    private static final String COUNT_CRYPTO_ACTUATIONS = "SELECT COUNT(*) FROM payments WHERE user_id = ? "
            + "AND method = 'CRYPTO' AND service <> 'UTILITY' AND created_ts > ?";
    private static final long HOUR_MS = 3_600_000;
    private static final String REFUND_STATE = "SELECT refund_state FROM payments WHERE id = ?";
    private static final String OWNER = "SELECT user_id FROM payments WHERE id = ?";
    private static final String LOCK_PAYMENT = "SELECT service, target, amount_minor, state, cmd_id, cmd_line, "
            + "receipt_json, method, refund_state FROM payments WHERE id = ? FOR UPDATE";
    private static final String MARK_SENT = "UPDATE payments SET state = CASE WHEN state = 'RESERVED' THEN 'SENT' "
            + "ELSE state END, cmd_id = ?, cmd_line = ?, sent_ts = ?, next_attempt_ts = ?, updated_ts = ? "
            + "WHERE id = ?";
    private static final String MARK_PENDING = "UPDATE payments SET state = 'PENDING_RECONCILE', updated_ts = ? "
            + "WHERE id = ?";
    private static final String FINISH = "UPDATE payments SET state = ?, receipt_json = ?, refund_state = ?, "
            + "updated_ts = ? WHERE id = ?";
    private static final String FIND_BY_KEY = "SELECT id, service, target, amount_minor, method FROM payments "
            + "WHERE user_id = ? AND idem_key = ?";
    private static final String FIND = "SELECT user_id, target, state, receipt_json FROM payments WHERE id = ?";
    private static final String USER = "SELECT username, merchant_targets FROM users WHERE id = ?";
    private static final String HISTORY_OWN = "SELECT id, service, target, amount_minor, method, state, created_ts, "
            + "updated_ts FROM payments WHERE user_id = ? ORDER BY created_ts DESC, id LIMIT ?";
    private static final String HISTORY_TARGETS = "SELECT id, service, target, amount_minor, method, state, "
            + "created_ts, updated_ts FROM payments WHERE target = ANY(?) ORDER BY created_ts DESC, id LIMIT ?";

    /**
     * Everything a payment request may carry. asset and idempotencyKey are
     * optional (null); txRef, the customer's transfer reference, is required
     * for CRYPTO and not allowed for FIAT.
     */
    public record PayRequest(String service, String target, long amountMinor, String method, String asset,
            String txRef, String idempotencyKey) {
    }

    /** An account as its owner sees it, in minor units; available is balance minus reserved. */
    public record Balance(long balanceMinor, long reservedMinor, long availableMinor, long utilityDueMinor) {
    }

    /** One line of a payment history. */
    public record HistoryEntry(String paymentId, String service, String target, long amountMinor, String method,
            String state, long createdTs, long updatedTs) {
    }

    /** What a receipt means for a payment. */
    enum Decision { COMMIT, RELEASE, KEEP }

    /** A transaction body; the connection is committed after it returns and rolled back if it throws. */
    @FunctionalInterface
    private interface Tx<R> {
        R run(Connection c) throws SQLException, PaymentException;
    }

    /** Signals that the idempotency key or the transfer reference is already in the table. */
    private static final class DuplicateKeyException extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    private final Db db;
    private final CityLink link;
    private final PublicKey receiptKey;
    private final CryptoPaymentProvider crypto;
    private final LongSupplier clockMs;
    private final BankMetrics metrics;
    private final long reconcileDelayMs;
    private final SecureRandom random = new SecureRandom();
    private volatile int cryptoMaxPerHour;

    /**
     * Creates the service.
     *
     * @param link the {@code banking-payments} link to the city
     * @param crypto the crypto provider, or null if crypto payments are not offered (they then get 502)
     * @param clockMs the current time in epoch milliseconds
     * @param reconcileDelayMs how long after a command was sent the reconciler may first look at the
     *        payment; it should exceed the link timeout so the paying thread has finished by then
     */
    public PaymentService(Db db, CityLink link, CryptoPaymentProvider crypto, LongSupplier clockMs,
            BankMetrics metrics, long reconcileDelayMs) {
        this.db = db;
        this.link = link;
        this.receiptKey = link.receiptKey();
        this.crypto = crypto;
        this.clockMs = clockMs;
        this.metrics = metrics;
        this.reconcileDelayMs = reconcileDelayMs;
    }

    /**
     * Sets how many crypto-funded actuations (EV charging and transit paid
     * with CRYPTO) one user may claim in any hour; 0 means no limit. A new
     * service has no limit until this is called; BankingMain always calls it
     * (5 unless the profile says otherwise). The bank cannot check a crypto transfer itself: it trusts
     * the provider's CONFIRMED, so a provider that confirms anything gives a
     * logged-in resident free actuations. The limit does not prevent that; it
     * bounds how many of them one account gets per hour. The next request
     * gets 429 {@code crypto_limit_reached} before the provider is called.
     * Every claimed payment of the last hour counts, whatever became of it.
     * Utility debt paid with crypto actuates nothing and is not counted.
     */
    public void setCryptoActuationLimit(int maxPerHour) {
        if (maxPerHour < 0) {
            throw new IllegalArgumentException("the crypto limit must be 0 (off) or positive");
        }
        this.cryptoMaxPerHour = maxPerHour;
    }

    /** A fiat or crypto payment without idempotency key; see {@link #pay(Session, PayRequest)}. */
    public PaymentResult pay(Session s, String service, String target, long amountMinor, String method)
            throws PaymentException {
        return pay(s, new PayRequest(service, target, amountMinor, method, null, null, null));
    }

    /**
     * Takes one payment from the session's own account and, for EV charging
     * and transit, has the city actuate the device. Returns the payment in
     * state COMMITTED, RELEASED (the city refused definitively) or
     * PENDING_RECONCILE (outcome unknown, funds still reserved).
     *
     * <p>With an idempotency key, a repeat of the same request by the same
     * user returns the original payment as it stands now and charges nothing.
     *
     * @throws PaymentException 400 for invalid input (a crypto payment without transfer reference
     *         included), 403 if the caller is not a resident or pays another resident's meter, 402 for
     *         insufficient funds (nothing reserved) or a settlement the provider did not confirm, 409 for
     *         an idempotency key reused with different details or a transfer reference used before,
     *         502 if the crypto provider failed
     */
    public PaymentResult pay(Session s, PayRequest q) throws PaymentException {
        validate(q);
        if (!"RESIDENT".equals(s.role())) {
            throw new PaymentException(403, "forbidden");
        }
        if (q.idempotencyKey() != null) {
            Optional<PaymentResult> earlier = findByKey(s, q);
            if (earlier.isPresent()) {
                return earlier.get();
            }
        }
        boolean utility = "UTILITY".equals(q.service());
        if (utility) {
            checkUtility(s, q);
        }
        String id = Crypto.hex(randomBytes(16));
        if ("CRYPTO".equals(q.method())) {
            claimAndSettle(s, q, id); // returns only for a confirmed settlement
            if (utility) {
                return settleDebtWithCrypto(s, q, id);
            }
            confirm(id, RESERVED);
        } else {
            try {
                if (utility) {
                    return payUtility(s, q, id);
                }
                reserve(s, q, id);
            } catch (DuplicateKeyException e) {
                return findByKey(s, q).orElseThrow(() -> new IllegalStateException("idempotency key vanished"));
            }
        }
        Envelope command = prepare(id);
        try {
            return apply(id, link.send(command));
        } catch (IOException e) {
            metrics.count("pay.pending");
            return apply(id, null); // outcome unknown: PENDING_RECONCILE, funds stay reserved
        }
    }

    /**
     * Returns a payment the session may see: a resident's own, or for a
     * merchant one on its targets. Anything else is empty, exactly like an
     * unknown id, so ids cannot be probed.
     */
    public Optional<PaymentResult> find(Session s, String paymentId) {
        if (paymentId == null || !PAYMENT_ID.matcher(paymentId).matches()) {
            return Optional.empty();
        }
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(FIND)) {
            ps.setString(1, paymentId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                boolean visible = switch (s.role()) {
                    case "RESIDENT" -> rs.getLong(1) == s.userId();
                    case "MERCHANT" -> merchantTargets(c, s.userId()).contains(rs.getString(2));
                    default -> false;
                };
                return visible ? Optional.of(new PaymentResult(paymentId, rs.getString(3), receipt(rs.getString(4))))
                        : Optional.empty();
            }
        } catch (SQLException e) {
            throw failure(e);
        }
    }

    /** The session's own account. */
    public Balance balance(Session s) {
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(READ_ACCOUNT)) {
            ps.setLong(1, s.userId());
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw new IllegalStateException("session without account");
                }
                return new Balance(rs.getLong(1), rs.getLong(2), rs.getLong(1) - rs.getLong(2), rs.getLong(3));
            }
        } catch (SQLException e) {
            throw failure(e);
        }
    }

    /**
     * The latest payments (at most 50, newest first) the session may see: a
     * resident's own, a merchant's those on its assigned targets, nobody
     * else's.
     */
    public List<HistoryEntry> history(Session s) {
        try (Connection c = db.get()) {
            boolean merchant = "MERCHANT".equals(s.role());
            if (!merchant && !"RESIDENT".equals(s.role())) {
                return List.of();
            }
            try (PreparedStatement ps = c.prepareStatement(merchant ? HISTORY_TARGETS : HISTORY_OWN)) {
                if (merchant) {
                    ps.setArray(1, c.createArrayOf("VARCHAR", merchantTargets(c, s.userId()).toArray()));
                } else {
                    ps.setLong(1, s.userId());
                }
                ps.setInt(2, HISTORY_ROWS);
                List<HistoryEntry> out = new ArrayList<>();
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        out.add(new HistoryEntry(rs.getString(1), rs.getString(2), rs.getString(3), rs.getLong(4),
                                rs.getString(5), rs.getString(6), rs.getLong(7), rs.getLong(8)));
                    }
                }
                return out;
            }
        } catch (SQLException e) {
            throw failure(e);
        }
    }

    /**
     * Demo and experiment data: gives every resident that owes nothing a
     * utility debt of {@code amountMinor}, due from now, so that utility
     * payments have something to settle. Returns the number of accounts changed.
     */
    public int seedUtilityDue(long amountMinor) {
        if (amountMinor <= 0) {
            throw new IllegalArgumentException("amount must be positive");
        }
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(SEED_UTILITY_DUE)) {
            ps.setLong(1, amountMinor);
            ps.setLong(2, clockMs.getAsLong());
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw failure(e);
        }
    }

    /**
     * Billing hook: adds to a resident's utility debt. The debt is overdue
     * from the first unpaid charge, whose time is kept until all is paid.
     */
    public void addUtilityDue(long userId, long amountMinor) {
        if (amountMinor <= 0) {
            throw new IllegalArgumentException("amount must be positive");
        }
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(ADD_UTILITY_DUE)) {
            ps.setLong(1, amountMinor);
            ps.setLong(2, clockMs.getAsLong());
            ps.setLong(3, userId);
            if (ps.executeUpdate() != 1) {
                throw new IllegalArgumentException("no such account");
            }
        } catch (SQLException e) {
            throw failure(e);
        }
    }

    /**
     * What the crypto provider owes for a payment: null (nothing; every fiat
     * payment), {@link #REFUND_DUE} or {@link #REFUND_UNCONFIRMED}. The
     * caller must already be allowed to see the payment.
     */
    public String refundState(String paymentId) {
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(REFUND_STATE)) {
            ps.setString(1, paymentId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString(1) : null;
            }
        } catch (SQLException e) {
            throw failure(e);
        }
    }

    // ---- used by the reconciler ----

    /**
     * Builds a new signed command for a payment (new nonce, sequence number
     * and time; same payment id) and stores its id and text with the payment
     * before returning it, so what is stored is always what is sent next.
     * Returns null if the payment is already final, or is a crypto payment
     * whose settlement the provider has not confirmed: no command is ever
     * sent for money that was not received.
     */
    Envelope prepare(String paymentId) {
        return txUnchecked(c -> {
            try (PreparedStatement ps = c.prepareStatement(LOCK_PAYMENT)) {
                ps.setString(1, paymentId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        throw new IllegalArgumentException("unknown payment");
                    }
                    String state = rs.getString(4);
                    if (COMMITTED.equals(state) || RELEASED.equals(state)
                            || REFUND_UNCONFIRMED.equals(rs.getString(9))) {
                        return null; // final, or a crypto payment whose settlement is not confirmed
                    }
                    Envelope e = link.command(COMMAND.get(rs.getString(1)), rs.getString(2),
                            Map.of("paymentId", paymentId));
                    long now = clockMs.getAsLong();
                    update(c, MARK_SENT, e.cmdId(), e.toJson(), now, now + reconcileDelayMs, now, paymentId);
                    return e;
                }
            }
        });
    }

    /**
     * Applies the city's answer to a payment, in one transaction that locks
     * the account and the payment: COMMITTED, RELEASED, or (for a null,
     * unverifiable, unbound or non-definitive receipt) PENDING_RECONCILE with
     * the funds still reserved. For a crypto payment no fiat moves; its
     * release records the refund as due instead. A payment that is already final is returned
     * unchanged, so applying an answer twice is harmless.
     */
    PaymentResult apply(String paymentId, Receipt r) {
        return txUnchecked(c -> {
            long userId;
            try (PreparedStatement ps = c.prepareStatement(OWNER)) {
                ps.setString(1, paymentId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        throw new IllegalArgumentException("unknown payment");
                    }
                    userId = rs.getLong(1);
                }
            }
            lockAccount(c, userId); // lock order everywhere: account, then payment
            try (PreparedStatement ps = c.prepareStatement(LOCK_PAYMENT)) {
                ps.setString(1, paymentId);
                try (ResultSet rs = ps.executeQuery()) {
                    rs.next();
                    String state = rs.getString(4);
                    if (COMMITTED.equals(state) || RELEASED.equals(state)) {
                        return new PaymentResult(paymentId, state, receipt(rs.getString(7)));
                    }
                    if (REFUND_UNCONFIRMED.equals(rs.getString(9))) {
                        return new PaymentResult(paymentId, state, null); // unsettled crypto: nothing applies
                    }
                    long amount = rs.getLong(3);
                    boolean fiat = !"CRYPTO".equals(rs.getString(8)); // crypto never holds or moves fiat
                    long now = clockMs.getAsLong();
                    switch (decide(paymentId, rs.getString(5), rs.getString(6), r, receiptKey)) {
                        case COMMIT -> {
                            if (fiat) {
                                update(c, COMMIT_FUNDS, amount, amount, userId);
                            }
                            update(c, FINISH, COMMITTED, r.toJson(), null, now, paymentId);
                            return new PaymentResult(paymentId, COMMITTED, r);
                        }
                        case RELEASE -> {
                            if (fiat) {
                                update(c, RELEASE_FUNDS, amount, userId);
                            }
                            update(c, FINISH, RELEASED, r.toJson(), fiat ? null : REFUND_DUE, now, paymentId);
                            return new PaymentResult(paymentId, RELEASED, r);
                        }
                        default -> {
                            update(c, MARK_PENDING, now, paymentId);
                            return new PaymentResult(paymentId, PENDING_RECONCILE, null);
                        }
                    }
                }
            }
        });
    }

    /**
     * The rule that turns a receipt into a decision. COMMIT needs a receipt
     * signed by the city with status EXECUTED for this payment id. RELEASE
     * needs a signed REJECTED receipt with a definitive reason that carries
     * the id and the hash of the command stored for this payment, so the
     * rejection of any other line (an outcome query, an earlier attempt)
     * can never release funds. Everything else is KEEP.
     */
    static Decision decide(String paymentId, String cmdId, String cmdLine, Receipt r, PublicKey receiptKey) {
        if (r == null || !r.verify(receiptKey)) {
            return Decision.KEEP;
        }
        if (CityLink.EXECUTED.equals(r.status())) {
            return paymentId.equals(r.paymentId()) ? Decision.COMMIT : Decision.KEEP;
        }
        boolean bound = cmdId != null && cmdLine != null && cmdId.equals(r.cmdId())
                && Crypto.hex(Crypto.sha256(cmdLine.getBytes(StandardCharsets.UTF_8))).equals(r.cmdHash())
                && (r.paymentId() == null || paymentId.equals(r.paymentId()));
        return CityLink.REJECTED.equals(r.status()) && bound && r.reason() != null
                && FINAL_REASONS.contains(r.reason()) ? Decision.RELEASE : Decision.KEEP;
    }

    // ---- steps of pay() ----

    private static void validate(PayRequest q) throws PaymentException {
        Pattern target = q.service() == null ? null : TARGET.get(q.service());
        boolean crypto = "CRYPTO".equals(q.method());
        boolean ok = target != null && q.target() != null && target.matcher(q.target()).matches()
                && q.amountMinor() >= 1 && q.amountMinor() <= MAX_AMOUNT_MINOR
                && q.method() != null && METHODS.contains(q.method())
                && (q.asset() == null || (crypto && Sanitizer.ASSETS.contains(q.asset())))
                && (crypto ? q.txRef() != null && TX_REF.matcher(q.txRef()).matches() : q.txRef() == null)
                && (q.idempotencyKey() == null || IDEM_KEY.matcher(q.idempotencyKey()).matches());
        if (!ok) {
            throw new PaymentException(400, "bad_request");
        }
    }

    /** The payment already made under this key, provided the request is the same one. */
    private Optional<PaymentResult> findByKey(Session s, PayRequest q) throws PaymentException {
        String id;
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(FIND_BY_KEY)) {
            ps.setLong(1, s.userId());
            ps.setString(2, q.idempotencyKey());
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                if (!rs.getString(2).equals(q.service()) || !rs.getString(3).equals(q.target())
                        || rs.getLong(4) != q.amountMinor() || !rs.getString(5).equals(q.method())) {
                    throw new PaymentException(409, "idempotency_key_reused");
                }
                id = rs.getString(1);
            }
        } catch (SQLException e) {
            throw failure(e);
        }
        return find(s, id);
    }

    /** A utility payment must name the payer's own meter and must not exceed the debt. */
    private void checkUtility(Session s, PayRequest q) throws PaymentException {
        try (Connection c = db.get()) {
            String username;
            try (PreparedStatement ps = c.prepareStatement(USER)) {
                ps.setLong(1, s.userId());
                try (ResultSet rs = ps.executeQuery()) {
                    username = rs.next() ? rs.getString(1) : null;
                }
            }
            if (!q.target().equals(DelinquencyJob.meterFor(username))) {
                throw new PaymentException(403, "forbidden");
            }
        } catch (SQLException e) {
            throw failure(e);
        }
        if (q.amountMinor() > balance(s).utilityDueMinor()) {
            throw new PaymentException(400, "amount_exceeds_due");
        }
    }

    /**
     * Claims the transfer reference (the inert payment row, committed before
     * the provider is called), then requests one quote and settles it once.
     * Returns only for a confirmed settlement; see the class comment for
     * what each failure leaves behind.
     */
    private void claimAndSettle(Session s, PayRequest q, String id) throws PaymentException {
        if (crypto == null) {
            throw new PaymentException(502, "crypto_unavailable");
        }
        try {
            tx(c -> {
                int limit = cryptoMaxPerHour;
                if (limit > 0 && COMMAND.containsKey(q.service())) {
                    // The account lock makes count and insert one step for this user: parallel requests cannot pass.
                    lockAccount(c, s.userId());
                    if (cryptoActuationsSince(c, s.userId(), clockMs.getAsLong() - HOUR_MS) >= limit) {
                        throw new PaymentException(429, "crypto_limit_reached");
                    }
                }
                insert(c, s, q, id, RESERVED, REFUND_UNCONFIRMED, Long.MAX_VALUE);
                return null;
            });
        } catch (DuplicateKeyException e) {
            // The idempotency key or the reference exists already; a repeat of the same request shows up here.
            if (q.idempotencyKey() != null && findByKey(s, q).isPresent()) {
                throw new PaymentException(409, "payment_in_progress");
            }
            throw new PaymentException(409, "tx_ref_reused");
        }
        CryptoPaymentProvider.Quote quote;
        try {
            quote = crypto.quote(q.asset() == null ? DEFAULT_ASSET : q.asset(), q.amountMinor());
        } catch (CryptoException e) {
            unclaim(id);
            metrics.count("crypto.err");
            throw new PaymentException(502, "crypto_unavailable");
        }
        boolean confirmed;
        try {
            confirmed = crypto.settle(quote.quoteId(), q.txRef()).confirmed();
        } catch (CryptoException e) {
            abandon(id, REFUND_UNCONFIRMED);
            metrics.count("crypto.err");
            throw new PaymentException(502, "crypto_unavailable");
        }
        if (!confirmed) {
            unclaim(id);
            throw new PaymentException(402, "crypto_not_confirmed");
        }
    }

    /** A settled crypto payment becomes an ordinary one in the given state (still no fiat involved). */
    private void confirm(String id, String state) {
        long now = clockMs.getAsLong();
        txUnchecked(c -> {
            update(c, CONFIRM, state, now + reconcileDelayMs, now, id);
            return null;
        });
    }

    /** Ends a claimed crypto payment without service; refundState says what the provider may owe. */
    private void abandon(String id, String refundState) {
        txUnchecked(c -> {
            update(c, ABANDON, refundState, clockMs.getAsLong(), id);
            return null;
        });
    }

    /** Removes the claim of a payment for which the provider took nothing; the reference is free again. */
    private void unclaim(String id) {
        txUnchecked(c -> {
            update(c, UNCLAIM, id);
            return null;
        });
    }

    /** RESERVED: reserves the amount on the locked account and inserts the payment row. */
    private void reserve(Session s, PayRequest q, String id) throws PaymentException {
        tx(c -> {
            if (lockAccount(c, s.userId())[0] < q.amountMinor()) {
                throw new PaymentException(402, "insufficient_funds");
            }
            update(c, RESERVE, q.amountMinor(), s.userId());
            insert(c, s, q, id, RESERVED, null, clockMs.getAsLong() + reconcileDelayMs);
            return null;
        });
    }

    /** Settles utility debt from the balance and commits locally; no command is sent and no receipt exists. */
    private PaymentResult payUtility(Session s, PayRequest q, String id) throws PaymentException {
        tx(c -> {
            long[] account = lockAccount(c, s.userId());
            if (q.amountMinor() > account[1]) {
                throw new PaymentException(400, "amount_exceeds_due"); // paid by another request meanwhile
            }
            if (account[0] < q.amountMinor()) {
                throw new PaymentException(402, "insufficient_funds");
            }
            update(c, PAY_UTILITY, q.amountMinor(), q.amountMinor(), q.amountMinor(), s.userId());
            insert(c, s, q, id, COMMITTED, null, 0);
            return null;
        });
        return new PaymentResult(id, COMMITTED, null);
    }

    /**
     * Settles utility debt with a confirmed crypto settlement: under the
     * account lock the debt goes down and the payment is committed, or, if
     * the debt was paid by another request meanwhile, nothing changes and the
     * payment ends RELEASED with its refund due. The balance is never touched.
     */
    private PaymentResult settleDebtWithCrypto(Session s, PayRequest q, String id) throws PaymentException {
        boolean paid = tx(c -> {
            if (q.amountMinor() > lockAccount(c, s.userId())[1]) {
                return false;
            }
            update(c, SETTLE_DEBT, q.amountMinor(), q.amountMinor(), s.userId());
            long now = clockMs.getAsLong();
            update(c, CONFIRM, COMMITTED, 0L, now, id);
            return true;
        });
        if (!paid) {
            abandon(id, REFUND_DUE);
            throw new PaymentException(400, "amount_exceeds_due");
        }
        return new PaymentResult(id, COMMITTED, null);
    }

    /** Inserts the payment row; a used idempotency key or transfer reference is a DuplicateKeyException. */
    private void insert(Connection c, Session s, PayRequest q, String id, String state, String refundState,
            long nextAttemptTs) throws SQLException {
        long now = clockMs.getAsLong();
        try {
            update(c, INSERT_PAYMENT, id, s.userId(), q.service(), q.target(), q.amountMinor(), q.method(), state,
                    q.idempotencyKey(), q.txRef(), refundState, nextAttemptTs, now, now);
        } catch (SQLException e) {
            if (DUPLICATE_KEY.equals(e.getSQLState()) && (q.idempotencyKey() != null || q.txRef() != null)) {
                throw new DuplicateKeyException();
            }
            throw e;
        }
    }

    // ---- helpers ----

    /** Locks the account row and returns {available, utility debt}. */
    private static long[] lockAccount(Connection c, long userId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(LOCK_ACCOUNT)) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw new IllegalStateException("user without account");
                }
                return new long[] {rs.getLong(1) - rs.getLong(2), rs.getLong(3)};
            }
        }
    }

    /** How many crypto payments for an actuating service the user has claimed since the given time. */
    private static long cryptoActuationsSince(Connection c, long userId, long sinceTs) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(COUNT_CRYPTO_ACTUATIONS)) {
            ps.setLong(1, userId);
            ps.setLong(2, sinceTs);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    private static Set<String> merchantTargets(Connection c, long userId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(USER)) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Set.of(rs.getString(2).split(",")) : Set.of();
            }
        }
    }

    private static Receipt receipt(String json) {
        return json == null ? null : Receipt.fromJson(json);
    }

    private static void update(Connection c, String sql, Object... args) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) {
                ps.setObject(i + 1, args[i]);
            }
            ps.executeUpdate();
        }
    }

    private <R> R tx(Tx<R> body) throws PaymentException {
        try (Connection c = db.get()) {
            c.setAutoCommit(false);
            R result = body.run(c);
            c.commit();
            return result;
        } catch (SQLException e) {
            throw failure(e);
        }
    }

    private <R> R txUnchecked(Tx<R> body) {
        try {
            return tx(body);
        } catch (PaymentException e) {
            throw new IllegalStateException(e);
        }
    }

    private static IllegalStateException failure(SQLException e) {
        return new IllegalStateException("payment database failure", e);
    }

    private byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        random.nextBytes(b);
        return b;
    }
}
