package tr.smartcity.banking;

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

import tr.smartcity.common.Envelope;
import tr.smartcity.common.Receipt;

/**
 * Finds out what happened to payments whose outcome is unknown, and finishes
 * them. It looks at payments in PENDING_RECONCILE, and at SENT or RESERVED
 * ones left behind by a bank that stopped mid-payment, once they are due.
 *
 * A crypto payment whose settlement the provider has not confirmed is never
 * touched: no command may be sent for money that was not received.
 *
 * <p>Rule per payment (also in docs/report/03-transaction-consistency.md): ask the city with QUERY_OUTCOME.
 * <ul>
 * <li>The stored EXECUTED receipt of this payment: commit.</li>
 * <li>UNKNOWN_PAYMENT: the city never accepted a command for it. Once the
 *     last command sent is older than {@code resendAfterMs}, send the command
 *     again as a new envelope (new nonce, sequence number and time, same
 *     payment id), stored before it is sent, and apply its receipt: EXECUTED
 *     commits, a definitive REJECTED for that very command releases.</li>
 * <li>IN_DOUBT, a refused query, an unverifiable answer or no answer: leave
 *     the payment as it is.</li>
 * </ul>
 * Funds are therefore released only on a verified, definitive rejection of
 * the command currently stored for the payment, never by this class's own
 * judgement and never by timeout.
 *
 * <p>{@code resendAfterMs} must exceed twice the city's replay window (the
 * default is 2 x 5 s + 1 s). The city accepts a command only within one
 * window of its own clock, so after that time the earlier command can no
 * longer be accepted, whatever the clocks' offset inside the window was.
 * Without this, a late first command could execute after a resend was
 * rejected and its funds released.
 *
 * <p>A payment that stays unresolved is retried with exponential backoff up
 * to {@code maxBackoffMs}. Every {@code alertAfter} failed attempts the
 * alert {@code alert.reconcile_stuck} is raised for an operator; the funds
 * still stay reserved.
 */
public final class Reconciler {
    /** Metric name of the alert for a payment that will not resolve. */
    public static final String STUCK_ALERT = "alert.reconcile_stuck";

    private static final int BATCH = 50;
    private static final String DUE = "SELECT id, sent_ts, attempts FROM payments "
            + "WHERE state IN ('PENDING_RECONCILE', 'SENT', 'RESERVED') AND next_attempt_ts <= ? "
            + "AND (refund_state IS NULL OR refund_state <> 'UNCONFIRMED') ORDER BY next_attempt_ts LIMIT ?";
    private static final String BUMP = "UPDATE payments SET attempts = ?, next_attempt_ts = ? WHERE id = ? "
            + "AND state IN ('PENDING_RECONCILE', 'SENT', 'RESERVED')";

    /** Timing of the reconciler; all in milliseconds except {@code alertAfter}, a number of attempts. */
    public record Settings(long resendAfterMs, long backoffMs, long maxBackoffMs, int alertAfter) {
        /** Defaults: resend after 11 s, backoff 2 s doubling to 60 s, alert every 10 attempts. */
        public static final Settings DEFAULT = new Settings(11_000, 2_000, 60_000, 10);
    }

    /** A payment that is due: when its last command was sent (null if never) and the attempts so far. */
    private record Due(String id, Long sentTs, int attempts) {
    }

    private final Db db;
    private final PaymentService payments;
    private final CityLink link;
    private final LongSupplier clockMs;
    private final BankMetrics metrics;
    private final Settings settings;
    private ScheduledExecutorService timer;

    /** Creates a reconciler over the payment service's database and its {@code banking-payments} link. */
    public Reconciler(Db db, PaymentService payments, CityLink link, LongSupplier clockMs, BankMetrics metrics,
            Settings settings) {
        this.db = db;
        this.payments = payments;
        this.link = link;
        this.clockMs = clockMs;
        this.metrics = metrics;
        this.settings = settings;
    }

    /** Runs {@link #runOnce} every {@code periodMs} on a daemon thread until {@link #stop}. */
    public synchronized void start(long periodMs) {
        if (timer != null) {
            throw new IllegalStateException("reconciler was already started");
        }
        timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "bank-reconciler");
            t.setDaemon(true);
            return t;
        });
        timer.scheduleWithFixedDelay(() -> {
            try {
                runOnce();
            } catch (RuntimeException e) {
                System.err.println("reconciler: pass failed: " + e); // the next pass tries again
            }
        }, periodMs, periodMs, TimeUnit.MILLISECONDS);
    }

    /** Stops the schedule; a pass in progress finishes its current payment. */
    public synchronized void stop() {
        if (timer != null) {
            timer.shutdownNow();
            timer = null;
        }
    }

    /**
     * One pass over the payments that are due (at most 50). Returns how many
     * reached COMMITTED or RELEASED. If the city cannot be reached the pass
     * ends early, so a dead link costs one timeout and not one per payment.
     */
    public int runOnce() {
        long now = clockMs.getAsLong();
        int resolved = 0;
        for (Due d : due(now)) {
            try {
                if (reconcile(d, now)) {
                    resolved++;
                    metrics.count("reconcile.resolved");
                    continue;
                }
                failed(d, now);
            } catch (CityLink.UnverifiedReplyException e) {
                failed(d, now);
            } catch (IOException e) {
                failed(d, now);
                break;
            } catch (RuntimeException e) {
                System.err.println("reconciler: payment " + d.id() + " failed: " + e);
                failed(d, now);
            }
        }
        return resolved;
    }

    /** Applies the rule to one payment; true if it is now final. */
    private boolean reconcile(Due d, long now) throws IOException {
        Receipt answer = link.queryOutcome(d.id());
        if (CityLink.EXECUTED.equals(answer.status())) {
            return payments.apply(d.id(), answer).isFinal();
        }
        if (!CityLink.UNKNOWN_PAYMENT.equals(answer.status())
                || (d.sentTs() != null && now - d.sentTs() < settings.resendAfterMs())) {
            return false;
        }
        Envelope command = payments.prepare(d.id());
        if (command == null) {
            return true; // became final meanwhile
        }
        metrics.count("reconcile.resend");
        return payments.apply(d.id(), link.send(command)).isFinal();
    }

    /** Counts a failed attempt, schedules the next one and alerts when the payment looks stuck. */
    private void failed(Due d, long now) {
        int attempts = d.attempts() + 1;
        long backoff = Math.min(settings.maxBackoffMs(), settings.backoffMs() << Math.min(attempts - 1, 20));
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(BUMP)) {
            ps.setInt(1, attempts);
            ps.setLong(2, now + backoff);
            ps.setString(3, d.id());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("payment database failure", e);
        }
        if (settings.alertAfter() > 0 && attempts % settings.alertAfter() == 0) {
            metrics.alert(STUCK_ALERT, "payment " + d.id() + " unresolved after " + attempts + " attempts");
        }
    }

    private List<Due> due(long now) {
        List<Due> out = new ArrayList<>();
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(DUE)) {
            ps.setLong(1, now);
            ps.setInt(2, BATCH);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    long sent = rs.getLong(2);
                    out.add(new Due(rs.getString(1), rs.wasNull() ? null : sent, rs.getInt(3)));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("payment database failure", e);
        }
        return out;
    }
}
