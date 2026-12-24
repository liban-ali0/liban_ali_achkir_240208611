package tr.smartcity.banking;

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import tr.smartcity.common.Receipt;

/**
 * Scheduled job that limits the supply of residents whose utility debt is
 * overdue, and lifts the limit once the debt is paid. It is the only code
 * that sends THROTTLE_METER and it uses only the {@code banking-delinquency}
 * link: the payment path holds no key or token that could throttle a meter.
 *
 * <p>An account is overdue when it has debt whose oldest unpaid charge is
 * older than the grace period. The limit last confirmed by the city is kept
 * in {@code accounts.throttle_percent} (100 means none), so each change is
 * sent once and repeated only while the city has not confirmed it with a
 * verified EXECUTED receipt.
 *
 * <p>Residents res001..res100 own meter-001..meter-100; other accounts have
 * no meter and are skipped.
 */
public final class DelinquencyJob {
    private static final Pattern RESIDENT = Pattern.compile("res([0-9]{3})");
    private static final int METERS = 100;
    private static final String WORK = "SELECT a.user_id, u.username, a.utility_due_minor FROM accounts a "
            + "JOIN users u ON u.id = a.user_id WHERE "
            + "(a.utility_due_minor > 0 AND a.utility_due_since_ts <= ? AND a.throttle_percent <> ?) "
            + "OR (a.utility_due_minor = 0 AND a.throttle_percent <> 100) ORDER BY a.user_id";
    private static final String RECORD = "UPDATE accounts SET throttle_percent = ? WHERE user_id = ?";

    /** One account whose meter limit must change. */
    private record Work(long userId, String username, boolean overdue) {
    }

    private final Db db;
    private final CityLink link;
    private final LongSupplier clockMs;
    private final long graceMs;
    private final int percent;
    private final BankMetrics metrics;
    private ScheduledExecutorService timer;

    /**
     * Creates the job.
     *
     * @param link the {@code banking-delinquency} link
     * @param graceMs how long a debt may stay unpaid before the meter is limited
     * @param percent the supply limit for overdue accounts, 0..99
     */
    public DelinquencyJob(Db db, CityLink link, LongSupplier clockMs, long graceMs, int percent,
            BankMetrics metrics) {
        if (percent < 0 || percent > 99 || graceMs < 0) {
            throw new IllegalArgumentException("percent must be 0..99 and the grace period not negative");
        }
        this.db = db;
        this.link = link;
        this.clockMs = clockMs;
        this.graceMs = graceMs;
        this.percent = percent;
        this.metrics = metrics;
    }

    /** The meter of a resident ({@code resNNN} owns {@code meter-NNN} for 001..100), or null if there is none. */
    public static String meterFor(String username) {
        Matcher m = username == null ? null : RESIDENT.matcher(username);
        if (m == null || !m.matches()) {
            return null;
        }
        int n = Integer.parseInt(m.group(1));
        return n >= 1 && n <= METERS ? "meter-" + m.group(1) : null;
    }

    /** Runs {@link #runOnce} every {@code periodMs} on a daemon thread until {@link #stop}. */
    public synchronized void start(long periodMs) {
        if (timer != null) {
            throw new IllegalStateException("delinquency job was already started");
        }
        timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "bank-delinquency");
            t.setDaemon(true);
            return t;
        });
        timer.scheduleWithFixedDelay(() -> {
            try {
                runOnce();
            } catch (RuntimeException e) {
                System.err.println("delinquency: pass failed: " + e); // the next pass tries again
            }
        }, periodMs, periodMs, TimeUnit.MILLISECONDS);
    }

    /** Stops the schedule. */
    public synchronized void stop() {
        if (timer != null) {
            timer.shutdownNow();
            timer = null;
        }
    }

    /**
     * One pass: limits the meters of newly overdue accounts and restores
     * those whose debt is paid. Returns how many meters
     * the city confirmed. Ends early if the city cannot be reached.
     */
    public int runOnce() {
        int changed = 0;
        for (Work w : work()) {
            String meter = meterFor(w.username());
            if (meter == null) {
                continue;
            }
            int target = w.overdue() ? percent : 100;
            try {
                Receipt r = link.send("THROTTLE_METER", meter, Map.of("percent", (long) target));
                if (!CityLink.EXECUTED.equals(r.status())) {
                    continue; // refused: nothing recorded, so the next pass sends it again
                }
            } catch (CityLink.UnverifiedReplyException e) {
                continue;
            } catch (IOException e) {
                break;
            }
            record(w.userId(), target);
            metrics.count(w.overdue() ? "delinquency.throttled" : "delinquency.restored");
            changed++;
        }
        return changed;
    }

    private List<Work> work() {
        List<Work> out = new ArrayList<>();
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(WORK)) {
            ps.setLong(1, clockMs.getAsLong() - graceMs);
            ps.setInt(2, percent);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(new Work(rs.getLong(1), rs.getString(2), rs.getLong(3) > 0));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("payment database failure", e);
        }
        return out;
    }

    private void record(long userId, int value) {
        try (Connection c = db.get(); PreparedStatement ps = c.prepareStatement(RECORD)) {
            ps.setInt(1, value);
            ps.setLong(2, userId);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("payment database failure", e);
        }
    }
}
