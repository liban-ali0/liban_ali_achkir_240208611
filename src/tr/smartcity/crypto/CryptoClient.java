package tr.smartcity.crypto;

import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;
import java.util.function.LongSupplier;
import javax.net.ssl.SSLContext;
import tr.smartcity.common.Json;
import tr.smartcity.common.JsonException;
import tr.smartcity.common.LineClient;
import tr.smartcity.crypto.CryptoException.Code;

/**
 * The bank's side of the crypto link: a {@link CryptoPaymentProvider} that
 * talks to the sandbox process. The sandbox is treated as untrusted, so every
 * reply field is validated again here, a call waits at most
 * {@link #TIMEOUT_MS}, and a circuit breaker stops calling a sandbox that
 * keeps failing. Whatever goes wrong surfaces as a {@link CryptoException}.
 *
 * <p>Adapter pattern: a second implementation of the Target interface. The
 * bank's payment code depends on {@link CryptoPaymentProvider} only, so it
 * cannot tell this remote client from the in-process {@link CryptoGatewayAdapter},
 * which is the Adapter that this client reaches inside the sandbox.
 *
 * <p>Socket I/O runs on one private daemon thread and the caller waits for it
 * with an absolute deadline. A socket timeout alone restarts on every byte, so
 * a sandbox trickling its reply could otherwise hold a payment thread for minutes.
 *
 * <p>The deadline also covers connecting, and a TLS handshake on a cold
 * connection can take longer than {@link #TIMEOUT_MS}. {@link #keepWarm}
 * therefore sends a one-line PING whenever the link has been idle for a
 * period, so the connection is neither closed by the sandbox (idle timeout)
 * nor replaced as stale by the line client, and a payment after a quiet spell
 * pays for request and reply only. The cost is bounded: at most one ping per
 * period, none while payments flow, each limited by the link's timeouts. A
 * ping's reply is ignored and its failure does not count for the breaker.
 */
public final class CryptoClient implements CryptoPaymentProvider, AutoCloseable {
    /**
     * Connect and reply timeout of the link, in milliseconds: the default and
     * also the hard upper limit. {@code crypto.timeoutMs} can only lower it, so
     * no profile can let the untrusted sandbox hold a payment thread longer.
     */
    public static final int TIMEOUT_MS = 100;
    /** Consecutive failures that open the breaker, unless {@code crypto.breaker.failures} says otherwise. */
    public static final int FAILURE_THRESHOLD = 5;
    /** How long the breaker stays open before one trial call is allowed ({@code crypto.breaker.openMs}). */
    public static final long OPEN_MS = 10_000;
    /**
     * Default period of {@link #keepWarm}. Two periods stay below
     * {@link LineClient#IDLE_RECONNECT_MS}, so one late ping does not cost the connection.
     */
    public static final int KEEP_WARM_MS = 1000;

    private static final String PING = "{\"op\":\"PING\"}";

    /**
     * The settings a profile may change. {@code timeoutMs} is 1..{@link #TIMEOUT_MS},
     * {@code failures} at least 1 and {@code openMs} at least 1.
     */
    public record Limits(int timeoutMs, int failures, long openMs) {
        /** The built-in values. */
        public static final Limits DEFAULT = new Limits(TIMEOUT_MS, FAILURE_THRESHOLD, OPEN_MS);

        /** Checks the ranges; a timeout above the hard limit is refused, not silently reduced. */
        public Limits {
            if (timeoutMs < 1 || timeoutMs > TIMEOUT_MS) {
                throw new IllegalArgumentException("crypto.timeoutMs must be 1.." + TIMEOUT_MS + " ms");
            }
            if (failures < 1 || openMs < 1) {
                throw new IllegalArgumentException("crypto.breaker.failures and crypto.breaker.openMs must be positive");
            }
        }
    }

    private final LineClient client;
    private final LongSupplier clockMs;
    private final Limits limits;
    private final ExecutorService io = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "crypto-client-io");
        t.setDaemon(true);
        return t;
    });

    // Breaker state, guarded by this.
    private int failures;
    /** When the breaker opened; -1 while it is closed. */
    private long openedAt = -1;
    /** True while the single half-open trial call is in flight. */
    private boolean trial;

    /** When the last exchange or ping ended (System.nanoTime). */
    private volatile long lastUsedNanos = System.nanoTime();
    /** The keep-warm timer; null until {@link #keepWarm}. Guarded by this. */
    private ScheduledExecutorService warmer;

    /**
     * Wraps a line client (which should use {@link #TIMEOUT_MS}). clockMs must
     * give epoch milliseconds: it times the breaker and checks quote expiry.
     */
    public CryptoClient(LineClient client, LongSupplier clockMs) {
        this(client, clockMs, Limits.DEFAULT);
    }

    /** As above with the profile's limits (the line client should use {@code limits.timeoutMs()}). */
    public CryptoClient(LineClient client, LongSupplier clockMs, Limits limits) {
        this.client = client;
        this.clockMs = clockMs;
        this.limits = limits;
    }

    /** Creates a client for the sandbox at remote with the standard timeout and the system clock. */
    public static CryptoClient connect(SSLContext ctx, InetSocketAddress local, InetSocketAddress remote) {
        return connect(ctx, local, remote, Limits.DEFAULT);
    }

    /** Creates a client for the sandbox at remote with the profile's limits and the system clock. */
    public static CryptoClient connect(SSLContext ctx, InetSocketAddress local, InetSocketAddress remote,
            Limits limits) {
        return new CryptoClient(new LineClient(ctx, local, remote, limits.timeoutMs()), System::currentTimeMillis,
                limits);
    }

    /**
     * Starts pinging the sandbox whenever the link has been idle for
     * {@code periodMs} (see the class comment); the first ping also opens the
     * connection. Does nothing if already started or closed.
     */
    public void keepWarm(long periodMs) {
        if (periodMs <= 0) {
            throw new IllegalArgumentException("the keep-warm period must be positive");
        }
        synchronized (this) {
            if (warmer != null || io.isShutdown()) {
                return;
            }
            warmer = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "crypto-client-warm");
                t.setDaemon(true);
                return t;
            });
            warmer.scheduleWithFixedDelay(() -> ping(periodMs), periodMs, periodMs, TimeUnit.MILLISECONDS);
        }
    }

    /** Requests a quote from the sandbox and validates every field of the answer. */
    @Override
    public Quote quote(String asset, long fiatMinor) {
        try {
            Sanitizer.asset(asset);
            Sanitizer.fiatMinor(fiatMinor);
        } catch (IllegalArgumentException e) {
            throw new CryptoException(Code.BAD_REQUEST, e.getMessage());
        }
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("op", "QUOTE");
        req.put("asset", asset);
        req.put("fiatMinor", fiatMinor);
        return call(req, r -> {
            Json.requireKeys(r, "ok", "quoteId", "asset", "assetUnits", "expiresTs");
            if (!asset.equals(Json.getString(r, "asset"))) {
                throw new IllegalArgumentException("invalid asset");
            }
            return new Quote(Sanitizer.quoteId(Json.getString(r, "quoteId")), asset,
                    Sanitizer.assetUnits(Json.getLong(r, "assetUnits")),
                    Sanitizer.expiry(Json.getLong(r, "expiresTs"), clockMs.getAsLong()));
        });
    }

    /** Settles a quote through the sandbox; the answer must name the same quote. */
    @Override
    public Settlement settle(String quoteId, String txRef) {
        try {
            Sanitizer.quoteId(quoteId);
            Sanitizer.txRef(txRef);
        } catch (IllegalArgumentException e) {
            throw new CryptoException(Code.BAD_REQUEST, e.getMessage());
        }
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("op", "SETTLE");
        req.put("quoteId", quoteId);
        req.put("txRef", txRef);
        return call(req, r -> {
            Json.requireKeys(r, "ok", "quoteId", "confirmed");
            if (!quoteId.equals(r.get("quoteId")) || !(r.get("confirmed") instanceof Boolean confirmed)) {
                throw new IllegalArgumentException("invalid settlement");
            }
            return new Settlement(quoteId, confirmed);
        });
    }

    /** Closes the connection to the sandbox without waiting for a call still in flight. */
    @Override
    public void close() {
        synchronized (this) {
            if (warmer != null) {
                warmer.shutdownNow();
            }
        }
        try {
            io.execute(client::close);
        } catch (RejectedExecutionException e) {
            // Already closed.
        }
        io.shutdown();
    }

    /** One guarded exchange: breaker check, request, reply validation, breaker update. */
    private <R> R call(Map<String, Object> request, Function<Map<String, Object>, R> reader) {
        admit();
        boolean success = false;
        try {
            Map<String, Object> reply = Json.parseObject(Sanitizer.reply(exchange(Json.write(request))));
            if (!(reply.get("ok") instanceof Boolean ok)) {
                throw new IllegalArgumentException("invalid ok");
            }
            if (!ok) {
                Json.requireKeys(reply, "ok", "error");
                throw new CryptoException(Code.REMOTE_ERROR, Sanitizer.errorCode(Json.getString(reply, "error")));
            }
            R result = reader.apply(reply);
            success = true;
            return result;
        } catch (JsonException | IllegalArgumentException e) {
            // Fixed text: the parser's message may quote parts of the untrusted reply.
            throw new CryptoException(Code.BAD_REPLY, "reply failed validation");
        } finally {
            record(success);
        }
    }

    /** Sends one line on the I/O thread and waits for the reply, at most the configured timeout in total. */
    private String exchange(String line) {
        Future<String> pending;
        try {
            pending = io.submit(() -> client.request(line));
        } catch (RejectedExecutionException e) {
            throw new CryptoException(Code.UNAVAILABLE, "client closed");
        }
        try {
            String reply = pending.get(limits.timeoutMs(), TimeUnit.MILLISECONDS);
            lastUsedNanos = System.nanoTime();
            return reply;
        } catch (TimeoutException e) {
            pending.cancel(true); // a request still waiting for the I/O thread is never sent
            throw new CryptoException(Code.TIMEOUT, "no reply within " + limits.timeoutMs() + " ms");
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new CryptoException(Code.UNAVAILABLE, "interrupted");
        } catch (ExecutionException e) {
            if (e.getCause() instanceof SocketTimeoutException) {
                throw new CryptoException(Code.TIMEOUT, "no reply within " + limits.timeoutMs() + " ms");
            }
            throw new CryptoException(Code.UNAVAILABLE, "link failed");
        }
    }

    /** Keep-warm timer: one PING if nothing used the link for a period. Never throws. */
    private void ping(long periodMs) {
        if (System.nanoTime() - lastUsedNanos < periodMs * 1_000_000L) {
            return; // payments keep the connection warm themselves
        }
        Future<String> pending;
        try {
            pending = io.submit(() -> client.request(PING));
        } catch (RejectedExecutionException e) {
            return; // closed
        }
        try {
            pending.get(5L * limits.timeoutMs(), TimeUnit.MILLISECONDS); // it may have to reconnect first
            lastUsedNanos = System.nanoTime();
        } catch (TimeoutException e) {
            pending.cancel(true);
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
        } catch (ExecutionException e) {
            // The link is down: the next period tries again, and a payment reports it through the breaker.
        }
    }

    /** Lets a call through, or throws OPEN while the breaker is open or a trial is running. */
    private synchronized void admit() {
        if (openedAt >= 0) {
            if (trial || clockMs.getAsLong() - openedAt < limits.openMs()) {
                throw new CryptoException(Code.OPEN, "circuit breaker open");
            }
            trial = true; // half-open: exactly one call may test the link
        }
    }

    /** Feeds a call's outcome to the breaker. */
    private synchronized void record(boolean success) {
        boolean wasTrial = trial;
        trial = false;
        if (success) {
            failures = 0;
            openedAt = -1;
        } else if (wasTrial || ++failures >= limits.failures()) {
            failures = 0;
            openedAt = clockMs.getAsLong();
        }
    }
}
