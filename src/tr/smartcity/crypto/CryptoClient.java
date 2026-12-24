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
 * <p>Socket I/O runs on one private daemon thread and the caller waits for it
 * with an absolute deadline. A socket timeout alone restarts on every byte, so
 * a sandbox trickling its reply could otherwise hold a payment thread for minutes.
 */
public final class CryptoClient implements CryptoPaymentProvider, AutoCloseable {
    /** Connect and reply timeout of the link, in milliseconds. */
    public static final int TIMEOUT_MS = 100;
    /** Consecutive failures that open the breaker. */
    public static final int FAILURE_THRESHOLD = 5;
    /** How long the breaker stays open before one trial call is allowed. */
    public static final long OPEN_MS = 10_000;

    private final LineClient client;
    private final LongSupplier clockMs;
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

    /**
     * Wraps a line client (which should use {@link #TIMEOUT_MS}). clockMs must
     * give epoch milliseconds: it times the breaker and checks quote expiry.
     */
    public CryptoClient(LineClient client, LongSupplier clockMs) {
        this.client = client;
        this.clockMs = clockMs;
    }

    /** Creates a client for the sandbox at remote with the standard timeout and the system clock. */
    public static CryptoClient connect(SSLContext ctx, InetSocketAddress local, InetSocketAddress remote) {
        return new CryptoClient(new LineClient(ctx, local, remote, TIMEOUT_MS), System::currentTimeMillis);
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

    /** Sends one line on the I/O thread and waits for the reply, at most {@link #TIMEOUT_MS} in total. */
    private String exchange(String line) {
        Future<String> pending;
        try {
            pending = io.submit(() -> client.request(line));
        } catch (RejectedExecutionException e) {
            throw new CryptoException(Code.UNAVAILABLE, "client closed");
        }
        try {
            return pending.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            pending.cancel(true); // a request still waiting for the I/O thread is never sent
            throw new CryptoException(Code.TIMEOUT, "no reply within " + TIMEOUT_MS + " ms");
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new CryptoException(Code.UNAVAILABLE, "interrupted");
        } catch (ExecutionException e) {
            if (e.getCause() instanceof SocketTimeoutException) {
                throw new CryptoException(Code.TIMEOUT, "no reply within " + TIMEOUT_MS + " ms");
            }
            throw new CryptoException(Code.UNAVAILABLE, "link failed");
        }
    }

    /** Lets a call through, or throws OPEN while the breaker is open or a trial is running. */
    private synchronized void admit() {
        if (openedAt >= 0) {
            if (trial || clockMs.getAsLong() - openedAt < OPEN_MS) {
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
        } else if (wasTrial || ++failures >= FAILURE_THRESHOLD) {
            failures = 0;
            openedAt = clockMs.getAsLong();
        }
    }
}
